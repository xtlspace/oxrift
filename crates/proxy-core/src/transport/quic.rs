use std::{
    net::{Ipv4Addr, Ipv6Addr},
    path::Path,
    sync::Arc,
    time::Duration,
};

use anyhow::Result;
use proxy_config::{Congestion, Security};
use quinn::{ClientConfig, Connection, Endpoint, ServerConfig, TransportConfig};
use tokio::sync::Mutex;

use crate::{
    Stream,
    dns::NodeResolver,
    protocol::quic::{self, StreamPair},
};

pub fn server_from_security(
    security: &Security,
    base: &Path,
    live: Option<&Arc<crate::security::LiveCertificate>>,
) -> Result<ServerConfig> {
    let mut server =
        quic::server_from_security(security, base, live, false, Congestion::Cubic, false)?;
    server.transport_config(transport(false));
    Ok(server)
}

pub fn server_with_live(live: &Arc<crate::security::LiveCertificate>) -> Result<ServerConfig> {
    let mut server = quic::server_live(live, &[], false, Congestion::Cubic, false)?;
    server.transport_config(transport(false));
    Ok(server)
}

pub fn server_with_pem(certificate: &str, key: &str) -> Result<ServerConfig> {
    let mut server = quic::server_config(
        certificate.as_bytes(),
        key.as_bytes(),
        &[],
        false,
        Congestion::Cubic,
        false,
    )?;
    server.transport_config(transport(false));
    Ok(server)
}

fn transport(client: bool) -> Arc<TransportConfig> {
    let mut config = TransportConfig::default();
    config
        .max_idle_timeout(Some(
            Duration::from_secs(45).try_into().expect("valid timeout"),
        ))
        .max_concurrent_bidi_streams(if client { 0u32 } else { 128 }.into())
        .max_concurrent_uni_streams(0u32.into())
        .stream_receive_window((512 * 1024u32).into())
        .receive_window((4 * 1024 * 1024u32).into())
        .send_window(4 * 1024 * 1024)
        .datagram_receive_buffer_size(None);
    Arc::new(config)
}

pub(super) struct Client {
    resolver: NodeResolver,
    config: ClientConfig,
    name: String,
    carrier: Mutex<Option<(Endpoint, Connection)>>,
}

impl Client {
    pub(super) fn new(
        security: &Security,
        server: &str,
        base: &Path,
        resolver: NodeResolver,
    ) -> Result<Self> {
        let (mut config, name) =
            quic::client_config(security, server, base, false, Congestion::Cubic)?;
        config.transport_config(transport(true));
        Ok(Self {
            resolver,
            config,
            name,
            carrier: Mutex::new(None),
        })
    }

    pub(super) async fn open(&self, server: &str, port: u16) -> Result<Stream> {
        let (connection, reused) = self.carrier(server, port).await?;
        match connection.open_bi().await {
            Ok((send, receive)) => Ok(Box::new(StreamPair(send, receive))),
            Err(_) if reused && connection.close_reason().is_some() => {
                let (connection, _) = self.carrier(server, port).await?;
                let (send, receive) = connection.open_bi().await?;
                Ok(Box::new(StreamPair(send, receive)))
            }
            Err(error) => Err(error.into()),
        }
    }

    async fn carrier(&self, server: &str, port: u16) -> Result<(Connection, bool)> {
        let mut cached = self.carrier.lock().await;
        if let Some((_, connection)) = &*cached
            && connection.close_reason().is_none()
        {
            return Ok((connection.clone(), true));
        }
        *cached = None;
        let mut last_error = None;
        for address in self.resolver.addresses(server, port).await? {
            let listen: std::net::IpAddr = if address.is_ipv4() {
                Ipv4Addr::UNSPECIFIED.into()
            } else {
                Ipv6Addr::UNSPECIFIED.into()
            };
            let endpoint = quic::bind_client((listen, 0).into(), address, None)?;
            match endpoint
                .connect_with(self.config.clone(), address, &self.name)?
                .await
            {
                Ok(connection) => {
                    *cached = Some((endpoint, connection.clone()));
                    return Ok((connection, false));
                }
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.map_or_else(
            || anyhow::anyhow!("QUIC server has no address"),
            |error| anyhow::Error::from(error).context("establish QUIC carrier"),
        ))
    }
}
