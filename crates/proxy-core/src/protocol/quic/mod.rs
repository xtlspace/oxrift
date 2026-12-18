mod client;
mod congestion;
mod hopping;
mod packets;
mod salamander;

use std::{
    fs,
    net::{SocketAddr, UdpSocket},
    path::Path,
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use proxy_config::{Congestion, Fingerprint, Security, Transport};
use quinn::{ClientConfig, Endpoint, RecvStream, SendStream, ServerConfig, TransportConfig};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::security::{quic as quic_tls, tls};

pub use client::{Client, Credentials, UdpAssociation};
pub use congestion::set_brutal_rate;
pub use hopping::PortHops;
pub use packets::{Fragment, Packet, Reassembly, Wire};

pub fn validate_transport(transport: &Transport) -> Result<()> {
    ensure!(
        matches!(transport, Transport::Raw),
        "QUIC protocols use their native transport"
    );
    Ok(())
}

pub fn read_obfs(
    config: Option<&proxy_config::Hysteria2Obfs>,
    base: &Path,
) -> Result<Option<Arc<str>>> {
    let Some(proxy_config::Hysteria2Obfs::Salamander { password }) = config else {
        return Ok(None);
    };
    let password = password.read(base)?;
    ensure!(!password.is_empty(), "empty Salamander password");
    Ok(Some(password.into()))
}

pub fn server_from_security(
    security: &Security,
    base: &Path,
    live: Option<&Arc<crate::security::LiveCertificate>>,
    h3: bool,
    controller: Congestion,
    early_data: bool,
) -> Result<ServerConfig> {
    let Security::Tls {
        certificate_file,
        private_key,
        alpn,
        ..
    } = security
    else {
        bail!("QUIC requires TLS");
    };
    if let Some(live) = live {
        return server_live(live, alpn, h3, controller, early_data);
    }
    let path = base.join(
        certificate_file
            .as_ref()
            .context("security.certificate_file is required")?,
    );
    let certificate = fs::read(&path).with_context(|| format!("read {}", path.display()))?;
    let key = private_key
        .as_ref()
        .context("security.private_key is required")?
        .read(base)?;
    server_config(
        &certificate,
        key.as_bytes(),
        alpn,
        h3,
        controller,
        early_data,
    )
}

pub fn server_config(
    certificate: &[u8],
    key: &[u8],
    protocols: &[String],
    h3: bool,
    controller: Congestion,
    early_data: bool,
) -> Result<ServerConfig> {
    configure_server(
        tls::server_config(certificate, key)?,
        protocols,
        h3,
        controller,
        early_data,
    )
}

pub fn server_live(
    live: &Arc<crate::security::LiveCertificate>,
    protocols: &[String],
    h3: bool,
    controller: Congestion,
    early_data: bool,
) -> Result<ServerConfig> {
    configure_server(
        tls::server_live(live),
        protocols,
        h3,
        controller,
        early_data,
    )
}

fn configure_server(
    mut crypto: rustls::ServerConfig,
    protocols: &[String],
    h3: bool,
    controller: Congestion,
    early_data: bool,
) -> Result<ServerConfig> {
    crypto.alpn_protocols = alpn(protocols, h3)?;
    if early_data {
        crypto.max_early_data_size = u32::MAX;
    }
    let mut config = ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(crypto)?,
    ));
    config.transport_config(transport(h3, controller, false));
    // Hysteria2 clients can rebind their UDP source port while hopping forwarded ports.
    config.migration(h3);
    Ok(config)
}

pub(crate) fn client_config(
    security: &Security,
    server: &str,
    base: &Path,
    h3: bool,
    controller: Congestion,
) -> Result<(ClientConfig, String)> {
    client_config_with_profile(security, server, base, h3, controller, false)
}

pub(crate) fn naive_client_config(
    security: &Security,
    server: &str,
    base: &Path,
) -> Result<(ClientConfig, String)> {
    client_config_with_profile(security, server, base, false, Congestion::Cubic, true)
}

fn client_config_with_profile(
    security: &Security,
    server: &str,
    base: &Path,
    h3: bool,
    controller: Congestion,
    naive: bool,
) -> Result<(ClientConfig, String)> {
    let Security::Tls {
        ca_file,
        pinned_peer_cert_sha256,
        server_name,
        alpn: protocols,
        ..
    } = security
    else {
        bail!("QUIC requires TLS");
    };
    let name = server_name.as_deref().unwrap_or(server).to_owned();
    rustls::pki_types::ServerName::try_from(name.clone()).context("invalid QUIC server name")?;
    let alpn = alpn(protocols, h3)?;
    let crypto = match security.fingerprint() {
        Fingerprint::Rustls => {
            let mut crypto =
                tls::client_config(ca_file.as_deref(), *pinned_peer_cert_sha256, base)?;
            crypto.alpn_protocols = alpn;
            Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(crypto)?)
                as Arc<dyn quinn::crypto::ClientConfig>
        }
        fingerprint => quic_tls::client_config(
            fingerprint,
            ca_file.as_deref(),
            *pinned_peer_cert_sha256,
            base,
            alpn,
            naive,
        )?,
    };
    let mut config = ClientConfig::new(crypto);
    config.transport_config(transport(h3, controller, true));
    Ok((config, name))
}

fn alpn(protocols: &[String], h3: bool) -> Result<Vec<Vec<u8>>> {
    if protocols.is_empty() {
        return Ok(vec![b"h3".to_vec()]);
    }
    ensure!(
        !h3 || protocols.iter().any(|p| p == "h3"),
        "Hysteria2 requires h3 ALPN"
    );
    ensure!(
        protocols.iter().all(|p| !p.is_empty() && p.len() <= 255),
        "invalid QUIC ALPN"
    );
    Ok(protocols.iter().map(|p| p.as_bytes().to_vec()).collect())
}

fn transport(h3: bool, controller: Congestion, client: bool) -> Arc<TransportConfig> {
    let mut config = TransportConfig::default();
    config
        .max_idle_timeout(Some(
            Duration::from_secs(45).try_into().expect("valid timeout"),
        ))
        .max_concurrent_bidi_streams(if client { 0u32 } else { 256 }.into())
        .max_concurrent_uni_streams(if h3 { 8u32 } else { 128 }.into())
        .stream_receive_window((1024 * 1024u32).into())
        .receive_window((4 * 1024 * 1024u32).into())
        .send_window(4 * 1024 * 1024)
        .datagram_receive_buffer_size(Some(256 * 1024))
        .datagram_send_buffer_size(64 * 1024);
    if client {
        config.keep_alive_interval(Some(Duration::from_secs(10)));
    }
    set_congestion(&mut config, h3, controller);
    Arc::new(config)
}

pub(crate) fn set_congestion(config: &mut TransportConfig, hysteria: bool, controller: Congestion) {
    let factory: Arc<dyn quinn::congestion::ControllerFactory + Send + Sync> =
        match (hysteria, controller) {
            (true, _) => Arc::new(congestion::BrutalFactory::default()),
            (false, Congestion::Bbr) => Arc::new(quinn::congestion::BbrConfig::default()),
            (false, Congestion::Cubic) => Arc::new(quinn::congestion::CubicConfig::default()),
            (false, Congestion::NewReno) => Arc::new(quinn::congestion::NewRenoConfig::default()),
            (false, Congestion::Brutal { send_rate }) => Arc::new(congestion::BrutalFactory {
                initial_rate: send_rate.get(),
            }),
        };
    config.congestion_controller_factory(factory);
}

pub fn bind(
    addr: SocketAddr,
    server: Option<ServerConfig>,
    obfs: Option<Arc<str>>,
) -> Result<Endpoint> {
    endpoint(UdpSocket::bind(addr)?, server, obfs)
}

pub(crate) fn bind_client(
    local: SocketAddr,
    target: SocketAddr,
    obfs: Option<Arc<str>>,
) -> Result<Endpoint> {
    endpoint(
        crate::network::outbound::udp(local, target.ip())?,
        None,
        obfs,
    )
}

fn endpoint(
    socket: UdpSocket,
    server: Option<ServerConfig>,
    obfs: Option<Arc<str>>,
) -> Result<Endpoint> {
    let runtime = quinn::default_runtime().context("QUIC requires a Tokio runtime")?;
    let mut config = quinn::EndpointConfig::default();
    if let Some(password) = obfs {
        config.max_udp_payload_size(1452)?;
        let socket = Arc::new(salamander::Socket::new(socket, password)?);
        Ok(Endpoint::new_with_abstract_socket(
            config, server, socket, runtime,
        )?)
    } else {
        Ok(Endpoint::new(config, server, socket, runtime)?)
    }
}

pub struct StreamPair<R = RecvStream>(pub SendStream, pub R);

impl<R: AsyncRead + Unpin> AsyncRead for StreamPair<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.1).poll_read(cx, output)
    }
}

impl<R: Unpin> AsyncWrite for StreamPair<R> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        input: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.0), cx, input)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}
