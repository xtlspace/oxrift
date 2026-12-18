mod forwarding;
pub(crate) mod h3_datagram;
pub(crate) mod h3_qpack_backend;
pub(crate) mod http2;
mod http_upgrade;
mod mkcp;
mod proxy_protocol;
pub mod quic;
mod websocket;
mod xhttp;

use std::{any::Any, net::SocketAddr, path::Path, sync::Arc, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use proxy_config::{Security, Transport};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    sync::mpsc,
};
use tokio_util::sync::CancellationToken;

pub use crate::security::init_crypto;
use crate::security::{
    reality,
    switchable::{RecordSocket, Switchable},
    tls,
};
pub use forwarding::Forwarding;

pub trait ProxyIo: AsyncRead + AsyncWrite + Unpin + Send + Any {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + Any> ProxyIo for T {}
pub type Stream = Box<dyn ProxyIo>;

#[derive(Clone)]
pub struct Ingress {
    forwarding: Forwarding,
    transport: Transport,
    tls: Option<tokio_rustls::TlsAcceptor>,
    reality: Option<reality::RealityServer>,
    xhttp: Option<Arc<xhttp::Server>>,
    mkcp: Option<Arc<mkcp::Config>>,
    switchable: bool,
}

pub struct IncomingStream {
    pub headers: http::HeaderMap,
    pub stream: Stream,
    pub authenticate: Option<Box<dyn FnOnce() + Send>>,
}

pub enum Incoming {
    One(Stream),
    Multiplexed(mpsc::Receiver<IncomingStream>, Arc<CancellationToken>),
    Fallback(Stream, String, anyhow::Error, Vec<u8>),
}

impl Ingress {
    pub fn new(transport: Transport, security: &Security, base: &Path) -> Result<Self> {
        Self::with_certificate(transport, security, base, None)
    }

    pub fn with_certificate(
        transport: Transport,
        security: &Security,
        base: &Path,
        live: Option<&Arc<crate::security::LiveCertificate>>,
    ) -> Result<Self> {
        proxy_config::validate_inbound_layers(&transport, security)?;
        let mkcp = mkcp_config(&transport, base)?;
        let (tls, reality) = if matches!(security, Security::Reality { .. }) {
            (
                None,
                Some(reality::RealityServer::new(security, &transport, base)?),
            )
        } else {
            (tls::acceptor(security, &transport, base, live)?, None)
        };
        Ok(Self {
            xhttp: xhttp_server(&transport)?,
            mkcp,
            transport,
            tls,
            reality,
            forwarding: Forwarding::default(),
            switchable: false,
        })
    }

    pub fn with_pem(
        transport: Transport,
        certificate: &str,
        key: &str,
        alpn: &[String],
    ) -> Result<Self> {
        let tls = tls::accept_pem(certificate.as_bytes(), key.as_bytes(), &transport, alpn)?;
        Self::with_acceptor(transport, tls)
    }

    pub fn with_live(
        transport: Transport,
        live: &Arc<crate::security::LiveCertificate>,
        alpn: &[String],
    ) -> Result<Self> {
        let tls = tls::accept_live(live, &transport, alpn);
        Self::with_acceptor(transport, tls)
    }

    fn with_acceptor(transport: Transport, tls: tokio_rustls::TlsAcceptor) -> Result<Self> {
        Ok(Self {
            xhttp: xhttp_server(&transport)?,
            mkcp: mkcp_config(&transport, Path::new("."))?,
            transport,
            tls: Some(tls),
            reality: None,
            forwarding: Forwarding::default(),
            switchable: false,
        })
    }

    pub fn with_reality(
        transport: Transport,
        target: &str,
        names: &[String],
        key: &str,
        short_ids: &[String],
    ) -> Result<Self> {
        anyhow::ensure!(
            !matches!(transport, Transport::HttpUpgrade(_)),
            "HTTPUpgrade supports plain TCP or TLS"
        );
        let reality = Some(reality::RealityServer::from_values(
            &transport, target, names, key, short_ids,
        )?);
        Ok(Self {
            xhttp: xhttp_server(&transport)?,
            mkcp: None,
            transport,
            tls: None,
            reality,
            forwarding: Forwarding::default(),
            switchable: false,
        })
    }

    pub fn uses_mkcp(&self) -> bool {
        self.mkcp.is_some()
    }

    pub fn enable_vision(&mut self) -> Result<()> {
        ensure!(
            matches!(self.transport, Transport::Raw)
                && (self.tls.is_some() || self.reality.is_some()),
            "Vision requires RAW with TLS or REALITY"
        );
        self.switchable = true;
        Ok(())
    }

    pub fn mkcp_listener(&self, socket: tokio::net::UdpSocket) -> Option<mkcp::Listener> {
        self.mkcp
            .as_ref()
            .map(|config| mkcp::Listener::new(socket, config.clone()))
    }

    pub fn update_mkcp_listener(&self, previous: &Self, listener: &mut mkcp::Listener) {
        if let (Transport::Mkcp(current), Transport::Mkcp(previous), Some(config)) =
            (&self.transport, &previous.transport, &self.mkcp)
        {
            let format_changed = current.mode != previous.mode
                || current.seed != previous.seed
                || current.header != previous.header;
            listener.update(config.clone(), format_changed);
        }
    }

    pub async fn accept_mkcp(&self, stream: Stream) -> Result<Stream> {
        if let Some(tls) = &self.tls {
            return Ok(Box::new(tls.accept(stream).await?));
        }
        Ok(stream)
    }

    pub fn accept_http3(
        &self,
        connection: quinn::Connection,
    ) -> Option<mpsc::Receiver<IncomingStream>> {
        self.xhttp
            .as_ref()
            .filter(|_| self.transport.is_xhttp_h3())
            .map(|server| xhttp::serve_h3(connection, server.clone()))
    }

    pub fn set_forwarding(&mut self, forwarding: Forwarding) {
        self.forwarding = forwarding;
    }

    pub fn client_addr(&self, peer: SocketAddr, headers: &http::HeaderMap) -> SocketAddr {
        self.forwarding.client(peer, headers)
    }

    pub async fn accept(
        &self,
        mut socket: TcpStream,
        timeout: Duration,
        peer: &mut SocketAddr,
    ) -> Result<Incoming> {
        socket.set_nodelay(true)?;
        let mut destination = None;
        if self.forwarding.accept_proxy {
            match proxy_protocol::read(&mut socket).await? {
                proxy_protocol::ProxyHeader::Absent | proxy_protocol::ProxyHeader::Local => {}
                proxy_protocol::ProxyHeader::Address {
                    source,
                    destination: dst,
                } => {
                    *peer = source;
                    destination = Some(dst);
                }
            }
        }
        if self.forwarding.xver != 0 && destination.is_none() {
            destination = Some(socket.local_addr()?);
        }
        let stream: Stream = if let Some(reality) = &self.reality {
            match reality.accept(socket, self.switchable).await? {
                reality::Accepted::Authenticated(stream) => stream,
                reality::Accepted::Forward(stream, target, reason) => {
                    let header = match (self.forwarding.xver, destination) {
                        (0, _) | (_, None) => Vec::new(),
                        (version, Some(dst)) => proxy_protocol::encode(version, *peer, dst),
                    };
                    return Ok(Incoming::Fallback(stream, target, reason, header));
                }
            }
        } else if let Some(tls) = &self.tls {
            if self.switchable {
                Switchable::wrap(tls.accept(RecordSocket::new(socket)).await?)
            } else if matches!(self.transport, Transport::Raw) {
                Box::new(tls.accept(crate::relay::TlsSocket::new(socket)).await?)
            } else {
                Box::new(tls.accept(socket).await?)
            }
        } else {
            Box::new(socket)
        };
        match &self.transport {
            Transport::Quic => bail!("QUIC transport requires a UDP listener"),
            Transport::Mkcp(_) => bail!("mKCP transport requires a UDP listener"),
            Transport::Raw => Ok(Incoming::One(stream)),
            Transport::HttpUpgrade(settings) => Ok(Incoming::One(
                http_upgrade::accept(stream, settings, &self.forwarding, peer).await?,
            )),
            Transport::Ws { path, .. } => Ok(Incoming::One(
                websocket::accept(stream, path, &self.forwarding, peer).await?,
            )),
            Transport::Xhttp(settings)
                if settings.http_version == proxy_config::HttpVersion::H3 =>
            {
                bail!("XHTTP HTTP/3 requires a UDP listener")
            }
            Transport::Xhttp(settings) => {
                let server = self.xhttp.as_ref().expect("configured XHTTP server");
                let authenticated = Arc::new(CancellationToken::new());
                let streams = xhttp::serve_tcp(
                    stream,
                    settings.http_version,
                    server.clone(),
                    timeout,
                    authenticated.clone(),
                );
                Ok(Incoming::Multiplexed(streams, authenticated))
            }
            Transport::H2 { .. } | Transport::Grpc { .. } => Ok(Incoming::Multiplexed(
                http2::accept(stream, &self.transport).await?,
                Arc::new(CancellationToken::new()),
            )),
        }
    }
}

fn mkcp_config(transport: &Transport, base: &Path) -> Result<Option<Arc<mkcp::Config>>> {
    match transport {
        Transport::Mkcp(settings) => Ok(Some(Arc::new(mkcp::Config::new(settings, base)?))),
        _ => Ok(None),
    }
}

fn xhttp_server(transport: &Transport) -> Result<Option<Arc<xhttp::Server>>> {
    let Transport::Xhttp(settings) = transport else {
        return Ok(None);
    };
    settings.validate()?;
    Ok(Some(Arc::new(xhttp::Server::new(settings.clone()))))
}

#[derive(Clone)]
pub struct Egress {
    transport: Transport,
    tcp: TcpDial,
    quic: Option<Arc<quic::Client>>,
    xhttp: Option<Arc<xhttp::Client>>,
    mkcp: Option<Arc<mkcp::Config>>,
}

#[derive(Clone)]
struct TcpDial {
    raw_tls: bool,
    resolver: crate::dns::NodeResolver,
    tls: Option<tls::Connector>,
    server_name: Option<rustls::pki_types::ServerName<'static>>,
    reality: Option<reality::RealityClient>,
}

impl TcpDial {
    async fn connect(&self, server: &str, port: u16) -> Result<Stream> {
        let socket = self.resolver.tcp(server, port).await?;
        socket.set_nodelay(true)?;
        if let Some(reality) = &self.reality {
            reality.connect(socket).await
        } else if self.raw_tls {
            self.connect_tls(crate::relay::TlsSocket::new(socket)).await
        } else if self.tls.is_some() {
            self.connect_tls(socket).await
        } else {
            Ok(Box::new(socket))
        }
    }
    async fn connect_tls(&self, stream: impl ProxyIo + 'static) -> Result<Stream> {
        let tls = self.tls.as_ref().expect("TLS connector configured");
        let Some(name) = self.server_name.clone() else {
            bail!("TLS server name missing");
        };
        tls.connect(name, stream).await
    }
}

impl Egress {
    pub(crate) fn new(
        transport: Transport,
        security: &Security,
        server: &str,
        base: &Path,
        resolver: crate::dns::NodeResolver,
    ) -> Result<Self> {
        proxy_config::validate_layers(&transport, security)?;
        let quic = matches!(transport, Transport::Quic)
            .then(|| quic::Client::new(security, server, base, resolver.clone()).map(Arc::new))
            .transpose()?;
        let (tls, server_name, reality) = if quic.is_some() || transport.is_xhttp_h3() {
            (None, None, None)
        } else if matches!(security, Security::Reality { .. }) {
            (
                None,
                None,
                Some(reality::RealityClient::new(security, &transport, base)?),
            )
        } else {
            let (tls, server_name) = tls::connector(security, &transport, server, base)?;
            (tls, server_name, None)
        };
        let tcp = TcpDial {
            raw_tls: matches!(transport, Transport::Raw)
                && matches!(tls, Some(tls::Connector::Rustls(_))),
            resolver,
            tls,
            server_name,
            reality,
        };
        let xhttp = match &transport {
            Transport::Xhttp(settings) => Some(Arc::new(xhttp::Client::new(
                settings,
                security,
                tcp.clone(),
                server,
                base,
            )?)),
            _ => None,
        };
        let mkcp = mkcp_config(&transport, base)?;
        Ok(Self {
            transport,
            tcp,
            quic,
            xhttp,
            mkcp,
        })
    }

    pub async fn connect(&self, server: &str, port: u16) -> Result<Stream> {
        if let Some(quic) = &self.quic {
            return quic.open(server, port).await;
        }
        if let Some(xhttp) = &self.xhttp {
            return xhttp.open(server, port);
        }
        if let Some(config) = &self.mkcp {
            let addresses = self.tcp.resolver.addresses(server, port).await?;
            let stream = mkcp::connect(config.clone(), addresses).await?;
            return if self.tcp.tls.is_some() {
                self.tcp.connect_tls(stream).await
            } else {
                Ok(stream)
            };
        }
        let stream = self.tcp.connect(server, port).await?;
        match &self.transport {
            Transport::Quic => bail!("QUIC transport was not configured"),
            Transport::Mkcp(_) => bail!("mKCP transport was not configured"),
            Transport::Xhttp(_) => bail!("XHTTP transport was not configured"),
            Transport::Raw => Ok(stream),
            Transport::HttpUpgrade(settings) => {
                let host = self
                    .tcp
                    .server_name
                    .as_ref()
                    .and_then(|name| match name {
                        rustls::pki_types::ServerName::DnsName(name) => Some(name.as_ref()),
                        _ => None,
                    })
                    .unwrap_or(server);
                http_upgrade::connect(stream, settings, host).await
            }
            Transport::Ws { path, host } => {
                websocket::connect(
                    stream,
                    path,
                    host.as_deref().unwrap_or(server),
                    self.tcp.tls.is_some(),
                )
                .await
            }
            Transport::H2 { .. } | Transport::Grpc { .. } => {
                http2::connect(
                    stream,
                    &self.transport,
                    server,
                    self.tcp.tls.is_some() || self.tcp.reality.is_some(),
                )
                .await
            }
        }
    }

    pub(crate) async fn connect_vision(&self, server: &str, port: u16) -> Result<Stream> {
        ensure!(
            matches!(self.transport, Transport::Raw),
            "Vision requires RAW transport"
        );
        let socket = self.tcp.resolver.tcp(server, port).await?;
        socket.set_nodelay(true)?;
        if let Some(reality) = &self.tcp.reality {
            return reality.connect_switchable(socket).await;
        }
        let connector = self
            .tcp
            .tls
            .as_ref()
            .context("Vision requires TLS or REALITY")?;
        let name = self
            .tcp
            .server_name
            .clone()
            .context("TLS server name missing")?;
        connector.connect_switchable(name, socket).await
    }
}
