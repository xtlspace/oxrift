mod capsules;
mod server;
mod stack;
mod transport;

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use base64::Engine;
use futures_util::future::BoxFuture;
use http::{
    HeaderMap, HeaderValue, Uri,
    uri::{Authority, PathAndQuery},
};
use proxy_config::{MasqueOutbound, Security, Transport};
use rustls::pki_types::ServerName;
use tokio::{
    sync::Mutex,
    time::{sleep, timeout},
};

use crate::{
    Stream,
    dns::{self, NodeResolver, ProxyDial},
    network::stack::{Stack, Udp},
    protocol::{
        Destination,
        address::Host,
        datagram::{DatagramBuffer, DatagramLink},
        quic,
    },
    security::tls::{self, Connector},
};

use self::{
    capsules::Capsule,
    stack::{MAX_FLOWS, MTU},
    transport::Wire,
};
pub use server::{Forward, Server};

const DEFAULT_PATH: &str = "/.well-known/masque/ip/*/*/";
const ASSIGN_TIMEOUT: Duration = Duration::from_secs(5);

struct Carrier {
    http2: bool,
    http3: bool,
}

impl Carrier {
    fn inbound(security: &Security) -> Result<Self> {
        let Security::Tls { alpn, .. } = security else {
            anyhow::bail!("MASQUE requires TLS");
        };
        ensure!(
            alpn.iter().all(|name| matches!(name.as_str(), "h2" | "h3")),
            "MASQUE ALPN must be h2 or h3"
        );
        Ok(Self {
            http2: alpn.iter().any(|name| name == "h2"),
            http3: alpn.is_empty() || alpn.iter().any(|name| name == "h3"),
        })
    }
}

enum ClientCarrier {
    H2 {
        connector: Connector,
        name: ServerName<'static>,
    },
    H3 {
        config: quinn::ClientConfig,
        name: String,
    },
}

pub(crate) struct Client {
    server: String,
    port: u16,
    uri: Uri,
    headers: HeaderMap,
    carrier: ClientCarrier,
    remote_nameserver: Option<Vec<IpAddr>>,
    resolver: NodeResolver,
    session: Mutex<crate::network::source::Cache<Arc<Session>>>,
}

struct Session {
    stack: Arc<Stack>,
    assigned: Vec<IpAddr>,
}

impl Session {
    fn source(&self, target: SocketAddr) -> Result<IpAddr> {
        self.assigned
            .iter()
            .copied()
            .find(|source| source.is_ipv4() == target.is_ipv4())
            .context("MASQUE peer did not assign an address of this family")
    }

    async fn tcp(&self, target: SocketAddr) -> Result<Stream> {
        let socket = self.stack.client_tcp(self.source(target)?, target)?;
        socket.ready().await?;
        Ok(Box::new(socket))
    }

    fn udp(&self, target: SocketAddr) -> Result<Datagrams> {
        Ok(Datagrams {
            socket: self.stack.client_udp(self.source(target)?)?,
            target,
        })
    }
}

impl ProxyDial for Session {
    fn tcp(&self, target: Destination) -> BoxFuture<'_, Result<Stream>> {
        Box::pin(async move { self.tcp(ip_endpoint(&target)?).await })
    }

    fn udp(&self, target: Destination) -> BoxFuture<'_, Result<DatagramLink>> {
        Box::pin(async move {
            Ok(DatagramLink::Masque(Box::new(
                self.udp(ip_endpoint(&target)?)?,
            )))
        })
    }
}

impl Client {
    pub(crate) fn new(
        server: String,
        port: u16,
        settings: MasqueOutbound,
        security: &Security,
        base: &Path,
        resolver: NodeResolver,
    ) -> Result<Self> {
        ensure!(!server.is_empty() && port != 0, "invalid MASQUE endpoint");
        let versions = Carrier::inbound(security)?;
        let authority = if let Some(host) = settings.host {
            host.parse::<Authority>()?
        } else {
            let origin = match security {
                Security::Tls {
                    server_name: Some(name),
                    ..
                } => name,
                _ => &server,
            };
            let host = if origin.parse::<Ipv6Addr>().is_ok() {
                format!("[{origin}]")
            } else {
                origin.clone()
            };
            if port == 443 {
                host.parse()?
            } else {
                format!("{host}:{port}").parse()?
            }
        };
        ensure!(
            !authority.as_str().contains('@'),
            "MASQUE authority must not contain user information"
        );
        let uri = Uri::builder()
            .scheme("https")
            .authority(authority)
            .path_and_query(path(settings.path)?)
            .build()?;
        let mut headers = HeaderMap::new();
        for (name, value) in settings.headers {
            let name: http::HeaderName = name.parse()?;
            ensure!(
                !matches!(
                    name.as_str(),
                    "host" | "capsule-protocol" | "content-length" | "connection"
                ),
                "reserved MASQUE request header {name}"
            );
            headers.append(name, value.parse()?);
        }
        match (settings.username, settings.password) {
            (Some(username), Some(password)) => {
                ensure!(
                    !headers.contains_key(http::header::AUTHORIZATION),
                    "MASQUE authentication configured twice"
                );
                headers.insert(
                    http::header::AUTHORIZATION,
                    authorization(&username, &password.read(base)?)?,
                );
            }
            (None, None) => {}
            _ => anyhow::bail!("MASQUE username and password must be configured together"),
        }
        if let Some(dns) = &settings.remote_nameserver {
            ensure!(
                dns.len() <= 8
                    && dns
                        .iter()
                        .all(|ip| !ip.is_unspecified() && !ip.is_multicast()),
                "MASQUE remote_nameserver accepts up to eight unicast addresses"
            );
        }
        let carrier = if versions.http3 {
            let (mut config, name) = quic::client_config(
                &tls::with_alpn(security, "h3"),
                &server,
                base,
                false,
                proxy_config::Congestion::Cubic,
            )?;
            config.transport_config(Arc::new(quic_transport(true)));
            ClientCarrier::H3 { config, name }
        } else {
            let security = tls::with_alpn(security, "h2");
            let (connector, name) = tls::connector(&security, &Transport::Raw, &server, base)?;
            ClientCarrier::H2 {
                connector: connector.context("MASQUE TLS connector is required")?,
                name: name.context("MASQUE TLS server name is required")?,
            }
        };
        Ok(Self {
            server,
            port,
            uri,
            headers,
            carrier,
            remote_nameserver: settings.remote_nameserver,
            resolver,
            session: Mutex::new(crate::network::source::Cache::new()),
        })
    }

    async fn tunnel(&self) -> Result<Arc<Session>> {
        let source = crate::network::source::current();
        let mut cached = self.session.lock().await;
        if let Some(session) = cached
            .get(&source)
            .filter(|session| !session.stack.closed.is_cancelled())
        {
            return Ok(session.clone());
        }
        let request = transport::request(self.uri.clone(), self.headers.clone())?;
        let mut wire = match &self.carrier {
            ClientCarrier::H2 { connector, name } => {
                let socket = self.resolver.tcp(&self.server, self.port).await?;
                socket.set_nodelay(true)?;
                let stream = connector.connect(name.clone(), socket).await?;
                transport::dial_h2(stream, request).await?
            }
            ClientCarrier::H3 { config, name } => {
                let remote = self.resolver.udp_address(&self.server, self.port).await?;
                let ip = if remote.is_ipv4() {
                    IpAddr::from(Ipv4Addr::UNSPECIFIED)
                } else {
                    IpAddr::from(Ipv6Addr::UNSPECIFIED)
                };
                let endpoint = quic::bind_client(SocketAddr::new(ip, 0), remote, None)?;
                let connection = endpoint.connect_with(config.clone(), remote, name)?.await?;
                transport::dial_h3(endpoint, connection, request).await?
            }
        };
        let assigned = timeout(ASSIGN_TIMEOUT, async {
            while let Some(frame) = wire.pipe.read.recv().await {
                if let Capsule::Assigned(addresses) = frame {
                    let mut usable = Vec::with_capacity(2);
                    for address in addresses {
                        if !address.is_multicast()
                            && !usable
                                .iter()
                                .any(|ip: &IpAddr| ip.is_ipv4() == address.is_ipv4())
                        {
                            usable.push(address);
                        }
                    }
                    if !usable.is_empty() {
                        return Ok::<_, anyhow::Error>(usable);
                    }
                }
            }
            anyhow::bail!("MASQUE server closed before assigning an IP address");
        })
        .await??;
        let stack = Stack::new(&assigned, false, MTU, MAX_FLOWS)?;
        start_client(&stack, wire);
        let session = Arc::new(Session { stack, assigned });
        cached.put(source, session.clone());
        Ok(session)
    }

    async fn targets(&self, tunnel: &Session, target: &Destination) -> Result<Vec<SocketAddr>> {
        let addresses = match &target.host {
            Host::Ip(ip) => vec![SocketAddr::new(*ip, target.port)],
            Host::Domain(name) => {
                let defaults = [
                    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                    "2606:4700:4700::1111".parse()?,
                ];
                let servers = self.remote_nameserver.as_deref().unwrap_or(&defaults);
                if servers.is_empty() {
                    tokio::net::lookup_host((name.as_str(), target.port))
                        .await?
                        .collect()
                } else {
                    let servers = servers
                        .iter()
                        .copied()
                        .map(|ip| SocketAddr::new(ip, 53))
                        .filter(|ip| tunnel.source(*ip).is_ok())
                        .collect::<Vec<_>>();
                    dns::resolve_tunnel(name, target.port, &servers, tunnel).await?
                }
            }
        };
        let addresses = addresses
            .into_iter()
            .filter(|ip| tunnel.source(*ip).is_ok())
            .collect::<Vec<_>>();
        ensure!(
            !addresses.is_empty(),
            "MASQUE target address family is not assigned"
        );
        Ok(addresses)
    }

    pub async fn connect(&self, target: &Destination) -> Result<Stream> {
        let tunnel = self.tunnel().await?;
        let targets = self.targets(&tunnel, target).await?;
        let mut last = None;
        for target in targets {
            match timeout(Duration::from_secs(3), tunnel.tcp(target)).await {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(error)) => last = Some(error),
                Err(error) => last = Some(error.into()),
            }
        }
        Err(last.expect("resolved at least one target"))
    }

    pub async fn udp(&self, target: &Destination) -> Result<Datagrams> {
        let tunnel = self.tunnel().await?;
        let targets = self.targets(&tunnel, target).await?;
        tunnel.udp(targets[0])
    }
}

fn start_client(stack: &Arc<Stack>, wire: Wire) {
    let network = Arc::downgrade(stack);
    let update = stack.update.clone();
    let stop = stack.closed.clone();
    tokio::spawn(async move {
        let Wire {
            mut pipe,
            mut tasks,
        } = wire;
        let mut wake = Duration::ZERO;
        loop {
            let input = tokio::select! {
                _ = stop.cancelled() => break,
                _ = update.notified() => None,
                _ = sleep(wake) => None,
                _ = tasks.join_next() => break,
                frame = pipe.read.recv() => match frame {
                    Some(Capsule::Packet(packet)) if packet.len() <= stack::MTU => Some(packet),
                    Some(_) => None,
                    None => break,
                },
            };
            let Some(stack) = network.upgrade() else {
                break;
            };
            let (packets, delay) = stack.pump(input);
            if stack::flush(&pipe.write, packets).is_err() {
                break;
            }
            wake = delay;
        }
        if let Some(stack) = network.upgrade() {
            stack.shutdown();
        }
    });
}

pub struct Datagrams {
    socket: Udp,
    target: SocketAddr,
}

impl Datagrams {
    pub async fn send(&self, data: &[u8]) -> Result<()> {
        self.socket.send(self.target, data).await
    }

    pub async fn receive(&self) -> Result<(DatagramBuffer, Destination)> {
        let (packet, source) = self.socket.receive().await?;
        Ok((packet, address(source)))
    }
}

fn path(value: Option<String>) -> Result<PathAndQuery> {
    let value = value
        .unwrap_or_else(|| DEFAULT_PATH.to_owned())
        .replace("{target}", "*")
        .replace("{ipproto}", "*")
        .replace("{?target,ipproto}", "?target=*&ipproto=*");
    ensure!(
        value.starts_with('/') && !value.contains(['{', '}', '#']),
        "invalid MASQUE CONNECT-IP path"
    );
    Ok(value.parse()?)
}

fn authorization(username: &str, password: &str) -> Result<HeaderValue> {
    ensure!(
        !username.is_empty() && !username.contains(':') && !password.is_empty(),
        "invalid MASQUE Basic credentials"
    );
    let mut value: HeaderValue = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"))
    )
    .parse()?;
    value.set_sensitive(true);
    Ok(value)
}

fn quic_transport(client: bool) -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport
        .initial_mtu(1350)
        .max_concurrent_bidi_streams(if client { 0u32 } else { 16 }.into())
        .max_concurrent_uni_streams(8u32.into())
        .datagram_receive_buffer_size(Some(256 * 1024))
        .datagram_send_buffer_size(256 * 1024);
    if client {
        transport.keep_alive_interval(Some(Duration::from_secs(10)));
    }
    transport
}

fn address(endpoint: SocketAddr) -> Destination {
    Destination {
        host: Host::Ip(endpoint.ip()),
        port: endpoint.port(),
    }
}

fn ip_endpoint(target: &Destination) -> Result<SocketAddr> {
    let Host::Ip(ip) = target.host else {
        anyhow::bail!("MASQUE internal target must be an IP address");
    };
    Ok(SocketAddr::new(ip, target.port))
}
