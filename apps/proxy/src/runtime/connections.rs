use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use proxy_config::{Protocol, VlessFlow};
use proxy_core::{
    Stream,
    protocol::{
        Destination,
        datagram::{DatagramLink, read_length_prefixed},
        mux, shadowsocks, snell, socks5, trojan, uot, vless, vmess,
    },
    relay::{self, BufferBudget},
    routing::{Router, TcpIngress},
    transport::Ingress,
    users::{Session, Users},
};
use tokio::{
    io::AsyncWriteExt,
    sync::{OwnedSemaphorePermit, Semaphore},
    time::timeout,
};
use tokio_util::sync::CancellationToken;

pub struct Shared {
    pub permits: Arc<Semaphore>,
    pub handshakes: Arc<Semaphore>,
    pub budget: BufferBudget,
    pub handshake: Duration,
    pub connect: Duration,
    pub idle: Duration,
    pub shutdown: CancellationToken,
    pub(super) acme: super::acme::Manager,
}

pub struct NodeState {
    pub name: String,
    pub label: String,
    pub protocol: Protocol,
    pub(super) tproxy: Option<(SocketAddr, proxy_config::TproxyInbound)>,
    pub ingress: Option<Ingress>,
    pub(super) quic: Option<super::quic::Inbound>,
    pub(super) quic_transport: Option<quinn::ServerConfig>,
    pub(super) vmess: Option<vmess::Server>,
    pub(super) snell: Option<snell::Server>,
    pub(super) masque: Option<proxy_core::protocol::masque::Server>,
    pub(super) naive: Option<Arc<proxy_core::protocol::naive::Server>>,
    pub(super) mieru: Option<super::mieru::Inbound>,
    pub(super) trojan: Option<trojan::Passwords>,
    pub(super) anytls: Option<super::anytls::InboundConfig>,
    pub users: Arc<Users>,
    pub router: Arc<Router>,
    pub shadowsocks: Option<shadowsocks::Server>,
    pub vless_encryption: Option<Arc<vless::encryption::Server>>,
    pub vless_flow: Option<VlessFlow>,
    pub(super) multiplex: super::multiplex::Policy,
    pub(super) xudp: Arc<super::xudp::Registry>,
    pub(super) udp_over_tcp: bool,
    pub(super) credentials: Option<super::passwords::Named>,
    pub staleness: Option<(Arc<Mutex<Instant>>, Duration)>,
}

impl NodeState {
    pub(super) fn tcp<'a>(&'a self, shared: &'a Shared, peer: SocketAddr) -> TcpIngress<'a> {
        self.router
            .tcp_ingress(&self.name, peer, &shared.budget, shared.connect)
    }

    pub(super) fn fresh(&self) -> bool {
        self.staleness.as_ref().is_none_or(|(updated, limit)| {
            updated.lock().expect("staleness lock poisoned").elapsed() <= *limit
        })
    }

    pub fn local(
        name: String,
        protocol: Protocol,
        ingress: Option<Ingress>,
        users: Arc<Users>,
        router: Arc<Router>,
    ) -> Self {
        Self {
            label: name.clone(),
            name,
            protocol,
            tproxy: None,
            ingress,
            quic: None,
            quic_transport: None,
            anytls: None,
            trojan: None,
            mieru: None,
            vmess: None,
            snell: None,
            masque: None,
            naive: None,
            users,
            router,
            shadowsocks: None,
            vless_encryption: None,
            vless_flow: None,
            multiplex: Default::default(),
            xudp: Default::default(),
            udp_over_tcp: false,
            credentials: None,
            staleness: None,
        }
    }
}

pub(super) struct Peer {
    pub remote: SocketAddr,
    pub local: Option<SocketAddr>,
}

impl From<SocketAddr> for Peer {
    fn from(remote: SocketAddr) -> Self {
        Self {
            remote,
            local: None,
        }
    }
}

pub(super) async fn connection(
    node: Arc<NodeState>,
    shared: Arc<Shared>,
    mut stream: Stream,
    addresses: Peer,
    cancellation: CancellationToken,
    _permit: OwnedSemaphorePermit,
    authenticated: impl FnOnce(),
) -> Result<()> {
    ensure!(node.fresh(), "panel user data is stale");
    let peer = addresses.remote;
    match node.protocol {
        Protocol::Masque => {
            let server = node
                .masque
                .as_ref()
                .context("MASQUE listener is not configured")?;
            let forward = super::masque::forward(&node, &shared, cancellation);
            server.h2(stream, forward, authenticated).await?;
        }
        Protocol::Snell => {
            super::snell::serve(&node, &shared, stream, peer, &cancellation, authenticated).await?;
        }
        #[cfg(target_os = "linux")]
        Protocol::Redirect | Protocol::Tproxy => {
            authenticated();
            Box::pin(super::transparent::tcp(
                &node,
                &shared,
                stream,
                peer,
                &cancellation,
            ))
            .await?;
        }
        Protocol::Http => {
            authenticated();
            super::http::serve(stream, &node, &shared, peer, &cancellation, None).await?;
        }
        Protocol::Socks5 => {
            let verify = node.credentials.as_ref().map(|credentials| {
                let users = &node.users;
                move |name: &[u8], password: &[u8]| {
                    let uuid = credentials
                        .authenticate(name, password)
                        .context("invalid SOCKS5 credentials")?;
                    users.connect_exact(uuid, peer.ip().to_canonical())
                }
            });
            let (request, account) =
                timeout(shared.handshake, socks5::request(&mut stream, verify)).await??;
            authenticated();
            let destination = match request {
                socks5::Request::Connect(destination) => destination,
                socks5::Request::Associate => {
                    return super::socks_udp::serve(
                        stream,
                        addresses,
                        node,
                        shared,
                        cancellation,
                        account.map(Arc::new),
                    )
                    .await;
                }
            };
            if let Some(version) = uot::version(&destination) {
                if !node.udp_over_tcp {
                    socks5::respond(&mut stream, 2).await?;
                    anyhow::bail!("UDP over TCP is disabled on this listener");
                }
                socks5::respond(&mut stream, 0).await?;
                return super::stream_udp::context(&node, &shared, peer)
                    .uot(stream, version, account.map(Arc::new), &cancellation)
                    .await;
            }
            let connection = timeout(
                shared.connect,
                node.tcp(&shared, peer).prepare(&destination),
            )
            .await;
            let plan = match connection {
                Ok(Ok(target)) => target,
                Ok(Err(error)) => {
                    socks5::respond(&mut stream, 5).await?;
                    return Err(error.context("SOCKS5 outbound connection"));
                }
                Err(error) => {
                    socks5::respond(&mut stream, 5).await?;
                    return Err(error).context("SOCKS5 outbound handshake timeout");
                }
            };
            socks5::respond(&mut stream, 0).await?;
            let mut target = node
                .tcp(&shared, peer)
                .finish(plan, &mut *stream, account.as_ref())
                .await?;
            tokio::select! {
                result = relay::relay_streams(
                    &mut *stream, &mut *target, &shared.budget, shared.idle,
                    account.as_ref().and_then(Session::rate),
                    |up, down| {
                        if let Some(account) = &account {
                            account.count_transfer(up, down);
                        }
                    },
                ) => result?,
                _ = cancellation.cancelled() => {}
            }
        }
        Protocol::Vmess => {
            let server = node
                .vmess
                .as_ref()
                .context("VMess listener was not configured")?;
            let (request, command) =
                timeout(shared.handshake, server.request(&mut stream)).await??;
            let account = Arc::new(
                node.users
                    .connect_managed(request.user, peer.ip(), true)
                    .await?,
            );
            authenticated();
            let forward = async {
                match command {
                    vmess::Command::Udp(destination) => {
                        let link = if node.router.inspect_udp(&node.name, &destination) {
                            None
                        } else {
                            Some(
                                timeout(
                                    shared.connect,
                                    node.router.udp(&node.name, peer, &destination),
                                )
                                .await??,
                            )
                        };
                        let stream = request.accept(stream).await?;
                        super::stream_udp::forward(
                            stream,
                            super::stream_udp::Framing::Uot(Some(destination)),
                            link,
                            &node,
                            &shared,
                            peer,
                            &account,
                        )
                        .await?;
                    }
                    vmess::Command::Tcp(destination) => {
                        if let Some(version) = uot::version(&destination) {
                            ensure!(
                                node.udp_over_tcp,
                                "UDP over TCP is disabled on this listener"
                            );
                            let stream = request.accept(stream).await?;
                            return super::stream_udp::context(&node, &shared, peer)
                                .uot(stream, version, Some(account.clone()), &cancellation)
                                .await;
                        }
                        if mux::is_service(&destination) {
                            let settings = node
                                .multiplex
                                .current()
                                .context("sing-mux is disabled on this listener")?;
                            let stream = request.accept(stream).await?;
                            return super::multiplex::serve(
                                stream,
                                &node,
                                &shared,
                                account.clone(),
                                &settings.config,
                                peer,
                                &cancellation,
                            )
                            .await;
                        }
                        let plan = timeout(
                            shared.connect,
                            node.tcp(&shared, peer).prepare(&destination),
                        )
                        .await??;
                        let mut stream = request.accept(stream).await?;
                        let mut target = node
                            .tcp(&shared, peer)
                            .finish(plan, &mut *stream, Some(&account))
                            .await?;
                        relay::relay(
                            &mut *stream,
                            &mut *target,
                            &shared.budget,
                            shared.idle,
                            account.rate(),
                            |up, down| account.count_transfer(up, down),
                        )
                        .await?;
                    }
                    vmess::Command::Xudp => {
                        let stream = request.accept(stream).await?;
                        super::xudp::serve(
                            stream,
                            node.clone(),
                            shared.clone(),
                            account.clone(),
                            peer,
                        )
                        .await?;
                    }
                }
                Ok::<_, anyhow::Error>(())
            };
            tokio::select! {
                result = forward => result?,
                _ = account.cancel().cancelled() => {}
                _ = cancellation.cancelled() => {}
            }
        }
        Protocol::Trojan => {
            let passwords = node
                .trojan
                .as_ref()
                .context("Trojan listener was not configured")?;
            let (user, request) = timeout(
                shared.handshake,
                trojan::read_request(&mut stream, passwords),
            )
            .await??;
            let account = Arc::new(node.users.connect_managed(user, peer.ip(), true).await?);
            authenticated();
            let forward = async {
                match request {
                    trojan::Request::Connect(destination) => {
                        let mut target = node
                            .tcp(&shared, peer)
                            .open(&destination, &mut *stream, Some(&account))
                            .await?;
                        relay::relay(
                            &mut *stream,
                            &mut *target,
                            &shared.budget,
                            shared.idle,
                            account.rate(),
                            |up, down| account.count_transfer(up, down),
                        )
                        .await?;
                    }
                    trojan::Request::Associate => {
                        super::stream_udp::forward(
                            stream,
                            super::stream_udp::Framing::Trojan,
                            None,
                            &node,
                            &shared,
                            peer,
                            &account,
                        )
                        .await?;
                    }
                }
                Ok::<_, anyhow::Error>(())
            };
            tokio::select! {
                result = forward => result?,
                _ = account.cancel().cancelled() => {}
                _ = cancellation.cancelled() => {}
            }
        }
        Protocol::Vless => {
            let (mut stream, request) = timeout(shared.handshake, async {
                let stream = match &node.vless_encryption {
                    Some(server) => Box::pin(server.accept(stream)).await?,
                    None => stream,
                };
                vless::accept(stream).await
            })
            .await??;
            let session = node
                .users
                .connect_managed(request.user, peer.ip(), false)
                .await?;
            let flow = node.vless_flow.or(session.vless_flow());
            ensure!(
                request.flow.is_none() || request.flow == flow,
                "VLESS flow is not enabled for this user"
            );
            ensure!(
                request.command != vless::Command::Tcp || request.flow == flow,
                "VLESS flow must match the user configuration"
            );
            ensure!(
                request.command != vless::Command::Udp || request.flow.is_none(),
                "Vision uses XUDP for UDP requests"
            );
            authenticated();
            match request.command {
                vless::Command::Tcp => {
                    let destination = request
                        .destination
                        .as_ref()
                        .context("missing VLESS TCP destination")?;
                    if let Some(version) = uot::version(destination) {
                        ensure!(
                            node.udp_over_tcp,
                            "UDP over TCP is disabled on this listener"
                        );
                        ensure!(flow.is_none(), "VLESS Vision uses XUDP for UDP requests");
                        vless::write_response(&mut stream).await?;
                        return super::stream_udp::context(&node, &shared, peer)
                            .uot(stream, version, Some(Arc::new(session)), &cancellation)
                            .await;
                    }
                    if mux::is_service(destination) {
                        ensure!(
                            flow.is_none(),
                            "multiplex requires a VLESS account without Vision"
                        );
                        let settings = node
                            .multiplex
                            .current()
                            .context("sing-mux is disabled on this listener")?;
                        vless::write_response(&mut stream).await?;
                        return super::multiplex::serve(
                            stream,
                            &node,
                            &shared,
                            Arc::new(session),
                            &settings.config,
                            peer,
                            &cancellation,
                        )
                        .await;
                    }
                    let plan =
                        timeout(shared.connect, node.tcp(&shared, peer).prepare(destination))
                            .await??;
                    vless::write_response(&mut stream).await?;
                    if request.flow.is_some() {
                        stream = vless::vision::wrap(stream, request.user, false, true)?;
                    }
                    let mut target = node
                        .tcp(&shared, peer)
                        .finish(plan, &mut *stream, Some(&session))
                        .await?;
                    tokio::select! {
                        result = relay::relay_streams(&mut *stream, &mut *target, &shared.budget, shared.idle, session.rate(), |up, down| session.count_transfer(up, down)) => result?,
                        _ = session.cancel().cancelled() => {}
                        _ = cancellation.cancelled() => {}
                    }
                }
                vless::Command::Udp => {
                    let destination = request
                        .destination
                        .as_ref()
                        .context("missing VLESS UDP destination")?;
                    if node.router.inspect_udp(&node.name, destination) {
                        vless::write_response(&mut stream).await?;
                        let session = Arc::new(session);
                        return tokio::select! {
                            result = super::stream_udp::forward(
                                stream, super::stream_udp::Framing::Uot(Some(destination.clone())),
                                None, &node, &shared, peer, &session,
                            ) => result,
                            _ = session.cancel().cancelled() => Ok(()),
                            _ = cancellation.cancelled() => Ok(()),
                        };
                    }
                    let link = timeout(
                        shared.connect,
                        node.router.udp(&node.name, peer, destination),
                    )
                    .await??;
                    vless::write_response(&mut stream).await?;
                    tokio::select! {
                        result = udp_relay(stream, link, destination, shared.idle, &session) => result?,
                        _ = session.cancel().cancelled() => {}
                        _ = cancellation.cancelled() => {}
                    }
                }
                vless::Command::Xudp => {
                    vless::write_response(&mut stream).await?;
                    if request.flow.is_some() {
                        stream = vless::vision::wrap(stream, request.user, false, false)?;
                    }
                    tokio::select! {
                        result = super::xudp::serve(stream, node, shared, Arc::new(session), peer) => result?,
                        _ = cancellation.cancelled() => {}
                    }
                }
            }
        }
        Protocol::Shadowsocks => {
            let server = node
                .shadowsocks
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("Shadowsocks listener was not configured"))?;
            let (mut stream, destination, uid) =
                timeout(shared.handshake, server.accept(stream, peer.ip())).await??;
            let session = match uid {
                Some(id) => Some(node.users.connect_managed(id, peer.ip(), true).await?),
                None => None,
            };
            authenticated();
            if let Some(version) = uot::version(&destination) {
                ensure!(
                    node.udp_over_tcp,
                    "UDP over TCP is disabled on this listener"
                );
                return super::stream_udp::context(&node, &shared, peer)
                    .uot(stream, version, session.map(Arc::new), &cancellation)
                    .await;
            }
            let mut target = node
                .tcp(&shared, peer)
                .open(&destination, &mut *stream, session.as_ref())
                .await?;
            // Established relays only need their session and the chosen sockets.
            drop(node);
            tokio::select! {
                result = relay::relay(&mut *stream, &mut *target, &shared.budget, shared.idle, session.as_ref().and_then(|session| session.rate()), |up, down| {
                    if let Some(session) = &session { session.count_transfer(up, down); }
                }) => result?,
                _ = async {
                    if let Some(session) = &session { session.cancel().cancelled().await; }
                    else { std::future::pending::<()>().await; }
                } => {}
                _ = cancellation.cancelled() => {}
            }
        }
        _ => anyhow::bail!("unsupported inbound protocol"),
    }
    Ok(())
}

async fn udp_relay(
    stream: Stream,
    mut link: DatagramLink,
    destination: &Destination,
    idle: Duration,
    stats: &proxy_core::users::Session,
) -> Result<()> {
    use relay::Flow;

    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut input = bytes::BytesMut::new();
    loop {
        timeout(idle, async {
            tokio::select! {
                packet = read_length_prefixed(&mut reader, &mut input) => {
                    let packet = packet?;
                    if let Some(rate) = stats.rate() {
                        rate.wait(packet.len()).await;
                    }
                    link.send(destination, &packet).await?;
                    stats.count(Flow::Upload, packet.len());
                }
                packet = link.receive() => {
                    let packet = packet?;
                    if let Some(rate) = stats.rate() {
                        rate.wait(packet.len()).await;
                    }
                    writer.write_u16(packet.len().try_into()?).await?;
                    writer.write_all(&packet).await?;
                    writer.flush().await?;
                    stats.count(Flow::Download, packet.len());
                }
            }
            Ok::<(), anyhow::Error>(())
        })
        .await??;
    }
}
