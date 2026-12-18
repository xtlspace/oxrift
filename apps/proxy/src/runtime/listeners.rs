use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use anyhow::Result;

use proxy_core::transport::Incoming;
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, UdpSocket},
    sync::watch,
    task::JoinSet,
    time::timeout,
};
use tokio_util::sync::CancellationToken;

use super::connections::{NodeState, Peer, Shared, connection};

pub(super) enum Bound {
    Tcp(TcpListener),
    MieruUdp(UdpSocket),
    Mkcp(UdpSocket),
    #[cfg(target_os = "linux")]
    Tproxy {
        tcp: Option<TcpListener>,
        udp: Option<UdpSocket>,
    },
    Quic(quinn::Endpoint),
    HttpProxy {
        tcp: Option<TcpListener>,
        udp: Option<quinn::Endpoint>,
    },
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum SocketKind {
    Tcp,
    MieruUdp,
    Mkcp,
    Quic,
    HttpProxy { tcp: bool, udp: bool },
    Tproxy { tcp: bool, udp: bool },
}

impl SocketKind {
    pub fn for_node(node: &NodeState) -> Self {
        if let Some((_, config)) = &node.tproxy {
            Self::Tproxy {
                tcp: config.network.contains(&proxy_config::TproxyNetwork::Tcp),
                udp: config.network.contains(&proxy_config::TproxyNetwork::Udp),
            }
        } else if let Some(naive) = &node.naive {
            Self::HttpProxy {
                tcp: naive.http2,
                udp: naive.http3.is_some(),
            }
        } else if let Some(masque) = &node.masque {
            Self::HttpProxy {
                tcp: masque.http2,
                udp: masque.http3.is_some(),
            }
        } else if node
            .ingress
            .as_ref()
            .is_some_and(proxy_core::transport::Ingress::uses_mkcp)
        {
            Self::Mkcp
        } else if node
            .mieru
            .as_ref()
            .is_some_and(|config| config.network == proxy_config::MieruNetwork::Udp)
        {
            Self::MieruUdp
        } else if node.quic.is_some() || node.quic_transport.is_some() {
            Self::Quic
        } else {
            Self::Tcp
        }
    }
}

impl Bound {
    pub async fn bind(address: SocketAddr, node: &NodeState) -> Result<Self> {
        Ok(match SocketKind::for_node(node) {
            #[cfg(target_os = "linux")]
            SocketKind::Tcp if node.protocol == proxy_config::Protocol::Redirect => {
                Self::Tcp(super::transparent::listen_tcp(address, false)?)
            }
            SocketKind::Tcp => Self::Tcp(TcpListener::bind(address).await?),
            SocketKind::HttpProxy { tcp, .. } => {
                let http3 = node
                    .naive
                    .as_ref()
                    .and_then(|server| server.http3.as_ref())
                    .or_else(|| {
                        node.masque
                            .as_ref()
                            .and_then(|server| server.http3.as_ref())
                    });
                let tcp = if tcp {
                    Some(TcpListener::bind(address).await?)
                } else {
                    None
                };
                let address = match &tcp {
                    Some(tcp) => tcp.local_addr()?,
                    None => address,
                };
                let udp = http3
                    .map(|config| {
                        proxy_core::protocol::quic::bind(address, Some(config.clone()), None)
                    })
                    .transpose()?;
                Self::HttpProxy { tcp, udp }
            }
            #[cfg(target_os = "linux")]
            SocketKind::Tproxy { tcp, udp } => Self::Tproxy {
                tcp: tcp
                    .then(|| super::transparent::listen_tcp(address, true))
                    .transpose()?,
                udp: udp
                    .then(|| super::transparent::listen_udp(address))
                    .transpose()?,
            },
            #[cfg(not(target_os = "linux"))]
            SocketKind::Tproxy { .. } => anyhow::bail!("TPROXY requires Linux"),
            SocketKind::Mkcp => Self::Mkcp(UdpSocket::bind(address).await?),
            SocketKind::MieruUdp => Self::MieruUdp(UdpSocket::bind(address).await?),
            SocketKind::Quic => Self::Quic(match &node.quic {
                Some(config) => config.bind(address)?,
                None => {
                    proxy_core::protocol::quic::bind(address, node.quic_transport.clone(), None)?
                }
            }),
        })
    }

    pub fn endpoint(&self) -> Option<quinn::Endpoint> {
        match self {
            Self::Tcp(_) | Self::MieruUdp(_) | Self::Mkcp(_) => None,
            Self::Quic(endpoint) => Some(endpoint.clone()),
            Self::HttpProxy { udp, .. } => udp.clone(),
            #[cfg(target_os = "linux")]
            Self::Tproxy { .. } => None,
        }
    }

    pub async fn serve(
        self,
        state: watch::Receiver<Arc<NodeState>>,
        shared: Arc<Shared>,
        cancellation: CancellationToken,
    ) {
        match self {
            Self::HttpProxy { tcp, udp } => {
                tokio::join!(
                    async {
                        if let Some(tcp) = tcp {
                            serve_tcp(tcp, state.clone(), shared.clone(), cancellation.clone())
                                .await;
                        }
                    },
                    async {
                        if let Some(udp) = udp {
                            super::http3::serve(
                                udp,
                                state.clone(),
                                shared.clone(),
                                cancellation.clone(),
                            )
                            .await;
                        }
                    },
                );
            }
            #[cfg(target_os = "linux")]
            Self::Tproxy { tcp, udp } => {
                let node = state.borrow().clone();
                tokio::join!(
                    async {
                        if let Some(socket) = tcp {
                            serve_tcp(socket, state, Arc::clone(&shared), cancellation.clone())
                                .await;
                        }
                    },
                    async {
                        if let Some(socket) = udp
                            && let Err(error) = super::transparent::serve_udp(
                                socket,
                                node,
                                Arc::clone(&shared),
                                cancellation.clone(),
                            )
                            .await
                        {
                            log::warn!("TPROXY UDP listener stopped: {error:#}");
                        }
                    },
                );
            }
            Self::Tcp(listener) => serve_tcp(listener, state, shared, cancellation).await,
            Self::Mkcp(socket) => super::mkcp::serve(socket, state, shared, cancellation).await,
            Self::MieruUdp(socket) => {
                super::mieru::serve_udp(socket, state, shared, cancellation).await
            }
            Self::Quic(endpoint) if state.borrow().quic_transport.is_some() => {
                super::quic_transport::serve(endpoint, state, shared, cancellation).await
            }
            Self::Quic(endpoint) => super::quic::serve(endpoint, state, shared, cancellation).await,
        }
    }
}

async fn serve_tcp(
    listener: TcpListener,
    states: watch::Receiver<Arc<NodeState>>,
    shared: Arc<Shared>,
    cancellation: CancellationToken,
) {
    if let Ok(address) = listener.local_addr() {
        log::info!("{} listening on {address}", states.borrow().label);
    }
    let mut carriers = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = cancellation.cancelled() => break,
            _ = carriers.join_next(), if !carriers.is_empty() => {}
            incoming = listener.accept() => {
                match incoming {
                    Ok((socket, peer)) => {
                        let Ok(carrier) = shared.permits.clone().try_acquire_owned() else { continue; };
                        let Ok(handshake) = shared.handshakes.clone().try_acquire_owned() else { continue; };
                        let states = states.clone();
                        let shared = shared.clone();
                        let cancellation = cancellation.clone();
                        carriers.spawn(async move {
                            let node = states.borrow().clone();
                            let Some(ingress) = &node.ingress else { return; };
                            let local = (node.protocol == proxy_config::Protocol::Socks5 || node.router.needs_origin())
                                .then(|| socket.local_addr().ok())
                                .flatten();
                            let mut peer = peer;
                            let accepted = timeout(shared.handshake, ingress.accept(socket, shared.handshake, &mut peer)).await;
                            let origin = node.tproxy.as_ref().map(|(listen, _)| listen.ip())
                                .or_else(|| local.map(|address| address.ip()));
                            proxy_core::network::outbound::received_on(origin, async {
                            match accepted {
                                Ok(Ok(Incoming::One(stream))) if node.mieru.is_some() => {
                                    let _carrier = carrier;
                                    if let Err(error) = super::mieru::serve(node, states, shared, stream, peer, cancellation, handshake).await {
                                        log::debug!("Mieru carrier from {peer}: {error:#}");
                                    }
                                }
                                Ok(Ok(Incoming::One(stream))) if node.naive.is_some() => {
                                    let _carrier = carrier;
                                    let server = node.naive.as_ref().expect("checked Naive listener");
                                    let forward = super::naive::forward(states, &shared, cancellation);
                                    if let Err(error) = server.h2(stream, forward, peer, move || drop(handshake)).await {
                                        log::debug!("Naive HTTP/2 from {peer}: {error:#}");
                                    }
                                }
                                Ok(Ok(Incoming::One(stream))) if node.anytls.is_some() => {
                                    let _carrier = carrier;
                                    if let Err(error) = super::anytls::serve(node, states, shared, stream, peer, cancellation, handshake).await {
                                        log::debug!("AnyTLS carrier from {peer}: {error:#}");
                                    }
                                }
                                Ok(Ok(Incoming::One(stream))) => {
                                    if let Err(error) = connection(node, shared, stream, Peer { remote: peer, local }, cancellation, carrier, move || drop(handshake)).await {
                                        log::debug!("connection from {peer}: {error:#}");
                                    }
                                }
                                Ok(Ok(Incoming::Fallback(mut stream, target, reason, header))) => {
                                    drop(handshake);
                                    let _carrier = carrier;
                                    log::debug!("REALITY fallback from {peer}: {reason:#}");
                                    if let Ok(Ok(mut remote)) = timeout(shared.connect, proxy_core::network::outbound::tcp_authority(&target)).await {
                                        if !header.is_empty() && !matches!(timeout(shared.handshake, remote.write_all(&header)).await, Ok(Ok(()))) {
                                            return;
                                        }
                                        tokio::select! {
                                            _ = cancellation.cancelled() => {}
                                            _ = proxy_core::relay::relay(&mut *stream, &mut remote, &shared.budget, shared.idle, None, |_, _| {}) => {}
                                        }
                                    }
                                }
                                Ok(Ok(Incoming::Multiplexed(mut streams, authenticated))) => {
                                    let _carrier = carrier;
                                    let mut handshake = Some(handshake);
                                    let deadline = tokio::time::sleep(shared.handshake);
                                    tokio::pin!(deadline);
                                    let mut tasks = JoinSet::new();
                                    loop {
                                        tokio::select! {
                                            _ = cancellation.cancelled() => break,
                                            _ = authenticated.cancelled(), if handshake.is_some() => drop(handshake.take()),
                                            _ = &mut deadline, if handshake.is_some() => {
                                                if !authenticated.is_cancelled() {
                                                    log::debug!("proxy handshake timeout from {peer}");
                                                    break;
                                                }
                                                drop(handshake.take());
                                            }
                                            _ = tasks.join_next(), if !tasks.is_empty() => {}
                                            stream = streams.recv() => {
                                                let Some(stream) = stream else { break; };
                                                let Ok(permit) = shared.permits.clone().try_acquire_owned() else { continue; };
                                                let node = states.borrow().clone();
                                                let peer = node.ingress.as_ref().map_or(peer, |i| i.client_addr(peer, &stream.headers));
                                                drop(stream.headers);
                                                let shared = shared.clone();
                                                let cancellation = cancellation.clone();
                                                let authenticated = authenticated.clone();
                                                tasks.spawn(proxy_core::network::outbound::inherit_receiver(async move {
                                                    let on_auth = move || {
                                                        authenticated.cancel();
                                                        if let Some(authenticate) = stream.authenticate {
                                                            authenticate();
                                                        }
                                                    };
                                                    if let Err(error) = connection(node, shared, stream.stream, Peer { remote: peer, local }, cancellation, permit, on_auth).await {
                                                        log::debug!("connection from {peer}: {error:#}");
                                                    }
                                                }));
                                            }
                                        }
                                    }
                                }
                                Ok(Err(error)) => log::debug!("transport from {peer}: {error:#}"),
                                Err(_) => log::debug!("transport handshake timeout from {peer}"),
                            }
                            }).await;
                        });
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) => {
                        log::error!("listener accept: {error}");
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                }
            }
        }
    }
    while carriers.join_next().await.is_some() {}
}
