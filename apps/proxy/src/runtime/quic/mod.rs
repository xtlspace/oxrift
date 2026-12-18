mod config;
mod datagrams;

pub(super) use config::{local_config, panel_config};

use std::{
    collections::{HashMap, VecDeque},
    net::SocketAddr,
    sync::Arc,
};

use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use proxy_config::UdpRelayMode;
use proxy_core::{
    protocol::{
        hysteria2,
        quic::{self, StreamPair, Wire},
        tuic,
    },
    relay,
    users::Session,
};
use quinn::{Connection, Endpoint, RecvStream, SendStream, ServerConfig};
use tokio::{io::AsyncReadExt, sync::watch, task::JoinSet, time::timeout};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::connections::{NodeState, Shared};

const MAX_PACKET_READERS: usize = 32;
const MAX_PENDING_AUTH_DATAGRAMS: usize = 8;
const MAX_PACKET_STREAM: usize = 65_800;

pub(super) struct Inbound {
    pub config: ServerConfig,
    pub obfs: Option<Arc<str>>,
    pub authentication: Authentication,
}

pub(super) enum Authentication {
    Hysteria2 {
        managed: bool,
        bandwidth: hysteria2::ServerBandwidth,
    },
    Tuic {
        passwords: Option<HashMap<Uuid, String>>,
    },
}

pub(super) fn password_id(password: &str) -> Uuid {
    let hash = blake3::hash(password.as_bytes());
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&hash.as_bytes()[..16]);
    Uuid::from_bytes(bytes)
}

impl Inbound {
    pub fn bind(&self, address: SocketAddr) -> Result<Endpoint> {
        quic::bind(address, Some(self.config.clone()), self.obfs.clone())
    }
}

pub(super) async fn serve(
    endpoint: Endpoint,
    states: watch::Receiver<Arc<NodeState>>,
    shared: Arc<Shared>,
    cancellation: CancellationToken,
) {
    let listen = endpoint.local_addr().ok();
    if let Some(address) = listen {
        log::info!("{} listening on {address} (QUIC)", states.borrow().label);
    }
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = cancellation.cancelled() => break,
            _ = tasks.join_next(), if !tasks.is_empty() => {}
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break; };
                let Ok(carrier) = shared.permits.clone().try_acquire_owned() else { incoming.refuse(); continue; };
                let Ok(handshake) = shared.handshakes.clone().try_acquire_owned() else { incoming.refuse(); continue; };
                let states = states.clone();
                let node = states.borrow().clone();
                let shared = shared.clone();
                let cancellation = cancellation.clone();
                tasks.spawn(async move {
                    let _carrier = carrier;
                    let remote = incoming.remote_address();
                    let result = tokio::select! {
                        _ = cancellation.cancelled() => Ok(()),
                        result = async {
                            let (connection, authenticated) = timeout(shared.handshake, async {
                                let connection = incoming.await?;
                                let authenticated = authenticate(&connection, &node).await?;
                                Ok::<_, anyhow::Error>((connection, authenticated))
                            }).await??;
                            drop(handshake);
                            proxy_core::network::outbound::received_on(connection.local_ip().or_else(|| listen.map(|address| address.ip())), carrier_loop(connection, authenticated, states, &shared)).await
                        } => result,
                    };
                    if let Err(error) = result {
                        log::debug!("QUIC connection from {remote}: {error:#}");
                    }
                });
            }
        }
    }
    endpoint.close(0u32.into(), b"");
    while tasks.join_next().await.is_some() {}
}

struct Authenticated {
    wire: Wire,
    session: Arc<Session>,
    _http: Option<hysteria2::HttpConnection>,
    pending: VecDeque<Control>,
    readers: JoinSet<Result<Control>>,
}

enum Control {
    Auth(Uuid, [u8; 32]),
    Packet(Bytes),
    Dissociate(u16),
}

async fn authenticate(connection: &Connection, node: &NodeState) -> Result<Authenticated> {
    ensure!(node.fresh(), "node user snapshot expired");
    let ip = connection.remote_address().ip();
    let config = node.quic.as_ref().context("QUIC listener is missing")?;
    let mut readers = JoinSet::new();
    let mut pending = VecDeque::new();
    let (wire, session, http) = match &config.authentication {
        Authentication::Hysteria2 { managed, bandwidth } => {
            let (http, user) = hysteria2::server_auth(connection, *bandwidth, |password| {
                let id = if *managed {
                    password.parse().ok()
                } else {
                    Some(password_id(password))
                };
                async move { node.users.connect_managed(id?, ip, true).await.ok() }
            })
            .await?;
            (Wire::Hysteria2, user, Some(http))
        }
        Authentication::Tuic { passwords } => loop {
            match next_control(connection, &mut readers).await? {
                Control::Auth(uuid, token) => {
                    if let Some(passwords) = passwords {
                        let password = passwords.get(&uuid).context("unknown TUIC user")?;
                        tuic::verify(connection, uuid, password, token)?;
                    } else {
                        let mut text = [0; 36];
                        tuic::verify(
                            connection,
                            uuid,
                            uuid.hyphenated().encode_lower(&mut text),
                            token,
                        )?;
                    }
                    let session = node.users.connect_managed(uuid, ip, true).await?;
                    break (Wire::Tuic, session, None);
                }
                command if pending.len() < MAX_PENDING_AUTH_DATAGRAMS => pending.push_back(command),
                _ => bail!("too many TUIC commands before authentication"),
            }
        },
    };
    Ok(Authenticated {
        wire,
        session: Arc::new(session),
        _http: http,
        pending,
        readers,
    })
}

async fn next_control(
    connection: &Connection,
    readers: &mut JoinSet<Result<Control>>,
) -> Result<Control> {
    loop {
        tokio::select! {
            incoming = connection.accept_uni(), if readers.len() < MAX_PACKET_READERS => {
                let stream = incoming?;
                readers.spawn(async move {
                    timeout(std::time::Duration::from_secs(5), read_control(stream)).await?
                });
            }
            Some(result) = readers.join_next(), if !readers.is_empty() => {
                if let Ok(Ok(command)) = result { return Ok(command); }
            }
        }
    }
}

async fn read_control(mut input: RecvStream) -> Result<Control> {
    match tuic::read_command(&mut input).await? {
        tuic::AUTHENTICATE => {
            let (uuid, token) = tuic::read_authenticate(&mut input).await?;
            Ok(Control::Auth(uuid, token))
        }
        tuic::PACKET => {
            let body = input.read_to_end(MAX_PACKET_STREAM).await?;
            let mut frame = Vec::with_capacity(2 + body.len());
            frame.extend_from_slice(&[5, tuic::PACKET]);
            frame.extend(body);
            Ok(Control::Packet(frame.into()))
        }
        tuic::DISSOCIATE => Ok(Control::Dissociate(input.read_u16().await?)),
        _ => bail!("unexpected TUIC unidirectional command"),
    }
}

async fn carrier_loop(
    connection: Connection,
    mut authenticated: Authenticated,
    mut states: watch::Receiver<Arc<NodeState>>,
    shared: &Arc<Shared>,
) -> Result<()> {
    let mut node = states.borrow_and_update().clone();
    let mut watch_open = true;
    let wire = authenticated.wire;
    let session = authenticated.session;
    let mut udp = datagrams::Sessions::new(wire);
    let mut tasks = JoinSet::new();
    let is_tuic = matches!(wire, Wire::Tuic);
    for control in authenticated.pending {
        apply_control(control, &mut udp, &connection, &node, shared, &session)?;
    }
    loop {
        tokio::select! {
            _ = session.cancel().cancelled() => break,
            _ = connection.closed() => break,
            changed = states.changed(), if watch_open => {
                if changed.is_ok() {
                    node = states.borrow_and_update().clone();
                } else {
                    watch_open = false;
                }
            }
            _ = tasks.join_next(), if !tasks.is_empty() => {}
            _ = udp.reap(), if udp.has_tasks() => {}
            incoming = connection.accept_bi() => {
                let (send, recv) = incoming?;
                let Ok(permit) = shared.permits.clone().try_acquire_owned() else { continue; };
                let peer = connection.remote_address();
                let node = node.clone();
                let shared = shared.clone();
                let session = session.clone();
                tasks.spawn(proxy_core::network::outbound::inherit_receiver(async move {
                    let _permit = permit;
                    if let Err(error) = tcp(wire, send, recv, &node, &shared, &session, peer).await {
                        log::debug!("{} QUIC stream: {error:#}", node.label);
                    }
                }));
            }
            datagram = connection.read_datagram() => {
                udp.receive(datagram?, UdpRelayMode::Native, &connection, &node, shared, &session);
            }
            control = next_control(&connection, &mut authenticated.readers), if is_tuic => {
                apply_control(control?, &mut udp, &connection, &node, shared, &session)?;
            }
        }
    }
    connection.close(0u32.into(), b"");
    Ok(())
}

fn apply_control(
    control: Control,
    udp: &mut datagrams::Sessions,
    connection: &Connection,
    node: &Arc<NodeState>,
    shared: &Arc<Shared>,
    session: &Arc<Session>,
) -> Result<()> {
    match control {
        Control::Packet(data) => {
            udp.receive(data, UdpRelayMode::Quic, connection, node, shared, session)
        }
        Control::Dissociate(id) => udp.remove(id.into()),
        Control::Auth(..) => bail!("duplicate TUIC authentication"),
    }
    Ok(())
}

async fn tcp(
    wire: Wire,
    mut send: SendStream,
    mut recv: RecvStream,
    node: &NodeState,
    shared: &Shared,
    session: &Session,
    peer: SocketAddr,
) -> Result<()> {
    ensure!(node.fresh(), "node user snapshot expired");
    let request = async {
        match wire {
            Wire::Hysteria2 => hysteria2::read_request(&mut recv).await,
            Wire::Tuic => tuic::read_request(&mut recv).await,
        }
    };
    let destination = timeout(shared.handshake, request).await??;
    let target = timeout(shared.connect, node.tcp(shared, peer).prepare(&destination)).await;
    if matches!(wire, Wire::Hysteria2) {
        hysteria2::write_response(&mut send, matches!(target, Ok(Ok(_)))).await?;
    }
    let mut stream = StreamPair(send, recv);
    let mut target = node
        .tcp(shared, peer)
        .finish(target??, &mut stream, Some(session))
        .await?;
    relay::relay(
        &mut stream,
        &mut *target,
        &shared.budget,
        shared.idle,
        session.rate(),
        |up, down| session.count_transfer(up, down),
    )
    .await?;
    Ok(())
}
