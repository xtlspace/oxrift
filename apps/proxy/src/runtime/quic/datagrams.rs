use std::{
    collections::{HashMap, VecDeque},
    future::pending,
    io,
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};

use anyhow::Result;
use bytes::Bytes;
use proxy_config::UdpRelayMode;
use proxy_core::{
    protocol::{
        Destination,
        address::Host,
        datagram::with_receive_buffer,
        quic::{Packet, Reassembly, Wire},
    },
    relay::Flow,
    routing::{UdpRoute, UdpTunnel},
    users::Session,
};
use quinn::Connection;
use tokio::{
    net::UdpSocket,
    sync::{OwnedSemaphorePermit, mpsc},
    task::{AbortHandle, Id, JoinSet},
    time::timeout,
};

use super::{NodeState, Shared};

const MAX_SESSIONS: usize = 256;
const MAX_PROXY_DESTINATIONS: usize = 16;
const MAX_DIRECT_DESTINATIONS: usize = 8;

struct Queued {
    packet: Packet,
    _budget: OwnedSemaphorePermit,
}

pub(super) struct Sessions {
    wire: Wire,
    reassembly: Reassembly,
    sessions: HashMap<u32, Association>,
    tasks: JoinSet<u32>,
}

struct Association {
    mode: UdpRelayMode,
    input: mpsc::Sender<Queued>,
    task: AbortHandle,
}

impl Sessions {
    pub fn new(wire: Wire) -> Self {
        Self {
            wire,
            reassembly: Reassembly::default(),
            sessions: HashMap::new(),
            tasks: JoinSet::new(),
        }
    }

    pub fn has_tasks(&self) -> bool {
        !self.tasks.is_empty()
    }

    pub async fn reap(&mut self) {
        match self.tasks.join_next_with_id().await {
            Some(Ok((id, session))) if self.matches_task(session, id) => {
                self.sessions.remove(&session);
            }
            _ => {}
        }
    }

    fn matches_task(&self, session: u32, task: Id) -> bool {
        self.sessions
            .get(&session)
            .is_some_and(|association| association.task.id() == task)
    }

    pub fn remove(&mut self, session: u32) {
        if let Some(association) = self.sessions.remove(&session) {
            association.task.abort();
        }
        self.reassembly.discard_session(session);
    }

    pub fn receive(
        &mut self,
        data: Bytes,
        mode: UdpRelayMode,
        connection: &Connection,
        node: &Arc<NodeState>,
        shared: &Arc<Shared>,
        session: &Arc<Session>,
    ) {
        let Ok(fragment) = self.wire.decode(data) else {
            return;
        };
        if self
            .sessions
            .get(&fragment.session)
            .is_some_and(|association| association.mode != mode)
        {
            return;
        }
        let Some(packet) = self.reassembly.push(fragment) else {
            return;
        };
        let Ok(budget) = shared.budget.try_packet(packet.data.len()) else {
            return;
        };
        let id = packet.session;
        let packet = Queued {
            packet,
            _budget: budget,
        };
        if let Some(association) = self.sessions.get(&id) {
            match association.input.try_send(packet) {
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => (),
                Err(mpsc::error::TrySendError::Closed(packet)) => {
                    self.sessions.remove(&id);
                    self.start(packet, mode, connection, node, shared, session);
                }
            }
        } else {
            self.start(packet, mode, connection, node, shared, session);
        }
    }

    fn start(
        &mut self,
        packet: Queued,
        mode: UdpRelayMode,
        connection: &Connection,
        node: &Arc<NodeState>,
        shared: &Arc<Shared>,
        session: &Arc<Session>,
    ) {
        if self.sessions.len() >= MAX_SESSIONS || self.tasks.len() >= MAX_SESSIONS || !node.fresh()
        {
            return;
        }
        let Ok(permit) = shared.permits.clone().try_acquire_owned() else {
            return;
        };
        let id = packet.packet.session;
        let (input, recv) = mpsc::channel(8);
        let _ = input.try_send(packet);
        let carrier = Carrier {
            wire: self.wire,
            connection: connection.clone(),
            peer: connection.remote_address(),
            node: node.clone(),
            shared: shared.clone(),
            session: session.clone(),
        };
        let task = self
            .tasks
            .spawn(proxy_core::network::outbound::inherit_receiver(
                async move {
                    let _connection = permit;
                    associate(carrier, id, mode, recv).await
                },
            ));
        self.sessions.insert(id, Association { mode, input, task });
    }
}

struct Reply {
    data: Bytes,
    source: Destination,
    _budget: OwnedSemaphorePermit,
}

struct Carrier {
    wire: Wire,
    connection: Connection,
    peer: SocketAddr,
    node: Arc<NodeState>,
    shared: Arc<Shared>,
    session: Arc<Session>,
}

async fn associate(
    carrier: Carrier,
    id: u32,
    mode: UdpRelayMode,
    mut incoming: mpsc::Receiver<Queued>,
) -> u32 {
    let mut v4 = None;
    let mut v6 = None;
    let mut next_packet = 0u16;
    let mut direct = VecDeque::<(Destination, SocketAddr)>::new();
    let (send_reply, mut replies) = mpsc::channel(8);
    let mut proxy_tasks = JoinSet::new();
    let mut proxies = HashMap::<Destination, mpsc::Sender<Queued>>::new();
    let idle = carrier.shared.idle.min(Duration::from_secs(120));
    loop {
        let activity = async {
            tokio::select! {
                packet = incoming.recv() => {
                    let Some(queued) = packet else { return Ok::<_, anyhow::Error>(false); };
                    let target = &queued.packet.destination;
                    if let Some(proxy) = proxies.get(target).filter(|proxy| !proxy.is_closed()) {
                        let _ = proxy.try_send(queued);
                        return Ok(true);
                    }
                    let target = if let Some((_, address)) = direct.iter().find(|(previous, _)| previous == target) {
                        *address
                    } else {
                        let router = &carrier.node.router;
                        // Inspected destinations need their own queue while Initial
                        // fragments arrive. Do not stall unrelated destinations.
                        let route = if router.inspect_udp(&carrier.node.name, target) {
                            None
                        } else {
                            let Ok(Ok(route)) = timeout(
                                carrier.shared.connect,
                                router.udp_route(&carrier.node.name, carrier.peer, target),
                            ).await else { return Ok(true); };
                            Some(route)
                        };
                        if !route.as_ref().is_some_and(UdpRoute::uses_shared_direct_socket) {
                            proxies.retain(|_, proxy| !proxy.is_closed());
                            if proxies.len() == MAX_PROXY_DESTINATIONS || proxy_tasks.len() == MAX_PROXY_DESTINATIONS {
                                return Ok(true);
                            }
                            let Ok(permit) = carrier.shared.permits.clone().try_acquire_owned() else {
                                return Ok(true);
                            };
                            let (send, recv) = mpsc::channel(8);
                            let target = target.clone();
                            let _ = send.try_send(queued);
                            proxies.insert(target.clone(), send);
                            let node = carrier.node.clone();
                            let shared = carrier.shared.clone();
                            let session = carrier.session.clone();
                            let send_reply = send_reply.clone();
                            let peer = carrier.peer;
                            proxy_tasks.spawn(async move {
                                let _permit = permit;
                                if let Err(error) = relay_proxy(&node, &shared, &session, (peer, route), target, recv, send_reply).await {
                                    log::debug!("{} QUIC UDP outbound: {error:#}", node.label);
                                }
                            });
                            return Ok(true);
                        }
                        let address = timeout(
                            carrier.shared.connect,
                            route.expect("shared direct route").direct_address(router.resolver(), target),
                        ).await??;
                        if direct.len() == MAX_DIRECT_DESTINATIONS {
                            direct.pop_front();
                        }
                        direct.push_back((target.clone(), address));
                        address
                    };
                    let Queued { packet, _budget } = queued;
                    let socket = if target.is_ipv4() { &mut v4 } else { &mut v6 };
                    if socket.is_none() {
                        *socket = Some(UdpSocket::bind(if target.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).await?);
                    }
                    let socket = socket.as_ref().expect("UDP socket initialized");
                    if let Some(rate) = carrier.session.rate() {
                        rate.wait(packet.data.len()).await;
                    }
                    let count = socket.send_to(&packet.data, target).await?;
                    carrier.session.count(Flow::Upload, count);
                    Ok(true)
                }
                selected = readable(&v4, &v6) => {
                    let socket = selected?;
                    let Some(reply) = receive(socket, &carrier.shared)? else { return Ok(true); };
                    carrier.reply(mode, id, &mut next_packet, reply).await;
                    Ok(true)
                }
                Some(reply) = replies.recv() => {
                    carrier.reply(mode, id, &mut next_packet, reply).await;
                    Ok(true)
                }
                _ = proxy_tasks.join_next(), if !proxy_tasks.is_empty() => {
                    proxies.retain(|_, proxy| !proxy.is_closed());
                    Ok(true)
                }
            }
        };
        match timeout(idle, activity).await {
            Ok(Ok(true)) => {}
            Ok(Err(error)) => {
                log::debug!("{} QUIC datagrams: {error:#}", carrier.node.label);
                break;
            }
            _ => break,
        }
    }
    id
}

impl Carrier {
    async fn reply(&self, mode: UdpRelayMode, id: u32, sequence: &mut u16, reply: Reply) {
        let Reply {
            data,
            source,
            _budget,
        } = reply;
        let size = data.len();
        if let Some(rate) = self.session.rate() {
            rate.wait(size).await;
        }
        *sequence = sequence.wrapping_add(1);
        if self
            .wire
            .send(&self.connection, mode, id, *sequence, source, data)
            .await
            .is_ok()
        {
            self.session.count(Flow::Download, size);
        }
    }
}

async fn relay_proxy(
    node: &NodeState,
    shared: &Shared,
    session: &Session,
    (peer, route): (SocketAddr, Option<UdpRoute>),
    target: Destination,
    incoming: mpsc::Receiver<Queued>,
    replies: mpsc::Sender<Reply>,
) -> Result<()> {
    let (mut incoming, found) = node
        .router
        .udp_packets(
            &node.name,
            &target,
            incoming,
            |q| &q.packet.data,
            &shared.budget,
        )
        .await;
    let mut link = match route {
        Some(route) => UdpTunnel::new(
            timeout(shared.connect, node.router.open_udp(route, &target, None)).await??,
            None,
        ),
        None => {
            timeout(
                shared.connect,
                node.router
                    .udp_tunnel(&node.name, peer, &target, found.as_ref(), None),
            )
            .await??
        }
    };
    let idle = shared.idle.min(Duration::from_secs(120));
    loop {
        let active = timeout(idle, async {
            tokio::select! {
                packet = incoming.recv() => {
                    let Some(Queued { packet, _budget }) = packet else { return Ok::<_, anyhow::Error>(false); };
                    if let Some(rate) = session.rate() {
                        rate.wait(packet.data.len()).await;
                    }
                    link.send(&target, &packet.data).await?;
                    session.count(Flow::Upload, packet.data.len());
                }
                result = link.receive_from() => {
                    let (data, source) = result?;
                    if let Ok(budget) = shared.budget.try_packet(data.len()) {
                        replies.send(Reply {
                            data: Bytes::copy_from_slice(&data),
                            source: source.unwrap_or_else(|| target.clone()),
                            _budget: budget,
                        }).await?;
                    }
                }
            }
            Ok(true)
        }).await;
        match active {
            Ok(Ok(true)) => {}
            Ok(Err(error)) => return Err(error),
            _ => return Ok(()),
        }
    }
}

fn receive(socket: &UdpSocket, shared: &Shared) -> io::Result<Option<Reply>> {
    with_receive_buffer(|buffer| match socket.try_recv_from(buffer) {
        Ok((size, from)) => Ok(shared.budget.try_packet(size).ok().map(|budget| Reply {
            data: Bytes::copy_from_slice(&buffer[..size]),
            source: Destination {
                host: Host::Ip(from.ip()),
                port: from.port(),
            },
            _budget: budget,
        })),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
        Err(error) => Err(error),
    })
}

async fn readable<'a>(
    v4: &'a Option<UdpSocket>,
    v6: &'a Option<UdpSocket>,
) -> Result<&'a UdpSocket> {
    async fn wait(socket: Option<&UdpSocket>) -> Result<&UdpSocket> {
        if let Some(socket) = socket {
            socket.readable().await?;
            Ok(socket)
        } else {
            pending().await
        }
    }
    tokio::select! {
        ready = wait(v4.as_ref()) => ready,
        ready = wait(v6.as_ref()) => ready,
    }
}
