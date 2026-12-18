use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};

use anyhow::Result;
use proxy_core::{
    protocol::{
        Destination,
        datagram::{BURST_PACKETS, DatagramBuffer, MAX_DATAGRAM},
        shadowsocks::{PacketWindow, ServerDatagram, UdpReply, UdpServer},
    },
    relay::Flow,
    routing::{UdpPackets, UdpTunnel},
    users::Session,
};
use tokio::{
    sync::{OwnedSemaphorePermit, mpsc, watch},
    task::JoinSet,
    time::{Instant, sleep},
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::connections::{NodeState, Shared};

const IDLE_LIMIT: Duration = Duration::from_secs(90);
const REPLAY_RETENTION: Duration = Duration::from_secs(65);
const MAX_REPLAY_SESSIONS: usize = 65_536;

#[derive(Clone, Eq, Hash, PartialEq)]
struct Association {
    peer: SocketAddr,
    client_session_id: u64,
    user: Option<Uuid>,
    classic_reply_id: Option<u64>,
    destination: Destination,
}

struct Packet {
    bytes: DatagramBuffer,
    _budget: OwnedSemaphorePermit,
}

#[derive(Default)]
struct ReplaySessions(HashMap<(Option<Uuid>, u64), (Instant, PacketWindow)>);

impl ReplaySessions {
    fn accept(&mut self, packet: &ServerDatagram) -> bool {
        let Some(id) = packet.packet_id() else {
            return true;
        };
        let key = (packet.user, packet.client_session_id());
        let now = Instant::now();
        if let Some((expiry, window)) = self.0.get_mut(&key) {
            if window.accept(id) {
                *expiry = now + REPLAY_RETENTION;
                return true;
            }
            return false;
        }
        // Preserve existing windows when full. Changing source address or
        // losing a forwarding socket must not make an old packet eligible.
        if self.0.len() == MAX_REPLAY_SESSIONS {
            return false;
        }
        let mut window = PacketWindow::default();
        window.accept(id);
        self.0.insert(key, (now + REPLAY_RETENTION, window));
        true
    }

    fn prune(&mut self) {
        let now = Instant::now();
        self.0.retain(|_, (expiry, _)| *expiry > now);
    }
}

pub async fn serve(
    server: UdpServer,
    mut states: watch::Receiver<Arc<NodeState>>,
    shared: Arc<Shared>,
    shutdown: CancellationToken,
) {
    let origin = server.local_addr().ok().map(|address| address.ip());
    let mut server = server;
    let mut node = states.borrow_and_update().clone();
    if let Some(current) = &node.shadowsocks {
        server = server.updated(current);
    }
    let mut watch_open = true;
    let mut jobs = JoinSet::new();
    let mut peers = HashMap::<Association, mpsc::Sender<Packet>>::new();
    let mut replay = ReplaySessions::default();
    let mut buffer = vec![0; MAX_DATAGRAM];
    let prune = sleep(Duration::from_secs(1));
    tokio::pin!(prune);
    loop {
        let packet = tokio::select! {
            biased;
            _ = shutdown.cancelled() => break,
            changed = states.changed(), if watch_open => {
                if changed.is_ok() {
                    node = states.borrow_and_update().clone();
                    let Some(current) = &node.shadowsocks else { break; };
                    server = server.updated(current);
                } else {
                    watch_open = false;
                }
                continue;
            }
            _ = &mut prune => {
                peers.retain(|_, sender| !sender.is_closed());
                replay.prune();
                prune.as_mut().reset(Instant::now() + Duration::from_secs(1));
                continue;
            }
            _ = jobs.join_next(), if !jobs.is_empty() => continue,
            packet = server.recv(&mut buffer) => packet,
        };
        let Ok(received) = packet else {
            continue;
        };
        let packet = tokio::select! {
            biased;
            _ = shutdown.cancelled() => break,
            packet = server.authenticate(received, &mut buffer) => packet,
        };
        let Ok(packet) = packet else {
            continue;
        };
        if !replay.accept(&packet) {
            continue;
        }
        let Ok(budget) = shared.budget.try_packet(packet.len) else {
            continue;
        };
        let key = Association {
            peer: packet.peer,
            user: packet.user,
            classic_reply_id: packet.classic_reply_id(),
            destination: packet.destination.clone(),
            client_session_id: packet.client_session_id(),
        };
        let payload = Packet {
            bytes: DatagramBuffer::copy(&buffer[..packet.len]),
            _budget: budget,
        };
        if let Some(sender) = peers.get(&key)
            && !sender.is_closed()
        {
            let _ = sender.try_send(payload);
            continue;
        }
        if !node.fresh() {
            continue;
        }
        let Ok(connection) = shared.permits.clone().try_acquire_owned() else {
            continue;
        };
        let (sender, receiver) = mpsc::channel(BURST_PACKETS);
        if sender.try_send(payload).is_err() {
            continue;
        }
        let Ok(reply) = server.reply_for(&packet) else {
            continue;
        };
        peers.insert(key, sender);
        let shutdown = shutdown.clone();
        let timeout = shared.connect;
        let budget = shared.budget.clone();
        let router = node.router.clone();
        let inbound = node.name.clone();
        let users = node.users.clone();
        jobs.spawn(async move {
            let _connection = connection;
            let session = match packet.user {
                Some(id) => tokio::select! {
                    _ = shutdown.cancelled() => return,
                    result = users.connect_managed(id, packet.peer.ip(), true) => {
                        let Ok(session) = result else { return; };
                        Some(session)
                    }
                },
                None => None,
            };
            let result = async {
                let (receiver, found) = router
                    .udp_packets(
                        &inbound,
                        &packet.destination,
                        receiver,
                        |p| &p.bytes,
                        &budget,
                    )
                    .await;
                let link = tokio::time::timeout(
                    timeout,
                    proxy_core::network::outbound::received_on(
                        origin,
                        router.udp_tunnel(
                            &inbound,
                            packet.peer,
                            &packet.destination,
                            found.as_ref(),
                            None,
                        ),
                    ),
                )
                .await??;
                drop(router);
                associate(reply, &packet.destination, receiver, session.as_ref(), link).await
            };
            if let Some(state) = &session {
                tokio::select! {
                    _ = shutdown.cancelled() => {}
                    _ = state.cancel().cancelled() => {}
                    _ = result => {}
                }
            } else {
                tokio::select! {
                    _ = shutdown.cancelled() => {}
                    _ = result => {}
                }
            }
        });
    }
    while jobs.join_next().await.is_some() {}
}

async fn associate(
    mut reply: UdpReply,
    destination: &Destination,
    mut packets: UdpPackets<Packet>,
    session: Option<&Session>,
    mut link: UdpTunnel,
) -> Result<()> {
    let idle = sleep(IDLE_LIMIT);
    tokio::pin!(idle);
    loop {
        tokio::select! {
            _ = &mut idle => return Ok(()),
            packet = packets.recv() => {
                let Some(packet) = packet else { return Ok(()); };
                let count = |size| {
                    if let Some(session) = session { session.count(Flow::Upload, size); }
                };
                if let Some(rate) = session.and_then(Session::rate) {
                    rate.wait(packet.bytes.len()).await;
                    link.send(destination, &packet.bytes).await?;
                    count(packet.bytes.len());
                } else {
                    packets.send_ready(packet, &mut link, destination, |p| &p.bytes, count).await?;
                }
            }
            packet = link.receive_from() => {
                let (packet, source) = packet?;
                let size = packet.len();
                if let Some(rate) = session.and_then(Session::rate) { rate.wait(size).await; }
                reply.send(&packet, source.as_ref()).await?;
                if let Some(session) = session { session.count(Flow::Download, size); }
            }
        }
        idle.as_mut().reset(Instant::now() + IDLE_LIMIT);
    }
}
