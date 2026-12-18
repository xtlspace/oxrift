use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Result, ensure};
use proxy_core::{
    Stream,
    protocol::{Destination, datagram::DatagramBuffer, xudp},
    relay::Flow,
    routing::{UdpPackets, UdpTunnel},
    users::Session,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{OwnedSemaphorePermit, mpsc},
    task::JoinSet,
    time::{Instant, sleep, timeout},
};
use tokio_util::sync::CancellationToken;

use super::connections::{NodeState, Shared};
pub(super) use global::Registry;

const MAX_TARGETS: usize = 128;

struct Payload {
    data: DatagramBuffer,
    _budget: OwnedSemaphorePermit,
}

struct Reply {
    id: u16,
    destination: Destination,
    payload: Payload,
    lease: Option<CancellationToken>,
}

struct Association {
    initial: Destination,
    global_id: Option<xudp::GlobalId>,
}

enum Target {
    Local(mpsc::Sender<Payload>),
    Global(global::Attachment),
}

impl Target {
    fn needs_reopen(&self) -> bool {
        match self {
            Self::Local(send) => send.is_closed(),
            Self::Global(link) => link.needs_reopen(),
        }
    }

    fn send(&self, payload: Payload) {
        match self {
            Self::Local(send) => {
                let _ = send.try_send(payload);
            }
            Self::Global(link) => link.send(payload),
        }
    }
}

pub(super) async fn serve(
    stream: Stream,
    node: Arc<NodeState>,
    shared: Arc<Shared>,
    user: Arc<Session>,
    peer: SocketAddr,
) -> Result<()> {
    let (reader, writer) = tokio::io::split(stream);
    let (send, receive) = mpsc::channel(8);
    tokio::select! {
        result = receive_frames(reader, node, shared, user.clone(), send, peer) => result,
        result = send_frames(writer, &user, receive) => result,
        _ = user.cancel().cancelled() => Ok(()),
    }
}

async fn receive_frames(
    mut reader: impl AsyncRead + Unpin,
    node: Arc<NodeState>,
    shared: Arc<Shared>,
    user: Arc<Session>,
    replies: mpsc::Sender<Reply>,
    peer: SocketAddr,
) -> Result<()> {
    let mut destinations = HashMap::<u16, Association>::new();
    let mut targets = HashMap::<(u16, Destination), Target>::new();
    let mut jobs = JoinSet::new();
    let mut frames = xudp::Reader::default();
    let carrier = global::Carrier {
        node: &node,
        shared: &shared,
        user: &user,
        peer,
        replies: &replies,
    };
    loop {
        let frame = timeout(shared.idle, frames.read(&mut reader)).await??;
        while jobs.try_join_next().is_some() {}
        targets.retain(|_, target| !target.needs_reopen());
        let (destination, global_id) = match frame.status {
            xudp::Status::New => {
                ensure!(
                    destinations.len() < MAX_TARGETS || destinations.contains_key(&frame.id),
                    "too many XUDP sessions"
                );
                let Some(destination) = frame.destination else {
                    continue;
                };
                destinations.insert(
                    frame.id,
                    Association {
                        initial: destination.clone(),
                        global_id: frame.global_id,
                    },
                );
                targets.retain(|(id, _), _| *id != frame.id);
                (destination, frame.global_id)
            }
            xudp::Status::Keep => {
                let Some(association) = destinations.get(&frame.id) else {
                    continue;
                };
                (
                    frame
                        .destination
                        .unwrap_or_else(|| association.initial.clone()),
                    association.global_id,
                )
            }
            xudp::Status::End => {
                destinations.remove(&frame.id);
                targets.retain(|(id, _), _| *id != frame.id);
                continue;
            }
            xudp::Status::Ping => continue,
        };
        let Some(data) = frame.payload else {
            continue;
        };
        let Ok(budget) = shared.budget.try_packet(data.len()) else {
            continue;
        };
        let payload = Payload {
            data: data.into(),
            _budget: budget,
        };
        let key = (frame.id, destination.clone());
        if let Some(target) = targets.get(&key) {
            target.send(payload);
            continue;
        }
        if targets.len() >= MAX_TARGETS {
            continue;
        }
        if let Some(global_id) = global_id
            && !node.router.inspect_udp(&node.name, &destination)
        {
            if let Ok(link) = carrier
                .attach(frame.id, global_id, &destination, None)
                .await
            {
                link.send(payload);
                targets.insert(key, Target::Global(link));
            }
            continue;
        }
        let Ok(permit) = shared.permits.clone().try_acquire_owned() else {
            continue;
        };
        let (send, receive) = mpsc::channel(8);
        if send.try_send(payload).is_err() {
            continue;
        }
        targets.insert(key, Target::Local(send));
        let replies = replies.clone();
        let node = node.clone();
        let shared = shared.clone();
        let user = user.clone();
        jobs.spawn(async move {
            let (mut receive, found) = node
                .router
                .udp_packets(
                    &node.name,
                    &destination,
                    receive,
                    |p| &p.data,
                    &shared.budget,
                )
                .await;
            if let Some(global_id) = global_id {
                // Never wait for more fragments in the multiplexed frame reader.
                drop(permit);
                let carrier = global::Carrier {
                    node: &node,
                    shared: &shared,
                    user: &user,
                    peer,
                    replies: &replies,
                };
                if let Ok(link) = carrier
                    .attach(frame.id, global_id, &destination, found.as_ref())
                    .await
                {
                    tokio::select! {
                        _ = link.closed() => {}
                        _ = async {
                            while let Some(payload) = receive.recv().await {
                                link.send(payload);
                            }
                        } => {}
                    }
                }
                return;
            }
            let _permit = permit;
            let link = timeout(
                shared.connect,
                node.router
                    .udp_tunnel(&node.name, peer, &destination, found.as_ref(), None),
            )
            .await;
            if let Ok(Ok(link)) = link {
                let _ = datagrams(
                    link,
                    (frame.id, destination),
                    receive,
                    replies,
                    &shared,
                    &user,
                )
                .await;
            }
        });
    }
}

async fn datagrams(
    mut link: UdpTunnel,
    (id, destination): (u16, Destination),
    mut receive: UdpPackets<Payload>,
    replies: mpsc::Sender<Reply>,
    shared: &Shared,
    user: &Session,
) -> Result<()> {
    let limit = Duration::from_secs(90).min(shared.idle);
    let timer = sleep(limit);
    tokio::pin!(timer);
    loop {
        tokio::select! {
            _ = &mut timer => return Ok(()),
            next = receive.recv() => {
                let Some(payload) = next else { return Ok(()); };
                if let Some(rate) = user.rate() { rate.wait(payload.data.len()).await; }
                link.send(&destination, &payload.data).await?;
                user.count(Flow::Upload, payload.data.len());
            }
            data = link.receive() => {
                let data = data?;
                if let Ok(budget) = shared.budget.try_packet(data.len()) {
                    let _ = replies.try_send(Reply { id, destination: destination.clone(), payload: Payload { data, _budget: budget }, lease: None });
                }
            }
        }
        timer.as_mut().reset(Instant::now() + limit);
    }
}

async fn send_frames(
    mut writer: impl AsyncWrite + Unpin,
    user: &Session,
    mut replies: mpsc::Receiver<Reply>,
) -> Result<()> {
    while let Some(reply) = replies.recv().await {
        let size = reply.payload.data.len();
        if let Some(rate) = user.rate() {
            if let Some(lease) = &reply.lease {
                tokio::select! {
                    _ = lease.cancelled() => continue,
                    _ = rate.wait(size) => {}
                }
            } else {
                rate.wait(size).await;
            }
        }
        if reply
            .lease
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
        {
            continue;
        }
        xudp::reply(
            &mut writer,
            reply.id,
            &reply.destination,
            &reply.payload.data,
        )
        .await?;
        user.count(Flow::Download, size);
    }
    Ok(())
}
mod global;
