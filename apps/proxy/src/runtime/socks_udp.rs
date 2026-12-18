use std::{
    collections::HashMap,
    io::Cursor,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result};
use proxy_core::{
    Stream,
    protocol::{
        Destination,
        datagram::{BURST_PACKETS, DatagramBuffer, receive_from, tune_receive_queue},
        socks5,
    },
    relay::Flow,
    routing::{UdpPackets, UdpTunnel},
    users::Session,
};
use tokio::{
    io::AsyncReadExt,
    net::UdpSocket,
    sync::{OwnedSemaphorePermit, mpsc},
    task::JoinSet,
    time::{Instant, sleep, timeout},
};
use tokio_util::sync::CancellationToken;

use super::connections::{NodeState, Peer, Shared};

static NEXT_ASSOCIATION: AtomicU64 = AtomicU64::new(0);

struct Packet {
    data: DatagramBuffer,
    _budget: OwnedSemaphorePermit,
}

pub(super) async fn serve(
    mut control: Stream,
    peer: Peer,
    node: Arc<NodeState>,
    shared: Arc<Shared>,
    cancellation: CancellationToken,
    account: Option<Arc<Session>>,
) -> Result<()> {
    let client = peer.remote.ip().to_canonical();
    let mut listen = if client.is_loopback() {
        if client.is_ipv4() {
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
        } else {
            SocketAddr::from((Ipv6Addr::LOCALHOST, 0))
        }
    } else {
        peer.local
            .context("missing local address for SOCKS5 UDP relay")?
    };
    listen.set_port(0);
    if listen.is_ipv6() && listen.ip().to_canonical().is_ipv4() {
        listen = SocketAddr::new(listen.ip().to_canonical(), 0);
    }
    let socket = Arc::new(UdpSocket::bind(listen).await?);
    tune_receive_queue(&socket);
    let association = NEXT_ASSOCIATION.fetch_add(1, Ordering::Relaxed);
    socks5::respond_at(&mut control, 0, socket.local_addr()?).await?;
    let shutdown = cancellation.child_token();
    let _cancel = shutdown.clone().drop_guard();
    let mut jobs = JoinSet::new();
    let mut peers = HashMap::<Destination, mpsc::Sender<Packet>>::new();
    let mut client_endpoint = None;
    let idle = sleep(shared.idle);
    tokio::pin!(idle);
    loop {
        let (mut data, peer) = tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = &mut idle => break,
            result = control.read_u8() => {
                let _ = result;
                break;
            }
            _ = jobs.join_next(), if !jobs.is_empty() => {
                peers.retain(|_, sender| !sender.is_closed());
                continue;
            }
            packet = receive_from(&socket) => packet?,
        };
        if peer.ip().to_canonical() != client
            || client_endpoint.is_some_and(|endpoint| endpoint != peer)
            || data.get(..3) != Some(&[0, 0, 0])
        {
            continue;
        }
        let mut header = Cursor::new(&data[3..]);
        let Ok(destination) = Destination::read_socks(&mut header).await else {
            continue;
        };
        let Ok(budget) = shared.budget.try_packet(data.len()) else {
            continue;
        };
        let offset = 3 + header.position() as usize;
        data.advance(offset);
        let packet = Packet {
            data,
            _budget: budget,
        };
        client_endpoint = Some(peer);
        idle.as_mut().reset(Instant::now() + shared.idle);
        if let Some(sender) = peers.get(&destination)
            && !sender.is_closed()
        {
            let _ = sender.try_send(packet);
            continue;
        }
        let Ok(permit) = shared.permits.clone().try_acquire_owned() else {
            continue;
        };
        let (send, receive) = mpsc::channel(BURST_PACKETS);
        if send.try_send(packet).is_err() {
            continue;
        }
        peers.insert(destination.clone(), send);
        let server = socket.clone();
        let node = node.clone();
        let shutdown = shutdown.clone();
        let duration = shared.connect;
        let budget = shared.budget.clone();
        let account = account.clone();
        jobs.spawn(proxy_core::network::outbound::inherit_receiver(async move {
            let _permit = permit;
            let (receive, found) = tokio::select! {
                _ = shutdown.cancelled() => return,
                packets = node.router.udp_packets(&node.name, &destination, receive, |p| &p.data, &budget) => packets,
            };
            let link = tokio::select! {
                _ = shutdown.cancelled() => return,
                link = timeout(duration, node.router.udp_tunnel(&node.name, peer, &destination, found.as_ref(), Some(association))) => link,
            };
            if let Ok(Ok(link)) = link {
                let _ = forward(server, peer, destination, link, receive, shutdown, account).await;
            }
        }));
    }
    shutdown.cancel();
    while jobs.join_next().await.is_some() {}
    Ok(())
}

async fn forward(
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    destination: Destination,
    mut link: UdpTunnel,
    mut packets: UdpPackets<Packet>,
    shutdown: CancellationToken,
    account: Option<Arc<Session>>,
) -> Result<()> {
    let mut header = vec![0, 0, 0];
    destination.write_socks(&mut header);
    let idle = sleep(Duration::from_secs(90));
    tokio::pin!(idle);
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            _ = &mut idle => return Ok(()),
            packet = packets.recv() => {
                let Some(packet) = packet else { return Ok(()); };
                if let Some(rate) = account.as_deref().and_then(Session::rate) {
                    tokio::select! {
                        _ = shutdown.cancelled() => return Ok(()),
                        _ = rate.wait(packet.data.len()) => {}
                    }
                }
                link.send(&destination, &packet.data).await?;
                if let Some(account) = &account {
                    account.count(Flow::Upload, packet.data.len());
                }
            }
            packet = link.receive() => {
                let packet = packet?;
                if let Some(rate) = account.as_deref().and_then(Session::rate) {
                    tokio::select! {
                        _ = shutdown.cancelled() => return Ok(()),
                        _ = rate.wait(packet.len()) => {}
                    }
                }
                let mut output = DatagramBuffer::new(header.len() + packet.len());
                let (prefix, payload) = output.split_at_mut(header.len());
                prefix.copy_from_slice(&header);
                payload.copy_from_slice(&packet);
                socket.send_to(&output, peer).await?;
                if let Some(account) = &account {
                    account.count(Flow::Download, packet.len());
                }
            }
        }
        idle.as_mut()
            .reset(Instant::now() + Duration::from_secs(90));
    }
}
