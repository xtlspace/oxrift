use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};

use tokio_util::sync::CancellationToken;

use crate::{
    Stream,
    protocol::{
        Destination,
        address::Host,
        datagram::{DatagramBuffer, DatagramLink},
        mieru, snell, trojan, uot,
    },
    relay::{BufferBudget, Flow},
    routing::{Router, UdpTunnel},
    users::Session,
};
use anyhow::Result;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
    task::JoinSet,
    time::timeout,
};

pub struct Forward<'a> {
    pub inbound: &'a str,
    pub router: &'a Arc<Router>,
    pub permits: &'a Arc<Semaphore>,
    pub budget: &'a BufferBudget,
    pub handshake: Duration,
    pub connect: Duration,
    pub idle: Duration,
    pub peer: SocketAddr,
}

impl Forward<'_> {
    pub async fn uot(
        self,
        mut stream: Stream,
        version: uot::Version,
        account: Option<Arc<Session>>,
        stop: &CancellationToken,
    ) -> Result<()> {
        let user_stop = account.as_deref().map(|session| session.cancel().clone());
        let relay = async {
            let fixed = timeout(self.handshake, uot::read_request(&mut *stream, version)).await??;
            forward(stream, Framing::Uot(fixed), None, self, account).await
        };
        tokio::select! {
            result = relay => result,
            _ = stop.cancelled() => Ok(()),
            _ = async {
                if let Some(token) = user_stop { token.cancelled().await; }
                else { std::future::pending::<()>().await; }
            } => Ok(()),
        }
    }
}

pub enum Framing {
    Uot(Option<Destination>),
    Trojan,
    Mieru,
    Snell(usize),
}

impl Framing {
    async fn read(
        &self,
        reader: &mut (impl AsyncRead + Unpin),
        scratch: &mut Vec<u8>,
        uot: &mut uot::Reader,
    ) -> Result<(Destination, DatagramBuffer)> {
        let (address, payload) = match self {
            Self::Uot(fixed) => {
                let (packet, target) = uot.read(reader, fixed.is_none()).await?;
                let target = target.or_else(|| fixed.clone()).expect("UoT target");
                return Ok((target, packet));
            }
            Self::Trojan => trojan::read_packet(reader).await?,
            Self::Mieru => mieru::udp::read_packet(reader).await?,
            Self::Snell(max_record) => snell::read_request(reader, scratch, *max_record).await?,
        };
        Ok((address, payload.into()))
    }

    async fn write(
        &self,
        writer: &mut (impl AsyncWrite + Unpin),
        address: &Destination,
        data: &[u8],
    ) -> Result<()> {
        match self {
            Self::Uot(fixed) => {
                uot::write_packet(writer, fixed.is_none().then_some(address), data).await
            }
            Self::Trojan => trojan::write_packet(writer, address, data).await,
            Self::Mieru => mieru::udp::write_packet(writer, address, data).await,
            Self::Snell(max_record) => snell::write_reply(writer, address, data, *max_record).await,
        }
    }
}

struct Packet {
    data: DatagramBuffer,
    _permit: OwnedSemaphorePermit,
}

pub async fn forward(
    stream: Stream,
    framing: Framing,
    mut link: Option<DatagramLink>,
    context: Forward<'_>,
    account: Option<Arc<Session>>,
) -> Result<()> {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (send, mut replies) = mpsc::channel::<(Destination, Packet)>(16);
    let pull = async {
        let mut jobs = JoinSet::new();
        let mut scratch = Vec::new();
        let mut uot = uot::Reader::default();
        let mut peers = HashMap::<Destination, mpsc::Sender<Packet>>::new();
        loop {
            let (target, data) = timeout(
                context.idle,
                framing.read(&mut reader, &mut scratch, &mut uot),
            )
            .await??;
            if let Some(rate) = account.as_deref().and_then(Session::rate) {
                rate.wait(data.len()).await;
            }
            let Ok(permit) = context.budget.try_packet(data.len()) else {
                continue;
            };
            while jobs.try_join_next().is_some() {
                peers.retain(|_, sender| !sender.is_closed());
            }
            if let Some(sender) = peers.get(&target) {
                let _ = sender.try_send(Packet {
                    data,
                    _permit: permit,
                });
                continue;
            }
            if peers.len() >= 64 {
                continue;
            }
            // A fixed length-prefixed tunnel already owns its connection slot.
            let connection = if matches!(framing, Framing::Uot(Some(_))) {
                None
            } else {
                let Ok(slot) = context.permits.clone().try_acquire_owned() else {
                    continue;
                };
                Some(slot)
            };
            let (packets, queue) = mpsc::channel::<Packet>(8);
            packets
                .send(Packet {
                    data,
                    _permit: permit,
                })
                .await?;
            peers.insert(target.clone(), packets);
            let mut prepared = link.take();
            let requires_source_ip = matches!(framing, Framing::Snell(_));
            let router = context.router.clone();
            let inbound = context.inbound.to_owned();
            let budget = context.budget.clone();
            let account = account.clone();
            let send = send.clone();
            let connect = context.connect;
            let idle = context.idle;
            let peer = context.peer;
            jobs.spawn(async move {
                let _connection = connection;
                let (mut queue,found)=router.udp_packets(&inbound,&target,queue,|p|&p.data,&budget).await;
                let mut link = match prepared.take() {
                    Some(link) => UdpTunnel::new(link,None),
                    None => timeout(connect, router.udp_tunnel(&inbound, peer, &target,found.as_ref(),None)).await??,
                };
                loop {
                    tokio::select! {
                        _ = send.closed() => return Ok::<(), anyhow::Error>(()),
                        packet = queue.recv() => {
                            let Some(packet) = packet else { return Ok(()); };
                            queue.send_ready(packet, &mut link, &target, |p| &p.data, |size| {
                                if let Some(account) = &account {
                                    account.count(Flow::Upload, size);
                                }
                            }).await?;
                        }
                        data = timeout(idle, link.receive_from()) => {
                            let (data, source) = data??;
                            let mut source = source.unwrap_or_else(|| target.clone());
                            if requires_source_ip && matches!(source.host, Host::Domain(_)) {
                                let address = timeout(connect, router.resolver().udp_address(&source)).await??;
                                source.host = Host::Ip(address.ip());
                            }
                            let Ok(permit) = budget.try_packet(data.len()) else { continue; };
                            send.send((source, Packet { data, _permit: permit })).await?;
                        }
                    }
                }
            });
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    };
    let push = async {
        while let Some((source, packet)) = replies.recv().await {
            if let Some(rate) = account.as_deref().and_then(Session::rate) {
                rate.wait(packet.data.len()).await;
            }
            framing.write(&mut writer, &source, &packet.data).await?;
            if let Some(account) = &account {
                account.count(Flow::Download, packet.data.len());
            }
        }
        Ok(())
    };
    tokio::select! { result = pull => result, result = push => result }
}
