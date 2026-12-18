use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Context, Result};
use bytes::Bytes;
use proxy_core::{
    dns::{Lease, Service},
    network::packet::{Packet, inspect, udp_reply},
    protocol::{Destination, address::Host},
    relay,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{OwnedSemaphorePermit, mpsc},
    task::JoinSet,
    time::{self, timeout},
};

use super::{Active, Shared};

const MAX_UDP_FLOWS: usize = 1024;

struct Payload {
    bytes: Bytes,
    _memory: OwnedSemaphorePermit,
}

type Flow = (SocketAddr, SocketAddr);

impl Active {
    pub(super) async fn forward(&self, shared: Arc<Shared>) -> Result<()> {
        let mtu = usize::from(self.selection.settings.mtu);
        let mut packet = vec![0; mtu];
        let mut task = JoinSet::new();
        let mut udp = HashMap::<Flow, mpsc::Sender<Payload>>::new();
        let (output, mut replies) = mpsc::channel::<Bytes>(64);
        let mut route_check = time::interval(Duration::from_secs(3));
        let mut wake = Duration::from_secs(2);
        loop {
            let mut input = None;
            tokio::select! {
                _ = shared.shutdown.cancelled() => return Ok(()),
                _ = route_check.tick(), if self.routes.is_some() => {
                    if let Some(routes) = &self.routes {
                        routes.refresh()?;
                    }
                }
                _ = self.stack.update.notified() => {}
                _ = time::sleep(wake) => {}
                done = task.join_next(), if !task.is_empty() => {
                    if let Some(Ok(Err(error))) = done {
                        log::debug!("TUN flow ended: {error:#}");
                    }
                    udp.retain(|_, sender| !sender.is_closed());
                }
                Some(reply) = replies.recv() => self.send(&reply).await?,
                read = self.device.recv(&mut packet) => {
                    let read = read.context("read TUN packet")?;
                    match inspect(&packet[..read], &self.addresses) {
                        Some(Packet::Tcp { source, target, syn }) => {
                            if syn
                                && let Ok(permit) = shared.permits.clone().try_acquire_owned()
                                && let Ok(Some(stream)) = self.stack.accept_tcp(source, target)
                                && let Ok(flow) = Forward::new(self, &shared, source, target, mtu, permit)
                            {
                                task.spawn(flow.tcp(stream));
                            }
                            input = Some(Bytes::copy_from_slice(&packet[..read]));
                        }
                        Some(Packet::Udp { source, target, data }) => {
                            let Ok(memory) = shared.budget.try_packet(data.len()) else { continue };
                            let payload = Payload { bytes: Bytes::copy_from_slice(data), _memory: memory };
                            let key = (source, target);
                            if let Some(sender) = udp.get(&key).filter(|sender| !sender.is_closed()) {
                                let _ = sender.try_send(payload);
                            } else if udp.len() < MAX_UDP_FLOWS
                                && let Ok(permit) = shared.permits.clone().try_acquire_owned()
                                && let Ok(flow) = Forward::new(self, &shared, source, target, mtu, permit)
                            {
                                let (send, receive) = mpsc::channel(4);
                                let _ = send.try_send(payload);
                                udp.insert(key, send);
                                task.spawn(flow.udp(receive, output.clone()));
                            }
                        }
                        None => {}
                    }
                }
            }
            let (packets, delay) = self.stack.pump(input);
            for packet in packets {
                self.send(&packet).await?;
            }
            wake = delay;
        }
    }

    async fn send(&self, packet: &[u8]) -> Result<()> {
        let sent = self.device.send(packet).await.context("write TUN packet")?;
        anyhow::ensure!(sent == packet.len(), "incomplete TUN packet write");
        Ok(())
    }
}

struct Forward {
    router: Arc<proxy_core::routing::Router>,
    inbound: String,
    shared: Arc<Shared>,
    source: SocketAddr,
    target: SocketAddr,
    mtu: usize,
    mapping: Option<Arc<Lease>>,
    dns: Option<Arc<Service>>,
    _permit: OwnedSemaphorePermit,
}

impl Forward {
    fn new(
        tun: &Active,
        shared: &Arc<Shared>,
        source: SocketAddr,
        target: SocketAddr,
        mtu: usize,
        permit: OwnedSemaphorePermit,
    ) -> Result<Self> {
        let settings = &tun.selection.settings;
        let dns = tun
            .service
            .as_ref()
            .filter(|_| {
                target.port() == 53
                    && (settings.dns_mode == proxy_config::TunDnsMode::Hijack
                        || tun.dns_addresses.contains(&target.ip()))
            })
            .cloned();
        let mapping = if dns.is_some() {
            None
        } else {
            anyhow::ensure!(
                !settings
                    .addresses
                    .iter()
                    .any(|net| net.contains(&target.ip())),
                "target lies inside the TUN interface subnet"
            );
            anyhow::ensure!(
                !tun.selection
                    .other_pools
                    .iter()
                    .any(|pool| pool.contains(&target.ip())),
                "Fake-IP belongs to a different configuration",
            );
            tun.selection
                .fake
                .as_ref()
                .map(|fake| fake.resolve(target.ip()))
                .transpose()?
                .flatten()
        };
        Ok(Self {
            router: Arc::clone(&tun.selection.router),
            inbound: tun.selection.name.clone(),
            shared: Arc::clone(shared),
            source,
            target,
            mtu,
            mapping,
            dns,
            _permit: permit,
        })
    }

    fn destination(&self) -> Destination {
        Destination {
            host: self
                .mapping
                .as_ref()
                .map_or(Host::Ip(self.target.ip()), |mapping| {
                    Host::Domain(mapping.domain.to_string())
                }),
            port: self.target.port(),
        }
    }

    async fn tcp(self, mut stream: proxy_core::network::Tcp) -> Result<()> {
        timeout(self.shared.connect, stream.ready()).await??;
        if let Some(service) = &self.dns {
            return dns_tcp(service, stream, self.shared.idle).await;
        }
        let target = self.destination();
        let (prefix, sniffed) = if let Some(sniffer) =
            self.router
                .sniffer(&self.inbound, &target, self.target.ip())
        {
            sniffer
                .tcp(&mut stream, target.port, &self.shared.budget)
                .await
        } else {
            (Bytes::new(), None)
        };
        let mut remote = timeout(
            self.shared.connect,
            self.router.connect_sniffed(
                &self.inbound,
                self.source,
                &target,
                self.mapping.as_ref().map(|lease| lease.address.is_ipv4()),
                sniffed.as_ref(),
            ),
        )
        .await??;
        if !prefix.is_empty() {
            timeout(self.shared.idle, remote.write_all(&prefix)).await??;
        }
        drop(prefix);
        relay::relay(
            &mut stream,
            &mut *remote,
            &self.shared.budget,
            self.shared.idle,
            None,
            |_, _| {},
        )
        .await?;
        Ok(())
    }

    async fn udp(
        self,
        mut receive: mpsc::Receiver<Payload>,
        output: mpsc::Sender<Bytes>,
    ) -> Result<()> {
        if let Some(service) = &self.dns {
            let limit = self.mtu - if self.source.is_ipv4() { 28 } else { 48 };
            let idle = self.shared.idle.min(Duration::from_secs(10));
            while let Ok(Some(request)) = timeout(idle, receive.recv()).await {
                if let Ok(answer) = service.answer(&request.bytes, Some(limit)).await
                    && let Some(packet) = udp_reply(self.target, self.source, &answer, self.mtu)
                {
                    let _ = output.try_send(packet);
                }
            }
            return Ok(());
        }
        let original = self.destination();
        let (pending, sniffed) = if let Some(sniffer) =
            self.router
                .sniffer(&self.inbound, &original, self.target.ip())
        {
            sniffer
                .udp(
                    &mut receive,
                    |payload| &payload.bytes,
                    original.port,
                    &self.shared.budget,
                )
                .await
        } else {
            (Vec::new(), None)
        };
        let (mut remote, target) = timeout(
            self.shared.connect,
            self.router.udp_sniffed(
                &self.inbound,
                self.source,
                original,
                self.mapping.as_ref().map(|lease| lease.address.is_ipv4()),
                sniffed.as_ref(),
            ),
        )
        .await??;
        for payload in pending {
            timeout(self.shared.idle, remote.send(&target, &payload.bytes)).await??;
        }
        loop {
            let work = async {
                tokio::select! {
                    payload = receive.recv() => {
                        let Some(payload) = payload else { return Ok::<_, anyhow::Error>(false) };
                        remote.send(&target, &payload.bytes).await?;
                    }
                    packet = remote.receive_from() => {
                        let (data, _) = packet?;
                        if let Some(packet) = udp_reply(self.target, self.source, &data, self.mtu) {
                            let _ = output.try_send(packet);
                        }
                    }
                }
                Ok(true)
            };
            match timeout(self.shared.idle, work).await {
                Ok(Ok(true)) => {}
                Ok(Err(error)) => return Err(error),
                _ => return Ok(()),
            }
        }
    }
}

async fn dns_tcp(
    service: &Service,
    mut stream: proxy_core::network::Tcp,
    idle: Duration,
) -> Result<()> {
    let mut input = Vec::new();
    loop {
        let alive = timeout(idle, async {
            let mut first = [0];
            if stream.read(&mut first).await? == 0 {
                return Ok::<_, anyhow::Error>(false);
            }
            let length = u16::from_be_bytes([first[0], stream.read_u8().await?]);
            input.resize(usize::from(length), 0);
            stream.read_exact(&mut input).await?;
            let answer = service.answer(&input, None).await?;
            stream.write_u16(answer.len().try_into()?).await?;
            stream.write_all(&answer).await?;
            Ok(true)
        })
        .await??;
        if !alive {
            return Ok(());
        }
    }
}
