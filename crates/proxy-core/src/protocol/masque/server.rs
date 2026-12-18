use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::Result;
use bytes::Bytes;
use http::{Request, StatusCode};
use proxy_config::{MasqueInbound, Security};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
    task::JoinSet,
    time::{sleep, timeout},
};
use tokio_util::sync::CancellationToken;

use crate::{
    Stream,
    network::{
        Stack,
        packet::{Packet, inspect, udp_reply},
    },
    protocol::{Destination, address::Host},
    relay::{self, BufferBudget},
    routing::Router,
};

use super::{
    Carrier, address, authorization,
    capsules::{Capsule, default_routes},
    path,
    stack::{self, MAX_FLOWS, MTU},
    transport::{self, Wire},
};

const MAX_UDP_FLOWS: usize = 128;

pub struct Server {
    pub http2: bool,
    pub http3: Option<quinn::ServerConfig>,
    path: http::uri::PathAndQuery,
    authorization: http::HeaderValue,
    addresses: Mutex<AddressPool>,
}

pub struct Forward {
    pub inbound: String,
    pub router: Arc<Router>,
    pub permits: Arc<Semaphore>,
    pub budget: BufferBudget,
    pub handshake: Duration,
    pub connect: Duration,
    pub idle: Duration,
    pub stop: CancellationToken,
}

impl Server {
    pub fn new(
        settings: MasqueInbound,
        security: &Security,
        base: &Path,
        live: Option<&Arc<crate::security::LiveCertificate>>,
    ) -> Result<Self> {
        let versions = Carrier::inbound(security)?;
        let http3 = if versions.http3 {
            let security = crate::security::tls::with_alpn(security, "h3");
            let mut config = crate::protocol::quic::server_from_security(
                &security,
                base,
                live,
                false,
                proxy_config::Congestion::Cubic,
                false,
            )?;
            config.transport_config(Arc::new(super::quic_transport(false)));
            Some(config)
        } else {
            None
        };
        Ok(Self {
            http2: versions.http2,
            http3,
            path: path(settings.path)?,
            authorization: authorization(&settings.username, &settings.password.read(base)?)?,
            addresses: Mutex::new(AddressPool::default()),
        })
    }

    fn verify(&self, request: &Request<()>) -> StatusCode {
        if request.uri().path_and_query() != Some(&self.path) {
            return StatusCode::NOT_FOUND;
        }
        if !request
            .headers()
            .get(http::header::AUTHORIZATION)
            .is_some_and(|value| {
                let (Some(scheme), Some(credentials)) =
                    (value.as_bytes().get(..6), value.as_bytes().get(6..))
                else {
                    return false;
                };
                scheme.eq_ignore_ascii_case(b"Basic ")
                    && aws_lc_rs::constant_time::verify_slices_are_equal(
                        credentials,
                        &self.authorization.as_bytes()[6..],
                    )
                    .is_ok()
            })
        {
            return StatusCode::UNAUTHORIZED;
        }
        if request.method() != http::Method::CONNECT
            || request
                .headers()
                .get("capsule-protocol")
                .is_none_or(|value| value != "?1")
        {
            return StatusCode::BAD_REQUEST;
        }
        StatusCode::OK
    }

    pub async fn h2(
        &self,
        stream: Stream,
        forward: Forward,
        authenticated: impl FnOnce(),
    ) -> Result<()> {
        let wire = timeout(
            forward.handshake,
            transport::accept_h2(stream, |request| self.verify(request)),
        )
        .await??;
        authenticated();
        self.serve(wire, forward).await
    }

    pub async fn h3(
        &self,
        connection: quinn::Connection,
        forward: Forward,
        authenticated: impl FnOnce(),
    ) -> Result<()> {
        let wire = timeout(
            forward.handshake,
            transport::accept_h3(connection, |request| self.verify(request)),
        )
        .await??;
        authenticated();
        self.serve(wire, forward).await
    }

    async fn serve(&self, wire: Wire, forward: Forward) -> Result<()> {
        let lease = AddressLease::allocate(&self.addresses)?;
        let session = lease.last_octets;
        let [high, low] = session.to_be_bytes();
        let assigned = [
            Ipv4Addr::new(10, 243, high, low).into(),
            Ipv6Addr::new(0xfd43, 0x243, 0, 0, 0, 0, 1, session).into(),
        ];
        let local = [
            Ipv4Addr::new(10, 242, 0, 1).into(),
            Ipv6Addr::new(0xfd43, 0x242, 0, 0, 0, 0, 0, 1).into(),
        ];
        let stack = Stack::new(&local, true, MTU, MAX_FLOWS)?;
        wire.pipe
            .write
            .send(Capsule::Assigned(assigned.to_vec()))
            .await?;
        wire.pipe.write.send(default_routes(&assigned)).await?;
        let result = forward.run(wire, &stack, &assigned).await;
        stack.shutdown();
        result
    }
}

#[derive(Default)]
struct AddressPool {
    next: u16,
    active: HashSet<u16>,
}

struct AddressLease<'a> {
    pool: &'a Mutex<AddressPool>,
    last_octets: u16,
}

impl<'a> AddressLease<'a> {
    fn allocate(pool: &'a Mutex<AddressPool>) -> Result<Self> {
        let mut addresses = pool.lock().expect("MASQUE address pool lock poisoned");
        for _ in 0..u16::MAX - 2 {
            let slot = addresses.next.max(2);
            addresses.next = if slot >= u16::MAX - 1 { 2 } else { slot + 1 };
            if addresses.active.insert(slot) {
                return Ok(Self {
                    pool,
                    last_octets: slot,
                });
            }
        }
        anyhow::bail!("MASQUE tunnel address pool exhausted");
    }
}

impl Drop for AddressLease<'_> {
    fn drop(&mut self) {
        self.pool
            .lock()
            .expect("MASQUE address pool lock poisoned")
            .active
            .remove(&self.last_octets);
    }
}

struct Payload {
    data: Bytes,
    _budget: OwnedSemaphorePermit,
}

impl Forward {
    async fn run(self, wire: Wire, stack: &Arc<Stack>, assigned: &[IpAddr]) -> Result<()> {
        let Wire {
            mut pipe,
            mut tasks,
        } = wire;
        let mut flows = JoinSet::new();
        let mut udp = HashMap::<(SocketAddr, SocketAddr), mpsc::Sender<Payload>>::new();
        let (_, mut wake) = stack.pump(None);
        loop {
            let mut input = None;
            tokio::select! {
                _ = self.stop.cancelled() => return Ok(()),
                _ = stack.update.notified() => {},
                _ = sleep(wake) => {},
                done = tasks.join_next() => {
                    if let Some(done) = done { done??; }
                    return Ok(());
                },
                _ = flows.join_next(), if !flows.is_empty() => udp.retain(|_, queue| !queue.is_closed()),
                frame = pipe.read.recv() => match frame {
                    None => return Ok(()),
                    Some(Capsule::Packet(packet)) if packet.len() <= MTU => {
                        match inspect(&packet, assigned) {
                            Some(Packet::Tcp { source, target, syn }) => {
                                if syn && let Ok(permit) = self.permits.clone().try_acquire_owned()
                                    && let Ok(Some(stream)) = stack.accept_tcp(source, target)
                                {
                                    let router = self.router.clone();
                                    let inbound = self.inbound.clone();
                                    let budget = self.budget.clone();
                                    let connect = self.connect;
                                    let idle = self.idle;
                                    flows.spawn(crate::network::outbound::inherit_receiver(async move {
                                        let _permit = permit;
                                        timeout(connect, stream.ready()).await??;
                                        let mut stream = stream;
                                        let mut remote = router.tcp_ingress(&inbound,source,&budget,connect).open(&address(target),&mut stream,None).await?;
                                        relay::relay(&mut stream, &mut *remote, &budget, idle, None, |_, _| {}).await?;
                                        Ok(())
                                    }));
                                }
                                input = Some(packet);
                            }
                            Some(Packet::Udp { source, target, data }) => {
                                if let Ok(budget) = self.budget.try_packet(data.len()) {
                                    let payload = Payload { data: Bytes::copy_from_slice(data), _budget: budget };
                                    let key = (source, target);
                                    if let Some(queue) = udp.get(&key).filter(|queue| !queue.is_closed()) {
                                        let _ = queue.try_send(payload);
                                    } else if udp.len() < MAX_UDP_FLOWS
                                        && let Ok(permit) = self.permits.clone().try_acquire_owned()
                                    {
                                        let (queue, receive) = mpsc::channel(8);
                                        let _ = queue.try_send(payload);
                                        udp.insert(key, queue);
                                        let router = self.router.clone();
                                        let inbound = self.inbound.clone();
                                        let connect = self.connect;
                                        let idle = self.idle;
                                        let write = pipe.write.clone();
                                        let budget=self.budget.clone();
                                        flows.spawn(crate::network::outbound::inherit_receiver(async move {
                                            let _permit = permit;
                                            let context = UdpFlow { router, inbound, source, target, connect, idle,budget };
                                            context.run(receive, write).await
                                        }));
                                    }
                                }
                            }
                            None => {}
                        }
                    }
                    _ => {}
                },
            }
            let (packets, delay) = stack.pump(input);
            stack::flush(&pipe.write, packets)?;
            wake = delay;
        }
    }
}

struct UdpFlow {
    budget: BufferBudget,
    router: Arc<Router>,
    inbound: String,
    source: SocketAddr,
    target: SocketAddr,
    connect: Duration,
    idle: Duration,
}

impl UdpFlow {
    async fn run(
        self,
        receive: mpsc::Receiver<Payload>,
        write: mpsc::Sender<Capsule>,
    ) -> Result<()> {
        let destination = address(self.target);
        let (mut receive, found) = self
            .router
            .udp_packets(
                &self.inbound,
                &destination,
                receive,
                |p| &p.data,
                &self.budget,
            )
            .await;
        let mut remote = timeout(
            self.connect,
            self.router.udp_tunnel(
                &self.inbound,
                self.source,
                &destination,
                found.as_ref(),
                None,
            ),
        )
        .await??;
        loop {
            let active = timeout(self.idle, async {
                tokio::select! {
                    payload = receive.recv() => {
                        let Some(payload) = payload else { return Ok::<_, anyhow::Error>(false); };
                        remote.send(&destination, &payload.data).await?;
                    }
                    result = remote.receive_from() => {
                        let (data, endpoint) = result?;
                        let reply = endpoint.and_then(socket_addr).filter(|addr| addr.is_ipv4() == self.source.is_ipv4()).unwrap_or(self.target);
                        if let Some(packet) = udp_reply(reply, self.source, &data, MTU) {
                            let _ = write.try_send(Capsule::Packet(packet));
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
}

fn socket_addr(destination: Destination) -> Option<SocketAddr> {
    match destination.host {
        Host::Ip(ip) => Some(SocketAddr::new(ip, destination.port)),
        Host::Domain(_) => None,
    }
}
