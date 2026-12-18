use std::{
    collections::HashMap,
    net::SocketAddr,
    path::Path,
    sync::{Arc, Mutex as StdMutex},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use proxy_config::{Congestion, Security, UdpRelayMode};
use quinn::{ClientConfig, Connection, Endpoint};
use tokio::{
    sync::{Mutex, mpsc},
    task::{JoinHandle, JoinSet},
    time::{interval, timeout},
};
use uuid::Uuid;

use crate::{
    Stream,
    dns::NodeResolver,
    protocol::{Destination, hysteria2, tuic},
};

use super::{Packet, PortHops, Reassembly, StreamPair, Wire};

const AUTH_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_ASSOCIATIONS: usize = 1024;
const MAX_PACKET_STREAM: usize = 65_800;
const MAX_PACKET_READERS: usize = 32;

pub enum Credentials {
    Hysteria2 {
        password: String,
        send: u64,
        receive: u64,
        hops: Option<PortHops>,
    },
    Tuic {
        uuid: Uuid,
        password: String,
        mode: UdpRelayMode,
    },
}

pub struct Client {
    resolver: NodeResolver,
    remote: String,
    port: u16,
    name: String,
    config: ClientConfig,
    credentials: Credentials,
    obfs: Option<Arc<str>>,
    state: Mutex<crate::network::source::Cache<Arc<Peer>>>,
}

struct PeerReader<R> {
    reader: R,
    _peer: Arc<Peer>,
}

impl<R: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for PeerReader<R> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

struct Peer {
    _endpoint: Endpoint,
    hopping: Option<JoinHandle<()>>,
    connection: Connection,
    wire: Wire,
    udp_enabled: bool,
    udp: Arc<StdMutex<UdpSessions>>,
}

#[derive(Default)]
struct UdpSessions {
    next: u32,
    active: HashMap<u32, mpsc::Sender<Packet>>,
}

pub struct UdpAssociation {
    peer: Arc<Peer>,
    id: u32,
    mode: UdpRelayMode,
    next_packet: u16,
    inbound: mpsc::Receiver<Packet>,
}

impl Client {
    pub(crate) fn new(
        (remote, port): (String, u16),
        security: &Security,
        base: &Path,
        controller: Congestion,
        credentials: Credentials,
        obfs: Option<Arc<str>>,
        resolver: NodeResolver,
    ) -> Result<Self> {
        anyhow::ensure!(
            security.fingerprint() == proxy_config::Fingerprint::Rustls,
            "security.fingerprint is not supported by native Hysteria2 or TUIC"
        );
        let (config, name) = super::client_config(
            security,
            &remote,
            base,
            matches!(credentials, Credentials::Hysteria2 { .. }),
            controller,
        )?;
        Ok(Self {
            resolver,
            remote,
            port,
            name,
            config,
            credentials,
            obfs,
            state: Mutex::new(crate::network::source::Cache::new()),
        })
    }

    async fn peer(&self) -> Result<Arc<Peer>> {
        let source = crate::network::source::current();
        let mut state = self.state.lock().await;
        if let Some(peer) = state
            .get(&source)
            .filter(|peer| peer.connection.close_reason().is_none())
        {
            return Ok(peer.clone());
        }
        let address = self.resolver.udp_address(&self.remote, self.port).await?;
        let local: SocketAddr = if address.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        }
        .parse()?;
        let local = crate::network::outbound::udp_local(local, address.ip())?;
        let (endpoint, hopping) = match &self.credentials {
            Credentials::Hysteria2 {
                hops: Some(plan), ..
            } => {
                let (endpoint, index) = plan.bind(local, address, self.obfs.clone())?;
                (endpoint, Some((plan.clone(), index)))
            }
            _ => (super::bind_client(local, address, self.obfs.clone())?, None),
        };
        let connection = timeout(
            AUTH_TIMEOUT,
            endpoint.connect_with(self.config.clone(), address, &self.name)?,
        )
        .await??;
        let (wire, udp_enabled) = match &self.credentials {
            Credentials::Hysteria2 {
                password,
                send,
                receive,
                ..
            } => {
                let enabled = timeout(
                    AUTH_TIMEOUT,
                    hysteria2::client_auth(&connection, password, *send, *receive),
                )
                .await??;
                (Wire::Hysteria2, enabled)
            }
            Credentials::Tuic { uuid, password, .. } => {
                timeout(
                    AUTH_TIMEOUT,
                    tuic::authenticate(&connection, *uuid, password),
                )
                .await??;
                (Wire::Tuic, true)
            }
        };
        let udp = Arc::new(StdMutex::new(UdpSessions::default()));
        let hopping = hopping.and_then(|(plan, index)| {
            plan.run(
                endpoint.clone(),
                connection.clone(),
                local,
                address,
                index,
                self.obfs.clone(),
            )
        });
        let peer = Arc::new(Peer {
            _endpoint: endpoint,
            hopping,
            connection,
            wire,
            udp_enabled,
            udp,
        });
        if udp_enabled {
            tokio::spawn(receive(
                peer.connection.clone(),
                peer.wire,
                peer.udp.clone(),
            ));
        }
        state.put(source, peer.clone());
        Ok(peer)
    }

    pub async fn connect(&self, target: &Destination) -> Result<Stream> {
        let peer = self.peer().await?;
        let (mut send, recv) = peer.connection.open_bi().await?;
        match peer.wire {
            Wire::Hysteria2 => {
                hysteria2::write_request(&mut send, target).await?;
                Ok(Box::new(StreamPair(
                    send,
                    PeerReader {
                        reader: hysteria2::ResponseReader::new(recv),
                        _peer: peer,
                    },
                )))
            }
            Wire::Tuic => {
                tuic::write_request(&mut send, target).await?;
                Ok(Box::new(StreamPair(
                    send,
                    PeerReader {
                        reader: recv,
                        _peer: peer,
                    },
                )))
            }
        }
    }

    pub async fn udp(&self) -> Result<UdpAssociation> {
        let peer = self.peer().await?;
        ensure!(peer.udp_enabled, "server disabled QUIC UDP relay");
        let mode = match &self.credentials {
            Credentials::Hysteria2 { .. } => UdpRelayMode::Native,
            Credentials::Tuic { mode, .. } => *mode,
        };
        let (output, inbound) = mpsc::channel(16);
        let id = {
            let mut udp = peer.udp.lock().expect("UDP sessions lock poisoned");
            ensure!(
                udp.active.len() < MAX_ASSOCIATIONS,
                "QUIC UDP session limit reached"
            );
            loop {
                udp.next = match peer.wire {
                    Wire::Hysteria2 => udp.next.wrapping_add(1),
                    Wire::Tuic => u32::from((udp.next as u16).wrapping_add(1)),
                };
                let id = udp.next;
                if let std::collections::hash_map::Entry::Vacant(entry) = udp.active.entry(id) {
                    entry.insert(output);
                    break id;
                }
            }
        };
        Ok(UdpAssociation {
            peer,
            id,
            inbound,
            mode,
            next_packet: 0,
        })
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        if let Some(hopping) = &self.hopping {
            hopping.abort();
        }
        self.connection.close(0u32.into(), b"");
    }
}

impl UdpAssociation {
    pub async fn send(&mut self, target: &Destination, data: &[u8]) -> Result<()> {
        self.next_packet = self.next_packet.wrapping_add(1);
        self.peer
            .wire
            .send(
                &self.peer.connection,
                self.mode,
                self.id,
                self.next_packet,
                target.clone(),
                Bytes::copy_from_slice(data),
            )
            .await
    }

    pub async fn receive(&mut self) -> Result<(Vec<u8>, Destination)> {
        let packet = self
            .inbound
            .recv()
            .await
            .context("QUIC UDP association closed")?;
        Ok((packet.data.into(), packet.destination))
    }
}

impl Drop for UdpAssociation {
    fn drop(&mut self) {
        self.peer
            .udp
            .lock()
            .expect("UDP sessions lock poisoned")
            .active
            .remove(&self.id);
        if matches!(self.peer.wire, Wire::Tuic) {
            let connection = self.peer.connection.clone();
            let id = self.id as u16;
            tokio::spawn(async move {
                let _ = timeout(AUTH_TIMEOUT, tuic::dissociate(&connection, id)).await;
            });
        }
    }
}

async fn receive(connection: Connection, wire: Wire, sessions: Arc<StdMutex<UdpSessions>>) {
    let mut reassembly = Reassembly::default();
    let mut streams = JoinSet::new();
    let mut heartbeat = interval(Duration::from_secs(5));
    let is_tuic = matches!(wire, Wire::Tuic);
    loop {
        let data = tokio::select! {
            result = connection.read_datagram() => match result { Ok(data) => data, Err(_) => break },
            incoming = connection.accept_uni(), if is_tuic && streams.len() < MAX_PACKET_READERS => {
                let Ok(mut incoming) = incoming else { break; };
                streams.spawn(async move {
                    timeout(AUTH_TIMEOUT, incoming.read_to_end(MAX_PACKET_STREAM)).await.ok()?.ok().map(Bytes::from)
                });
                continue;
            }
            Some(result) = streams.join_next(), if !streams.is_empty() => {
                let Ok(Some(data)) = result else { continue; };
                data
            }
            _ = heartbeat.tick(), if is_tuic => {
                tuic::heartbeat(&connection);
                continue;
            }
        };
        let Ok(fragment) = wire.decode(data) else {
            continue;
        };
        let active = sessions
            .lock()
            .expect("UDP sessions lock poisoned")
            .active
            .get(&fragment.session)
            .cloned();
        if let Some(output) = active
            && let Some(packet) = reassembly.push(fragment)
        {
            let _ = output.try_send(packet);
        }
    }
    sessions
        .lock()
        .expect("UDP sessions lock poisoned")
        .active
        .clear();
}
