use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, Weak},
    time::Duration,
};

use anyhow::Result;
use proxy_core::{
    protocol::{Destination, datagram::DatagramLink, xudp::GlobalId},
    relay::Flow,
    routing::{UdpSourceKey, sniff::Sniffed},
    users::{Session, User},
};
use tokio::{
    sync::{mpsc, watch},
    time::{Instant, sleep, timeout},
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::{NodeState, Payload, Reply, Shared};

const RECONNECT_WINDOW: Duration = Duration::from_secs(30);

#[derive(Default)]
pub(in crate::runtime) struct Registry {
    sessions: Mutex<HashMap<Key, Arc<Channel>>>,
    shutdown: CancellationToken,
}

impl Drop for Registry {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

#[derive(Clone, Eq, PartialEq, Hash)]
struct Key {
    account: Uuid,
    id: GlobalId,
    peer_ip: IpAddr,
    destination: Destination,
    redirect: Option<Destination>,
    route: Option<String>,
    direct_address: Option<SocketAddr>,
    send_through: UdpSourceKey,
}

struct Channel {
    packets: mpsc::Sender<Queued>,
    binding: watch::Sender<Option<Arc<Binding>>>,
    account: Arc<User>,
}

struct Binding {
    id: u16,
    user: Arc<Session>,
    replies: mpsc::Sender<Reply>,
    active: CancellationToken,
}

struct Queued {
    binding: Arc<Binding>,
    payload: Payload,
}

pub(super) struct Attachment {
    channel: Arc<Channel>,
    binding: Arc<Binding>,
}

impl Attachment {
    pub fn needs_reopen(&self) -> bool {
        self.channel.packets.is_closed() && !self.binding.active.is_cancelled()
    }

    pub async fn closed(&self) {
        tokio::select! {
            _ = self.channel.packets.closed() => {}
            _ = self.binding.active.cancelled() => {}
        }
    }

    pub fn send(&self, payload: Payload) {
        if !self.binding.active.is_cancelled() {
            let _ = self.channel.packets.try_send(Queued {
                binding: self.binding.clone(),
                payload,
            });
        }
    }
}

impl Drop for Attachment {
    fn drop(&mut self) {
        self.binding.active.cancel();
        self.channel.binding.send_if_modified(|current| {
            if current
                .as_ref()
                .is_some_and(|value| Arc::ptr_eq(&self.binding, value))
            {
                *current = None;
                true
            } else {
                false
            }
        });
    }
}

pub(super) struct Carrier<'a> {
    pub node: &'a NodeState,
    pub shared: &'a Arc<Shared>,
    pub user: &'a Arc<Session>,
    pub peer: SocketAddr,
    pub replies: &'a mpsc::Sender<Reply>,
}

impl Carrier<'_> {
    pub async fn attach(
        &self,
        id: u16,
        global: GlobalId,
        destination: &Destination,
        found: Option<&Sniffed>,
    ) -> Result<Attachment> {
        let (route, redirect) = timeout(
            self.shared.connect,
            self.node
                .router
                .udp_selection(&self.node.name, self.peer, destination, None, found),
        )
        .await??;
        let key = Key {
            account: self.user.uuid(),
            id: global,
            peer_ip: self.peer.ip(),
            destination: destination.clone(),
            redirect: redirect.clone(),
            route: route.name().map(str::to_owned),
            direct_address: route.matched_direct_address(),
            send_through: route.source_key(),
        };
        let binding = Arc::new(Binding {
            id,
            user: self.user.clone(),
            replies: self.replies.clone(),
            active: self.user.cancel().child_token(),
        });
        let registry = &self.node.xudp;
        let mut sessions = registry
            .sessions
            .lock()
            .expect("XUDP registry lock poisoned");
        if let Some(channel) = sessions.get(&key)
            && !channel.packets.is_closed()
            && !channel.account.removed.is_cancelled()
        {
            if let Some(old) = channel.binding.send_replace(Some(binding.clone())) {
                old.active.cancel();
            }
            return Ok(Attachment {
                channel: channel.clone(),
                binding,
            });
        }

        let permit = self.shared.permits.clone().try_acquire_owned()?;
        let (packets, receive) = mpsc::channel(8);
        let (send_binding, current) = watch::channel(Some(binding.clone()));
        let channel = Arc::new(Channel {
            packets,
            binding: send_binding,
            account: self.user.account(),
        });
        let cleanup = Cleanup {
            registry: Arc::downgrade(registry),
            key: key.clone(),
            channel: Arc::downgrade(&channel),
        };
        sessions.insert(key, channel.clone());
        let shared = self.shared.clone();
        let router = self.node.router.clone();
        let destination = destination.clone();
        let registry_shutdown = registry.shutdown.clone();
        let account = Arc::clone(&channel.account);
        tokio::spawn(async move {
            let _cleanup = cleanup;
            let _permit = permit;
            let forward = async {
                let dial = redirect.as_ref().unwrap_or(&destination);
                let link = timeout(shared.connect, router.open_udp(route, dial, None)).await??;
                forward(link, &destination, dial, receive, current, &shared).await
            };
            tokio::select! {
                _ = shared.shutdown.cancelled() => {},
                _ = registry_shutdown.cancelled() => {},
                _ = account.removed.cancelled() => {},
                _ = forward => {},
            }
        });
        Ok(Attachment { channel, binding })
    }
}

struct Cleanup {
    registry: Weak<Registry>,
    key: Key,
    channel: Weak<Channel>,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        if let Some(registry) = self.registry.upgrade() {
            let mut sessions = registry
                .sessions
                .lock()
                .expect("XUDP registry lock poisoned");
            if sessions
                .get(&self.key)
                .is_some_and(|entry| Arc::as_ptr(entry) == self.channel.as_ptr())
            {
                sessions.remove(&self.key);
            }
        }
    }
}

async fn forward(
    mut link: DatagramLink,
    destination: &Destination,
    dial: &Destination,
    mut packets: mpsc::Receiver<Queued>,
    mut current: watch::Receiver<Option<Arc<Binding>>>,
    shared: &Shared,
) -> Result<()> {
    let active = Duration::from_secs(90).min(shared.idle);
    let detached = RECONNECT_WINDOW.min(active);
    let idle = sleep(active);
    tokio::pin!(idle);
    loop {
        tokio::select! {
            _ = &mut idle => return Ok(()),
            change = current.changed() => {
                change?;
                let period = if current.borrow_and_update().is_some() { active } else { detached };
                idle.as_mut().reset(Instant::now() + period);
            }
            packet = packets.recv() => {
                let Some(Queued { binding, payload }) = packet else { return Ok(()); };
                if let Some(rate) = binding.user.rate() {
                    tokio::select! {
                        _ = binding.active.cancelled() => continue,
                        _ = rate.wait(payload.data.len()) => {}
                    }
                }
                if binding.active.is_cancelled() {
                    continue;
                }
                link.send(dial, &payload.data).await?;
                binding.user.count(Flow::Upload, payload.data.len());
                idle.as_mut().reset(Instant::now() + active);
            }
            packet = link.receive() => {
                let data = packet?;
                let Some(binding) = current.borrow().clone() else { continue; };
                if binding.active.is_cancelled() {
                    continue;
                }
                if let Ok(budget) = shared.budget.try_packet(data.len()) {
                    let _ = binding.replies.try_send(Reply {
                        id: binding.id,
                        destination: destination.clone(),
                        payload: Payload { data, _budget: budget },
                        lease: Some(binding.active.clone()),
                    });
                }
                idle.as_mut().reset(Instant::now() + active);
            }
        }
    }
}
