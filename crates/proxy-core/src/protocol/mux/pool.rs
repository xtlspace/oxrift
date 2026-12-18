use std::{
    future::Future,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, anyhow};
use proxy_config::{MultiplexOutbound, MultiplexProtocol};
use tokio::{
    sync::{Notify, mpsc, oneshot},
    time::{Instant, sleep_until},
};
use tokio_util::sync::CancellationToken;

use super::{Open, h2mux, smux, yamux};
use crate::{
    Stream,
    network::source::{self, Source},
    protocol::Destination,
};

pub(crate) struct Pool {
    protocol: MultiplexProtocol,
    padding: bool,
    connections: usize,
    streams: usize,
    idle: Duration,
    carriers: Mutex<Vec<Arc<Carrier>>>,
    changed: Arc<Notify>,
}

struct Carrier {
    source: Source,
    opens: mpsc::Sender<Open>,
    usage: Arc<Usage>,
}

struct Usage {
    state: Mutex<Slots>,
    idle_changed: Notify,
    pool_changed: Arc<Notify>,
    cancel: CancellationToken,
}

struct Slots {
    used: usize,
    idle_since: Instant,
}

pub(super) struct Lease(Arc<Carrier>);

impl Pool {
    pub(crate) fn new(settings: &MultiplexOutbound) -> Result<Self> {
        let (connections, streams, idle) = settings.limits()?;
        Ok(Self {
            protocol: settings.protocol,
            padding: settings.padding,
            connections,
            streams,
            idle,
            carriers: Mutex::new(Vec::new()),
            changed: Arc::new(Notify::new()),
        })
    }

    pub(crate) async fn connect<F>(&self, target: &Destination, dial: F) -> Result<Stream>
    where
        F: Future<Output = Result<Stream>> + Send + 'static,
    {
        let source = source::current();
        let mut dial = Some(dial);
        let lease = loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            {
                let mut carriers = self.carriers.lock().expect("mux pool lock poisoned");
                carriers.retain(|carrier| !carrier.usage.cancel.is_cancelled());
                if let Some(lease) = carriers
                    .iter()
                    .filter(|carrier| carrier.source == source)
                    .find_map(|carrier| carrier.reserve(self.streams))
                {
                    break lease;
                }
                if carriers.len() == self.connections
                    && let Some(idle) = carriers.iter().position(|carrier| {
                        carrier.source != source
                            && carrier
                                .usage
                                .state
                                .lock()
                                .expect("mux slot lock poisoned")
                                .used
                                == 0
                    })
                {
                    carriers.swap_remove(idle);
                }
                if carriers.len() < self.connections {
                    let carrier = self.dial(source, dial.take().expect("carrier is dialed once"));
                    let lease = Lease(carrier.clone());
                    carriers.push(carrier);
                    break lease;
                }
            }
            changed.await;
        };
        let (reply, result) = oneshot::channel();
        lease
            .0
            .opens
            .send(reply)
            .await
            .map_err(|_| anyhow!("sing-mux carrier closed"))?;
        let stream = result
            .await
            .context("sing-mux carrier closed before opening stream")??;
        super::request(stream, target, lease).await
    }

    fn dial(
        &self,
        source: Source,
        dial: impl Future<Output = Result<Stream>> + Send + 'static,
    ) -> Arc<Carrier> {
        let (opens, mut receiver) = mpsc::channel(self.streams);
        let usage = Arc::new(Usage {
            state: Mutex::new(Slots {
                used: 1,
                idle_since: Instant::now(),
            }),
            idle_changed: Notify::new(),
            pool_changed: self.changed.clone(),
            cancel: CancellationToken::new(),
        });
        let carrier = Arc::new(Carrier {
            source,
            opens,
            usage: usage.clone(),
        });
        let protocol = self.protocol;
        let padded = self.padding;
        let idle = self.idle;
        let limit = self.streams;
        tokio::spawn(async move {
            let cancel = usage.cancel.clone();
            let result = tokio::select! {
                _ = cancel.cancelled() => Ok(()),
                _ = usage.wait_idle(idle) => Ok(()),
                result = async {
                    let stream = super::start(source.scope(dial).await?, protocol, padded).await?;
                    match protocol {
                        MultiplexProtocol::H2mux => h2mux::connect(stream, &mut receiver, cancel.clone()).await,
                        MultiplexProtocol::Smux => smux::connect(stream, &mut receiver, limit).await,
                        MultiplexProtocol::Yamux => yamux::connect(stream, &mut receiver, limit).await,
                    }
                } => result,
            };
            cancel.cancel();
            receiver.close();
            usage.pool_changed.notify_waiters();
            if let Err(error) = result {
                while let Ok(open) = receiver.try_recv() {
                    let _ = open.send(Err(anyhow!("establish sing-mux carrier: {error:#}")));
                }
            }
        });
        carrier
    }
}

impl Carrier {
    fn reserve(self: &Arc<Self>, limit: usize) -> Option<Lease> {
        let mut state = self.usage.state.lock().expect("mux slot lock poisoned");
        if state.used == limit || self.usage.cancel.is_cancelled() {
            return None;
        }
        state.used += 1;
        Some(Lease(self.clone()))
    }
}

impl Drop for Carrier {
    fn drop(&mut self) {
        self.usage.cancel.cancel();
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let usage = &self.0.usage;
        let mut state = usage.state.lock().expect("mux slot lock poisoned");
        state.used -= 1;
        if state.used == 0 {
            state.idle_since = Instant::now();
            usage.idle_changed.notify_one();
        }
        usage.pool_changed.notify_waiters();
    }
}

impl Usage {
    async fn wait_idle(&self, idle: Duration) {
        loop {
            let deadline = {
                let state = self.state.lock().expect("mux slot lock poisoned");
                if state.used == 0 && state.idle_since.elapsed() >= idle {
                    self.cancel.cancel();
                    return;
                }
                (state.used == 0).then(|| state.idle_since + idle)
            };
            match deadline {
                Some(deadline) => tokio::select! {
                    _ = self.idle_changed.notified() => {},
                    _ = sleep_until(deadline) => {},
                },
                None => self.idle_changed.notified().await,
            }
        }
    }
}
