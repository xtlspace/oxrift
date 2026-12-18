use std::{
    collections::HashMap,
    future::Future,
    net::IpAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Result, ensure};
use panel_adapters::ppanel::{Listener, Ppanel};
use proxy_core::users::DeviceAdmission;
use tokio::sync::{Mutex as AsyncMutex, Semaphore};

const MAX_CACHED_PEERS: usize = 65_536;

type Lease = Arc<AsyncMutex<Option<Decision>>>;

pub(super) struct Gate {
    panel: Arc<Ppanel>,
    server: u64,
    scope: Listener,
    leases: Mutex<HashMap<(u64, IpAddr), Lease>>,
    requests: Arc<Semaphore>,
}

#[derive(Clone, Copy)]
struct Decision {
    valid_until: Instant,
    allowed: bool,
}

impl Gate {
    pub(super) fn new(
        panel: Arc<Ppanel>,
        server: u64,
        scope: Listener,
        requests: Arc<Semaphore>,
    ) -> Self {
        Self {
            panel,
            server,
            scope,
            leases: Mutex::default(),
            requests,
        }
    }

    fn lease(&self, uid: u64, ip: IpAddr) -> Result<Lease> {
        let mut leases = self
            .leases
            .lock()
            .expect("PPanel lease cache lock poisoned");
        if let Some(lease) = leases.get(&(uid, ip)) {
            return Ok(lease.clone());
        }
        if leases.len() >= MAX_CACHED_PEERS {
            let now = Instant::now();
            leases.retain(|_, lease| {
                Arc::strong_count(lease) > 1
                    || lease.try_lock().map_or(true, |decision| {
                        decision.is_some_and(|d| d.valid_until > now)
                    })
            });
            ensure!(
                leases.len() < MAX_CACHED_PEERS,
                "PPanel device lease cache is full"
            );
        }
        Ok(leases.entry((uid, ip)).or_default().clone())
    }

    async fn claim(&self, uid: u64, ip: IpAddr) -> Result<()> {
        let lease = self.lease(uid, ip)?;
        let mut decision = lease.lock().await;
        if let Some(cached) = *decision
            && cached.valid_until > Instant::now()
        {
            ensure!(cached.allowed, "PPanel device admission denied");
            return Ok(());
        }
        let _permit = self.requests.try_acquire()?;
        let started = Instant::now();
        let remote = self.panel.device(self.server, &self.scope, uid, ip).await;
        let (allowed, ttl) = remote
            .as_ref()
            .map_or((false, 1), |reply| (reply.allowed, reply.ttl_seconds));
        *decision = Some(Decision {
            valid_until: started + Duration::from_secs(ttl),
            allowed,
        });
        remote?;
        ensure!(allowed, "PPanel device admission denied");
        Ok(())
    }
}

impl DeviceAdmission for Gate {
    fn admit(&self, uid: u64, ip: IpAddr) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        Box::pin(self.claim(uid, ip))
    }
}
