use super::{Update, V2Node};
use anyhow::{Result, bail};
use proxy_core::users::DeviceCounts;
use serde::Deserialize;
use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};

#[derive(Default)]
pub(super) struct Cache {
    failed: Option<Instant>,
    last: Option<(Instant, Arc<DeviceCounts>)>,
}

#[derive(Deserialize)]
struct Response {
    alive: HashMap<u64, usize>,
}

impl V2Node {
    pub(super) async fn refresh_devices(
        &self,
        id: u64,
        interval: Duration,
    ) -> Result<Arc<DeviceCounts>> {
        // One request per binding even when several listeners refresh together.
        let mut cache = self.devices.lock().await;
        if let Some((at, counts)) = &cache.last
            && at.elapsed() < interval
        {
            return Ok(counts.clone());
        }
        if cache
            .failed
            .is_some_and(|at| at.elapsed() < interval.min(Duration::from_secs(10)))
        {
            bail!("device list refresh temporarily unavailable");
        }
        let result = self
            .get::<Response>(id, "/api/v1/server/UniProxy/alivelist", None, false)
            .await;
        let value = match result {
            Ok(Update::Changed { value, .. }) => value,
            Ok(Update::Unchanged) => bail!("unexpected unchanged device list"),
            Err(error) => {
                cache.failed = Some(Instant::now());
                return Err(error);
            }
        };
        cache.failed = None;
        let lifetime = interval.saturating_mul(3).max(Duration::from_secs(120));
        let counts = Arc::new(DeviceCounts::new(value.alive, lifetime));
        cache.last = Some((Instant::now(), counts.clone()));
        Ok(counts)
    }
}
