use std::{path::Path, sync::Arc};

use anyhow::{Context, Result};
use panel_adapters::RoutingPolicy;
use proxy_core::routing::{
    Router,
    geodata::{GeoData, MissingCategory},
    rule_sets::RuleSets,
};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::runtime::geodata;

#[derive(Default)]
pub(super) struct Geodata {
    settings: Option<proxy_config::GeoData>,
    data: Arc<GeoData>,
    task: Option<(CancellationToken, JoinHandle<()>)>,
}

pub(super) struct Candidate {
    settings: Option<proxy_config::GeoData>,
    data: Arc<GeoData>,
    refresh: Option<geodata::Refresh>,
}

impl Geodata {
    pub(super) async fn prepare(
        &self,
        mut policy: Option<RoutingPolicy>,
        cache: &Path,
        proxy: Option<reqwest::Proxy>,
    ) -> Result<(Arc<Router>, Option<Candidate>)> {
        let settings = policy.as_mut().and_then(|policy| policy.geodata.take());
        if settings == self.settings {
            return Ok((compile(policy, &self.data).await?, None));
        }
        let (data, mut refresh) = geodata::prepare(settings.clone(), Path::new("."), cache, proxy)
            .await
            .context("assigned Geo data sources")?;

        let router = loop {
            let Some(refresh) = refresh
                .as_mut()
                .filter(|refresh| refresh.has_cached_assets())
            else {
                break compile(policy, &data).await?;
            };
            match compile(policy.clone(), &data).await {
                Ok(router) => break router,
                Err(error) => {
                    let Some(missing) = error.downcast_ref::<MissingCategory>() else {
                        return Err(error);
                    };
                    // A cached download may predate a category required by the new policy.
                    if !refresh
                        .fetch_cached(missing.kind, &data)
                        .await
                        .context("refresh cached Geo data for assigned policy")?
                    {
                        return Err(error);
                    }
                }
            }
        };

        let refresh = if let Some(mut refresh) = refresh {
            Some(
                tokio::task::spawn_blocking(move || {
                    refresh
                        .commit_initial()
                        .context("store assigned Geo data")?;
                    Ok::<_, anyhow::Error>(refresh)
                })
                .await??,
            )
        } else {
            None
        };
        Ok((
            router,
            Some(Candidate {
                settings,
                data,
                refresh,
            }),
        ))
    }

    pub(super) async fn activate(&mut self, candidate: Candidate, shutdown: &CancellationToken) {
        self.stop().await;
        self.settings = candidate.settings;
        self.data = candidate.data;
        if let Some(refresh) = candidate.refresh {
            let stop = shutdown.child_token();
            let task = tokio::spawn(refresh.run(Arc::clone(&self.data), stop.clone()));
            self.task = Some((stop, task));
        }
    }

    pub(super) fn release_unused(&self) {
        if self.settings.is_some() {
            self.data.release_unused();
        }
    }

    pub(super) async fn stop(&mut self) {
        if let Some((stop, task)) = self.task.take() {
            stop.cancel();
            let _ = task.await;
        }
    }
}

pub(super) async fn validate(policy: RoutingPolicy) -> Result<()> {
    compile(Some(policy), &Arc::default()).await.map(|_| ())
}

async fn compile(policy: Option<RoutingPolicy>, data: &Arc<GeoData>) -> Result<Arc<Router>> {
    let Some(policy) = policy else {
        return Ok(Arc::new(Router::direct(Default::default())));
    };
    let data = Arc::clone(data);
    tokio::task::spawn_blocking(move || {
        Router::with_dns(
            Some(policy.routing),
            policy.outbounds,
            policy.dns,
            Path::new("."),
            &data,
            &Arc::new(RuleSets::default()),
        )
        .map(Arc::new)
        .context("invalid assigned routing and DNS policy")
    })
    .await?
}
