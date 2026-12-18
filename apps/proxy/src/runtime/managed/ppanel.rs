mod admission;
mod outbox;

use std::{
    collections::BTreeMap,
    net::IpAddr,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result};
use panel_adapters::{
    Node, Panel, PanelFuture, TrafficError, Update, Usage, UserList,
    ppanel::{Assigned, Listener, Ppanel, Snapshot, Status},
};
use tokio::{
    sync::{Semaphore, watch},
    task::JoinHandle,
    time::{Instant, sleep, sleep_until},
};
use tokio_util::sync::CancellationToken;

use self::{
    admission::Gate,
    outbox::{Outbox, Traffic},
};
use super::{super::connections::Shared, Applied, sources::NodeSource, system_status::Sampler};

pub(super) struct Server {
    panel: Arc<Ppanel>,
    source: NodeSource,
    id: u64,
}

struct BoundPanel {
    panel: Arc<Ppanel>,
    outbox: Arc<Outbox>,
    scope: Listener,
    node: Arc<Node>,
    legacy_epoch: u64,
}

#[derive(Clone)]
struct LiveListener {
    scope: Listener,
    applied: Arc<Mutex<Applied>>,
}

#[derive(Clone)]
struct LiveServer {
    revision: u64,
    interval: Duration,
    listeners: Vec<LiveListener>,
}

impl Server {
    pub(super) fn new(panel: Arc<Ppanel>, source: NodeSource, id: u64) -> Self {
        Self { panel, source, id }
    }

    pub(super) async fn run(self, shared: Arc<Shared>) {
        if let Err(error) = self.serve(shared).await {
            log::error!("{}: PPanel: {error:#}", self.source.name());
        }
    }

    async fn serve(&self, shared: Arc<Shared>) -> Result<()> {
        let state_path = self.source.state_directory("ppanel");
        let (outbox, mut generation) = Outbox::open(state_path).await?;
        let stop = shared.shutdown.child_token();
        let sender = tokio::spawn(outbox.clone().run(
            self.panel.clone(),
            self.id,
            self.source.name().to_owned(),
            stop.clone(),
        ));
        let (status_tx, status_rx) = watch::channel(None);
        let status = tokio::spawn(self.status_task(status_rx, stop.clone()));
        let gate_requests = Arc::new(Semaphore::new(32));
        let mut group = stop.child_token();
        let mut tasks = Vec::new();
        let mut pending_certificates = Vec::new();
        let mut etag = None;
        let mut interval = Duration::from_secs(5);
        loop {
            let update = tokio::select! {
                _ = stop.cancelled() => break,
                update = self.panel.discover(self.id, generation, etag.as_deref()) => update,
            };
            match update {
                Ok(Update::Changed {
                    value,
                    etag: next_tag,
                }) => {
                    let upgrading = generation.revision == 0 && value.generation.revision > 0;
                    let install = async {
                        if let Some(policy) = value
                            .listeners
                            .first()
                            .and_then(|entry| entry.node.routing.clone())
                        {
                            super::policy::validate(policy).await?;
                        }
                        let scope = self.source.state_directory("acme");
                        let mut certificates = Vec::new();
                        for entry in &value.listeners {
                            if let panel_adapters::NodeSecurity::Tls(
                                panel_adapters::TlsIdentity::Acme(request),
                            ) = &entry.node.security
                            {
                                let lease = shared.acme.reserve(&scope, request, Path::new("."))?;
                                shared.acme.start(&lease);
                                certificates.push(lease);
                            }
                        }
                        pending_certificates = certificates;
                        if !tasks.is_empty()
                            && pending_certificates.iter().any(|cert| !cert.is_ready())
                        {
                            return Ok(false);
                        }
                        if upgrading {
                            status_tx.send_replace(None);
                            group.cancel();
                            join_nodes(&mut tasks).await;
                            let inherited = value
                                .listeners
                                .iter()
                                .filter(|entry| {
                                    entry.certificate_slot.as_deref()
                                        == Some(entry.listener.protocol.as_str())
                                })
                                .map(|entry| {
                                    (entry.listener.protocol.clone(), entry.listener.clone())
                                })
                                .collect();
                            outbox
                                .migrate_legacy(generation.rollback, inherited)
                                .await?;
                        }
                        if generation != value.generation {
                            outbox.checkpoint(value.generation).await?;
                        }
                        Ok::<_, anyhow::Error>(true)
                    };
                    match install.await {
                        Ok(true) => {
                            status_tx.send_replace(None);
                            group.cancel();
                            join_nodes(&mut tasks).await;
                            generation = value.generation;
                            interval = value.pull;
                            etag = next_tag;
                            group = stop.child_token();
                            let live = self.start_listeners(
                                value,
                                &shared,
                                &group,
                                &outbox,
                                &gate_requests,
                                &mut tasks,
                            );
                            status_tx.send_replace(Some(live));
                        }
                        Ok(false) => interval = value.pull.min(Duration::from_secs(5)),
                        Err(error) => log::warn!(
                            "{}: PPanel prepare new generation: {error:#}",
                            self.source.name()
                        ),
                    }
                }
                Ok(Update::Unchanged) => {}
                Err(error) => log::warn!("{}: PPanel configuration: {error:#}", self.source.name()),
            }
            tokio::select! {
                _ = stop.cancelled() => break,
                _ = sleep(interval) => {}
            }
        }
        group.cancel();
        join_nodes(&mut tasks).await;
        stop.cancel();
        let _ = sender.await;
        let _ = status.await;
        Ok(())
    }

    fn start_listeners(
        &self,
        snapshot: Snapshot,
        shared: &Arc<Shared>,
        group: &CancellationToken,
        outbox: &Arc<Outbox>,
        gate_requests: &Arc<Semaphore>,
        tasks: &mut Vec<JoinHandle<()>>,
    ) -> LiveServer {
        let mut listeners = Vec::with_capacity(snapshot.listeners.len());
        for Assigned {
            listener,
            node,
            certificate_slot,
        } in snapshot.listeners
        {
            let key = listener.key();
            let bound = Arc::new(BoundPanel {
                panel: self.panel.clone(),
                outbox: outbox.clone(),
                scope: listener.clone(),
                node,
                legacy_epoch: snapshot.generation.rollback,
            });
            let mut binding = self.source.scoped_binding(&key, self.id, bound);
            let slot = certificate_slot.as_deref().unwrap_or_else(|| {
                if listener.id.is_none() {
                    &listener.protocol
                } else {
                    &key
                }
            });
            binding.certificate_dir = self.source.certificate_directory(slot);
            let applied = Arc::new(Mutex::new(Applied::default()));
            binding.applied = Some(applied.clone());
            binding.admission = Some(Arc::new(Gate::new(
                self.panel.clone(),
                self.id,
                listener.clone(),
                gate_requests.clone(),
            )));
            tasks.push(tokio::spawn(super::run(
                binding,
                shared.clone(),
                group.child_token(),
                None,
            )));
            listeners.push(LiveListener {
                scope: listener,
                applied,
            });
        }
        LiveServer {
            revision: snapshot.generation.revision,
            interval: snapshot.push,
            listeners,
        }
    }

    fn status_task(
        &self,
        receiver: watch::Receiver<Option<LiveServer>>,
        stop: CancellationToken,
    ) -> impl std::future::Future<Output = ()> + Send + 'static {
        let config = self.source.config_path().to_owned();
        let name = self.source.name().to_owned();
        let id = self.id;
        let panel = self.panel.clone();
        async move {
            let mut sampler = Sampler::new(&config);
            let mut state = receiver;
            let mut next = Instant::now();
            loop {
                let live = state.borrow_and_update().clone();
                tokio::select! {
                    _ = stop.cancelled() => break,
                    updated = state.changed() => {
                        if updated.is_err() { break; }
                        next = Instant::now();
                        continue;
                    }
                    _ = sleep_until(next), if live.is_some() => {}
                }
                let live = live.expect("active PPanel status schedule");
                let status = send_status(&panel, id, &mut sampler, &live);
                tokio::select! {
                    _ = stop.cancelled() => break,
                    result = status => match result {
                        Ok(true) => next = Instant::now() + live.interval,
                        Ok(false) => next = Instant::now() + Duration::from_secs(1),
                        Err(error) => {
                            log::warn!("{name}: PPanel status: {error:#}");
                            next = Instant::now() + live.interval;
                        }
                    }
                }
            }
        }
    }
}

async fn join_nodes(nodes: &mut Vec<JoinHandle<()>>) {
    for node in nodes.drain(..) {
        if let Err(error) = node.await {
            log::warn!("PPanel managed listener task: {error}");
        }
    }
}

async fn send_status(
    panel: &Ppanel,
    server: u64,
    sampler: &mut Sampler,
    live: &LiveServer,
) -> Result<bool> {
    let mut active = Vec::new();
    for listener in &live.listeners {
        let state = listener
            .applied
            .lock()
            .expect("listener activation lock poisoned");
        if state.ready {
            active.push((&listener.scope, state.pin.clone()));
        }
    }
    if active.len() != live.listeners.len() {
        return Ok(false);
    }
    let sample = sampler.sample().await?;
    let percent = |usage: Usage| {
        if usage.total == 0 {
            0.0
        } else {
            (100.0 * usage.used as f64 / usage.total as f64).clamp(0.0, 100.0)
        }
    };
    let updated_at = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())
        .context("PPanel status timestamp out of range")?;
    let status = Status {
        cpu: sample.cpu,
        mem: percent(sample.mem),
        disk: sample.disk.map_or(0.0, percent),
        updated_at,
    };
    if live.revision > 0 {
        let pins = active
            .into_iter()
            .filter_map(|(scope, pin)| scope.id.zip(pin))
            .collect();
        panel
            .instance_status(server, live.revision, status, &pins)
            .await?;
    } else {
        for (scope, pin) in active {
            panel
                .legacy_status(server, scope, status, pin.as_deref())
                .await?;
        }
    }
    Ok(true)
}

impl Panel for BoundPanel {
    fn node<'a>(&'a self, _id: u64, etag: Option<&'a str>) -> PanelFuture<'a, Update<Node>> {
        Box::pin(async move {
            if etag.is_some() {
                Ok(Update::Unchanged)
            } else {
                Ok(Update::Changed {
                    value: self.node.as_ref().clone(),
                    etag: Some("ppanel".into()),
                })
            }
        })
    }

    fn users<'a>(&'a self, id: u64, etag: Option<&'a str>) -> PanelFuture<'a, Update<UserList>> {
        Box::pin(self.panel.users(id, &self.scope, etag))
    }

    fn traffic<'a>(&'a self, _id: u64, _data: &'a Traffic) -> PanelFuture<'a, (), TrafficError> {
        Box::pin(async {
            Err(TrafficError::NotApplied(anyhow::anyhow!(
                "PPanel traffic requires an outbox batch"
            )))
        })
    }

    fn traffic_limits(&self) -> Option<(usize, u64)> {
        // PPanel admits at most 1,000 subscriptions and 10 TiB per subscription per request.
        Some((1000, 10 << 40))
    }

    fn spool_traffic<'a>(&'a self, data: &'a Traffic) -> Option<PanelFuture<'a, ()>> {
        Some(Box::pin(self.outbox.save(
            &self.scope,
            self.legacy_epoch,
            data,
        )))
    }

    fn online<'a>(&'a self, id: u64, users: &'a BTreeMap<u64, Vec<IpAddr>>) -> PanelFuture<'a, ()> {
        Box::pin(self.panel.online(id, &self.scope, users))
    }
}
