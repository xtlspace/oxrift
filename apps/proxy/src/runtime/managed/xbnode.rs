mod status;

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use panel_adapters::{MachineNodes, Xboard, XboardEvent};
use tokio::{
    sync::{Notify, mpsc, watch},
    task::JoinHandle,
    time::{Instant, sleep, sleep_until},
};
use tokio_util::sync::CancellationToken;

use super::{super::connections::Shared, sources::NodeSource};

pub(super) struct Machine {
    panel: Arc<Xboard>,
    source: NodeSource,
    nodes: BTreeMap<u64, ManagedNode>,
}

struct ManagedNode {
    stop: CancellationToken,
    task: JoinHandle<()>,
    refresh: Arc<Notify>,
}

impl Machine {
    pub(super) fn new(panel: Arc<Xboard>, source: NodeSource) -> Self {
        Self {
            panel,
            source,
            nodes: BTreeMap::new(),
        }
    }

    pub(super) async fn run(mut self, shared: Arc<Shared>) {
        let (schedule, receiver) = watch::channel(None);
        let stop = shared.shutdown.child_token();
        let heartbeat = tokio::spawn(status::report(
            self.panel.clone(),
            self.source.config_path().to_owned(),
            self.source.name().to_owned(),
            receiver,
            stop.clone(),
        ));
        let (sender, mut events) = mpsc::channel(128);
        let overflow = Arc::new(Notify::new());
        let watcher = tokio::spawn(watch_panel(
            self.panel.clone(),
            self.source.name().to_owned(),
            sender,
            overflow.clone(),
            stop.clone(),
        ));
        let mut interval = Duration::from_secs(5);
        let mut next_discovery = Instant::now();
        loop {
            tokio::select! {
                _ = stop.cancelled() => break,
                _ = sleep_until(next_discovery) => {}
                _ = overflow.notified() => {
                    self.refresh_all();
                    next_discovery = Instant::now();
                    continue;
                }
                Some(event) = events.recv() => {
                    match event {
                        XboardEvent::Ready => {
                            self.refresh_all();
                            next_discovery = Instant::now();
                        }
                        XboardEvent::Nodes => next_discovery = Instant::now(),
                        XboardEvent::Node(id) => {
                            if let Some(node) = self.nodes.get(&id) {
                                node.refresh.notify_one();
                            }
                        }
                    }
                    continue;
                }
            }
            let discovery = tokio::select! {
                _ = stop.cancelled() => break,
                result = self.panel.discover() => result,
            };
            match discovery {
                Ok(MachineNodes::Assigned { ids, pull, push }) => {
                    interval = pull;
                    schedule.send_if_modified(|current| {
                        if *current == Some(push) {
                            return false;
                        }
                        *current = Some(push);
                        true
                    });
                    self.reconcile(ids, &shared, &stop).await;
                }
                Ok(MachineNodes::Revoked) => {
                    log::warn!(
                        "{}: Xboard machine credentials rejected or machine disabled",
                        self.source.name()
                    );
                    schedule.send_if_modified(|current| current.take().is_some());
                    self.stop_nodes(&[]).await;
                }
                Err(error) => log::warn!("{}: Xboard discovery: {error:#}", self.source.name()),
            }
            next_discovery = Instant::now() + interval;
        }
        stop.cancel();
        self.stop_nodes(&[]).await;
        let _ = heartbeat.await;
        let _ = watcher.await;
    }

    fn refresh_all(&self) {
        for node in self.nodes.values() {
            node.refresh.notify_one();
        }
    }

    async fn reconcile(
        &mut self,
        mut ids: Vec<u64>,
        shared: &Arc<Shared>,
        stop: &CancellationToken,
    ) {
        ids.sort_unstable();
        self.stop_nodes(&ids).await;
        for id in ids {
            self.nodes.entry(id).or_insert_with(|| {
                let binding = self.source.binding(id, self.panel.clone());
                let stop = stop.child_token();
                let refresh = Arc::new(Notify::new());
                let task = tokio::spawn(super::run(
                    binding,
                    shared.clone(),
                    stop.clone(),
                    Some(refresh.clone()),
                ));
                ManagedNode {
                    stop,
                    task,
                    refresh,
                }
            });
        }
    }

    async fn stop_nodes(&mut self, keep: &[u64]) {
        let removed = self.nodes.extract_if(.., |id, node| {
            keep.binary_search(id).is_err() || node.task.is_finished()
        });
        let mut tasks = Vec::new();
        for (_, node) in removed {
            node.stop.cancel();
            tasks.push(node.task);
        }
        for task in tasks {
            if let Err(error) = task.await {
                log::warn!("{}: Xboard node task: {error}", self.source.name());
            }
        }
    }
}

async fn watch_panel(
    panel: Arc<Xboard>,
    name: String,
    sender: mpsc::Sender<XboardEvent>,
    overflow: Arc<Notify>,
    stop: CancellationToken,
) {
    let mut backoff = Duration::from_secs(2);
    loop {
        let mut ready = false;
        let result = tokio::select! {
            _ = stop.cancelled() => return,
            result = panel.watch(|event| {
                ready |= matches!(event, XboardEvent::Ready);
                if sender.try_send(event).is_err() {
                    overflow.notify_one();
                }
            }) => result,
        };
        // HTTP polls continue while the connection is down. Resync early after losing it.
        if ready {
            overflow.notify_one();
            backoff = Duration::from_secs(2);
        }
        if let Err(error) = &result {
            log::debug!("{name}: Xboard WebSocket: {error:#}");
        }
        let delay = if matches!(result, Ok(false)) {
            Duration::from_secs(60)
        } else {
            backoff
        };
        backoff = (backoff * 2).min(Duration::from_secs(60));
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = sleep(delay) => {},
        }
    }
}
