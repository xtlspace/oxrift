use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result};
use panel_adapters::{
    TrafficError,
    ppanel::{Generation, Listener, Ppanel},
};
use serde_json::Value;
use tokio::{
    sync::{Mutex, Notify},
    task::spawn_blocking,
    time::sleep,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::super::reporting::sync_directory;

const READY: &str = ".ready.json";
const UNCONFIRMED: &str = ".unconfirmed.json";

pub(super) type Traffic = BTreeMap<u64, [u64; 2]>;

pub(super) struct Outbox {
    directory: PathBuf,
    _lock: File,
    wake: Notify,
    delivery: Mutex<()>,
}

impl Outbox {
    pub(super) async fn open(directory: PathBuf) -> Result<(Arc<Self>, Generation)> {
        spawn_blocking(move || {
            fs::create_dir_all(&directory)?;
            let lock = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(directory.join("writer.lock"))?;
            lock.try_lock().context("lock PPanel outbox")?;
            let path = directory.join("generation.json");
            let generation = match File::open(path) {
                Ok(file) => serde_json::from_reader(file).context("read PPanel generation")?,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Generation::default(),
                Err(error) => return Err(error.into()),
            };
            Ok((
                Arc::new(Self {
                    directory,
                    _lock: lock,
                    wake: Notify::new(),
                    delivery: Mutex::new(()),
                }),
                generation,
            ))
        })
        .await?
    }

    pub(super) async fn checkpoint(&self, generation: Generation) -> Result<()> {
        let directory = self.directory.clone();
        spawn_blocking(move || {
            atomic_json(
                &directory,
                &directory.join("generation.json"),
                &serde_json::to_value(generation)?,
                true,
            )
        })
        .await?
    }

    pub(super) async fn save(
        &self,
        scope: &Listener,
        legacy_epoch: u64,
        traffic: &Traffic,
    ) -> Result<()> {
        if traffic.is_empty() {
            return Ok(());
        }
        let directory = self.directory.clone();
        let scope = scope.clone();
        let traffic = traffic.clone();
        spawn_blocking(move || {
            let id = Uuid::new_v4();
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
            let path = directory.join(format!("{now:020}-{id}{READY}"));
            atomic_json(
                &directory,
                &path,
                &serde_json::json!({
                    "id": id, "scope": scope, "legacy_epoch": legacy_epoch, "traffic": traffic,
                }),
                false,
            )
        })
        .await??;
        self.wake.notify_one();
        Ok(())
    }

    pub(super) async fn migrate_legacy(
        &self,
        epoch: u64,
        scopes: BTreeMap<String, Listener>,
    ) -> Result<()> {
        let _guard = self.delivery.lock().await;
        let directory = self.directory.clone();
        spawn_blocking(move || {
            for path in ready_files(&directory)? {
                let mut batch: Payload = serde_json::from_reader(File::open(&path)?)
                    .with_context(|| format!("read {}", path.display()))?;
                if batch.scope.id.is_none()
                    && batch.legacy_epoch == epoch
                    && let Some(scope) = scopes.get(&batch.scope.protocol)
                {
                    // The panel maps this explicitly inherited listener to the old receipt namespace.
                    batch.scope = scope.clone();
                    atomic_json(&directory, &path, &serde_json::to_value(&batch)?, true)?;
                }
            }
            Ok(())
        })
        .await?
    }

    pub(super) async fn run(
        self: Arc<Self>,
        panel: Arc<Ppanel>,
        server: u64,
        name: String,
        stop: CancellationToken,
    ) {
        loop {
            let sent = tokio::select! {
                _ = stop.cancelled() => break,
                result = self.flush(&panel, server, &name) => result,
            };
            if let Err(error) = sent {
                log::warn!("{name}: PPanel outbox: {error:#}");
            }
            tokio::select! {
                _ = stop.cancelled() => break,
                _ = self.wake.notified() => {}
                _ = sleep(Duration::from_secs(5)) => {}
            }
        }
    }

    async fn flush(&self, panel: &Ppanel, server: u64, name: &str) -> Result<()> {
        let directory = self.directory.clone();
        let files = spawn_blocking(move || ready_files(&directory)).await??;
        for path in files {
            let _guard = self.delivery.lock().await;
            let batch = match Batch::load(path).await {
                Ok(batch) => batch,
                Err(error) => {
                    log::warn!("{name}: retained invalid PPanel batch: {error:#}");
                    continue;
                }
            };
            let sent = panel
                .traffic(server, &batch.scope, batch.id, &batch.traffic)
                .await;
            let next = match sent {
                Ok(()) => Disposition::Acknowledged,
                Err(TrafficError::NotApplied(error)) => {
                    log::warn!("{name}: PPanel batch {} pending: {error:#}", batch.id);
                    Disposition::Retry
                }
                Err(TrafficError::Unconfirmed(error)) => {
                    log::warn!(
                        "{name}: PPanel batch {} still unconfirmed: {error:#}",
                        batch.id
                    );
                    if batch.scope.id.is_some() {
                        Disposition::Retry
                    } else {
                        Disposition::Retain
                    }
                }
            };
            batch.finish(next).await?;
        }
        Ok(())
    }
}

fn ready_files(directory: &Path) -> Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        if entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.ends_with(READY))
        {
            paths.push(entry.path());
        }
    }
    paths.sort_unstable();
    Ok(paths)
}

fn atomic_json(directory: &Path, file: &Path, data: &Value, replace: bool) -> Result<()> {
    let mut temp = tempfile::NamedTempFile::new_in(directory)?;
    serde_json::to_writer(&mut temp, data)?;
    temp.flush()?;
    temp.as_file().sync_all()?;
    if replace {
        temp.persist(file)?;
    } else {
        temp.persist_noclobber(file)?;
    }
    // Once visible, retrying the same in-memory counters would duplicate the batch.
    if let Err(error) = sync_directory(directory) {
        log::warn!("sync PPanel outbox {}: {error}", directory.display());
    }
    Ok(())
}

#[derive(serde::Deserialize, serde::Serialize)]
struct Payload {
    id: Uuid,
    scope: Listener,
    legacy_epoch: u64,
    traffic: Traffic,
}

struct Batch {
    payload: Payload,
    ready: PathBuf,
    current: PathBuf,
}

impl std::ops::Deref for Batch {
    type Target = Payload;
    fn deref(&self) -> &Payload {
        &self.payload
    }
}

enum Disposition {
    Acknowledged,
    Retry,
    Retain,
}

impl Batch {
    async fn load(ready: PathBuf) -> Result<Self> {
        spawn_blocking(move || {
            let payload: Payload = serde_json::from_reader(File::open(&ready)?)
                .with_context(|| format!("read {}", ready.display()))?;
            payload.scope.validate()?;
            let current = if payload.scope.id.is_none() {
                let name = ready
                    .file_name()
                    .and_then(|name| name.to_str())
                    .and_then(|name| name.strip_suffix(READY))
                    .context("invalid PPanel batch path")?;
                let next = ready.with_file_name(format!("{name}{UNCONFIRMED}"));
                fs::rename(&ready, &next)?;
                sync_directory(ready.parent().expect("batch has a parent"))?;
                next
            } else {
                ready.clone()
            };
            Ok(Self {
                payload,
                ready,
                current,
            })
        })
        .await?
    }

    async fn finish(self, disposition: Disposition) -> Result<()> {
        let durable_retry = self.scope.id.is_some();
        spawn_blocking(move || {
            match disposition {
                Disposition::Acknowledged => fs::remove_file(self.current)?,
                Disposition::Retry if !durable_retry => fs::rename(self.current, &self.ready)?,
                _ => return Ok(()),
            }
            sync_directory(self.ready.parent().expect("batch has a parent"))?;
            Ok(())
        })
        .await?
    }
}
