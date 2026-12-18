mod devices;
mod reporting;
pub use devices::DeviceCounts;
use devices::Devices;

use std::{
    collections::{HashMap, hash_map::Entry},
    future::Future,
    net::IpAddr,
    pin::Pin,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
};

use anyhow::{Context, Result, ensure};
use arc_swap::{ArcSwap, ArcSwapOption};
use proxy_config::VlessFlow;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::relay::{Flow, RateLimit};
use reporting::Reports;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserSpec {
    pub uid: u64,
    pub uuid: Uuid,
    pub flow: Option<VlessFlow>,
    pub speed_limit: u32,
    pub device_limit: usize,
}

pub trait DeviceAdmission: Send + Sync {
    fn admit(&self, uid: u64, ip: IpAddr) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>>;
}

#[derive(Default)]
pub struct Users {
    active: ArcSwap<HashMap<Uuid, Arc<Account>>>,
    refresh: Mutex<()>,
    reports: Option<Arc<Reports>>,
    admission: Option<Arc<dyn DeviceAdmission>>,
    counts: ArcSwapOption<DeviceCounts>,
}

// Most accounts in a panel snapshot never connect to this particular node.
struct Account {
    spec: UserSpec,
    slot: Mutex<Slot>,
}

enum Slot {
    Cold,
    Live(Arc<User>),
    Revoked,
}

impl Account {
    fn acquire(self: &Arc<Self>, reports: Option<&Reports>) -> Option<Arc<User>> {
        let mut slot = self.slot.lock().expect("account lock poisoned");
        match &*slot {
            Slot::Revoked => None,
            Slot::Live(user) => Some(Arc::clone(user)),
            Slot::Cold => {
                let user = Arc::new(User::new(self.spec));
                *slot = Slot::Live(Arc::clone(&user));
                if let Some(reports) = reports {
                    reports.track(self);
                }
                Some(user)
            }
        }
    }

    fn revoke(&self) {
        let old = std::mem::replace(
            &mut *self.slot.lock().expect("account lock poisoned"),
            Slot::Revoked,
        );
        if let Slot::Live(user) = old {
            user.removed.cancel();
        }
    }

    fn retain_live(&self) -> bool {
        // Defer a busy account until the next reporting cycle.
        let Ok(mut slot) = self.slot.try_lock() else {
            return true;
        };
        let Slot::Live(user) = &mut *slot else {
            return false;
        };
        // Sessions, admissions, pending traffic and recent devices all hold strong references.
        if Arc::get_mut(user).is_none() || user.rate.as_ref().is_some_and(RateLimit::pending) {
            return true;
        }
        *slot = Slot::Cold;
        false
    }
}

pub struct User {
    pub spec: UserSpec,
    pub removed: CancellationToken,
    uploaded: AtomicU64,
    downloaded: AtomicU64,
    devices: Mutex<Devices>,
    rate: Option<RateLimit>,
}

pub struct Session {
    user: Arc<User>,
    ip: IpAddr,
    device_bytes: OnceLock<Arc<AtomicU64>>,
    reports: Option<Arc<Reports>>,
}

impl Users {
    pub fn managed(periodic_devices: bool) -> Self {
        Self {
            reports: Some(Arc::new(Reports::new(periodic_devices))),
            ..Self::default()
        }
    }

    pub fn update_device_counts(&self, counts: Arc<DeviceCounts>) {
        self.counts.store(Some(counts));
    }

    pub fn set_online_min_bytes(&self, bytes: u64) {
        if let Some(reports) = &self.reports {
            reports.minimum.store(bytes, Ordering::Relaxed);
        }
    }

    pub fn with_device_admission(mut self, admission: Option<Arc<dyn DeviceAdmission>>) -> Self {
        self.admission = admission;
        self
    }

    pub fn replace(&self, specs: Vec<UserSpec>) -> Result<()> {
        let _refresh = self.refresh.lock().expect("user refresh lock poisoned");
        let previous = self.active.load_full();
        let mut next = HashMap::with_capacity(specs.len());
        for spec in specs {
            let key = user_key(spec.uuid);
            let Entry::Vacant(entry) = next.entry(key) else {
                anyhow::bail!("duplicate VLESS user ID");
            };
            let account = previous
                .get(&key)
                .filter(|account| account.spec == spec)
                .cloned()
                .unwrap_or_else(|| {
                    Arc::new(Account {
                        spec,
                        slot: Mutex::new(Slot::Cold),
                    })
                });
            entry.insert(account);
        }
        for (key, account) in previous.iter() {
            if next
                .get(key)
                .is_none_or(|current| !Arc::ptr_eq(account, current))
            {
                account.revoke();
            }
        }
        self.active.store(Arc::new(next));
        Ok(())
    }

    pub fn connect(&self, uuid: Uuid, ip: IpAddr) -> Result<Session> {
        self.connect_with_key(uuid, ip, false)
    }

    pub fn connect_exact(&self, uuid: Uuid, ip: IpAddr) -> Result<Session> {
        self.connect_with_key(uuid, ip, true)
    }

    pub(crate) fn connect_account(
        &self,
        uuid: Uuid,
        uid: Option<u64>,
        ip: IpAddr,
    ) -> Result<Session> {
        let user = self.find(uuid, true)?;
        ensure!(uid.is_none_or(|uid| uid == user.spec.uid), "unknown user");
        self.open(user, ip)
    }

    pub async fn connect_managed(&self, uuid: Uuid, ip: IpAddr, exact: bool) -> Result<Session> {
        let user = self.find(uuid, exact)?;
        if user.spec.device_limit > 0
            && let Some(admission) = &self.admission
        {
            admission.admit(user.spec.uid, ip.to_canonical()).await?;
        }
        self.open(user, ip)
    }

    fn connect_with_key(&self, uuid: Uuid, ip: IpAddr, exact: bool) -> Result<Session> {
        self.open(self.find(uuid, exact)?, ip)
    }

    fn find(&self, uuid: Uuid, exact: bool) -> Result<Arc<User>> {
        self.active
            .load()
            .get(&user_key(uuid))
            .filter(|account| !exact || account.spec.uuid == uuid)
            .and_then(|account| account.acquire(self.reports.as_deref()))
            .context("unknown user")
    }

    fn open(&self, user: Arc<User>, ip: IpAddr) -> Result<Session> {
        ensure!(!user.removed.is_cancelled(), "user removed");
        let cap = user.spec.device_limit;
        let ip = ip.to_canonical();
        if cap != 0 || self.reports.is_some() {
            let mut devices = user.devices.lock().expect("device lock poisoned");
            let first = devices.is_empty();
            let counts = (cap != 0).then(|| self.counts.load_full()).flatten();
            devices.open(ip, user.spec, counts.as_deref())?;
            if first && let Some(reports) = &self.reports {
                reports.connected(&user);
            }
        }
        Ok(Session {
            user,
            ip,
            device_bytes: Default::default(),
            reports: self.reports.clone(),
        })
    }

    pub fn active_specs(&self) -> Vec<UserSpec> {
        self.active
            .load()
            .values()
            .map(|account| account.spec)
            .collect()
    }

    pub fn counters(&self) -> Vec<(Arc<User>, u64, u64)> {
        self.reports
            .as_deref()
            .map_or_else(Vec::new, Reports::counters)
    }

    pub fn online(&self) -> HashMap<u64, Vec<IpAddr>> {
        self.reports
            .as_deref()
            .map_or_else(HashMap::new, Reports::online)
    }
}

pub fn synthetic_uid(uid: u64) -> Uuid {
    Uuid::from_u128(u128::from(uid))
}

fn user_key(user: Uuid) -> Uuid {
    // VLESS reserves the middle two ID bytes for protocol extensions.
    let mut bytes = *user.as_bytes();
    bytes[6] = 0;
    bytes[7] = 0;
    Uuid::from_bytes(bytes)
}

impl User {
    fn new(spec: UserSpec) -> Self {
        Self {
            spec,
            removed: CancellationToken::new(),
            uploaded: AtomicU64::new(0),
            downloaded: AtomicU64::new(0),
            devices: Mutex::default(),
            rate: RateLimit::new(spec.speed_limit),
        }
    }

    pub fn acknowledge(&self, upload: u64, download: u64) {
        self.uploaded.fetch_sub(upload, Ordering::Relaxed);
        self.downloaded.fetch_sub(download, Ordering::Relaxed);
    }
}

impl Session {
    /// Keep revocation attached to a reconnectable channel without holding a device open.
    pub fn account(&self) -> Arc<User> {
        Arc::clone(&self.user)
    }

    pub fn uuid(&self) -> Uuid {
        self.user.spec.uuid
    }

    pub fn vless_flow(&self) -> Option<VlessFlow> {
        self.user.spec.flow
    }

    pub fn cancel(&self) -> &CancellationToken {
        &self.user.removed
    }

    pub fn rate(&self) -> Option<&RateLimit> {
        self.user.rate.as_ref()
    }

    pub fn count(&self, flow: Flow, size: usize) {
        match flow {
            Flow::Upload => self.count_transfer(size, 0),
            Flow::Download => self.count_transfer(0, size),
        }
    }

    pub fn count_transfer(&self, upload: usize, download: usize) {
        let Some(reports) = &self.reports else { return };
        let size = upload + download;
        if reports.minimum.load(Ordering::Relaxed) != 0 && size != 0 {
            // Lazily attach even sessions opened before a threshold was enabled.
            let bytes = self.device_bytes.get_or_init(|| {
                self.user
                    .devices
                    .lock()
                    .expect("device lock poisoned")
                    .counter(self.ip)
            });
            bytes.fetch_add(size as u64, Ordering::Relaxed);
        }
        let first_upload = upload != 0
            && self
                .user
                .uploaded
                .fetch_add(upload as u64, Ordering::Relaxed)
                == 0;
        let first_download = download != 0
            && self
                .user
                .downloaded
                .fetch_add(download as u64, Ordering::Relaxed)
                == 0;
        if first_upload || first_download {
            reports.record_traffic(&self.user);
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if self.reports.is_none() && self.user.spec.device_limit == 0 {
            return;
        }
        let mut devices = self.user.devices.lock().expect("device lock poisoned");
        devices.close(
            self.ip,
            self.reports.as_ref().is_some_and(|r| r.periodic_devices),
        );
        if devices.is_empty()
            && let Some(reports) = &self.reports
        {
            reports.disconnected(&self.user);
        }
    }
}
