use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex, RwLock, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use tokio::sync::{mpsc, oneshot};

use super::{PaddingScheme, encode_target, password_key, send_authentication, session};
use crate::{
    Stream,
    network::source::{self, Source},
    protocol::{Destination, uot},
    transport::Egress,
};

const MAX_IDLE: usize = 32;
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

pub struct Client {
    server: String,
    port: u16,
    egress: Egress,
    password: [u8; 32],
    next_session: AtomicU64,
    idle: Arc<IdleSessions>,
    padding: Arc<RwLock<Arc<PaddingScheme>>>,
}

type IdleSessions = Mutex<BTreeMap<(Source, u64), mpsc::Sender<Open>>>;

pub(super) struct Open {
    pub target: Vec<u8>,
    pub lease: Lease,
    pub response: oneshot::Sender<Stream>,
}

pub(super) struct Lease {
    key: (Source, u64),
    session: mpsc::Sender<Open>,
    idle: Weak<IdleSessions>,
}

impl Lease {
    pub fn recycle(self) {
        if let Some(idle) = self.idle.upgrade() {
            let mut idle = idle.lock().expect("AnyTLS pool lock poisoned");
            idle.retain(|_, session| !session.is_closed());
            idle.insert(self.key, self.session);
            if idle.len() > MAX_IDLE {
                idle.pop_first();
            }
        }
    }
}

impl Client {
    pub fn new(server: String, port: u16, egress: Egress, password: &str) -> Result<Self> {
        ensure!(!password.is_empty(), "AnyTLS password is empty");
        Ok(Self {
            server,
            port,
            egress,
            password: password_key(password),
            next_session: AtomicU64::new(1),
            idle: Arc::new(Mutex::new(BTreeMap::new())),
            padding: Arc::new(RwLock::new(Arc::new(PaddingScheme::default()))),
        })
    }

    pub async fn connect(&self, destination: &Destination) -> Result<Stream> {
        self.open(encode_target(destination)).await
    }

    pub async fn udp(&self, destination: &Destination) -> Result<Stream> {
        let mut request = encode_target(&uot::service(uot::Version::V2));
        uot::write_fixed_request(destination, &mut request)?;
        self.open(request).await
    }

    async fn open(&self, target: Vec<u8>) -> Result<Stream> {
        let source = source::current();
        let reused = {
            let mut idle = self.idle.lock().expect("AnyTLS pool lock poisoned");
            idle.retain(|_, session| !session.is_closed());
            let key = idle
                .range((source, 0)..=(source, u64::MAX))
                .next_back()
                .map(|(key, _)| *key);
            key.and_then(|key| idle.remove_entry(&key))
        };
        if let Some((id, carrier)) = reused
            && let Ok(stream) = self.open_stream(id, carrier, target.clone()).await
        {
            return Ok(stream);
        }

        let mut stream = self.egress.connect(&self.server, self.port).await?;
        let settings = self.padding.read().expect("padding lock poisoned").clone();
        send_authentication(&mut stream, &self.password, &settings).await?;
        let id = (source, self.next_session.fetch_add(1, Ordering::Relaxed));
        let (send, requests) = mpsc::channel(1);
        let updated = self.padding.clone();
        tokio::spawn(async move {
            let _ = session::client(stream, requests, settings, updated, IDLE_TIMEOUT).await;
        });
        self.open_stream(id, send, target).await
    }

    async fn open_stream(
        &self,
        key: (Source, u64),
        carrier: mpsc::Sender<Open>,
        target: Vec<u8>,
    ) -> Result<Stream> {
        let (response, opened) = oneshot::channel();
        let lease = Lease {
            key,
            session: carrier.clone(),
            idle: Arc::downgrade(&self.idle),
        };
        carrier
            .send(Open {
                target,
                lease,
                response,
            })
            .await
            .context("AnyTLS carrier closed")?;
        opened
            .await
            .context("AnyTLS carrier closed during stream open")
    }
}
