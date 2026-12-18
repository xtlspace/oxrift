mod cloudflare;
mod http;
mod order;

use std::{
    collections::HashMap,
    io::Write,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, Once, Weak},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use instant_acme::LetsEncrypt;
use proxy_config::{AcmeChallenge, AcmeDns, AcmeRequest, AcmeSettings};
use proxy_core::security::{Certificate, LiveCertificate};
use reqwest::{Client, Proxy, Url, redirect::Policy};
use serde::{Deserialize, Serialize};
use tokio::{
    sync::{Semaphore, watch},
    time::{sleep, timeout},
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use self::http::HttpChallenge;

#[derive(Clone)]
pub(super) struct Manager {
    inner: Arc<Inner>,
}

struct Inner {
    directory: Url,
    email: Option<String>,
    accounts: order::Accounts,
    client: Client,
    http: HttpChallenge,
    leases: Mutex<HashMap<PathBuf, Weak<Entry>>>,
    orders: Semaphore,
    tasks: TaskTracker,
    stop: CancellationToken,
}

#[derive(Clone)]
pub(super) struct Lease {
    entry: Arc<Entry>,
}

struct Entry {
    path: PathBuf,
    live: Arc<LiveCertificate>,
    ready: watch::Sender<()>,
    options: watch::Sender<Requested>,
    start: Once,
    stop: CancellationToken,
}

#[derive(Clone, PartialEq, Eq)]
struct Requested {
    domains: Vec<String>,
    challenge: AcmeChallenge,
    dns: Option<cloudflare::Credentials>,
    email: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct Pem {
    chain: String,
    key: String,
}

impl Manager {
    pub(super) fn new(
        settings: AcmeSettings,
        config: &Path,
        proxy: Option<Proxy>,
        stop: CancellationToken,
    ) -> Result<Self> {
        let directory = Url::parse(
            settings
                .directory_url
                .as_deref()
                .unwrap_or(LetsEncrypt::Production.url()),
        )
        .context("invalid acme.directory_url")?;
        ensure!(
            super::config_source::supports_url(&directory),
            "invalid acme.directory_url scheme or components"
        );
        let email = email(settings.email.as_deref())?;
        let mut client = Client::builder()
            .timeout(Duration::from_secs(20))
            .redirect(Policy::none())
            .retry(reqwest::retry::never());
        if let Some(proxy) = proxy {
            client = client.proxy(proxy);
        }
        let client = client.build()?;
        let base = config.parent().unwrap_or_else(|| Path::new("."));
        let accounts = order::Accounts::new(super::config_source::cache_directory(
            config,
            "acme",
            "accounts",
            directory.as_str(),
        ));
        Ok(Self {
            inner: Arc::new(Inner {
                directory,
                email,
                accounts,
                client,
                http: HttpChallenge::new(settings.http_01, base),
                leases: Mutex::default(),
                orders: Semaphore::new(4),
                tasks: TaskTracker::new(),
                stop,
            }),
        })
    }

    pub(super) fn reserve(
        &self,
        scope: &Path,
        request: &AcmeRequest,
        base: &Path,
    ) -> Result<Lease> {
        let domains = request.normalized_domains()?;
        let dns = match &request.dns {
            Some(AcmeDns::Cloudflare {
                api_token,
                zone_api_token,
            }) => {
                let token = api_token.read(base)?;
                let zone_token = match zone_api_token {
                    Some(token) => token.read(base)?,
                    None => token.clone(),
                };
                ensure!(
                    !token.trim().is_empty() && !zone_token.trim().is_empty(),
                    "Cloudflare ACME token is empty"
                );
                Some(cloudflare::Credentials { token, zone_token })
            }
            None => None,
        };
        let email = match &self.inner.email {
            Some(email) => Some(email.clone()),
            None => email(request.panel_email.as_deref())?,
        };
        let mut hash = blake3::Hasher::new();
        hash.update(self.inner.directory.as_str().as_bytes());
        hash.update(&[
            0,
            if request.challenge == AcmeChallenge::Http01 {
                1
            } else {
                2
            },
        ]);
        for domain in &domains {
            hash.update(domain.as_bytes());
            hash.update(&[0]);
        }
        let path = scope
            .join(hash.finalize().to_hex().as_str())
            .join("certificate.json");
        let options = Requested {
            domains,
            challenge: request.challenge,
            dns,
            email,
        };
        let mut leases = self.inner.leases.lock().expect("ACME lease lock poisoned");
        if let Some(entry) = leases.get(&path).and_then(Weak::upgrade) {
            entry.options.send_if_modified(|current| {
                if *current == options {
                    false
                } else {
                    *current = options;
                    true
                }
            });
            return Ok(Lease { entry });
        }
        leases.retain(|_, lease| lease.strong_count() != 0);
        let entry = Arc::new(Entry {
            path: path.clone(),
            live: Arc::default(),
            ready: watch::channel(()).0,
            options: watch::channel(options).0,
            start: Once::new(),
            stop: self.inner.stop.child_token(),
        });
        leases.insert(path, Arc::downgrade(&entry));
        Ok(Lease { entry })
    }

    pub(super) fn start(&self, lease: &Lease) {
        let entry = &lease.entry;
        entry.start.call_once(|| {
            self.inner.tasks.spawn(self.inner.clone().run(
                entry.path.clone(),
                entry.live.clone(),
                entry.ready.clone(),
                entry.options.subscribe(),
                entry.stop.clone(),
            ));
        });
    }

    pub(super) async fn join(&self) {
        self.inner.tasks.close();
        self.inner.tasks.wait().await;
    }
}

impl Lease {
    pub(super) fn live(&self) -> &Arc<LiveCertificate> {
        &self.entry.live
    }

    pub(super) fn is_ready(&self) -> bool {
        self.entry.live.is_ready()
    }

    pub(super) async fn ready(&self) {
        let mut ready = self.entry.ready.subscribe();
        while !self.is_ready() {
            if ready.changed().await.is_err() {
                break;
            }
        }
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

impl Inner {
    async fn run(
        self: Arc<Self>,
        path: PathBuf,
        live: Arc<LiveCertificate>,
        ready: watch::Sender<()>,
        mut options: watch::Receiver<Requested>,
        stop: CancellationToken,
    ) {
        let domains = options.borrow().domains.clone();
        let label = domains.join(", ");
        let mut renew_at = SystemTime::UNIX_EPOCH;
        match tokio::fs::read(&path).await {
            Ok(bytes) => match serde_json::from_slice::<Pem>(&bytes)
                .context("read ACME certificate cache")
                .and_then(|pem| pem.validate(&domains))
            {
                Ok((key, renew)) => {
                    live.publish(key);
                    ready.send_replace(());
                    renew_at = renew;
                }
                Err(error) => log::debug!("ACME {label}: certificate cache: {error:#}"),
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => log::warn!("ACME {label}: read certificate cache: {error}"),
        }
        let mut retry = Duration::from_secs(5);
        loop {
            let wait = renew_at
                .duration_since(SystemTime::now())
                .unwrap_or_default();
            if !wait.is_zero() {
                tokio::select! {
                    _ = stop.cancelled() => return,
                    _ = sleep(wait.min(Duration::from_secs(86400))) => continue,
                }
            }
            let request = options.borrow_and_update().clone();
            let attempt = async {
                let _permit = self.orders.acquire().await?;
                let pem = timeout(Duration::from_secs(600), self.issue(&request))
                    .await
                    .context("ACME order timed out")??;
                let (key, renew) = pem.validate(&domains)?;
                store_json(path.clone(), serde_json::to_vec(&pem)?).await?;
                Ok::<_, anyhow::Error>((key, renew))
            };
            let result = tokio::select! {
                _ = stop.cancelled() => return,
                result = attempt => result,
            };
            match result {
                Ok((key, renew)) => {
                    live.publish(key);
                    ready.send_replace(());
                    renew_at = renew.max(SystemTime::now() + Duration::from_secs(5));
                    retry = Duration::from_secs(5);
                    log::info!("ACME certificate ready for {label}");
                }
                Err(error) => {
                    log::warn!("ACME {label}: {error:#}. Retrying in {}s", retry.as_secs());
                    tokio::select! {
                        _ = stop.cancelled() => return,
                        _ = options.changed() => {},
                        _ = sleep(retry) => {},
                    }
                    retry = (retry * 2).min(Duration::from_secs(3600));
                }
            }
        }
    }
}

impl Pem {
    fn validate(&self, domains: &[String]) -> Result<(Certificate, SystemTime)> {
        use x509_parser::prelude::{GeneralName, parse_x509_certificate};

        let leaf = rustls_pemfile::certs(&mut self.chain.as_bytes())
            .next()
            .transpose()?
            .context("ACME returned no leaf certificate")?;
        let (_, leaf) = parse_x509_certificate(leaf.as_ref())
            .map_err(|_| anyhow::anyhow!("invalid ACME leaf certificate"))?;
        ensure!(
            leaf.validity().is_valid(),
            "ACME certificate is outside its validity period"
        );
        let names = leaf
            .subject_alternative_name()?
            .context("ACME certificate has no SAN")?;
        for name in domains {
            ensure!(names.value.general_names.iter().any(|value| {
                matches!(value, GeneralName::DNSName(domain) if domain.eq_ignore_ascii_case(name))
            }), "ACME certificate is missing requested domain {name}");
        }
        let expires = leaf.validity().not_after.timestamp();
        let lifetime = expires.saturating_sub(leaf.validity().not_before.timestamp());
        let expires = UNIX_EPOCH + Duration::from_secs(u64::try_from(expires)?);
        let renew = expires - Duration::from_secs(u64::try_from(lifetime / 3)?.max(1));
        Ok((
            Certificate::from_pem(&self.chain, &self.key, expires)?,
            renew,
        ))
    }
}

fn email(value: Option<&str>) -> Result<Option<String>> {
    let value = value.map(str::trim).filter(|value| !value.is_empty());
    if let Some(value) = value {
        ensure!(
            value.contains('@')
                && !value.chars().any(char::is_whitespace)
                && !value.chars().any(char::is_control),
            "invalid ACME email address"
        );
    }
    Ok(value.map(str::to_owned))
}

async fn store_json(path: PathBuf, data: Vec<u8>) -> Result<()> {
    tokio::task::spawn_blocking(move || {
        let parent = path.parent().context("missing ACME storage directory")?;
        std::fs::create_dir_all(parent)?;
        let mut file = tempfile::NamedTempFile::new_in(parent)?;
        file.write_all(&data)?;
        file.as_file().sync_all()?;
        file.persist(&path)
            .with_context(|| format!("store ACME state in {}", path.display()))?;
        #[cfg(unix)]
        std::fs::File::open(parent)?.sync_all()?;
        Ok(())
    })
    .await?
}
