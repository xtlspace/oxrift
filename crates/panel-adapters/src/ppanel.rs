mod config;
mod policy;

use std::{collections::BTreeMap, net::IpAddr, sync::Arc, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use proxy_config::PanelCertificateFiles;
use reqwest::{Client, Method, Proxy, RequestBuilder, Response, StatusCode, Url, header};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::{
    Node, TrafficError, Update, UserList,
    http::{INLINE_DECODE_LIMIT, read_body},
    users::UserResponse,
};

const CAPABILITY: &str = "X-PPanel-Capabilities";
const LISTENER_REVISION: &str = "X-PPanel-Listener-Revision";
const LISTENER_ROLLBACK: &str = "X-PPanel-Listener-Rollback";
const LISTENER_ID_V1: &str = "listener-id-v1";
const REPORT_ID: &str = "Idempotency-Key";
const MAX_ONLINE_RECORDS: usize = 10_000;

pub struct Ppanel {
    url: Url,
    secret: String,
    client: Client,
    pulls: Semaphore,
    certificate_files: BTreeMap<String, PanelCertificateFiles>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct Generation {
    pub revision: u64,
    pub rollback: u64,
}

impl Generation {
    fn validate(self, previous: Self) -> Result<()> {
        ensure!(
            !(self.revision > 0 && self.rollback > 0)
                && self.revision <= i64::MAX as u64
                && self.rollback <= i64::MAX as u64,
            "invalid PPanel listener generation"
        );
        if self.revision > 0 {
            ensure!(
                self.revision >= previous.revision && self.revision > previous.rollback,
                "stale PPanel listener revision {}",
                self.revision
            );
        } else {
            ensure!(
                self.rollback >= previous.rollback
                    && (previous.revision == 0 || self.rollback > previous.revision),
                "PPanel listener mode changed without an explicit newer rollback"
            );
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Listener {
    pub protocol: String,
    pub id: Option<Uuid>,
    pub revision: u64,
}

impl Listener {
    pub fn key(&self) -> String {
        match self.id {
            Some(id) => id.to_string(),
            None => format!("legacy/{}", self.protocol),
        }
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.revision <= i64::MAX as u64,
            "invalid PPanel listener revision"
        );
        ensure!(
            (self.revision > 0) == self.id.is_some(),
            "incomplete PPanel listener identity"
        );
        ensure!(
            !self.protocol.is_empty()
                && self
                    .protocol
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'),
            "invalid PPanel protocol name"
        );
        if let Some(id) = self.id {
            ensure!(
                id.get_version_num() == 4 && id.get_variant() == uuid::Variant::RFC4122,
                "invalid PPanel listener UUID"
            );
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct Assigned {
    pub listener: Listener,
    pub node: Arc<Node>,
    pub certificate_slot: Option<String>,
}

#[derive(Clone)]
pub struct Snapshot {
    pub generation: Generation,
    pub listeners: Vec<Assigned>,
    pub pull: Duration,
    pub push: Duration,
}

#[derive(Deserialize)]
struct Envelope<T> {
    code: u16,
    data: T,
}

#[derive(Deserialize)]
struct Ack {
    code: u16,
}

#[derive(Serialize)]
struct OnlineUser {
    uid: u64,
    ip: IpAddr,
}

#[derive(Serialize)]
struct OnlineReport<'a> {
    users: &'a [OnlineUser],
}

#[derive(Deserialize)]
pub struct DeviceDecision {
    pub allowed: bool,
    pub ttl_seconds: u64,
}

#[derive(Clone, Copy, Serialize)]
pub struct Status {
    pub cpu: f64,
    pub mem: f64,
    pub disk: f64,
    pub updated_at: u64,
}

#[derive(Serialize)]
struct InstanceStatus<'a> {
    #[serde(flatten)]
    machine: Status,
    listener_revision: u64,
    listener_certificates: &'a BTreeMap<Uuid, String>,
}

impl Ppanel {
    pub fn new(
        url: &str,
        secret: String,
        proxy: Option<Proxy>,
        certificate_files: BTreeMap<String, PanelCertificateFiles>,
    ) -> Result<Self> {
        let url =
            Url::parse(&format!("{}/", url.trim_end_matches('/'))).context("invalid PPanel URL")?;
        ensure!(
            matches!(url.scheme(), "http" | "https")
                && url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none(),
            "invalid PPanel base URL"
        );
        ensure!(!secret.is_empty(), "PPanel secret key is empty");
        let mut builder = Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never());
        if let Some(proxy) = proxy {
            builder = builder.proxy(proxy);
        }
        Ok(Self {
            url,
            secret,
            client: builder.build()?,
            pulls: Semaphore::new(16),
            certificate_files,
        })
    }

    pub fn url(&self) -> &str {
        self.url.as_str()
    }

    fn request(&self, method: Method, path: &str) -> Result<RequestBuilder> {
        Ok(self
            .client
            .request(method, self.url.join(path)?)
            .query(&[("secret_key", &self.secret)])
            .header(header::ACCEPT, "application/json"))
    }

    fn listener_request(
        &self,
        method: Method,
        server: u64,
        scope: &Listener,
        action: &str,
    ) -> Result<RequestBuilder> {
        scope.validate()?;
        let legacy = match action {
            "users" => "user",
            "traffic" => "push",
            other => other,
        };
        match scope.id {
            Some(id) => Ok(self
                .request(
                    method,
                    &format!("v2/server/{server}/listeners/{id}/{action}"),
                )?
                .header(LISTENER_REVISION, scope.revision.to_string())),
            None => Ok(self
                .request(method, &format!("v1/server/{legacy}"))?
                .query(&[
                    ("server_id", server.to_string()),
                    ("protocol", scope.protocol.clone()),
                ])),
        }
    }

    pub async fn discover(
        &self,
        server: u64,
        current: Generation,
        etag: Option<&str>,
    ) -> Result<Update<Snapshot>> {
        let request = self
            .request(Method::GET, &format!("v2/server/{server}"))?
            .header(CAPABILITY, LISTENER_ID_V1);
        let response = conditional(request, etag)
            .send()
            .await
            .map_err(reqwest::Error::without_url)?;
        let negotiated = matches_header(&response, CAPABILITY, LISTENER_ID_V1);
        let rollback = if negotiated {
            response
                .headers()
                .get(LISTENER_ROLLBACK)
                .map(|value| value.to_str()?.parse::<u64>().map_err(anyhow::Error::from))
                .transpose()?
                .unwrap_or(0)
        } else {
            0
        };
        if response.status() == StatusCode::NOT_MODIFIED {
            ensure!(etag.is_some(), "unexpected PPanel config 304");
            ensure!(
                current.revision == 0 || negotiated,
                "PPanel omitted capability on conditional response"
            );
            if current.rollback != rollback {
                // A roll-back may change only response headers. Read the new full snapshot.
                return Box::pin(self.discover(server, current, None)).await;
            }
            return Ok(Update::Unchanged);
        }
        check_status(&response)?;
        let etag = header_value(&response, header::ETAG);
        let reply: Envelope<config::ServerConfig> = json(response).await?;
        check_code(reply.code)?;
        let generation = Generation {
            revision: reply.data.listener_revision,
            rollback,
        };
        generation.validate(current)?;
        ensure!(
            generation.revision == 0 || negotiated,
            "PPanel did not confirm listener-id-v1"
        );
        let value = reply
            .data
            .decode(server, generation, &self.certificate_files)
            .await?;
        Ok(Update::Changed { value, etag })
    }

    pub async fn users(
        &self,
        server: u64,
        scope: &Listener,
        etag: Option<&str>,
    ) -> Result<Update<UserList>> {
        let _permit = self.pulls.acquire().await?;
        let request = self.listener_request(Method::GET, server, scope, "users")?;
        let response = conditional(request, etag)
            .send()
            .await
            .map_err(reqwest::Error::without_url)?;
        if response.status() == StatusCode::NOT_MODIFIED {
            ensure!(etag.is_some(), "unexpected PPanel user 304");
            return Ok(Update::Unchanged);
        }
        check_status(&response)?;
        let etag = header_value(&response, header::ETAG);
        let value: UserResponse = json(response).await?;
        Ok(Update::Changed {
            value: value.users,
            etag,
        })
    }

    pub async fn traffic(
        &self,
        server: u64,
        scope: &Listener,
        key: Uuid,
        traffic: &BTreeMap<u64, [u64; 2]>,
    ) -> Result<(), TrafficError> {
        let traffic: Vec<_> = traffic.iter().map(|(&uid, &[upload, download])|
            serde_json::json!({ "uid": uid, "upload": upload, "download": download })).collect();
        let request = self
            .listener_request(Method::POST, server, scope, "traffic")
            .map_err(TrafficError::NotApplied)?
            .header(REPORT_ID, key.to_string())
            .json(&serde_json::json!({ "traffic": traffic }))
            .build()
            .map_err(|e| TrafficError::NotApplied(e.without_url().into()))?;
        let response = self.client.execute(request).await.map_err(|e| {
            let connect = e.is_connect();
            let error = e.without_url().into();
            if connect {
                TrafficError::NotApplied(error)
            } else {
                TrafficError::Unconfirmed(error)
            }
        })?;
        let status = response.status();
        if status != StatusCode::OK {
            let error = anyhow::anyhow!("PPanel traffic HTTP {status}");
            return Err(match status {
                StatusCode::BAD_REQUEST
                | StatusCode::UNAUTHORIZED
                | StatusCode::FORBIDDEN
                | StatusCode::NOT_FOUND
                | StatusCode::UNPROCESSABLE_ENTITY => TrafficError::NotApplied(error),
                _ => TrafficError::Unconfirmed(error),
            });
        }
        if scope.id.is_some() && !matches_header(&response, REPORT_ID, &key.to_string()) {
            return Err(TrafficError::Unconfirmed(anyhow::anyhow!(
                "PPanel did not return the batch receipt"
            )));
        }
        let ack: Ack = json(response).await.map_err(TrafficError::Unconfirmed)?;
        if scope.id.is_some() && ack.code != 200 {
            return Err(TrafficError::Unconfirmed(anyhow::anyhow!(
                "PPanel batch receipt code {}",
                ack.code
            )));
        }
        check_code(ack.code).map_err(TrafficError::Unconfirmed)
    }

    pub async fn online(
        &self,
        server: u64,
        scope: &Listener,
        users: &BTreeMap<u64, Vec<IpAddr>>,
    ) -> Result<()> {
        let mut records = users
            .iter()
            .flat_map(|(&uid, ips)| ips.iter().copied().map(move |ip| OnlineUser { uid, ip }));
        let mut batch = Vec::new();
        loop {
            batch.extend(records.by_ref().take(MAX_ONLINE_RECORDS));
            if batch.is_empty() {
                return Ok(());
            }
            let request = self.listener_request(Method::POST, server, scope, "online")?;
            acknowledged(request.json(&OnlineReport { users: &batch })).await?;
            batch.clear();
        }
    }

    pub async fn device(
        &self,
        server: u64,
        scope: &Listener,
        uid: u64,
        ip: IpAddr,
    ) -> Result<DeviceDecision> {
        let response = self
            .listener_request(Method::POST, server, scope, "device")?
            .timeout(Duration::from_secs(5))
            .json(&serde_json::json!({ "uid": uid, "ip": ip }))
            .send()
            .await
            .map_err(reqwest::Error::without_url)?;
        if matches!(
            response.status(),
            StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE
        ) {
            let delay = response
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(1)
                .clamp(1, 60);
            return Ok(DeviceDecision {
                allowed: false,
                ttl_seconds: delay,
            });
        }
        check_status(&response)?;
        let decision: DeviceDecision = json(response).await?;
        ensure!(
            (1..=86400).contains(&decision.ttl_seconds),
            "invalid PPanel device lease TTL"
        );
        Ok(decision)
    }

    pub async fn instance_status(
        &self,
        server: u64,
        revision: u64,
        status: Status,
        pins: &BTreeMap<Uuid, String>,
    ) -> Result<()> {
        let request = self.request(Method::POST, &format!("v2/server/{server}/status"))?;
        acknowledged(request.json(&InstanceStatus {
            machine: status,
            listener_revision: revision,
            listener_certificates: pins,
        }))
        .await
    }

    pub async fn legacy_status(
        &self,
        server: u64,
        scope: &Listener,
        status: Status,
        pin: Option<&str>,
    ) -> Result<()> {
        ensure!(
            scope.id.is_none(),
            "PPanel legacy status requires a protocol scope"
        );
        let mut request = self.listener_request(Method::POST, server, scope, "status")?;
        if let Some(pin) = pin {
            request = request.header("X-Node-Certificate-SHA256", pin);
        }
        acknowledged(request.json(&status)).await
    }
}

fn conditional(mut request: RequestBuilder, etag: Option<&str>) -> RequestBuilder {
    if let Some(etag) = etag {
        request = request.header(header::IF_NONE_MATCH, etag);
    }
    request
}

fn header_value(response: &Response, name: header::HeaderName) -> Option<String> {
    response
        .headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

fn matches_header(response: &Response, header: &str, expected: &str) -> bool {
    response.headers().get(header).and_then(|v| v.to_str().ok()) == Some(expected)
}

fn check_status(response: &Response) -> Result<()> {
    ensure!(
        response.status() == StatusCode::OK,
        "PPanel returned HTTP {}",
        response.status()
    );
    Ok(())
}

fn check_code(code: u16) -> Result<()> {
    if matches!(code, 0 | 200) {
        Ok(())
    } else {
        bail!("PPanel returned business code {code}")
    }
}

async fn acknowledged(request: RequestBuilder) -> Result<()> {
    let response = request.send().await.map_err(reqwest::Error::without_url)?;
    check_status(&response)?;
    let ack: Ack = json(response).await?;
    check_code(ack.code)
}

async fn json<T: DeserializeOwned + Send + 'static>(response: Response) -> Result<T> {
    let bytes = read_body(response).await?;
    let large = bytes.len() > INLINE_DECODE_LIMIT;
    let parse = move || {
        serde_json::from_slice(&bytes).map_err(|e| {
            anyhow::anyhow!(
                "invalid PPanel response at line {}, column {}",
                e.line(),
                e.column()
            )
        })
    };
    if large {
        tokio::task::spawn_blocking(parse).await?
    } else {
        parse()
    }
}
