mod config;
mod websocket;

pub use websocket::XboardEvent;

use std::{
    collections::{BTreeMap, HashSet},
    net::IpAddr,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use proxy_config::PanelCertificateFiles;
use reqwest::{Client, Method, Proxy, StatusCode, Url, header};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::sync::Semaphore;

use crate::{
    Node, Panel, PanelFuture, TrafficError, Update, UserList,
    http::{INLINE_DECODE_LIMIT, read_body},
    node::BaseConfig,
    users::UserResponse,
};

const MACHINE_NODES: &str = "api/v2/server/machine/nodes";
const MACHINE_STATUS: &str = "api/v2/server/machine/status";
const CONFIG: &str = "api/v2/server/config";
const USERS: &str = "api/v2/server/user";
const REPORT: &str = "api/v2/server/report";

pub struct Xboard {
    base: Url,
    machine_id: u64,
    token: String,
    certificates: BTreeMap<String, PanelCertificateFiles>,
    client: Client,
    pulls: Semaphore,
}

pub enum MachineNodes {
    Assigned {
        ids: Vec<u64>,
        pull: Duration,
        push: Duration,
    },
    Revoked,
}

#[derive(Deserialize)]
struct MachineResponse {
    nodes: Vec<MachineNode>,
    base_config: BaseConfig,
}

#[derive(Deserialize)]
struct MachineNode {
    id: u64,
}

#[derive(Clone, Copy, Serialize)]
pub struct MachineStatus {
    pub cpu: f64,
    pub mem: Usage,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub swap: Option<Usage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk: Option<Usage>,
}

#[derive(Clone, Copy, Serialize)]
pub struct Usage {
    pub total: u64,
    pub used: u64,
}

#[derive(Serialize)]
struct Auth<'a> {
    machine_id: u64,
    token: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    node_id: Option<u64>,
}

#[derive(Serialize)]
struct Payload<'a, T> {
    #[serde(flatten)]
    auth: Auth<'a>,
    #[serde(flatten)]
    content: T,
}

#[derive(Serialize)]
struct Traffic<'a> {
    traffic: &'a BTreeMap<u64, [u64; 2]>,
}

#[derive(Serialize)]
struct Online<'a> {
    alive: &'a BTreeMap<u64, Vec<IpAddr>>,
    online: BTreeMap<u64, usize>,
}

#[derive(Deserialize)]
struct Acknowledgement {
    data: bool,
}

impl Xboard {
    pub fn new(
        url: &str,
        machine_id: u64,
        token: String,
        certificates: BTreeMap<String, PanelCertificateFiles>,
        proxy: Option<Proxy>,
    ) -> Result<Self> {
        let base =
            Url::parse(&format!("{}/", url.trim_end_matches('/'))).context("invalid Xboard URL")?;
        ensure!(
            matches!(base.scheme(), "https" | "http") && base.host_str().is_some(),
            "Xboard URL requires HTTP or HTTPS and a host"
        );
        ensure!(
            base.username().is_empty()
                && base.password().is_none()
                && base.query().is_none()
                && base.fragment().is_none(),
            "Xboard URL contains authentication or extra components"
        );
        ensure!(machine_id > 0, "Xboard machine ID must be positive");
        ensure!(!token.is_empty(), "Xboard machine token is empty");
        let mut builder = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(Duration::from_secs(10));
        if let Some(proxy) = proxy {
            builder = builder.proxy(proxy);
        }
        Ok(Self {
            base,
            machine_id,
            token,
            certificates,
            client: builder.build()?,
            pulls: Semaphore::new(16),
        })
    }

    pub fn url(&self) -> &str {
        self.base.as_str()
    }

    fn auth(&self, node_id: Option<u64>) -> Auth<'_> {
        Auth {
            machine_id: self.machine_id,
            token: &self.token,
            node_id,
        }
    }

    pub async fn discover(&self) -> Result<MachineNodes> {
        let response = self
            .client
            .post(self.base.join(MACHINE_NODES)?)
            .header(header::ACCEPT, "application/json")
            .json(&self.auth(None))
            .send()
            .await
            .map_err(reqwest::Error::without_url)?;
        let status = response.status();
        if status == StatusCode::FORBIDDEN {
            #[derive(Deserialize)]
            struct Rejection {
                message: String,
            }
            let rejected = serde_json::from_slice::<Rejection>(&read_body(response).await?);
            if rejected.is_ok_and(|reply| reply.message == "Machine not found or disabled") {
                return Ok(MachineNodes::Revoked);
            }
            anyhow::bail!("Xboard machine discovery HTTP {status}");
        }
        ensure!(
            status == StatusCode::OK,
            "Xboard machine discovery HTTP {status}"
        );
        let value: MachineResponse = decode(response).await.context("Xboard machine node list")?;
        let mut ids = Vec::with_capacity(value.nodes.len());
        let mut seen = HashSet::with_capacity(value.nodes.len());
        for node in value.nodes {
            ensure!(
                node.id > 0 && seen.insert(node.id),
                "Xboard returned an invalid or duplicate node ID"
            );
            ids.push(node.id);
        }
        let interval = |seconds| Duration::from_secs(if seconds == 0 { 60 } else { seconds });
        let pull = interval(value.base_config.pull_interval);
        let push = interval(value.base_config.push_interval);
        let now = tokio::time::Instant::now();
        ensure!(
            now.checked_add(pull).is_some() && now.checked_add(push).is_some(),
            "Xboard machine interval is out of range"
        );
        Ok(MachineNodes::Assigned { ids, pull, push })
    }

    pub async fn machine_status(&self, status: MachineStatus) -> Result<()> {
        self.post(None, MACHINE_STATUS, status)
            .await
            .map_err(report_error)
    }

    async fn get<T: DeserializeOwned + Send + 'static>(
        &self,
        node: u64,
        path: &str,
        etag: Option<&str>,
    ) -> Result<Update<T>> {
        let _permit = self
            .pulls
            .acquire()
            .await
            .expect("Xboard semaphore is never closed");
        let mut request = self
            .client
            .get(self.base.join(path)?)
            .header(header::ACCEPT, "application/json")
            .query(&self.auth(Some(node)));
        if path == CONFIG {
            request = request.query(crate::routing::FORMATS);
        }
        if let Some(etag) = etag {
            request = request.header(header::IF_NONE_MATCH, etag);
        }
        let response = request.send().await.map_err(reqwest::Error::without_url)?;
        if response.status() == StatusCode::NOT_MODIFIED {
            ensure!(etag.is_some(), "unexpected Xboard 304");
            return Ok(Update::Unchanged);
        }
        ensure!(
            path != CONFIG || response.status() != StatusCode::CONFLICT,
            "Xboard rejected the routing policy for node {node} (HTTP 409); check the node's route assignment"
        );
        ensure!(
            response.status() == StatusCode::OK,
            "Xboard returned HTTP {}",
            response.status()
        );
        let etag = response
            .headers()
            .get(header::ETAG)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        Ok(Update::Changed {
            value: decode(response).await?,
            etag,
        })
    }

    async fn post<T: Serialize>(
        &self,
        node: Option<u64>,
        path: &str,
        content: T,
    ) -> Result<(), TrafficError> {
        let url = self
            .base
            .join(path)
            .map_err(|error| TrafficError::NotApplied(error.into()))?;
        let request = self
            .client
            .request(Method::POST, url)
            .header(header::ACCEPT, "application/json")
            .json(&Payload {
                auth: self.auth(node),
                content,
            })
            .build()
            .map_err(|error| TrafficError::NotApplied(error.without_url().into()))?;
        let response = self.client.execute(request).await.map_err(|error| {
            let before_send = error.is_connect();
            let error = error.without_url().into();
            if before_send {
                TrafficError::NotApplied(error)
            } else {
                TrafficError::Unconfirmed(error)
            }
        })?;
        let status = response.status();
        if status != StatusCode::OK {
            let error = anyhow::anyhow!("Xboard report HTTP {status}");
            return Err(match status {
                StatusCode::BAD_REQUEST
                | StatusCode::UNAUTHORIZED
                | StatusCode::FORBIDDEN
                | StatusCode::NOT_FOUND
                | StatusCode::METHOD_NOT_ALLOWED
                | StatusCode::UNPROCESSABLE_ENTITY => TrafficError::NotApplied(error),
                _ => TrafficError::Unconfirmed(error),
            });
        }
        let reply: Acknowledgement = decode(response).await.map_err(TrafficError::Unconfirmed)?;
        if !reply.data {
            return Err(TrafficError::Unconfirmed(anyhow::anyhow!(
                "Xboard did not acknowledge the report"
            )));
        }
        Ok(())
    }
}

impl Panel for Xboard {
    fn node<'a>(&'a self, id: u64, etag: Option<&'a str>) -> PanelFuture<'a, Update<Node>> {
        Box::pin(async move {
            match self.get::<config::NodeResponse>(id, CONFIG, etag).await? {
                Update::Unchanged => Ok(Update::Unchanged),
                Update::Changed { value, etag } => {
                    let certificate = self.certificates.get(&id.to_string());
                    Ok(Update::Changed {
                        value: value.decode(certificate).await?,
                        etag,
                    })
                }
            }
        })
    }

    fn users<'a>(&'a self, id: u64, etag: Option<&'a str>) -> PanelFuture<'a, Update<UserList>> {
        Box::pin(async move {
            match self.get::<UserResponse>(id, USERS, etag).await? {
                Update::Unchanged => Ok(Update::Unchanged),
                Update::Changed { value, etag } => Ok(Update::Changed {
                    value: value.users,
                    etag,
                }),
            }
        })
    }

    fn traffic<'a>(
        &'a self,
        id: u64,
        traffic: &'a BTreeMap<u64, [u64; 2]>,
    ) -> PanelFuture<'a, (), TrafficError> {
        Box::pin(async move { self.post(Some(id), REPORT, Traffic { traffic }).await })
    }

    fn online<'a>(&'a self, id: u64, alive: &'a BTreeMap<u64, Vec<IpAddr>>) -> PanelFuture<'a, ()> {
        Box::pin(async move {
            let online = alive.iter().map(|(&id, ips)| (id, ips.len())).collect();
            self.post(Some(id), REPORT, Online { alive, online })
                .await
                .map_err(report_error)
        })
    }
}

fn report_error(error: TrafficError) -> anyhow::Error {
    match error {
        TrafficError::NotApplied(error) | TrafficError::Unconfirmed(error) => error,
    }
}

async fn decode<T: DeserializeOwned + Send + 'static>(response: reqwest::Response) -> Result<T> {
    let body = read_body(response).await?;
    let large = body.len() > INLINE_DECODE_LIMIT;
    let parse = move || {
        serde_json::from_slice::<T>(&body).map_err(|error| {
            anyhow::anyhow!(
                "invalid Xboard response JSON at line {}, column {}",
                error.line(),
                error.column()
            )
        })
    };
    if large {
        tokio::task::spawn_blocking(parse).await?
    } else {
        parse()
    }
}
