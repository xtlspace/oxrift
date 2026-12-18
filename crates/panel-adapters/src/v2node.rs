mod devices;
mod ingress;

use std::{collections::BTreeMap, net::IpAddr, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use proxy_config::vless_encryption::EncryptionProfile;
use proxy_config::{MultiplexInbound, PanelCertificateFiles};
use reqwest::{Client, Method, StatusCode, Url, header};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;

use crate::{
    Node, Panel, PanelFuture, RoutingPolicy, TrafficError, Update, UserList,
    http::{INLINE_DECODE_LIMIT, read_body},
    node::{BaseConfig, NodeOptions, NodeSettings},
    routing,
    users::UserResponse,
};

pub struct V2Node {
    devices: tokio::sync::Mutex<devices::Cache>,
    trusted_proxies: Option<proxy_config::TrustedProxies>,
    base: Url,
    token: String,
    client: Client,
    certificates: BTreeMap<String, PanelCertificateFiles>,
}

impl V2Node {
    pub fn origin(&self) -> String {
        self.base.origin().ascii_serialization()
    }

    pub fn new(
        url: &str,
        token: String,
        proxy: Option<reqwest::Proxy>,
        certificates: BTreeMap<String, PanelCertificateFiles>,
        trusted_proxies: Option<proxy_config::TrustedProxies>,
    ) -> Result<Self> {
        let base = Url::parse(url).context("invalid panel URL")?;
        let local = base.host_str().is_some_and(|host| {
            host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
        });
        ensure!(
            base.scheme() == "https" || local && base.scheme() == "http",
            "panel URL requires HTTPS"
        );
        ensure!(
            base.username().is_empty()
                && base.password().is_none()
                && base.query().is_none()
                && base.fragment().is_none(),
            "panel URL contains authentication or extra components"
        );
        ensure!(!token.is_empty(), "panel token is empty");
        let mut client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(Duration::from_secs(10));
        if let Some(proxy) = proxy {
            client = client.proxy(proxy);
        }
        let client = client.build()?;
        Ok(Self {
            devices: Default::default(),
            base,
            trusted_proxies,
            token,
            client,
            certificates,
        })
    }

    fn request(&self, id: u64, method: Method, path: &str) -> Result<reqwest::RequestBuilder> {
        let id = id.to_string();
        Ok(self.client.request(method, self.base.join(path)?).query(&[
            ("token", self.token.as_str()),
            ("node_type", "v2node"),
            ("node_id", id.as_str()),
        ]))
    }

    async fn get<T: DeserializeOwned + Send + 'static>(
        &self,
        id: u64,
        path: &str,
        etag: Option<&str>,
        msgpack: bool,
    ) -> Result<Update<T>> {
        let mut request = self.request(id, Method::GET, path)?;
        if path == CONFIG {
            request = request
                .query(routing::FORMATS)
                .query(&[("mkcp_format", "oxrift-v1"), ("tuic_format", "oxrift-v1")]);
        }
        if let Some(tag) = etag {
            request = request.header(header::IF_NONE_MATCH, tag);
        }
        if msgpack {
            request = request.header("X-Response-Format", "msgpack");
        }
        let response = request.send().await.map_err(reqwest::Error::without_url)?;
        if response.status() == StatusCode::NOT_MODIFIED {
            ensure!(etag.is_some(), "unexpected panel 304");
            return Ok(Update::Unchanged);
        }
        if path == CONFIG && response.status() == StatusCode::CONFLICT {
            bail!(
                "panel rejected the assigned routing policy for node {id} (HTTP 409); check the node's route assignment"
            );
        }
        ensure!(
            response.status().is_success(),
            "panel returned HTTP {}",
            response.status()
        );
        let etag = response
            .headers()
            .get(header::ETAG)
            .and_then(|value| value.to_str().ok())
            .map(|tag| tag.trim_matches('"').to_owned());
        let is_msgpack = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.contains("msgpack"));
        let body = read_body(response).await?;
        let value = if body.len() > INLINE_DECODE_LIMIT {
            tokio::task::spawn_blocking(move || decode(&body, is_msgpack)).await??
        } else {
            decode(&body, is_msgpack)?
        };
        Ok(Update::Changed { value, etag })
    }

    async fn post<T: Serialize>(&self, id: u64, path: &str, value: &T) -> Result<(), TrafficError> {
        let request = self
            .request(id, Method::POST, path)
            .map_err(TrafficError::NotApplied)?
            .json(value)
            .build()
            .map_err(|error| TrafficError::NotApplied(error.without_url().into()))?;
        let response = self.client.execute(request).await.map_err(|error| {
            let connect = error.is_connect();
            let error = error.without_url().into();
            if connect {
                TrafficError::NotApplied(error)
            } else {
                TrafficError::Unconfirmed(error)
            }
        })?;
        if !response.status().is_success() {
            let status = response.status();
            let error = anyhow::anyhow!("panel report HTTP {status}");
            return Err(match status {
                StatusCode::BAD_REQUEST
                | StatusCode::UNAUTHORIZED
                | StatusCode::FORBIDDEN
                | StatusCode::NOT_FOUND
                | StatusCode::METHOD_NOT_ALLOWED => TrafficError::NotApplied(error),
                _ => TrafficError::Unconfirmed(error),
            });
        }
        let result = async {
            let response: Value = serde_json::from_slice(&read_body(response).await?)
                .context("invalid report acknowledgement")?;
            ensure!(
                response.get("data").and_then(Value::as_bool) == Some(true),
                "panel report was not acknowledged"
            );
            Ok(())
        }
        .await;
        result.map_err(TrafficError::Unconfirmed)
    }
}

fn decode<T: DeserializeOwned>(bytes: &[u8], is_msgpack: bool) -> Result<T> {
    if is_msgpack {
        return rmp_serde::from_slice(bytes).context("invalid panel MessagePack");
    }
    #[derive(Deserialize)]
    struct Status {
        status: Option<Value>,
    }
    // Skip large fields during the status check and deserialize them directly into T.
    let status: Status = serde_json::from_slice(bytes).context("invalid panel JSON")?;
    ensure!(
        status.status.as_ref().and_then(Value::as_str) != Some("fail"),
        "panel refused the node request"
    );
    serde_json::from_slice(bytes).context("invalid panel response shape")
}

const CONFIG: &str = "/api/v2/server/config";
const USERS: &str = "/api/v1/server/UniProxy/user";
const TRAFFIC: &str = "/api/v1/server/UniProxy/push";
const ONLINE: &str = "/api/v1/server/UniProxy/alive";

impl Panel for V2Node {
    fn report_short_connections(&self) -> bool {
        true
    }

    fn device_counts(
        &self,
        id: u64,
        interval: Duration,
    ) -> Option<PanelFuture<'_, std::sync::Arc<proxy_core::users::DeviceCounts>>> {
        Some(Box::pin(self.refresh_devices(id, interval)))
    }
    fn node<'a>(&'a self, id: u64, etag: Option<&'a str>) -> PanelFuture<'a, Update<Node>> {
        Box::pin(async move {
            match self.get::<NodeResponse>(id, CONFIG, etag, false).await? {
                Update::Unchanged => Ok(Update::Unchanged),
                Update::Changed { value, etag } => Ok(Update::Changed {
                    value: value
                        .decode(
                            self.certificates.get(&id.to_string()),
                            self.trusted_proxies.as_ref(),
                        )
                        .await?,
                    etag,
                }),
            }
        })
    }

    fn users<'a>(&'a self, id: u64, etag: Option<&'a str>) -> PanelFuture<'a, Update<UserList>> {
        Box::pin(async move {
            match self.get::<UserResponse>(id, USERS, etag, true).await? {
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
        data: &'a BTreeMap<u64, [u64; 2]>,
    ) -> PanelFuture<'a, (), TrafficError> {
        Box::pin(async move { self.post(id, TRAFFIC, data).await })
    }

    fn online<'a>(&'a self, id: u64, data: &'a BTreeMap<u64, Vec<IpAddr>>) -> PanelFuture<'a, ()> {
        Box::pin(async move {
            let data: BTreeMap<_, Vec<_>> = data
                .iter()
                .map(|(uid, ips)| (uid, ips.iter().map(|ip| format!("{ip}_{id}")).collect()))
                .collect();
            self.post(id, ONLINE, &data)
                .await
                .map_err(|error| match error {
                    TrafficError::NotApplied(error) | TrafficError::Unconfirmed(error) => error,
                })
        })
    }
}

#[derive(Deserialize)]
struct NodeResponse {
    #[serde(flatten)]
    settings: NodeSettings,
    trusted_proxies: Option<proxy_config::TrustedProxies>,
    trusted_x_forwarded_for: Option<Vec<String>>,
    oxrift_tuic: Option<proxy_config::Congestion>,
    encryption: Option<String>,
    #[serde(default)]
    encryption_settings: Value,
    #[serde(default)]
    routes: Vec<Value>,
    #[serde(default, deserialize_with = "routing::deserialize")]
    oxrift_routing: Option<RoutingPolicy>,
    oxrift_multiplex: Option<MultiplexInbound>,
    base_config: Reporting,
}

#[derive(Deserialize)]
struct Reporting {
    #[serde(flatten)]
    base: BaseConfig,
    #[serde(default)]
    device_online_min_traffic: u64,
}

impl NodeResponse {
    async fn decode(
        self,
        local: Option<&PanelCertificateFiles>,
        proxies: Option<&proxy_config::TrustedProxies>,
    ) -> Result<Node> {
        // Only the node operator can authorize reading a local certificate and key.
        let security = if self.settings.tls == Some(1)
            && self
                .settings
                .tls_settings
                .get("cert_mode")
                .and_then(Value::as_str)
                == Some("file")
        {
            let files = local.context(
                "V2Node cert_mode=file requires a local tls_certificates entry for this node ID",
            )?;
            Some(crate::NodeSecurity::Tls(
                crate::TlsIdentity::from_files(files).await?,
            ))
        } else {
            None
        };
        let decryption = if self.settings.protocol == "vless" {
            vless_decryption(self.encryption.as_deref(), self.encryption_settings)?
        } else {
            None
        };
        ensure!(
            self.routes.is_empty(),
            "panel returned legacy Xray routes; assign an Oxrift routing policy"
        );
        let forwarding = ingress::forwarding(
            &self.settings,
            proxies
                .cloned()
                .or(self.trusted_proxies)
                .unwrap_or_default(),
            self.trusted_x_forwarded_for.unwrap_or_default(),
        )?;
        let allowed_sni = ingress::allowed_sni(&self.settings)?;
        let mut node = self.settings.decode(NodeOptions {
            base: self.base_config.base,
            decryption,
            multiplex: self.oxrift_multiplex,
            routing: self.oxrift_routing,
            tuic: self.oxrift_tuic,
            security,
        })?;
        node.forwarding = forwarding;
        node.allowed_sni = allowed_sni;
        node.online_min_bytes = self
            .base_config
            .device_online_min_traffic
            .saturating_mul(1000);
        Ok(node)
    }
}

#[derive(Deserialize)]
struct EncryptionSettings {
    mode: Option<String>,
    rtt: Option<String>,
    ticket: Option<String>,
    server_padding: Option<String>,
    private_key: Option<String>,
}

fn vless_decryption(scheme: Option<&str>, settings: Value) -> Result<Option<EncryptionProfile>> {
    match scheme.unwrap_or("none") {
        "" | "none" => return Ok(None),
        "mlkem768x25519plus" => {}
        _ => bail!("unsupported managed VLESS Encryption scheme"),
    }
    let settings: EncryptionSettings = serde_json::from_value(settings)
        .map_err(|_| anyhow::anyhow!("invalid managed VLESS encryption_settings"))?;
    let mode = settings.mode.as_deref().unwrap_or("native");
    let duration = match settings.rtt.as_deref() {
        Some("1rtt") => "0s",
        Some("0rtt") => settings.ticket.as_deref().unwrap_or("600s"),
        None => settings.ticket.as_deref().unwrap_or("0s"),
        _ => bail!("invalid managed VLESS Encryption RTT mode"),
    };
    let private_key = settings
        .private_key
        .context("missing managed VLESS Encryption private key")?;
    ensure!(
        !private_key.is_empty(),
        "empty managed VLESS Encryption private key"
    );
    let prefix = format!("mlkem768x25519plus.{mode}.{duration}");
    let specification = match settings
        .server_padding
        .as_deref()
        .filter(|padding| !padding.is_empty())
    {
        Some(padding) => format!("{prefix}.{padding}.{private_key}"),
        None => format!("{prefix}.{private_key}"),
    };
    EncryptionProfile::inbound(&specification)
        .context("invalid managed VLESS Encryption configuration")
}
