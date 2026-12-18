use anyhow::{Context, Result, bail, ensure};
use proxy_config::{
    MultiplexInbound, MultiplexProtocol, PanelCertificateFiles, vless_encryption::EncryptionProfile,
};
use serde::Deserialize;
use serde_json::Value;

use crate::{
    Node, NodeSecurity, PemIdentity, TlsIdentity,
    node::{BaseConfig, NodeOptions, NodeSettings},
};

#[derive(Deserialize)]
pub(super) struct NodeResponse {
    #[serde(flatten)]
    settings: NodeSettings,
    version: Option<u8>,
    transport: Option<String>,
    decryption: Option<String>,
    plugin: Option<String>,
    host: Option<String>,
    server_name: Option<String>,
    cert_config: Option<Certificate>,
    multiplex: Option<Multiplex>,
    #[serde(default)]
    accept_proxy_protocol: bool,
    #[serde(default)]
    routes: Value,
    #[serde(default)]
    custom_outbounds: Value,
    #[serde(default)]
    custom_routes: Value,
    #[serde(default)]
    custom_route_rules: Value,
    #[serde(default, deserialize_with = "crate::routing::deserialize")]
    oxrift_routing: Option<crate::RoutingPolicy>,
    base_config: BaseConfig,
}

#[derive(Deserialize)]
struct Certificate {
    cert_mode: Option<String>,
    mode: Option<String>,
    domain: Option<String>,
    dns_provider: Option<String>,
    #[serde(default)]
    dns_env: Value,
    email: Option<String>,
    cert_content: Option<String>,
    key_content: Option<String>,
}

impl Certificate {
    fn mode(&self) -> &str {
        self.cert_mode
            .as_deref()
            .or(self.mode.as_deref())
            .unwrap_or("none")
    }
}

#[derive(Deserialize)]
struct Multiplex {
    #[serde(default)]
    enabled: bool,
    protocol: Option<String>,
    #[serde(default)]
    padding: bool,
    max_streams: Option<usize>,
    brutal: Option<Brutal>,
}

#[derive(Deserialize)]
struct Brutal {
    #[serde(default)]
    enabled: bool,
}

impl NodeResponse {
    pub(super) async fn decode(mut self, local: Option<&PanelCertificateFiles>) -> Result<Node> {
        for (name, rules) in [
            ("routes", &self.routes),
            ("custom_routes", &self.custom_routes),
            ("custom_route_rules", &self.custom_route_rules),
            ("custom_outbounds", &self.custom_outbounds),
        ] {
            ensure!(
                rules.is_null() || rules.as_array().is_some_and(Vec::is_empty),
                "Xboard {name} is not supported; use oxrift_routing"
            );
        }
        ensure!(
            !self.accept_proxy_protocol
                && self
                    .settings
                    .network_settings
                    .get("acceptProxyProtocol")
                    .and_then(Value::as_bool)
                    != Some(true)
                && self
                    .settings
                    .network_settings
                    .get("accept_proxy_protocol")
                    .and_then(Value::as_bool)
                    != Some(true),
            "Xboard PROXY protocol is not supported"
        );
        ensure!(
            self.plugin
                .as_deref()
                .is_none_or(|name| matches!(name, "" | "none")),
            "Xboard Shadowsocks plugins are not supported"
        );
        match self.settings.protocol.as_str() {
            "hysteria" | "hysteria2" => {
                ensure!(
                    self.version == Some(2)
                        || self.settings.protocol == "hysteria2" && self.version.is_none(),
                    "Xboard Hysteria requires version 2"
                );
                self.settings.protocol = "hysteria2".into();
                self.settings.tls = Some(1);
            }
            "tuic" => {
                ensure!(
                    self.version.is_none_or(|v| v == 5),
                    "Xboard TUIC requires version 5"
                );
                self.settings.tls = Some(1);
            }
            "anytls" => self.settings.tls = Some(1),
            "trojan"
                if self.settings.tls.unwrap_or(0) == 0
                    && (local.is_some()
                        || self
                            .cert_config
                            .as_ref()
                            .is_some_and(|config| config.mode() != "none")) =>
            {
                self.settings.tls = Some(1);
            }
            "mieru" => {
                self.settings.network = self
                    .transport
                    .take()
                    .map(|network| network.to_ascii_lowercase());
            }
            _ => {}
        }
        ensure!(
            self.settings
                .tls_settings
                .pointer("/ech/enabled")
                .and_then(Value::as_bool)
                != Some(true),
            "Xboard ECH is not supported"
        );
        ensure!(
            !matches!(self.settings.network.as_deref(), Some("tcp" | "raw"))
                || self
                    .settings
                    .network_settings
                    .pointer("/header/type")
                    .and_then(Value::as_str)
                    .is_none_or(|header| matches!(header, "" | "none")),
            "Xboard TCP header obfuscation is not supported"
        );
        if self.settings.network.as_deref() == Some("splithttp") {
            self.settings.network = Some("xhttp".into());
        }
        if matches!(self.settings.protocol.as_str(), "vless" | "trojan")
            && self.settings.tls == Some(2)
        {
            self.normalize_reality()?;
        }
        let security = if self.settings.tls == Some(1) {
            Some(NodeSecurity::Tls(self.certificate(local).await?))
        } else {
            None
        };
        let decryption = match self.decryption.as_deref() {
            None | Some("" | "none") => None,
            Some(profile) if self.settings.protocol == "vless" => {
                EncryptionProfile::inbound(profile).context("invalid Xboard VLESS decryption")?
            }
            Some(_) => bail!("Xboard decryption requires VLESS"),
        };
        let multiplex = self
            .multiplex
            .filter(|settings| settings.enabled)
            .map(Multiplex::decode)
            .transpose()?;
        self.settings.decode(NodeOptions {
            base: self.base_config,
            decryption,
            multiplex,
            routing: self.oxrift_routing,
            tuic: None,
            security,
        })
    }

    fn normalize_reality(&mut self) -> Result<()> {
        let settings = self
            .settings
            .tls_settings
            .as_object_mut()
            .context("Xboard REALITY tls_settings must be an object")?;
        for (singular, plural) in [("short_id", "short_ids"), ("server_name", "server_names")] {
            if !settings.contains_key(plural)
                && let Some(values @ Value::Array(_)) = settings.get(singular)
            {
                settings.insert(plural.into(), values.clone());
            }
        }
        let missing_target = ["dest", "target"].iter().all(|name| {
            settings
                .get(*name)
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
        });
        if missing_target {
            let name = settings
                .get("server_name")
                .and_then(Value::as_str)
                .or_else(|| {
                    settings
                        .get("server_names")
                        .and_then(Value::as_array)?
                        .first()?
                        .as_str()
                })
                .filter(|name| !name.is_empty())
                .context("Xboard REALITY requires dest or server_name")?;
            settings.insert("target".into(), Value::String(name.to_owned()));
        }
        Ok(())
    }

    async fn certificate(&self, local: Option<&PanelCertificateFiles>) -> Result<TlsIdentity> {
        if let Some(files) = local {
            return TlsIdentity::from_files(files).await;
        }
        let config = self
            .cert_config
            .as_ref()
            .context("Xboard TLS requires cert_config or a local tls_certificates entry")?;
        match config.mode() {
            "content" => {
                let certificate = config
                    .cert_content
                    .as_ref()
                    .filter(|pem| !pem.is_empty())
                    .context("missing Xboard cert_config.cert_content")?
                    .clone();
                let private_key = config
                    .key_content
                    .as_ref()
                    .filter(|pem| !pem.is_empty())
                    .context("missing Xboard cert_config.key_content")?
                    .clone();
                Ok(TlsIdentity::Pem(PemIdentity {
                    certificate,
                    private_key,
                }))
            }
            "self" => {
                let server_name = [
                    config.domain.as_deref(),
                    self.server_name.as_deref(),
                    self.settings
                        .tls_settings
                        .get("server_name")
                        .and_then(Value::as_str),
                    self.host.as_deref(),
                ]
                .into_iter()
                .flatten()
                .find(|name| !name.is_empty());
                Ok(TlsIdentity::SelfSigned {
                    server_names: server_name.into_iter().map(str::to_owned).collect(),
                })
            }
            mode @ ("http" | "dns") => {
                let domain = [
                    config.domain.as_deref(),
                    self.server_name.as_deref(),
                    self.settings
                        .tls_settings
                        .get("server_name")
                        .and_then(Value::as_str),
                    self.host.as_deref(),
                ]
                .into_iter()
                .flatten()
                .find(|name| !name.trim().is_empty());
                crate::acme::panel_request(
                    mode,
                    domain,
                    config.dns_provider.as_deref(),
                    &config.dns_env,
                    config.email.as_deref(),
                )
            }
            "file" | "none" => {
                bail!(
                    "Xboard TLS cert mode {} requires a local tls_certificates entry",
                    config.mode()
                )
            }
            _ => bail!("unsupported Xboard cert_config.cert_mode"),
        }
    }
}

impl Multiplex {
    fn decode(self) -> Result<MultiplexInbound> {
        ensure!(
            !self.brutal.is_some_and(|settings| settings.enabled),
            "Xboard multiplex Brutal is not supported"
        );
        let protocols = match self.protocol.as_deref() {
            None | Some("") => None,
            Some("h2mux") => Some(vec![MultiplexProtocol::H2mux]),
            Some("smux") => Some(vec![MultiplexProtocol::Smux]),
            Some("yamux") => Some(vec![MultiplexProtocol::Yamux]),
            _ => bail!("unsupported Xboard multiplex protocol"),
        };
        Ok(MultiplexInbound {
            enabled: true,
            protocols,
            max_streams_per_connection: self.max_streams.filter(|&n| n > 0),
            require_padding: self.padding,
        })
    }
}
