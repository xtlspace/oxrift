use std::{
    borrow::Cow,
    collections::{BTreeMap, HashSet},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use proxy_config::{
    MultiplexInbound, PanelCertificateFiles, Transport, vless_encryption::EncryptionProfile,
};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use super::{Assigned, Generation, Listener, Snapshot, policy};
use crate::{
    Node, NodeProtocol, NodeSecurity, RoutingPolicy, TlsIdentity,
    node::{BaseConfig, NodeOptions, NodeSettings},
};

#[derive(Deserialize)]
pub(super) struct ServerConfig {
    #[serde(default)]
    pub(super) listener_revision: u64,
    pull_interval: i64,
    push_interval: i64,
    traffic_report_threshold: Option<u64>,
    protocols: Vec<Protocol>,
    dns: Option<Vec<policy::DnsServer>>,
    block: Option<Vec<String>>,
    outbound: Option<Vec<policy::Proxy>>,
}

#[derive(Deserialize)]
#[serde(default)]
#[derive(Default)]
struct Protocol {
    #[serde(rename = "type")]
    kind: String,
    listener_id: Option<String>,
    certificate_slot: Option<String>,
    enable: bool,
    port: u16,
    version: u8,
    network: String,
    transport: String,
    security: String,
    sni: String,
    alpn: Vec<String>,
    cert_mode: String,
    cert_dns_provider: String,
    cert_dns_env: Value,
    reality_server_addr: String,
    reality_server_port: u16,
    reality_private_key: String,
    reality_short_id: String,
    path: String,
    service_name: String,
    host: String,
    cipher: String,
    server_key: String,
    encryption: String,
    encryption_mode: String,
    encryption_ticket: String,
    encryption_server_padding: String,
    encryption_private_key: String,
    flow: String,
    obfs: String,
    obfs_password: String,
    up_mbps: u64,
    down_mbps: u64,
    congestion_controller: String,
    reduce_rtt: bool,
    padding_scheme: String,
    xhttp_mode: String,
    xhttp_extra: String,
    multiplex: String,
    ech_enable: bool,
    accept_proxy_protocol: bool,
    uot: bool,
}

impl ServerConfig {
    pub(super) async fn decode(
        self,
        server: u64,
        generation: Generation,
        local: &BTreeMap<String, PanelCertificateFiles>,
    ) -> Result<Snapshot> {
        let interval = |seconds: i64| -> Result<Duration> {
            let interval = Duration::from_secs(if seconds > 0 { seconds as u64 } else { 60 });
            ensure!(
                tokio::time::Instant::now().checked_add(interval).is_some(),
                "PPanel interval is out of range"
            );
            Ok(interval)
        };
        let pull = interval(self.pull_interval)?;
        let push = interval(self.push_interval)?;
        let routing = policy::decode(self.dns, self.block, self.outbound)?;
        let mut listeners = Vec::new();
        let mut keys = HashSet::new();
        let mut ports = HashSet::new();
        for protocol in self.protocols.into_iter().filter(|p| p.enable) {
            let listener = protocol.scope(generation)?;
            let key = listener.key();
            ensure!(keys.insert(key.clone()), "duplicate PPanel listener {key}");
            let lookup = listener
                .id
                .map_or_else(|| listener.protocol.clone(), |id| id.to_string());
            let certificate = local.get(&format!("{server}/{lookup}"));
            let slot = protocol.certificate_slot.clone();
            let node = protocol
                .decode(
                    pull,
                    push,
                    self.traffic_report_threshold.unwrap_or(0),
                    routing.clone(),
                    certificate,
                )
                .await
                .with_context(|| format!("PPanel listener {key}"))?;
            let udp_only = matches!(
                node.protocol,
                NodeProtocol::Hysteria2 { .. } | NodeProtocol::Tuic(_)
            ) || matches!(node.transport, Transport::Mkcp(_) | Transport::Quic)
                || node.transport.is_xhttp_h3()
                || matches!(&node.protocol, NodeProtocol::Mieru(p) if p.network == proxy_config::MieruNetwork::Udp);
            let also_udp = matches!(
                node.protocol,
                NodeProtocol::ShadowsocksAead { .. } | NodeProtocol::Shadowsocks2022 { .. }
            );
            ensure!(
                ports.insert((udp_only, node.listen.port())),
                "duplicate PPanel listener port {}",
                node.listen
            );
            if also_udp {
                ensure!(
                    ports.insert((true, node.listen.port())),
                    "duplicate PPanel UDP port {}",
                    node.listen
                );
            }
            listeners.push(Assigned {
                listener,
                node: Arc::new(node),
                certificate_slot: slot,
            });
        }
        Ok(Snapshot {
            generation,
            listeners,
            pull,
            push,
        })
    }
}

impl Protocol {
    fn scope(&self, generation: Generation) -> Result<Listener> {
        let protocol = self.kind.trim().to_ascii_lowercase();
        let id = self
            .listener_id
            .as_ref()
            .map(|raw| -> Result<Uuid> {
                let id: Uuid = raw.parse().context("invalid PPanel listener UUID")?;
                ensure!(
                    raw == &id.to_string(),
                    "PPanel listener UUID is not canonical"
                );
                Ok(id)
            })
            .transpose()?;
        if let Some(slot) = &self.certificate_slot {
            ensure!(
                id.is_some() && (Some(slot) == self.listener_id.as_ref() || slot == &protocol),
                "invalid PPanel certificate slot"
            );
        }
        let scope = Listener {
            protocol,
            id,
            revision: generation.revision,
        };
        scope.validate()?;
        Ok(scope)
    }

    async fn decode(
        self,
        pull: Duration,
        push: Duration,
        threshold: u64,
        routing: Option<RoutingPolicy>,
        local: Option<&PanelCertificateFiles>,
    ) -> Result<Node> {
        ensure!(!self.ech_enable, "PPanel ECH is not supported");
        ensure!(
            !self.accept_proxy_protocol,
            "PPanel PROXY protocol is not supported"
        );
        ensure!(!self.uot, "PPanel-managed UoT is not supported");
        let kind = match self.kind.as_str() {
            "hysteria" | "hysteria2" => {
                ensure!(
                    self.version == 2 || self.kind == "hysteria2" && self.version == 0,
                    "PPanel Hysteria requires version 2"
                );
                "hysteria2"
            }
            "tuic" => {
                ensure!(
                    matches!(self.version, 0 | 5),
                    "PPanel TUIC requires version 5"
                );
                "tuic"
            }
            "shadowsocks" | "vmess" | "vless" | "trojan" | "anytls" | "mieru" => self.kind.as_str(),
            other => bail!("unsupported PPanel inbound {other}"),
        };
        let ss2022_key_len = match (kind, self.cipher.as_str()) {
            ("shadowsocks", "2022-blake3-aes-128-gcm") => Some(16),
            ("shadowsocks", "2022-blake3-aes-256-gcm") => Some(32),
            _ => None,
        };
        let server_key = if let Some(len) = ss2022_key_len {
            ensure!(
                self.server_key.len() == len,
                "PPanel Shadowsocks 2022 server_key must be {len} bytes"
            );
            Cow::Owned(STANDARD.encode(&self.server_key))
        } else {
            Cow::Borrowed(self.server_key.as_str())
        };
        let transport = match kind {
            "mieru" => {
                if self.network.is_empty() {
                    self.transport.to_ascii_lowercase()
                } else {
                    self.network.to_ascii_lowercase()
                }
            }
            "hysteria2" | "tuic" | "anytls" | "shadowsocks" => String::new(),
            _ => match self.transport.as_str() {
                "splithttp" => "xhttp".into(),
                other => other.to_owned(),
            },
        };
        let tls = match self.security.as_str() {
            "" | "none" if matches!(kind, "hysteria2" | "tuic" | "anytls") => 1,
            "" | "none" => 0,
            "tls" => 1,
            "reality" => 2,
            _ => bail!("unsupported PPanel security mode"),
        };
        let extra = if self.xhttp_extra.trim().is_empty() {
            Value::Null
        } else {
            let extra: Value =
                serde_json::from_str(&self.xhttp_extra).context("invalid PPanel xhttp_extra")?;
            ensure!(extra.is_object(), "PPanel xhttp_extra must be an object");
            extra
        };
        let tls_settings = if tls == 2 {
            json!({"dest": nonempty(&self.reality_server_addr).unwrap_or(&self.sni),
                "server_port": if self.reality_server_port == 0 { 443 } else { self.reality_server_port },
                "server_name": self.sni, "private_key": self.reality_private_key,
                "short_id": self.reality_short_id, "alpn": self.alpn})
        } else {
            json!({"alpn": self.alpn})
        };
        let security = if tls == 1 {
            Some(NodeSecurity::Tls(self.certificate(local).await?))
        } else {
            None
        };
        let obfs = if self.obfs.is_empty() && !self.obfs_password.is_empty() && kind == "hysteria2"
        {
            "salamander"
        } else {
            self.obfs.as_str()
        };
        let settings: NodeSettings = serde_json::from_value(json!({
            "protocol": kind, "server_port": self.port, "network": transport,
            "network_settings": { "path": nonempty(&self.path), "service_name": self.service_name,
                "host": nonempty(&self.host), "mode": nonempty(&self.xhttp_mode), "extra": extra },
            "tls": tls, "tls_settings": tls_settings, "flow": self.flow,
            "cipher": self.cipher, "server_key": server_key,
            "up_mbps": self.up_mbps, "down_mbps": self.down_mbps,
            "obfs": obfs, "obfs_password": self.obfs_password,
            "congestion_control": self.congestion_controller, "zero_rtt_handshake": self.reduce_rtt,
            "padding_scheme": nonempty(&self.padding_scheme)
        }))
        .map_err(|_| anyhow::anyhow!("invalid PPanel listener settings"))?;
        let decryption = self.decryption()?;
        let multiplex = match self.multiplex.as_str() {
            "" | "none" | "off" | "default" => None,
            "on" => Some(MultiplexInbound {
                enabled: true,
                protocols: None,
                max_streams_per_connection: None,
                require_padding: false,
            }),
            _ => bail!("unsupported PPanel multiplex mode"),
        };
        let mut node = settings.decode(NodeOptions {
            base: BaseConfig {
                pull_interval: pull.as_secs(),
                push_interval: push.as_secs(),
                node_report_min_traffic: 0,
            },
            decryption,
            multiplex,
            routing,
            tuic: None,
            security,
        })?;
        match &node.security {
            NodeSecurity::Tls(TlsIdentity::Pem(pem)) => {
                proxy_core::transport::Ingress::with_pem(
                    node.transport.clone(),
                    &pem.certificate,
                    &pem.private_key,
                    &[],
                )
                .context("invalid PPanel TLS certificate or key")?;
            }
            NodeSecurity::Reality {
                target,
                server_names,
                private_key,
                short_ids,
            } => {
                proxy_core::transport::Ingress::with_reality(
                    node.transport.clone(),
                    target,
                    server_names,
                    private_key,
                    short_ids,
                )
                .context("invalid PPanel REALITY settings")?;
            }
            _ => {}
        }
        node.report_min_bytes = threshold;
        node.push_interval = push.min(Duration::from_secs(60));
        Ok(node)
    }

    fn decryption(&self) -> Result<Option<EncryptionProfile>> {
        match self.encryption.as_str() {
            "" | "none" => return Ok(None),
            "mlkem768x25519plus" if self.kind == "vless" => {}
            _ => bail!("unsupported PPanel VLESS encryption"),
        }
        let ticket = self.encryption_ticket.trim();
        let ticket = match ticket.as_bytes().last() {
            None => "0s".into(),
            Some(b'0'..=b'9') => format!("{ticket}s"),
            _ => ticket.to_owned(),
        };
        let mode = nonempty(&self.encryption_mode).unwrap_or("native");
        let padding =
            nonempty(&self.encryption_server_padding).map_or(String::new(), |v| format!("{v}."));
        let profile = format!(
            "mlkem768x25519plus.{mode}.{ticket}.{padding}{}",
            self.encryption_private_key
        );
        EncryptionProfile::inbound(&profile).context("invalid PPanel VLESS encryption")
    }

    async fn certificate(&self, local: Option<&PanelCertificateFiles>) -> Result<TlsIdentity> {
        if self.cert_mode == "self" {
            let server_names = nonempty(&self.sni).map(str::to_owned).into_iter().collect();
            return Ok(TlsIdentity::SelfSigned { server_names });
        }
        if let Some(local) = local {
            return TlsIdentity::from_files(local).await;
        }
        if matches!(self.cert_mode.as_str(), "http" | "dns") {
            return crate::acme::panel_request(
                &self.cert_mode,
                nonempty(&self.sni),
                nonempty(&self.cert_dns_provider),
                &self.cert_dns_env,
                None,
            );
        }
        bail!("PPanel TLS mode requires a local tls_certificates entry or cert_mode self")
    }
}

pub(super) fn nonempty(value: &str) -> Option<&str> {
    (!value.trim().is_empty()).then_some(value.trim())
}
