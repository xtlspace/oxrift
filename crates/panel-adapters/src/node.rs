mod certificates;
mod mkcp;

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use proxy_config::{Congestion, MultiplexInbound, Transport, vless_encryption::EncryptionProfile};
use serde::Deserialize;
use serde_json::Value;

use crate::{Node, NodeProtocol, NodeSecurity, RoutingPolicy};

pub(crate) struct NodeOptions {
    pub base: BaseConfig,
    pub decryption: Option<EncryptionProfile>,
    pub multiplex: Option<MultiplexInbound>,
    pub routing: Option<RoutingPolicy>,
    pub tuic: Option<Congestion>,
    pub security: Option<NodeSecurity>,
}

#[derive(Deserialize)]
pub(crate) struct NodeSettings {
    pub protocol: String,
    cipher: Option<String>,
    server_key: Option<String>,
    server_port: u16,
    listen_ip: Option<String>,
    pub network: Option<String>,
    #[serde(default, alias = "networkSettings")]
    pub network_settings: Value,
    pub tls: Option<u8>,
    #[serde(default)]
    pub tls_settings: Value,
    flow: Option<String>,
    up_mbps: Option<PanelBandwidth>,
    down_mbps: Option<PanelBandwidth>,
    ignore_client_bandwidth: Option<bool>,
    obfs: Option<String>,
    obfs_password: Option<String>,
    congestion_control: Option<String>,
    quic_congestion_control: Option<String>,
    zero_rtt_handshake: Option<bool>,
    #[serde(default)]
    padding_scheme: Value,
    user_hint_is_mandatory: Option<bool>,
    mtu: Option<u16>,
    pub traffic_pattern: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum PanelBandwidth {
    Number(f64),
    Text(String),
}

impl PanelBandwidth {
    fn value(self) -> Result<f64> {
        match self {
            Self::Number(value) => Ok(value),
            Self::Text(value) if value.is_empty() => Ok(0.0),
            Self::Text(value) => value.parse().context("invalid panel bandwidth"),
        }
    }
}

#[derive(Clone, Copy, Deserialize)]
pub(crate) struct BaseConfig {
    pub pull_interval: u64,
    pub push_interval: u64,
    #[serde(default)]
    pub(crate) node_report_min_traffic: u64,
}

fn decode_anytls_padding(value: Value) -> Result<Option<String>> {
    let text = match value {
        Value::Null => return Ok(None),
        Value::String(text) => text,
        Value::Array(_) => serde_json::from_value::<Vec<String>>(value)
            .context("invalid managed AnyTLS padding_scheme")?
            .join("\n"),
        _ => bail!("invalid managed AnyTLS padding_scheme"),
    };
    Ok((!text.is_empty()).then_some(text))
}

fn congestion(value: Option<&str>, default: Congestion) -> Result<Congestion> {
    match value {
        None | Some("") => Ok(default),
        Some("cubic") => Ok(Congestion::Cubic),
        Some("bbr") => Ok(Congestion::Bbr),
        Some("new_reno" | "reno" | "newreno") => Ok(Congestion::NewReno),
        Some(_) => bail!("unsupported managed QUIC congestion control"),
    }
}

impl NodeSettings {
    pub(crate) fn decode(self, options: NodeOptions) -> Result<Node> {
        let NodeOptions {
            base,
            decryption,
            multiplex,
            routing,
            tuic,
            security,
        } = options;
        ensure!(
            self.protocol == "tuic" || tuic.is_none(),
            "oxrift_tuic requires TUIC"
        );
        let protocol = match self.protocol.as_str() {
            "trojan" => NodeProtocol::Trojan,
            "vmess" => NodeProtocol::Vmess,
            "mieru" => {
                let network = match self.network.as_deref() {
                    None | Some("tcp") => proxy_config::MieruNetwork::Tcp,
                    Some("udp") => proxy_config::MieruNetwork::Udp,
                    _ => bail!("invalid managed Mieru network"),
                };
                ensure!(
                    self.tls.unwrap_or(0) == 0,
                    "managed Mieru uses native encryption"
                );
                ensure!(
                    self.traffic_pattern.as_deref().is_none_or(str::is_empty),
                    "managed Mieru traffic_pattern is unsupported"
                );
                ensure!(
                    self.network_settings.get("server_port_range").is_none(),
                    "managed Mieru requires one listener port"
                );
                NodeProtocol::Mieru(proxy_config::MieruInbound {
                    network,
                    mtu: self.mtu,
                    require_user_hint: self.user_hint_is_mandatory.unwrap_or(false),
                })
            }
            "vless" => NodeProtocol::Vless {
                decryption,
                flow: match self.flow.as_deref() {
                    None | Some("") => None,
                    Some("xtls-rprx-vision") => Some(proxy_config::VlessFlow::Vision),
                    Some(_) => bail!("unknown managed VLESS flow"),
                },
            },
            "hysteria2" => {
                let [send, receive] = proxy_config::Bandwidth {
                    up_mbps: self.up_mbps.map_or(Ok(0.0), PanelBandwidth::value)?,
                    down_mbps: self.down_mbps.map_or(Ok(0.0), PanelBandwidth::value)?,
                }
                .bytes_per_second()?;
                let obfs = match self.obfs.as_deref() {
                    None | Some("" | "none") => None,
                    Some("salamander") => Some(
                        self.obfs_password
                            .filter(|value| !value.is_empty())
                            .context("missing Salamander password")?,
                    ),
                    Some(_) => bail!("unsupported managed Hysteria2 obfuscation"),
                };
                NodeProtocol::Hysteria2 {
                    send,
                    receive,
                    ignore_client_bandwidth: self
                        .ignore_client_bandwidth
                        .unwrap_or(send == 0 && receive == 0),
                    obfs,
                }
            }
            "naive" => {
                let network = self.network.as_deref().unwrap_or_default();
                ensure!(
                    matches!(network, "" | "tcp" | "udp"),
                    "invalid managed Naive network"
                );
                ensure!(self.tls == Some(1), "managed Naive requires TLS");
                let http3 = if network == "tcp" {
                    None
                } else {
                    let control = self
                        .quic_congestion_control
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .or(self.congestion_control.as_deref());
                    Some(congestion(control, Congestion::Bbr)?)
                };
                NodeProtocol::Naive {
                    http2: network != "udp",
                    http3,
                }
            }
            "tuic" => {
                let congestion_control =
                    congestion(self.congestion_control.as_deref(), Congestion::Cubic)?;
                let congestion_control = match tuic {
                    Some(brutal @ proxy_config::Congestion::Brutal { .. }) => brutal,
                    Some(_) => bail!("oxrift_tuic requires a brutal_mbps object"),
                    None => congestion_control,
                };
                NodeProtocol::Tuic(proxy_config::TuicInbound {
                    congestion_control,
                    zero_rtt_handshake: self.zero_rtt_handshake.unwrap_or_default(),
                })
            }
            "anytls" => NodeProtocol::Anytls {
                padding_scheme: decode_anytls_padding(self.padding_scheme)?,
            },
            "shadowsocks" => {
                let cipher = self.cipher.context("missing Shadowsocks cipher")?;
                match cipher.as_str() {
                    "2022-blake3-aes-128-gcm" | "2022-blake3-aes-256-gcm" => {
                        NodeProtocol::Shadowsocks2022 {
                            cipher,
                            server_key: self
                                .server_key
                                .context("missing Shadowsocks server key")?,
                        }
                    }
                    "aes-128-gcm" | "aes-256-gcm" | "chacha20-ietf-poly1305" => {
                        NodeProtocol::ShadowsocksAead { cipher }
                    }
                    _ => bail!("unsupported managed Shadowsocks cipher"),
                }
            }
            _ => bail!("unsupported managed node protocol"),
        };
        ensure!(
            self.protocol == "vless" || self.flow.as_deref().is_none_or(str::is_empty),
            "flow requires VLESS"
        );
        ensure!(self.server_port > 0, "managed listener port is zero");
        ensure!(
            base.pull_interval > 0 && base.push_interval > 0,
            "panel interval is zero"
        );
        let path = || {
            self.network_settings
                .get("path")
                .and_then(Value::as_str)
                .unwrap_or("/")
                .to_owned()
        };
        ensure!(
            self.protocol != "trojan" || self.tls.unwrap_or(0) != 0,
            "managed Trojan requires TLS"
        );
        let quic = matches!(
            protocol,
            NodeProtocol::Hysteria2 { .. } | NodeProtocol::Tuic(_)
        );
        let transport = match self
            .network
            .as_deref()
            .unwrap_or(if quic { "udp" } else { "tcp" })
        {
            "udp"
                if matches!(
                    protocol,
                    NodeProtocol::Mieru(_) | NodeProtocol::Naive { .. }
                ) =>
            {
                Transport::Raw
            }
            "udp" | "quic" if quic => Transport::Raw,
            "quic" => Transport::Quic,
            "tcp" | "raw" | "" => Transport::Raw,
            "kcp" | "mkcp" => Transport::Mkcp(mkcp::decode(&self.network_settings)?),
            "ws" | "websocket" => Transport::Ws {
                path: path(),
                host: None,
            },
            "xhttp" => Transport::Xhttp(decode_xhttp(
                &self.network_settings,
                &self.tls_settings,
                self.tls.unwrap_or(0),
            )?),
            "httpupgrade" => {
                let path = path();
                let settings = proxy_config::HttpUpgrade {
                    path: path
                        .split_once('?')
                        .map_or(path.as_str(), |(path, _)| path)
                        .into(),
                    host: self
                        .network_settings
                        .get("host")
                        .and_then(Value::as_str)
                        .filter(|host| !host.is_empty())
                        .map(str::to_owned),
                    ..Default::default()
                };
                settings.validate()?;
                Transport::HttpUpgrade(settings)
            }
            "h2" | "http" => Transport::H2 {
                path: path(),
                hosts: Vec::new(),
            },
            "grpc" => {
                let service_name = self
                    .network_settings
                    .get("serviceName")
                    .or_else(|| self.network_settings.get("service_name"))
                    .and_then(Value::as_str)
                    .filter(|name| !name.is_empty())
                    .context("managed gRPC service name is missing")?;
                Transport::Grpc {
                    service_name: service_name.to_owned(),
                    authority: None,
                }
            }
            other => bail!("unsupported managed transport {other}"),
        };
        let security = match security {
            Some(security) => security,
            None => match self.tls.unwrap_or(0) {
                0 => NodeSecurity::None,
                1 => NodeSecurity::Tls(certificates::decode(&self.tls_settings)?),
                2 => decode_reality(&self.tls_settings)?,
                _ => bail!("invalid managed security type"),
            },
        };
        ensure!(
            !quic
                || matches!(transport, Transport::Raw) && matches!(security, NodeSecurity::Tls(_)),
            "managed QUIC protocols require native transport and TLS"
        );
        ensure!(
            !matches!(transport, Transport::Quic) || matches!(security, NodeSecurity::Tls(_)),
            "managed QUIC transport requires TLS"
        );
        if matches!(transport, Transport::Mkcp(_)) {
            ensure!(
                matches!(
                    protocol,
                    NodeProtocol::Vless { .. } | NodeProtocol::Vmess | NodeProtocol::Trojan
                ),
                "managed mKCP requires VLESS, VMess or Trojan"
            );
            ensure!(
                !matches!(security, NodeSecurity::Reality { .. }),
                "managed mKCP supports plain UDP or TLS"
            );
        }
        ensure!(
            !matches!(protocol, NodeProtocol::Anytls { .. })
                || matches!(transport, Transport::Raw)
                    && matches!(
                        security,
                        NodeSecurity::Tls(_) | NodeSecurity::Reality { .. }
                    ),
            "managed AnyTLS requires its native TCP transport and TLS or REALITY"
        );
        ensure!(
            !transport.is_xhttp_h3() || matches!(security, NodeSecurity::Tls(_)),
            "managed XHTTP HTTP/3 requires TLS"
        );
        ensure!(
            !matches!(&transport, Transport::Xhttp(settings) if settings.http_version != proxy_config::HttpVersion::H2)
                || !matches!(security, NodeSecurity::Reality { .. }),
            "managed XHTTP REALITY requires HTTP/2"
        );
        ensure!(
            !matches!(transport, Transport::HttpUpgrade(_))
                || !matches!(security, NodeSecurity::Reality { .. }),
            "managed HTTPUpgrade supports plain TCP or TLS"
        );
        ensure!(
            !matches!(transport, Transport::H2 { .. }) || matches!(security, NodeSecurity::Tls(_)),
            "managed HTTP/2 requires TLS"
        );
        ensure!(
            !matches!(
                protocol,
                NodeProtocol::Shadowsocks2022 { .. } | NodeProtocol::ShadowsocksAead { .. }
            ) || matches!(transport, Transport::Raw) && matches!(security, NodeSecurity::None),
            "Shadowsocks uses its native transport and encryption"
        );
        if let Some(settings) = &multiplex {
            ensure!(
                matches!(protocol, NodeProtocol::Vless { .. } | NodeProtocol::Vmess),
                "oxrift_multiplex requires VLESS or VMess"
            );
            settings.stream_limit().context("oxrift_multiplex")?;
        }
        Ok(Node {
            listen: SocketAddr::new(
                self.listen_ip
                    .as_deref()
                    .filter(|ip| !ip.is_empty())
                    .map::<Result<IpAddr>, _>(|ip| ip.parse().context("invalid panel listen_ip"))
                    .transpose()?
                    .unwrap_or_else(|| Ipv4Addr::UNSPECIFIED.into()),
                self.server_port,
            ),
            transport,
            security,
            protocol,
            multiplex,
            routing,
            pull_interval: Duration::from_secs(base.pull_interval),
            push_interval: Duration::from_secs(base.push_interval),
            online_min_bytes: 0,
            forwarding: Default::default(),
            allowed_sni: None,
            report_min_bytes: base.node_report_min_traffic.saturating_mul(1000),
        })
    }
}

fn decode_xhttp(network: &Value, tls: &Value, security: u8) -> Result<proxy_config::Xhttp> {
    use proxy_config::{HttpVersion, Xhttp, XhttpMode};

    let mut result = Xhttp {
        path: network
            .get("path")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .unwrap_or("/")
            .to_owned(),
        host: network
            .get("host")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(str::to_owned),
        mode: match network
            .get("mode")
            .and_then(Value::as_str)
            .unwrap_or("auto")
        {
            "" | "auto" => XhttpMode::Auto,
            "packet-up" => XhttpMode::PacketUp,
            "stream-up" => XhttpMode::StreamUp,
            "stream-one" => XhttpMode::StreamOne,
            _ => bail!("invalid managed XHTTP mode"),
        },
        http_version: match network.get("http_version").and_then(Value::as_str) {
            Some("h1") => HttpVersion::H1,
            Some("h2") => HttpVersion::H2,
            Some("h3") => HttpVersion::H3,
            Some(_) => bail!("invalid managed XHTTP HTTP version"),
            None if security == 0 => HttpVersion::H1,
            None => match tls.get("alpn").and_then(Value::as_array).map(Vec::as_slice) {
                Some([alpn]) if alpn.as_str() == Some("h3") => HttpVersion::H3,
                Some([alpn]) if alpn.as_str() == Some("http/1.1") => HttpVersion::H1,
                _ => HttpVersion::H2,
            },
        },
        ..Xhttp::default()
    };
    if let Some(extra) = network.get("extra").and_then(Value::as_object) {
        ensure!(
            extra.get("xPaddingObfsMode").and_then(Value::as_bool) != Some(true),
            "managed XHTTP custom padding placement is unsupported"
        );
        for (field, default) in [
            ("sessionPlacement", "path"),
            ("seqPlacement", "path"),
            ("uplinkDataPlacement", "body"),
            ("uplinkHTTPMethod", "POST"),
        ] {
            ensure!(
                extra
                    .get(field)
                    .and_then(Value::as_str)
                    .is_none_or(|value| value.is_empty() || value == default),
                "unsupported managed XHTTP {field}"
            );
        }
        if let Some(padding) = extra.get("xPaddingBytes") {
            let number = |text: &str| text.parse::<u16>().context("invalid managed XHTTP padding");
            result.padding_bytes = if let Some(text) = padding.as_str() {
                let (min, max) = text.split_once('-').unwrap_or((text, text));
                [number(min)?, number(max)?]
            } else {
                let size = padding
                    .as_u64()
                    .and_then(|num| u16::try_from(num).ok())
                    .context("invalid managed XHTTP padding")?;
                [size, size]
            };
        }
        if let Some(size) = extra.get("scMaxEachPostBytes") {
            let max = if let Some(value) = size.as_str() {
                value
                    .rsplit('-')
                    .next()
                    .and_then(|value| value.parse::<usize>().ok())
            } else {
                size.as_u64().and_then(|value| usize::try_from(value).ok())
            };
            result.max_post_bytes = max.context("invalid managed XHTTP POST size")?;
        }
    }
    result.validate()?;
    Ok(result)
}

fn decode_reality(settings: &Value) -> Result<NodeSecurity> {
    let text = |name: &str| settings.get(name).and_then(Value::as_str);
    let list = |plural: &str, singular: &str| -> Result<Vec<String>> {
        match settings.get(plural) {
            Some(values) if !values.is_null() => {
                serde_json::from_value(values.clone()).context("invalid managed REALITY list")
            }
            _ => Ok(text(singular).map(str::to_owned).into_iter().collect()),
        }
    };
    let mut target = ["target", "dest", "server_name"]
        .into_iter()
        .filter_map(text)
        .find(|name| !name.is_empty())
        .context("missing managed REALITY target")?
        .to_owned();
    if !target.contains(':') {
        let port = settings
            .get("server_port")
            .and_then(|value| value.as_u64().or_else(|| value.as_str()?.parse().ok()))
            .unwrap_or(443);
        target = format!("{target}:{port}");
    }
    Ok(NodeSecurity::Reality {
        target,
        server_names: list("server_names", "server_name")?,
        private_key: text("private_key")
            .context("missing managed REALITY private key")?
            .to_owned(),
        short_ids: list("short_ids", "short_id")?,
    })
}
