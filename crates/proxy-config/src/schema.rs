use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
};

use serde::Deserialize;

use crate::{
    Hysteria2Inbound, Hysteria2Outbound, MultiplexInbound, MultiplexOutbound, TuicInbound,
    TuicOutbound, named::unique_map,
};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub schema_version: u32,
    #[serde(default, deserialize_with = "unique_map")]
    pub config_files: BTreeMap<String, PathBuf>,
    pub system_proxy: Option<LocalIngress>,
    pub tun: Option<TunSelection>,
    #[serde(default)]
    pub acme: crate::AcmeSettings,
    #[serde(default, deserialize_with = "unique_map")]
    pub remote_configs: BTreeMap<String, RemoteConfig>,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub relay: Relay,
    #[serde(default)]
    pub logging: Logging,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalIngress {
    #[serde(default)]
    pub enabled: bool,
    pub config: Option<String>,
    pub inbound: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunSelection {
    #[serde(default)]
    pub enabled: bool,
    pub config: Option<String>,
    pub inbound: Option<String>,
    pub wintun_dll: Option<PathBuf>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "interface", rename_all = "snake_case", deny_unknown_fields)]
pub enum RemoteConfig {
    V2node(PanelBinding),
    Xbnode(XboardMode),
    Ppanel(PpanelBinding),
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Logging {
    #[serde(default)]
    pub level: LogLevel,
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    Error,
    Warn,
    #[default]
    Info,
    Debug,
    Trace,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub max_connections: Option<usize>,
    pub handshake_timeout: Option<String>,
    pub connect_timeout: Option<String>,
    pub idle_timeout: Option<String>,
    pub relay_buffer_budget: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Relay {
    pub splice: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PanelBinding {
    pub url: String,
    pub token: SecretValue,
    pub node_ids: Vec<u64>,
    pub trusted_proxies: Option<crate::TrustedProxies>,
    #[serde(default, deserialize_with = "unique_map")]
    pub tls_certificates: BTreeMap<String, PanelCertificateFiles>,
    pub max_user_staleness: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XboardBinding {
    pub url: String,
    pub machine_id: u64,
    pub token: SecretValue,
    pub max_user_staleness: Option<String>,
    #[serde(default, deserialize_with = "unique_map")]
    pub tls_certificates: BTreeMap<String, PanelCertificateFiles>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum XboardMode {
    Machine(XboardBinding),
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PpanelBinding {
    pub url: String,
    pub secret_key: SecretValue,
    pub server_ids: Vec<u64>,
    pub max_user_staleness: Option<String>,
    #[serde(default, deserialize_with = "unique_map")]
    pub tls_certificates: BTreeMap<String, PanelCertificateFiles>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PanelCertificateFiles {
    pub certificate_file: PathBuf,
    pub private_key_file: PathBuf,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(untagged, deny_unknown_fields)]
pub enum SecretReference {
    Env { env: String },
    File { file: PathBuf },
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum SecretValue {
    Literal(String),
    Reference(SecretReference),
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Tun,
    Redirect,
    Tproxy,
    Http,
    Socks5,
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
    Hysteria2,
    Tuic,
    Anytls,
    Mieru,
    Snell,
    Masque,
    Naive,
    Direct,
    Reject,
}

impl Protocol {
    pub fn supports_udp_over_tcp(self) -> bool {
        matches!(
            self,
            Self::Socks5 | Self::Shadowsocks | Self::Naive | Self::Vless | Self::Vmess
        )
    }

    pub fn is_transparent(self) -> bool {
        matches!(self, Self::Redirect | Self::Tproxy)
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inbound {
    pub protocol: Protocol,
    pub listen: Option<SocketAddr>,
    pub tun: Option<crate::Tun>,
    pub tproxy: Option<TproxyInbound>,
    pub user_set: Option<String>,
    pub cipher: Option<String>,
    pub password: Option<SecretValue>,
    pub server_key: Option<SecretValue>,
    pub decryption: Option<SecretValue>,
    pub hysteria2: Option<Hysteria2Inbound>,
    pub tuic: Option<TuicInbound>,
    pub anytls: Option<AnyTlsInbound>,
    pub snell: Option<Snell>,
    pub masque: Option<MasqueInbound>,
    pub naive: Option<NaiveInbound>,
    pub mieru: Option<MieruInbound>,
    pub multiplex: Option<MultiplexInbound>,
    #[serde(default)]
    pub udp_over_tcp: bool,
    #[serde(default)]
    pub transport: Transport,
    #[serde(default)]
    pub security: Security,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TproxyInbound {
    pub network: Vec<TproxyNetwork>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TproxyNetwork {
    Tcp,
    Udp,
}

impl Default for TproxyInbound {
    fn default() -> Self {
        Self {
            network: vec![TproxyNetwork::Tcp, TproxyNetwork::Udp],
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnyTlsInbound {
    pub padding_scheme: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MieruInbound {
    #[serde(default)]
    pub require_user_hint: bool,
    #[serde(default)]
    pub network: MieruNetwork,
    pub mtu: Option<u16>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum MieruNetwork {
    #[default]
    Tcp,
    Udp,
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MieruSettings {
    #[serde(default)]
    pub network: MieruNetwork,
    pub mtu: Option<u16>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snell {
    pub psk: SecretValue,
    pub version: u8,
    pub mode: Option<SnellMode>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SnellMode {
    Unshaped,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NaiveInbound {
    pub homepage: Option<PathBuf>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MasqueInbound {
    pub path: Option<String>,
    pub username: String,
    pub password: SecretValue,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MasqueOutbound {
    pub path: Option<String>,
    pub host: Option<String>,
    pub username: Option<String>,
    pub password: Option<SecretValue>,
    pub remote_nameserver: Option<Vec<IpAddr>>,
    #[serde(default, deserialize_with = "unique_map")]
    pub headers: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Outbound {
    /// Display name for graphical clients.
    pub name: Option<String>,
    pub protocol: Protocol,
    #[serde(rename = "sendThrough")]
    pub send_through: Option<crate::SendThrough>,
    pub server: Option<String>,
    pub port: Option<u16>,
    pub uuid: Option<SecretValue>,
    pub encryption: Option<SecretValue>,
    pub hysteria2: Option<Hysteria2Outbound>,
    pub tuic: Option<TuicOutbound>,
    pub mieru: Option<MieruSettings>,
    pub snell: Option<Snell>,
    pub masque: Option<MasqueOutbound>,
    pub flow: Option<VlessFlow>,
    pub packet_encoding: Option<PacketEncoding>,
    pub multiplex: Option<MultiplexOutbound>,
    pub udp_over_tcp: Option<crate::UdpOverTcp>,
    pub username: Option<String>,
    pub cipher: Option<String>,
    pub password: Option<SecretValue>,
    #[serde(default)]
    pub transport: Transport,
    #[serde(default)]
    pub security: Security,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum PacketEncoding {
    #[default]
    Native,
    Xudp,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
pub enum VlessFlow {
    #[serde(rename = "xtls-rprx-vision")]
    Vision,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Transport {
    #[default]
    #[serde(alias = "tcp")]
    Raw,
    Quic,
    #[serde(rename = "httpupgrade")]
    HttpUpgrade(crate::HttpUpgrade),
    Xhttp(crate::Xhttp),
    #[serde(alias = "kcp")]
    Mkcp(crate::Mkcp),
    #[serde(alias = "websocket")]
    Ws {
        #[serde(default = "root_path")]
        path: String,
        host: Option<String>,
    },
    H2 {
        #[serde(default = "root_path")]
        path: String,
        #[serde(default)]
        hosts: Vec<String>,
    },
    Grpc {
        service_name: String,
        authority: Option<String>,
    },
}

impl Transport {
    pub fn is_xhttp_h3(&self) -> bool {
        matches!(self, Self::Xhttp(settings) if settings.http_version == crate::HttpVersion::H3)
    }

    pub fn uses_h2(&self) -> bool {
        matches!(self, Self::H2 { .. } | Self::Grpc { .. })
            || matches!(self, Self::Xhttp(settings) if settings.http_version == crate::HttpVersion::H2)
    }
}

fn root_path() -> String {
    "/".to_owned()
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Fingerprint {
    #[default]
    Rustls,
    Chrome,
    Firefox,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Security {
    #[default]
    None,
    Tls {
        server_name: Option<String>,
        certificate_file: Option<PathBuf>,
        acme: Option<crate::AcmeRequest>,
        ca_file: Option<PathBuf>,
        pinned_peer_cert_sha256: Option<crate::CertificatePin>,
        private_key: Option<SecretReference>,
        #[serde(default)]
        alpn: Vec<String>,
        fingerprint: Option<Fingerprint>,
    },
    Reality {
        target: Option<String>,
        #[serde(default)]
        server_names: Vec<String>,
        private_key: Option<SecretReference>,
        #[serde(default)]
        short_ids: Vec<String>,
        public_key: Option<SecretValue>,
        server_name: Option<String>,
        short_id: Option<String>,
        fingerprint: Option<Fingerprint>,
    },
}

impl Security {
    pub fn acme(&self) -> Option<&crate::AcmeRequest> {
        match self {
            Self::Tls { acme, .. } => acme.as_ref(),
            _ => None,
        }
    }

    pub fn fingerprint(&self) -> Fingerprint {
        match self {
            Self::None => Fingerprint::Rustls,
            Self::Tls { fingerprint, .. } | Self::Reality { fingerprint, .. } => {
                fingerprint.unwrap_or_default()
            }
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyConfig {
    #[serde(default, deserialize_with = "unique_map")]
    pub inbounds: BTreeMap<String, Inbound>,
    #[serde(default, deserialize_with = "unique_map")]
    pub outbounds: BTreeMap<String, Outbound>,
    #[serde(default, deserialize_with = "unique_map")]
    pub user_sets: BTreeMap<String, UserSet>,
    pub routing: Option<Routing>,
    pub geodata: Option<crate::GeoData>,
    #[serde(default, deserialize_with = "unique_map")]
    pub rule_providers: BTreeMap<String, crate::RuleProvider>,
    pub dns: Option<crate::Dns>,
}

#[derive(Debug, Deserialize)]
#[serde(transparent)]
pub struct UserSet(#[serde(deserialize_with = "unique_map")] pub BTreeMap<String, LocalUser>);

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalUser {
    pub uuid: Option<SecretValue>,
    pub key: Option<SecretValue>,
    pub password: Option<SecretValue>,
    pub flow: Option<VlessFlow>,
    pub speed_limit: Option<String>,
    pub device_limit: Option<usize>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Routing {
    pub default_outbound: String,
    #[serde(default)]
    pub resolve_destination: bool,
    pub sniff: Option<crate::Sniff>,
    #[serde(default)]
    pub rules: Vec<Rule>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    #[serde(rename = "match")]
    pub selector: Selector,
    pub outbound: String,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DomainSource {
    #[default]
    Auto,
    Original,
    Sniffed,
    Sni,
    HttpHost,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selector {
    #[serde(default)]
    pub domain_source: DomainSource,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub domain_suffixes: Vec<String>,
    #[serde(default)]
    pub domain_keywords: Vec<String>,
    #[serde(default)]
    pub domain_wildcards: Vec<String>,
    #[serde(default)]
    pub domain_regexes: Vec<String>,
    #[serde(default)]
    pub ip_cidrs: Vec<String>,
    #[serde(default)]
    pub source_ip_cidrs: Vec<String>,
    #[serde(default)]
    pub geosite: Vec<String>,
    #[serde(default)]
    pub rule_set: Vec<String>,
    #[serde(default)]
    pub geoip: Vec<String>,
    #[serde(default)]
    pub source_geoip: Vec<String>,
    #[serde(default)]
    pub destination_ports: Vec<PortSpec>,
    #[serde(default)]
    pub source_ports: Vec<PortSpec>,
    pub network: Option<String>,
    #[serde(default)]
    pub sniffed_protocols: Vec<crate::SniffProtocol>,
    #[serde(default)]
    pub inbounds: Vec<String>,
    #[serde(default)]
    pub and: Option<Vec<Selector>>,
    #[serde(default)]
    pub or: Option<Vec<Selector>>,
    pub not: Option<Box<Selector>>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum PortSpec {
    Port(u16),
    Range(String),
}
