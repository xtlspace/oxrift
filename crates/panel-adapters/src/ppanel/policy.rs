use std::collections::BTreeMap;

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::RoutingPolicy;

use super::config::nonempty;

#[derive(Deserialize)]
#[serde(default)]
#[derive(Default)]
pub(super) struct DnsServer {
    proto: String,
    address: String,
    server_name: String,
    domains: Vec<String>,
}

#[derive(Deserialize)]
#[serde(default)]
#[derive(Default)]
pub(super) struct Proxy {
    name: String,
    protocol: String,
    address: String,
    port: u16,
    user: String,
    password: String,
    uuid: String,
    cipher: String,
    security: String,
    sni: String,
    allow_insecure: bool,
    fingerprint: String,
    transport: String,
    host: String,
    path: String,
    service_name: String,
    flow: String,
    reality_public_key: String,
    reality_short_id: String,
    uot: bool,
    uot_version: u8,
    settings: String,
    stream_settings: String,
    rules: Vec<String>,
}

pub(super) fn decode(
    dns: Option<Vec<DnsServer>>,
    block: Option<Vec<String>>,
    outbound: Option<Vec<Proxy>>,
) -> Result<Option<RoutingPolicy>> {
    let (dns, block, outbound) = (
        dns.unwrap_or_default(),
        block.unwrap_or_default(),
        outbound.unwrap_or_default(),
    );
    if dns.is_empty() && block.is_empty() && outbound.is_empty() {
        return Ok(None);
    }
    let mut rules = Vec::new();
    let mut outbounds = BTreeMap::from([
        (
            "direct".to_owned(),
            serde_json::from_value(json!({"protocol":"direct"}))?,
        ),
        (
            "block".to_owned(),
            serde_json::from_value(json!({"protocol":"reject"}))?,
        ),
    ]);
    for item in block {
        if let Some(matcher) = domain_match(&item)? {
            rules.push(json!({"match":matcher, "outbound":"block"}));
        }
    }
    for proxy in outbound {
        ensure!(
            !proxy.name.is_empty() && !outbounds.contains_key(&proxy.name),
            "invalid or duplicate PPanel outbound name"
        );
        let value = proxy
            .decode()
            .with_context(|| format!("PPanel outbound {:?}", proxy.name))?;
        for item in proxy.rules {
            if let Some(matcher) = domain_match(&item)? {
                rules.push(json!({"match":matcher, "outbound":proxy.name}));
            }
        }
        outbounds.insert(proxy.name, value);
    }

    let mut dns_rules = Vec::new();
    let mut nameserver = BTreeMap::from([("system".to_owned(), "system".to_owned())]);
    let mut default = vec![];
    for (index, entry) in dns.into_iter().enumerate() {
        let name = format!("panel-{index}");
        let address = entry.address()?;
        if entry.domains.is_empty() {
            default.push(name.clone());
        }
        for domain in entry.domains {
            if let Some(mut rule) = domain_match(&domain)? {
                rule.insert("nameserver".into(), json!(&name));
                dns_rules.push(rule);
            }
        }
        nameserver.insert(name, address);
    }
    if default.is_empty() {
        default.push("system".into());
    }
    let dns = serde_json::from_value(json!({
        "default_nameserver": default, "nameserver": nameserver, "rules": dns_rules
    }))
    .context("invalid PPanel DNS policy")?;
    Ok(Some(RoutingPolicy {
        outbounds,
        routing: serde_json::from_value(json!({"default_outbound":"direct","rules":rules}))?,
        dns: Some(dns),
        geodata: None,
    }))
}

fn domain_match(rule: &str) -> Result<Option<BTreeMap<String, Value>>> {
    let rule = rule.trim();
    if rule.is_empty() {
        return Ok(None);
    }
    let (field, value) = match rule.split_once(':') {
        None => ("domains", rule),
        Some(("keyword", value)) => ("domain_keywords", value),
        Some(("suffix" | "domain", value)) => ("domain_suffixes", value),
        Some(("regex" | "regexp", value)) => ("domain_regexes", value),
        Some(("full", value)) => ("domains", value),
        Some(_) => bail!("unsupported PPanel domain rule type"),
    };
    ensure!(!value.trim().is_empty(), "empty PPanel domain rule");
    Ok(Some(BTreeMap::from([(
        field.into(),
        json!([value.trim()]),
    )])))
}

impl DnsServer {
    fn address(&self) -> Result<String> {
        let address = self.address.trim();
        ensure!(!address.is_empty(), "empty PPanel DNS address");
        if matches!(address, "system" | "localhost")
            && matches!(self.proto.as_str(), "" | "local" | "udp")
        {
            return Ok("system".into());
        }
        let proto = if self.proto.is_empty() {
            "udp"
        } else {
            self.proto.as_str()
        };
        let url = if address.contains("://") {
            address.to_owned()
        } else {
            ensure!(
                matches!(proto, "udp" | "tcp" | "tls" | "https" | "h3" | "quic"),
                "unsupported PPanel DNS transport"
            );
            if address.parse::<std::net::Ipv6Addr>().is_ok() {
                format!("{proto}://[{address}]")
            } else {
                format!("{proto}://{address}")
            }
        };
        let parsed = reqwest::Url::parse(&url).context("invalid PPanel DNS address")?;
        ensure!(
            self.server_name.is_empty() || parsed.host_str() == Some(self.server_name.as_str()),
            "PPanel DNS server_name must match the upstream host"
        );
        Ok(url)
    }
}

impl Proxy {
    fn decode(&self) -> Result<proxy_config::Outbound> {
        ensure!(
            self.settings.trim().is_empty() && self.stream_settings.trim().is_empty(),
            "raw PPanel outbound settings are not supported"
        );
        ensure!(
            !self.allow_insecure,
            "PPanel outbound allow_insecure is not supported"
        );
        let protocol = match self.protocol.as_str() {
            "direct" | "freedom" => "direct",
            "reject" | "block" | "blackhole" => "reject",
            "socks" | "socks5" => "socks5",
            "http" | "vless" | "vmess" | "trojan" | "shadowsocks" | "anytls" => {
                self.protocol.as_str()
            }
            _ => bail!("unsupported PPanel outbound protocol"),
        };
        let transport = match self.transport.as_str() {
            "" | "raw" | "tcp" => json!({"type":"raw"}),
            "ws" | "websocket" => {
                json!({"type":"ws","path":nonempty(&self.path).unwrap_or("/"),"host":nonempty(&self.host)})
            }
            "grpc" => json!({"type":"grpc","service_name":self.service_name}),
            "http" | "h2" => json!({"type":"h2","path":nonempty(&self.path).unwrap_or("/")}),
            "httpupgrade" => {
                json!({"type":"httpupgrade","path":nonempty(&self.path).unwrap_or("/"),"host":nonempty(&self.host)})
            }
            _ => bail!("unsupported PPanel outbound transport"),
        };
        let fingerprint = match self.fingerprint.as_str() {
            "" | "none" => None,
            "chrome" | "firefox" => Some(&self.fingerprint),
            _ => bail!("unsupported PPanel outbound fingerprint"),
        };
        let security = match self.security.as_str() {
            "" | "none" => json!({"type":"none"}),
            "tls" => {
                json!({"type":"tls","server_name":nonempty(&self.sni),"fingerprint":fingerprint})
            }
            "reality" => {
                json!({"type":"reality","server_name":nonempty(&self.sni),"fingerprint":fingerprint,
                "public_key":self.reality_public_key,"short_id":self.reality_short_id})
            }
            _ => bail!("unsupported PPanel outbound security"),
        };
        let uot = self
            .uot
            .then(|| json!({"version": if self.uot_version == 0 { 2 } else { self.uot_version }}));
        serde_json::from_value(json!({
            "protocol": protocol,"server":nonempty(&self.address),"port":(self.port!=0).then_some(self.port),
            "username":nonempty(&self.user),"password":nonempty(&self.password),"uuid":nonempty(&self.uuid),
            "cipher":nonempty(&self.cipher),"flow":nonempty(&self.flow),
            "transport":transport,"security":security,"udp_over_tcp":uot,
        })).map_err(|_| anyhow::anyhow!("invalid PPanel outbound settings"))
    }
}
