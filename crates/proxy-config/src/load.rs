use std::{
    collections::{BTreeMap, HashSet},
    fs,
    path::Path,
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};

use crate::{
    Config, Fingerprint, Inbound, Outbound, ProxyConfig, RemoteConfig, Routing, SecretReference,
    SecretValue, Security, Selector, Transport, XboardMode,
};

pub fn load(path: &Path) -> Result<Config> {
    let config: Config = read_yaml(path)?;
    ensure!(
        config.schema_version == 2,
        "unsupported schema_version in {}",
        path.display()
    );
    ensure!(
        config.acme.http_01.listen.is_none() || config.acme.http_01.webroot.is_none(),
        "acme.http_01 accepts either listen or webroot"
    );
    ensure!(
        config
            .acme
            .http_01
            .listen
            .is_none_or(|address| address.port() != 0),
        "acme.http_01.listen requires a fixed port"
    );
    if let Some(selection) = &config.system_proxy
        && selection.enabled
    {
        validate_selection(
            &config,
            "system_proxy",
            selection.config.as_deref(),
            selection.inbound.as_deref(),
        )?;
    }
    if let Some(selection) = &config.tun {
        if let Some(dll) = &selection.wintun_dll {
            ensure!(
                !dll.as_os_str().is_empty(),
                "tun.wintun_dll requires a file path"
            );
        }
        if selection.enabled {
            validate_selection(
                &config,
                "tun",
                selection.config.as_deref(),
                selection.inbound.as_deref(),
            )?;
        }
    }
    for (name, remote) in &config.remote_configs {
        let field = format!("remote_configs.{name}");
        let max_user_staleness = match remote {
            RemoteConfig::V2node(panel) => {
                let mut ids = HashSet::new();
                ensure!(!panel.node_ids.is_empty(), "{field}.node_ids is empty");
                for &id in &panel.node_ids {
                    ensure!(
                        id > 0 && ids.insert(id),
                        "invalid or duplicate ID in {field}.node_ids"
                    );
                }
                for key in panel.tls_certificates.keys() {
                    ensure!(
                        key.parse::<u64>()
                            .is_ok_and(|id| ids.contains(&id) && id.to_string() == *key),
                        "{field}.tls_certificates keys must be assigned node IDs"
                    );
                }
                &panel.max_user_staleness
            }
            RemoteConfig::Ppanel(panel) => {
                let mut ids = HashSet::new();
                ensure!(!panel.server_ids.is_empty(), "{field}.server_ids is empty");
                for &id in &panel.server_ids {
                    ensure!(
                        id > 0 && id <= i64::MAX as u64 && ids.insert(id),
                        "invalid or duplicate ID in {field}.server_ids"
                    );
                }
                for key in panel.tls_certificates.keys() {
                    let (server, listener) = key.split_once('/').with_context(|| {
                        format!("{field}.tls_certificates keys require server_id/listener")
                    })?;
                    ensure!(
                        server
                            .parse::<u64>()
                            .is_ok_and(|id| ids.contains(&id) && id.to_string() == server)
                            && !listener.is_empty()
                            && listener
                                .bytes()
                                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'),
                        "invalid {field}.tls_certificates key {key:?}"
                    );
                }
                &panel.max_user_staleness
            }
            RemoteConfig::Xbnode(XboardMode::Machine(panel)) => {
                ensure!(panel.machine_id > 0, "{field}.machine_id must be positive");
                for id in panel.tls_certificates.keys() {
                    ensure!(
                        id.parse::<u64>()
                            .is_ok_and(|value| value > 0 && value.to_string() == *id),
                        "{field}.tls_certificates keys must be positive node IDs"
                    );
                }
                &panel.max_user_staleness
            }
        };
        if let Some(value) = max_user_staleness {
            parse_duration(value).with_context(|| format!("{field}.max_user_staleness"))?;
        }
    }
    Ok(config)
}

fn validate_selection(
    config: &Config,
    field: &str,
    source: Option<&str>,
    inbound: Option<&str>,
) -> Result<()> {
    let source = source.with_context(|| format!("{field}.config is required"))?;
    ensure!(
        config.config_files.contains_key(source),
        "{field}.config references unknown instance {source:?}"
    );
    ensure!(
        inbound.is_some_and(|name| !name.is_empty()),
        "{field}.inbound is required"
    );
    Ok(())
}

pub fn load_proxy(path: &Path) -> Result<ProxyConfig> {
    let config: ProxyConfig = read_yaml(path)?;
    config
        .validate()
        .with_context(|| format!("validate {}", path.display()))?;
    Ok(config)
}

impl ProxyConfig {
    fn validate(&self) -> Result<()> {
        for (name, inbound) in &self.inbounds {
            ensure!(
                !inbound.udp_over_tcp || inbound.protocol.supports_udp_over_tcp(),
                "inbounds.{name}.udp_over_tcp is unsupported for this protocol"
            );
            match (inbound.protocol, &inbound.tun, inbound.listen) {
                (crate::Protocol::Tun, Some(tun), None) => {
                    tun.validate()
                        .with_context(|| format!("inbounds.{name}.tun"))?;
                    ensure!(
                        inbound.user_set.is_none()
                            && inbound.cipher.is_none()
                            && inbound.password.is_none()
                            && inbound.server_key.is_none()
                            && inbound.decryption.is_none()
                            && inbound.hysteria2.is_none()
                            && inbound.tuic.is_none()
                            && inbound.tproxy.is_none()
                            && inbound.anytls.is_none()
                            && inbound.snell.is_none()
                            && inbound.masque.is_none()
                            && inbound.naive.is_none()
                            && inbound.mieru.is_none()
                            && inbound.multiplex.is_none()
                            && matches!(inbound.transport, Transport::Raw)
                            && matches!(inbound.security, Security::None),
                        "inbounds.{name} uses unsupported TUN settings"
                    );
                }
                (crate::Protocol::Tun, _, _) => {
                    bail!("inbounds.{name} requires tun settings without listen")
                }
                (_, None, Some(_)) => {}
                _ => bail!(
                    "inbounds.{name} requires listen and only TUN inbounds accept tun settings"
                ),
            }
            validate_inbound_layers(&inbound.transport, &inbound.security)
                .with_context(|| format!("inbounds.{name}"))?;
            if let Some(set) = &inbound.user_set {
                ensure!(
                    self.user_sets.contains_key(set),
                    "inbounds.{name}.user_set references unknown user set {set}"
                );
            }
        }
        for (name, outbound) in &self.outbounds {
            ensure!(
                outbound.security.acme().is_none(),
                "outbounds.{name}.security.acme applies to TLS inbounds"
            );
            validate_layers(&outbound.transport, &outbound.security)
                .with_context(|| format!("outbounds.{name}"))?;
        }
        if let Some(routing) = &self.routing {
            routing.validate_outbounds(&self.outbounds)?;
            if let Some(sniff) = &routing.sniff {
                sniff.validate_inbounds(&self.inbounds)?;
            }
            for (index, rule) in routing.rules.iter().enumerate() {
                validate_inbound_names(&rule.selector, &self.inbounds)
                    .with_context(|| format!("routing.rules[{index}].match"))?;
            }
        }
        Ok(())
    }
}

fn validate_inbound_names(selector: &Selector, inbounds: &BTreeMap<String, Inbound>) -> Result<()> {
    for name in &selector.inbounds {
        ensure!(inbounds.contains_key(name), "unknown inbound {name}");
    }
    for child in selector
        .and
        .iter()
        .flatten()
        .chain(selector.or.iter().flatten())
        .chain(selector.not.as_deref())
    {
        validate_inbound_names(child, inbounds)?;
    }
    Ok(())
}

impl Routing {
    pub fn validate_outbounds(&self, outbounds: &BTreeMap<String, Outbound>) -> Result<()> {
        for name in std::iter::once(&self.default_outbound)
            .chain(self.rules.iter().map(|rule| &rule.outbound))
        {
            ensure!(outbounds.contains_key(name), "unknown outbound {name}");
        }
        Ok(())
    }
}

fn read_yaml<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    yaml_serde::from_str(&text).with_context(|| format!("parse {}", path.display()))
}

pub fn validate_layers(transport: &Transport, security: &Security) -> Result<()> {
    ensure!(
        !matches!(
            security,
            Security::Tls {
                ca_file: Some(_),
                pinned_peer_cert_sha256: Some(_),
                ..
            }
        ),
        "security.ca_file and security.pinned_peer_cert_sha256 cannot be combined"
    );
    if security.fingerprint() != Fingerprint::Rustls
        && let Security::Tls { alpn, .. } = security
    {
        let required = match transport {
            Transport::Xhttp(_) => None,
            transport if transport.uses_h2() => Some("h2"),
            Transport::Ws { .. } | Transport::HttpUpgrade(_) => Some("http/1.1"),
            _ => None,
        };
        if let Some(required) = required {
            ensure!(
                alpn.is_empty() || alpn.as_slice() == [required],
                "security.fingerprint with this transport requires {required} ALPN"
            );
        }
    }
    match (transport, security) {
        (Transport::Ws { .. } | Transport::H2 { .. }, Security::Reality { .. }) => {
            bail!("REALITY requires RAW or gRPC")
        }
        (Transport::Quic, security) if !matches!(security, Security::Tls { .. }) => {
            bail!("QUIC transport requires TLS")
        }
        (Transport::H2 { .. }, Security::None) => bail!("HTTP/2 requires TLS"),
        (Transport::Mkcp(settings), security) => {
            ensure!(
                !matches!(security, Security::Reality { .. }),
                "mKCP supports plain UDP or TLS over the mKCP stream"
            );
            settings.validate()?;
        }
        (Transport::Xhttp(settings), security) => {
            use crate::HttpVersion;
            let supported = match settings.http_version {
                HttpVersion::H1 => matches!(security, Security::None | Security::Tls { .. }),
                HttpVersion::H2 => matches!(
                    security,
                    Security::None | Security::Tls { .. } | Security::Reality { .. }
                ),
                HttpVersion::H3 => matches!(security, Security::Tls { .. }),
            };
            ensure!(
                supported,
                "XHTTP HTTP version and security are incompatible"
            );
            if let Security::Tls { alpn, .. } = security {
                let required = match settings.http_version {
                    HttpVersion::H1 => "http/1.1",
                    HttpVersion::H2 => "h2",
                    HttpVersion::H3 => "h3",
                };
                ensure!(
                    alpn.is_empty() || alpn.as_slice() == [required],
                    "XHTTP requires {required} ALPN"
                );
            }
            settings.validate()?;
        }
        (Transport::HttpUpgrade(settings), security) => {
            ensure!(
                !matches!(security, Security::Reality { .. }),
                "HTTPUpgrade supports plain TCP or TLS"
            );
            if let Security::Tls { alpn, .. } = security {
                ensure!(
                    alpn.is_empty() || alpn.as_slice() == ["http/1.1"],
                    "HTTPUpgrade requires http/1.1 ALPN"
                );
            }
            settings.validate()?;
        }
        (Transport::Ws { path, .. } | Transport::H2 { path, .. }, _) => {
            ensure!(path.starts_with('/'), "transport.path must start with /");
        }
        (Transport::Grpc { service_name, .. }, _) => {
            ensure!(
                !service_name.is_empty() && !service_name.contains(['?', '#']),
                "invalid transport.service_name"
            );
        }
        _ => {}
    }
    Ok(())
}

pub fn validate_inbound_layers(transport: &Transport, security: &Security) -> Result<()> {
    ensure!(
        !matches!(
            security,
            Security::Tls {
                pinned_peer_cert_sha256: Some(_),
                ..
            }
        ),
        "security.pinned_peer_cert_sha256 applies to outbounds"
    );
    ensure!(
        security.fingerprint() == Fingerprint::Rustls,
        "security.fingerprint applies to outbounds"
    );
    if let Security::Tls {
        acme: Some(acme),
        certificate_file,
        private_key,
        ..
    } = security
    {
        ensure!(
            certificate_file.is_none() && private_key.is_none(),
            "security.acme and TLS certificate files are mutually exclusive"
        );
        acme.normalized_domains()?;
    }
    validate_layers(transport, security)
}

pub fn parse_duration(value: &str) -> Result<Duration> {
    let split = value
        .find(|ch: char| !ch.is_ascii_digit())
        .context("duration needs a unit")?;
    let amount = value[..split].parse()?;
    ensure!(amount > 0, "duration must be positive");
    let multiplier = match &value[split..] {
        "ms" => 1,
        "s" => 1_000,
        "m" => 60_000,
        "h" => 3_600_000,
        _ => bail!("invalid duration unit"),
    };
    let millis = u64::checked_mul(amount, multiplier).context("duration overflow")?;
    Ok(Duration::from_millis(millis))
}

impl SecretReference {
    pub fn read(&self, base: &Path) -> Result<String> {
        match self {
            Self::Env { env } => {
                std::env::var(env).with_context(|| format!("missing environment variable {env}"))
            }
            Self::File { file } => {
                let path = base.join(file);
                let text = fs::read_to_string(&path)
                    .with_context(|| format!("read secret file {}", path.display()))?;
                Ok(text.trim_end_matches(['\r', '\n']).to_owned())
            }
        }
    }
}

impl SecretValue {
    pub fn read(&self, base: &Path) -> Result<String> {
        match self {
            Self::Literal(value) => Ok(value.clone()),
            Self::Reference(reference) => reference.read(base),
        }
    }
}
