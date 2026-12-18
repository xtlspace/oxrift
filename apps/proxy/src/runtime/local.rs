use std::{collections::BTreeMap, net::SocketAddr, path::Path, sync::Arc};

use anyhow::{Context, Result, ensure};
use proxy_config::{Inbound, Protocol, ProxyConfig, Security, Transport, UserSet};
use proxy_core::{
    routing::{Router, geodata::GeoData, rule_sets::RuleSets},
    security::LiveCertificate,
    transport::Ingress,
    users::{UserSpec, Users},
};

use super::{
    acme, anytls, config_source,
    connections::{NodeState, Shared},
    geodata, listeners, mieru, naive, parse_speed, passwords, quic, rule_providers,
};

pub(super) struct Prepared {
    pub name: String,
    pub tunnels: Vec<(String, proxy_config::Tun)>,
    pub router: Arc<Router>,
    pub fake_ip: Option<Arc<proxy_core::dns::FakeIp>>,
    pub listeners: Vec<(SocketAddr, Arc<NodeState>)>,
    pub certificates: BTreeMap<String, acme::Lease>,
    pub refresh: Option<(Arc<GeoData>, geodata::Refresh)>,
    pub rules: (Arc<RuleSets>, Vec<rule_providers::Remote>),
}

pub(super) async fn prepare(
    source: &str,
    path: &Path,
    config: ProxyConfig,
    app_path: &Path,
    proxy: Option<reqwest::Proxy>,
    acme: &acme::Manager,
) -> Result<Prepared> {
    let ProxyConfig {
        inbounds,
        outbounds,
        user_sets,
        routing,
        geodata,
        rule_providers,
        mut dns,
    } = config;
    let base = path.parent().unwrap_or_else(|| Path::new("."));
    let geo_cache = config_source::cache_directory(app_path, "geodata", "local", source);
    let rule_cache = config_source::cache_directory(app_path, "rule-providers", "local", source);
    let (data, mut refresh) = geodata::prepare(geodata, base, &geo_cache, proxy.clone()).await?;
    let rules = rule_providers::prepare(rule_providers, base, &rule_cache, proxy).await?;
    let fake_ip = dns
        .as_mut()
        .and_then(|settings| settings.fake_ip.take())
        .filter(|settings| settings.enabled)
        .map(proxy_core::dns::FakeIp::new)
        .transpose()?
        .map(Arc::new);
    let router = Arc::new(Router::with_dns(
        routing, outbounds, dns, base, &data, &rules.0,
    )?);
    let (tunnels, listeners): (Vec<_>, Vec<_>) = inbounds
        .into_iter()
        .partition(|(_, spec)| spec.protocol == Protocol::Tun);
    let tunnels = tunnels
        .into_iter()
        .map(|(name, spec)| (name, spec.tun.expect("validated TUN settings")))
        .collect();
    let mut certificates = BTreeMap::new();
    let scope = config_source::cache_directory(app_path, "acme", "local", source);
    let listeners = listeners
        .into_iter()
        .map(|(name, spec)| {
            let address = spec.listen.expect("validated socket listener");
            let label = format!("config_files.{source}/{name}");
            let certificate = spec
                .security
                .acme()
                .map(|request| acme.reserve(&scope, request, base))
                .transpose()
                .with_context(|| format!("inbound {label} ACME"))?;
            let mut node = prepare_node(
                name,
                address,
                spec,
                &user_sets,
                Arc::clone(&router),
                base,
                certificate.as_ref().map(acme::Lease::live),
            )
            .with_context(|| format!("inbound {label}"))?;
            if let Some(certificate) = certificate {
                certificates.insert(node.name.clone(), certificate);
            }
            node.label = label;
            Ok((address, Arc::new(node)))
        })
        .collect::<Result<_>>()?;
    if let Some(refresh) = &mut refresh {
        refresh.commit_initial()?;
    }
    Ok(Prepared {
        name: source.to_owned(),
        tunnels,
        router,
        fake_ip,
        listeners,
        certificates,
        refresh: refresh.map(|refresh| (data, refresh)),
        rules,
    })
}

fn prepare_node(
    name: String,
    address: SocketAddr,
    spec: Inbound,
    groups: &BTreeMap<String, UserSet>,
    router: Arc<Router>,
    base: &Path,
    live: Option<&Arc<LiveCertificate>>,
) -> Result<NodeState> {
    ensure!(
        spec.protocol == Protocol::Vless || spec.decryption.is_none(),
        "decryption requires VLESS"
    );
    let vless_encryption = spec
        .decryption
        .as_ref()
        .map(|secret| {
            let value = secret.read(base)?;
            proxy_config::vless_encryption::EncryptionProfile::inbound(&value)?
                .map(proxy_core::protocol::vless::encryption::Server::from_profile)
                .transpose()
        })
        .transpose()?
        .flatten()
        .map(Arc::new);
    let users = Arc::new(Users::default());
    let mut shadowsocks = None;
    let mut quic = None;
    let mut anytls = None;
    let mut trojan = None;
    let mut vmess = None;
    let mut mieru = None;
    let mut snell = None;
    let mut masque = None;
    let mut naive = None;
    let mut vision = false;
    ensure!(
        spec.protocol == Protocol::Hysteria2 || spec.hysteria2.is_none(),
        "hysteria2 settings require the Hysteria2 protocol"
    );
    ensure!(
        spec.protocol == Protocol::Tuic || spec.tuic.is_none(),
        "tuic settings require the TUIC protocol"
    );
    ensure!(
        spec.protocol == Protocol::Anytls || spec.anytls.is_none(),
        "anytls settings require the AnyTLS protocol"
    );
    ensure!(
        spec.protocol == Protocol::Mieru || spec.mieru.is_none(),
        "mieru settings require the Mieru protocol"
    );
    ensure!(
        spec.protocol == Protocol::Snell || spec.snell.is_none(),
        "snell requires the Snell protocol"
    );
    ensure!(
        spec.protocol == Protocol::Masque || spec.masque.is_none(),
        "masque requires the MASQUE protocol"
    );
    ensure!(
        spec.protocol == Protocol::Tproxy || spec.tproxy.is_none(),
        "tproxy settings require the TPROXY protocol"
    );
    ensure!(
        spec.protocol == Protocol::Naive || spec.naive.is_none(),
        "naive settings require the Naive protocol"
    );
    let mut tproxy = None;
    let mut credentials = None;
    match spec.protocol {
        Protocol::Redirect | Protocol::Tproxy => {
            ensure!(
                cfg!(target_os = "linux"),
                "transparent inbounds are only available on Linux"
            );
            ensure!(
                address.port() != 0
                    && spec.user_set.is_none()
                    && spec.cipher.is_none()
                    && spec.password.is_none()
                    && spec.server_key.is_none()
                    && matches!(spec.transport, Transport::Raw)
                    && matches!(spec.security, Security::None),
                "transparent inbounds require a fixed port and raw transport",
            );
            if spec.protocol == Protocol::Tproxy {
                let settings = spec.tproxy.unwrap_or_default();
                ensure!(
                    !settings.network.is_empty()
                        && settings.network.len() <= 2
                        && (settings.network.len() == 1
                            || settings.network[0] != settings.network[1]),
                    "tproxy.network requires tcp, udp, or both",
                );
                tproxy = Some((address, settings));
            }
        }
        Protocol::Http | Protocol::Socks5 => {
            if spec.protocol == Protocol::Http {
                ensure!(
                    matches!(spec.transport, Transport::Raw)
                        && matches!(spec.security, Security::None),
                    "HTTP uses a plain TCP listener"
                );
            }
            if let Some(group) = &spec.user_set {
                let group = groups.get(group).context("unknown proxy user_set")?;
                credentials = Some(passwords::Named::new(
                    &group.0,
                    spec.protocol,
                    &users,
                    base,
                )?);
            }
            ensure!(
                credentials.is_some() || address.ip().is_loopback(),
                "HTTP and SOCKS5 listeners outside loopback require user_set"
            );
        }
        Protocol::Naive => {
            ensure!(
                matches!(spec.transport, Transport::Raw),
                "Naive selects HTTP/2 or HTTP/3 through TLS ALPN"
            );
            let group = spec
                .user_set
                .as_deref()
                .and_then(|name| groups.get(name).map(|set| &set.0))
                .context("Naive user_set is required")?;
            naive = Some(naive::local(
                spec.naive.clone(),
                &spec.security,
                group,
                &users,
                base,
                live,
            )?);
        }
        Protocol::Masque => {
            ensure!(
                matches!(spec.transport, Transport::Raw),
                "MASQUE selects HTTP/2 or HTTP/3 through TLS ALPN"
            );
            ensure!(
                spec.user_set.is_none(),
                "MASQUE uses username and password authentication"
            );
            let settings = spec
                .masque
                .clone()
                .context("masque is required for MASQUE inbounds")?;
            masque = Some(proxy_core::protocol::masque::Server::new(
                settings,
                &spec.security,
                base,
                live,
            )?);
        }
        Protocol::Snell => {
            ensure!(
                matches!(spec.transport, Transport::Raw) && matches!(spec.security, Security::None),
                "Snell uses its native TCP transport and encryption"
            );
            ensure!(
                spec.user_set.is_none(),
                "Snell authenticates with a single PSK"
            );
            let settings = spec.snell.context("snell is required for Snell inbounds")?;
            snell = Some(proxy_core::protocol::snell::Server::new(
                settings.psk.read(base)?,
                settings.version,
                settings.mode,
            )?);
            users.replace(vec![UserSpec {
                uid: 1,
                uuid: proxy_core::users::synthetic_uid(1),
                flow: None,
                speed_limit: 0,
                device_limit: 0,
            }])?;
        }
        Protocol::Mieru => {
            ensure!(
                matches!(spec.transport, Transport::Raw) && matches!(spec.security, Security::None),
                "Mieru uses its native transport and encryption"
            );
            let group = spec
                .user_set
                .as_deref()
                .and_then(|name| groups.get(name).map(|set| &set.0))
                .context("Mieru user_set is required")?;
            let settings = spec.mieru.unwrap_or_default();
            mieru = Some(mieru::local(&users, group, base, settings)?);
        }
        Protocol::Hysteria2 | Protocol::Tuic => {
            let group = spec
                .user_set
                .as_deref()
                .and_then(|key| groups.get(key).map(|set| &set.0))
                .context("QUIC user_set is required")?;
            quic = Some(quic::local_config(&spec, group, &users, base, live)?);
        }
        Protocol::Trojan => {
            ensure!(
                !matches!(spec.security, Security::None),
                "Trojan requires TLS or REALITY"
            );
            let group = spec
                .user_set
                .as_deref()
                .and_then(|key| groups.get(key).map(|set| &set.0))
                .context("Trojan user_set is required")?;
            trojan = Some(passwords::local(
                group,
                &users,
                base,
                proxy_core::protocol::trojan::password_key,
            )?);
        }
        Protocol::Anytls => {
            let group = spec
                .user_set
                .as_deref()
                .and_then(|key| groups.get(key).map(|set| &set.0))
                .context("AnyTLS user_set is required")?;
            anytls = Some(anytls::InboundConfig::local(&spec, group, &users, base)?);
        }
        Protocol::Vless | Protocol::Vmess => {
            let group = spec
                .user_set
                .as_deref()
                .and_then(|key| groups.get(key).map(|set| &set.0))
                .context("user_set is required for UUID authentication")?;
            let users_to_load: Vec<UserSpec> = group
                .values()
                .enumerate()
                .map(|(i, user)| {
                    ensure!(
                        spec.protocol == Protocol::Vless || user.flow.is_none(),
                        "flow requires VLESS"
                    );
                    let uuid = user
                        .uuid
                        .as_ref()
                        .context("missing user UUID")?
                        .read(base)?
                        .parse()
                        .context("invalid user UUID")?;
                    let speed_limit = user.speed_limit.as_deref().map_or(Ok(0), parse_speed)?;
                    Ok(UserSpec {
                        uid: 1 + i as u64,
                        uuid,
                        flow: user.flow,
                        speed_limit,
                        device_limit: user.device_limit.unwrap_or(0),
                    })
                })
                .collect::<Result<_>>()?;
            vision = users_to_load.iter().any(|user| user.flow.is_some());
            if spec.protocol == Protocol::Vmess {
                ensure!(!users_to_load.is_empty(), "VMess user_set is empty");
                vmess = Some(proxy_core::protocol::vmess::Server::new(
                    users_to_load.iter().map(|spec| spec.uuid),
                    None,
                ));
            }
            users.replace(users_to_load)?;
        }
        Protocol::Shadowsocks => {
            ensure!(
                matches!(spec.transport, Transport::Raw) && matches!(spec.security, Security::None),
                "Shadowsocks uses its native transport and encryption"
            );
            let cipher = spec
                .cipher
                .as_deref()
                .context("Shadowsocks cipher is required")?;
            let secret = if cipher.starts_with("2022-") {
                spec.server_key.as_ref()
            } else {
                spec.password.as_ref()
            };
            let password = secret
                .context("Shadowsocks server credentials are required")?
                .read(base)?;
            let mut keys = Vec::new();
            let mut specs = Vec::new();
            if let Some(name) = &spec.user_set {
                for (i, user) in groups
                    .get(name)
                    .context("unknown Shadowsocks user_set")?
                    .0
                    .values()
                    .enumerate()
                {
                    let uid = i as u64 + 1;
                    keys.push((
                        proxy_core::users::synthetic_uid(uid),
                        user.key
                            .as_ref()
                            .context("Shadowsocks user key is required")?
                            .read(base)?,
                    ));
                    specs.push(UserSpec {
                        uid,
                        uuid: proxy_core::users::synthetic_uid(uid),
                        flow: None,
                        speed_limit: user.speed_limit.as_deref().map_or(Ok(0), parse_speed)?,
                        device_limit: user.device_limit.unwrap_or(0),
                    });
                }
            }
            ensure!(
                !cipher.starts_with("2022-") || spec.user_set.is_none() || !keys.is_empty(),
                "Shadowsocks user_set is empty"
            );
            users.replace(specs)?;
            shadowsocks = Some(proxy_core::protocol::shadowsocks::Server::new(
                address,
                cipher,
                password,
                (!keys.is_empty()).then_some(keys),
            )?);
        }
        _ => anyhow::bail!("unsupported inbound protocol"),
    }
    if vision && vless_encryption.is_none() {
        ensure!(
            matches!(spec.transport, Transport::Raw) && !matches!(spec.security, Security::None),
            "Vision requires VLESS Encryption or RAW with TLS or REALITY"
        );
    }
    let xhttp_h3 = spec.transport.is_xhttp_h3();
    let quic_transport = if matches!(spec.transport, Transport::Quic) || xhttp_h3 {
        ensure!(
            matches!(
                spec.protocol,
                Protocol::Vless | Protocol::Trojan | Protocol::Vmess
            ),
            "protocol cannot use the QUIC transport"
        );
        Some(if xhttp_h3 {
            proxy_core::protocol::quic::server_from_security(
                &spec.security,
                base,
                live,
                false,
                proxy_config::Congestion::Cubic,
                false,
            )?
        } else {
            proxy_core::transport::quic::server_from_security(&spec.security, base, live)?
        })
    } else {
        None
    };
    let ingress = if masque.is_some() || naive.is_some() {
        if naive.as_ref().is_some_and(|server| server.http2)
            || masque.as_ref().is_some_and(|server| server.http2)
        {
            let security = proxy_core::security::with_alpn(&spec.security, "h2");
            Some(Ingress::with_certificate(
                Transport::Raw,
                &security,
                base,
                live,
            )?)
        } else {
            None
        }
    } else if quic.is_none() && (quic_transport.is_none() || xhttp_h3) {
        let mut ingress = Ingress::with_certificate(spec.transport, &spec.security, base, live)?;
        if vision && vless_encryption.is_none() {
            ingress.enable_vision()?;
        }
        Some(ingress)
    } else {
        None
    };
    let mut state = NodeState::local(name, spec.protocol, ingress, users, router);
    state.udp_over_tcp = spec.udp_over_tcp;
    state.credentials = credentials;
    state.shadowsocks = shadowsocks;
    state.tproxy = tproxy;
    state.quic = quic;
    state.quic_transport = quic_transport;
    state.anytls = anytls;
    state.trojan = trojan;
    state.vmess = vmess;
    state.snell = snell;
    state.masque = masque;
    state.naive = naive;
    state.mieru = mieru;
    state.vless_encryption = vless_encryption;
    if let Some(settings) = &spec.multiplex {
        ensure!(
            matches!(spec.protocol, Protocol::Vless | Protocol::Vmess),
            "multiplex requires VLESS or VMess"
        );
        settings.stream_limit()?;
    }
    state.multiplex.update(spec.multiplex, &state.router);
    Ok(state)
}

pub(super) async fn run_acme(
    address: SocketAddr,
    node: Arc<NodeState>,
    lease: acme::Lease,
    shared: Arc<Shared>,
) {
    shared.acme.start(&lease);
    let stop = shared.shutdown.child_token();
    tokio::select! {
        _ = stop.cancelled() => return,
        _ = lease.ready() => {}
    }
    match listeners::Bound::bind(address, &node).await {
        Ok(listener) => {
            let (_sender, state) = tokio::sync::watch::channel(node);
            listener.serve(state, shared, stop).await;
        }
        Err(error) => log::error!("bind {} on {address}: {error:#}", node.label),
    }
}
