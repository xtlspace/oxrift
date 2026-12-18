mod acme;
mod anytls;
mod config_source;
mod connections;
mod control_egress;
mod datagrams;
mod geodata;
mod http;
mod http3;
mod listeners;
mod local;
mod managed;
mod masque;
mod mieru;
mod mkcp;
mod multiplex;
mod naive;
mod passwords;
mod quic;
mod quic_transport;
mod rule_providers;
mod snell;
mod socks_udp;
mod stream_udp;
mod system_proxy;
#[cfg(target_os = "linux")]
mod transparent;
mod tun;
mod xudp;

use std::{collections::HashMap, net::SocketAddr, path::Path, sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use proxy_config::Config;
use proxy_core::relay::BufferBudget;
use tokio::sync::{Semaphore, watch};
use tokio_util::sync::CancellationToken;

use self::connections::Shared;

pub struct Prepared {
    shared: Arc<Shared>,
    local: Vec<local::Prepared>,
    panels: managed::Sources,
    system_proxy: Option<SocketAddr>,
    tun: Option<tun::Selected>,
    #[cfg(target_os = "linux")]
    linux_bypass: bool,
    control_egress: Option<control_egress::ControlEgress>,
}

pub async fn prepare(config: Config, path: &Path) -> Result<Prepared> {
    let base = path.parent().unwrap_or_else(|| Path::new("."));
    let duration = |value: &Option<String>, default| {
        value
            .as_deref()
            .map_or(Ok(default), proxy_config::parse_duration)
    };
    let limits = &config.limits;
    let max_connections = limits.max_connections.unwrap_or(65536);
    ensure!(
        max_connections > 0 && max_connections <= Semaphore::MAX_PERMITS,
        "invalid limits.max_connections"
    );
    let budget = limits
        .relay_buffer_budget
        .as_deref()
        .map_or(Ok(128 * 1024 * 1024), parse_bytes)
        .context("limits.relay_buffer_budget")?;
    let local_configs = config
        .config_files
        .into_iter()
        .map(|(name, file)| {
            let file = base.join(file);
            let settings = proxy_config::load_proxy(&file)
                .with_context(|| format!("config_files.{name} ({})", file.display()))?;
            Ok((name, file, settings))
        })
        .collect::<Result<Vec<_>>>()?;
    let transparent = local_configs.iter().any(|(_, _, settings)| {
        settings
            .inbounds
            .values()
            .any(|inbound| inbound.protocol.is_transparent())
    });
    let protect_control = transparent
        || config
            .tun
            .as_ref()
            .is_some_and(|selection| selection.enabled)
        || config
            .system_proxy
            .as_ref()
            .is_some_and(|selection| selection.enabled);
    let control_egress = protect_control.then(control_egress::ControlEgress::new);
    let proxy = control_egress
        .as_ref()
        .map(control_egress::ControlEgress::proxy);
    let shutdown = CancellationToken::new();
    let acme = acme::Manager::new(config.acme, path, proxy.clone(), shutdown.clone())?;
    let shared = Arc::new(Shared {
        permits: Arc::new(Semaphore::new(max_connections)),
        handshakes: Arc::new(Semaphore::new(max_connections.clamp(1, 2048))),
        budget: BufferBudget::new(budget).with_splice(config.relay.splice),
        handshake: duration(&limits.handshake_timeout, Duration::from_secs(5))
            .context("limits.handshake_timeout")?,
        connect: duration(&limits.connect_timeout, Duration::from_secs(5))
            .context("limits.connect_timeout")?,
        idle: duration(&limits.idle_timeout, Duration::from_secs(300))
            .context("limits.idle_timeout")?,
        shutdown,
        acme,
    });
    let panels = managed::Sources::prepare(config.remote_configs, path, proxy.clone())?;
    let mut local = Vec::new();
    for (name, file, settings) in local_configs {
        local.push(
            local::prepare(&name, &file, settings, path, proxy.clone(), &shared.acme)
                .await
                .with_context(|| format!("config_files.{name} ({})", file.display()))?,
        );
    }
    validate_listeners(&local)?;
    let mut pools = Vec::<(&str, ipnet::IpNet)>::new();
    for source in &local {
        if let Some(fake) = &source.fake_ip {
            for range in fake.ranges() {
                for (name, previous) in &pools {
                    ensure!(
                        !previous.contains(&range.network())
                            && !range.contains(&previous.network()),
                        "dns.fake_ip ranges {previous} in {name:?} and {range} in {:?} overlap",
                        source.name
                    );
                }
                pools.push((&source.name, range));
            }
        }
    }
    let system_proxy = config
        .system_proxy
        .filter(|selection| selection.enabled)
        .map(|selection| {
            let (source, inbound) = selected_source(
                &local,
                selection.config.as_deref(),
                selection.inbound.as_deref(),
            )
            .context("system_proxy")?;
            let (address, node) = source
                .listeners
                .iter()
                .find(|(_, node)| node.name == inbound)
                .context("system_proxy references an unknown local inbound")?;
            ensure!(
                node.protocol == proxy_config::Protocol::Http && address.port() > 0,
                "system_proxy requires an HTTP inbound with a fixed port"
            );
            Ok::<_, anyhow::Error>(*address)
        })
        .transpose()?;
    let tun = config
        .tun
        .filter(|selection| selection.enabled)
        .map(|selection| {
            let (source, inbound) = selected_source(
                &local,
                selection.config.as_deref(),
                selection.inbound.as_deref(),
            )
            .context("tun")?;
            let (_, settings) = source
                .tunnels
                .iter()
                .find(|(name, _)| name == inbound)
                .context("tun references an unknown TUN inbound")?;
            tun::Selected::new(
                inbound.to_owned(),
                settings.clone(),
                Arc::clone(&source.router),
                source.fake_ip.clone(),
                &pools,
                selection.wintun_dll.map(|dll| base.join(dll)),
            )
        })
        .transpose()?;
    Ok(Prepared {
        shared,
        local,
        panels,
        system_proxy,
        #[cfg(target_os = "linux")]
        linux_bypass: transparent || tun.as_ref().is_some_and(tun::Selected::auto_route),
        tun,
        control_egress,
    })
}

fn selected_source<'a>(
    local: &'a [local::Prepared],
    config: Option<&str>,
    inbound: Option<&'a str>,
) -> Result<(&'a local::Prepared, &'a str)> {
    let config = config.context("config is required")?;
    let inbound = inbound.context("inbound is required")?;
    let source = local
        .iter()
        .find(|source| source.name == config)
        .context("unknown configuration instance")?;
    Ok((source, inbound))
}

fn validate_listeners(sources: &[local::Prepared]) -> Result<()> {
    let mut bindings = HashMap::<_, HashMap<SocketAddr, &str>>::new();
    for (address, node) in sources.iter().flat_map(|source| &source.listeners) {
        if address.port() == 0 {
            continue;
        }
        let (tcp, udp) = match listeners::SocketKind::for_node(node) {
            listeners::SocketKind::Tcp => (true, node.shadowsocks.is_some()),
            listeners::SocketKind::HttpProxy { tcp, udp }
            | listeners::SocketKind::Tproxy { tcp, udp } => (tcp, udp),
            _ => (false, true),
        };
        for (enabled, network) in [(tcp, "TCP"), (udp, "UDP")] {
            if !enabled {
                continue;
            }
            let addresses = bindings
                .entry((network, address.is_ipv4(), address.port()))
                .or_default();
            let wildcard = if address.is_ipv4() {
                std::net::Ipv4Addr::UNSPECIFIED.into()
            } else {
                std::net::Ipv6Addr::UNSPECIFIED.into()
            };
            let conflict = if address.ip().is_unspecified() {
                addresses.values().next()
            } else {
                addresses
                    .get(address)
                    .or_else(|| addresses.get(&SocketAddr::new(wildcard, address.port())))
            };
            if let Some(previous) = conflict {
                anyhow::bail!(
                    "{} and {previous} have conflicting {network} listeners on {address}",
                    node.label
                );
            }
            addresses.insert(*address, node.label.as_str());
        }
    }
    Ok(())
}

fn parse_bytes(text: &str) -> Result<usize> {
    let index = text
        .find(|character: char| !character.is_ascii_digit())
        .context("buffer budget needs a unit")?;
    let n: usize = text[..index].parse()?;
    let multiplier = match &text[index..] {
        "KiB" => 1024,
        "MiB" => 1024 * 1024,
        "GiB" => 1024 * 1024 * 1024,
        _ => anyhow::bail!("invalid buffer budget unit"),
    };
    let bytes = n
        .checked_mul(multiplier)
        .context("buffer budget overflow")?;
    ensure!(
        (16 * 1024..=Semaphore::MAX_PERMITS).contains(&bytes),
        "invalid relay buffer budget"
    );
    Ok(bytes)
}

fn parse_speed(text: &str) -> Result<u32> {
    Ok(text
        .strip_suffix("Mbps")
        .context("speed_limit expects Mbps")?
        .parse()?)
}

pub async fn run(prepared: Prepared) -> Result<()> {
    #[cfg(target_os = "linux")]
    let _bypass = prepared.linux_bypass.then(|| {
        use proxy_core::network::outbound::{Bypass, LINUX_BYPASS_MARK};
        Bypass::set(LINUX_BYPASS_MARK, LINUX_BYPASS_MARK)
    });
    let mut bound = Vec::new();
    let mut waiting = Vec::new();
    let mut refreshes = Vec::new();
    let mut rule_refreshes = Vec::new();
    for mut source in prepared.local {
        for (addr, node) in source.listeners {
            if let Some(lease) = source.certificates.remove(&node.name) {
                waiting.push((addr, node, lease));
                continue;
            }
            let listener = listeners::Bound::bind(addr, &node)
                .await
                .with_context(|| format!("bind {} on {addr}", node.label))?;
            let udp = match &node.shadowsocks {
                Some(server) => {
                    let listeners::Bound::Tcp(tcp) = &listener else {
                        anyhow::bail!("Shadowsocks requires a TCP and UDP listener");
                    };
                    Some(
                        server
                            .bind_udp(tcp.local_addr()?)
                            .await
                            .with_context(|| format!("bind {} UDP on {addr}", node.label))?,
                    )
                }
                None => None,
            };
            bound.push((listener, udp, node));
        }
        refreshes.extend(source.refresh);
        let (rule_sets, remotes) = source.rules;
        rule_refreshes.extend(
            remotes
                .into_iter()
                .map(|remote| (rule_sets.clone(), remote)),
        );
    }
    if bound.is_empty()
        && waiting.is_empty()
        && prepared.panels.is_empty()
        && prepared.tun.is_none()
    {
        log::warn!("no proxy listeners or remote configurations configured");
    }

    let tunnel = prepared.tun.map(tun::Selected::open).transpose()?;
    let mut system_proxy = system_proxy::apply(prepared.system_proxy)?;
    let shared = prepared.shared;
    let mut tasks = Vec::new();
    if let Some(control) = prepared.control_egress {
        tasks.push(control.start(shared.clone()).await?);
    }
    for (listener, udp, node) in bound {
        let (_updates, state) = watch::channel(node);
        if let Some(udp) = udp {
            tasks.push(tokio::spawn(datagrams::serve(
                udp,
                state.clone(),
                shared.clone(),
                shared.shutdown.child_token(),
            )));
        }
        tasks.push(tokio::spawn(listener.serve(
            state,
            shared.clone(),
            shared.shutdown.child_token(),
        )));
    }
    for (addr, node, lease) in waiting {
        tasks.push(tokio::spawn(local::run_acme(
            addr,
            node,
            lease,
            shared.clone(),
        )));
    }
    tasks.extend(prepared.panels.start(&shared));
    for (data, refresh) in refreshes {
        tasks.push(tokio::spawn(refresh.run(data, shared.shutdown.clone())));
    }
    for (sets, remote) in rule_refreshes {
        tasks.push(tokio::spawn(remote.run(sets, shared.shutdown.clone())));
    }
    let signal = if let Some(tunnel) = tunnel {
        tokio::select! {
            signal = shutdown_signal() => signal.map_err(anyhow::Error::from),
            result = tunnel.run(Arc::clone(&shared)) => result,
        }
    } else {
        shutdown_signal().await.map_err(anyhow::Error::from)
    };
    let restore = system_proxy.restore();
    shared.shutdown.cancel();
    for task in tasks {
        let _ = task.await;
    }
    shared.acme.join().await;
    signal?;
    restore?;
    Ok(())
}

#[cfg(unix)]
async fn shutdown_signal() -> std::io::Result<()> {
    use tokio::signal::unix::{SignalKind, signal};

    let mut terminate = signal(SignalKind::terminate())?;
    tokio::select! {
        result = tokio::signal::ctrl_c() => result,
        _ = terminate.recv() => Ok(()),
    }
}

#[cfg(not(unix))]
async fn shutdown_signal() -> std::io::Result<()> {
    tokio::signal::ctrl_c().await
}
