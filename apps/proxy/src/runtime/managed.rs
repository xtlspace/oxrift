mod certificates;
mod listener_tasks;
mod policy;
mod ppanel;
mod reporting;
mod sources;
mod system_status;
mod xbnode;

pub(super) use sources::Sources;

use std::{
    borrow::Cow,
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use panel_adapters::{Node, NodeProtocol, NodeSecurity, Panel, TlsIdentity, Update};
use proxy_config::Protocol;
use proxy_core::{
    protocol::shadowsocks::UdpServer,
    routing::Router,
    transport::Ingress,
    users::{DeviceAdmission, Users},
};
use tokio::{sync::watch, task::JoinHandle, time::sleep};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::{
    acme,
    connections::{NodeState, Shared},
    datagrams,
    listeners::{self, SocketKind},
    quic,
};

#[derive(Clone)]
pub struct Binding {
    pub name: String,
    pub geo_cache: PathBuf,
    pub proxy: Option<reqwest::Proxy>,
    pub traffic_cache: PathBuf,
    pub certificate_dir: PathBuf,
    pub acme_scope: PathBuf,
    pub adapter: Arc<dyn Panel>,
    pub id: u64,
    pub max_staleness: Duration,
    pub admission: Option<Arc<dyn DeviceAdmission>>,
    pub applied: Option<Arc<Mutex<Applied>>>,
}

#[derive(Default)]
pub(super) struct Applied {
    ready: bool,
    pin: Option<String>,
}

pub(super) fn traffic_cache(app: &Path, binding: &str, url: &str) -> PathBuf {
    node_directory(app, binding, url, "traffic")
}

pub(super) fn certificate_directory(app: &Path, binding: &str, url: &str) -> PathBuf {
    node_directory(app, binding, url, "certificates")
}

fn node_directory(app: &Path, binding: &str, url: &str, category: &str) -> PathBuf {
    let mut key = blake3::Hasher::new();
    for part in [
        app.file_name().unwrap_or_default().as_encoded_bytes(),
        binding.as_bytes(),
        url.as_bytes(),
    ] {
        key.update(&(part.len() as u64).to_le_bytes());
        key.update(part);
    }
    app.parent()
        .unwrap_or_else(|| Path::new("."))
        .join(".oxrift-cache")
        .join(category)
        .join(key.finalize().to_hex().as_str())
}

struct Running {
    addr: std::net::SocketAddr,
    state: watch::Sender<Arc<NodeState>>,
    endpoint: Option<quinn::Endpoint>,
    cancellation: CancellationToken,
    tasks: listener_tasks::Tasks,
    udp: Option<(CancellationToken, JoinHandle<()>)>,
    config: Node,
    _certificate: Option<acme::Lease>,
}

#[derive(Default)]
struct SyncState {
    limited: bool,
    node_tag: Option<String>,
    user_tag: Option<String>,
    running: Option<Running>,
    geodata: policy::Geodata,
    pending_certificate: Option<acme::Lease>,
    waiting_certificate: bool,
}

#[derive(Default)]
struct Accounts {
    users: Arc<Users>,
    password_overrides: Arc<HashMap<Uuid, String>>,
}

async fn run(
    binding: Binding,
    shared: Arc<Shared>,
    stop: CancellationToken,
    refresh: Option<Arc<tokio::sync::Notify>>,
) {
    let users = Arc::new(
        Users::managed(binding.adapter.report_short_connections())
            .with_device_admission(binding.admission.clone()),
    );
    let mut accounts = Accounts {
        users: users.clone(),
        ..Default::default()
    };
    let last_sync = Arc::new(Mutex::new(Instant::now()));
    let mut state = SyncState::default();
    let (schedule, schedule_rx) = watch::channel(None);
    let stop_reporter = CancellationToken::new();
    let reporter = tokio::spawn(reporting::run(
        binding.clone(),
        users.clone(),
        schedule_rx,
        stop_reporter.clone(),
    ));
    let mut pull_interval = Duration::from_secs(5);
    loop {
        let update = tokio::select! {
            _ = stop.cancelled() => break,
            result = sync(&binding, &shared, &mut accounts, &last_sync, &mut state) => result
        };
        state.geodata.release_unused();
        match update {
            Ok(Some((pull, report, threshold))) => {
                pull_interval = pull;
                schedule.send_if_modified(|current| {
                    let next = Some((report, threshold));
                    if *current == next {
                        return false;
                    }
                    *current = next;
                    true
                });
            }
            Ok(None) => {}
            Err(error) => log::warn!("{}: {error:#}", binding.name),
        }
        tokio::select! {
            _ = stop.cancelled() => break,
            _ = sleep(pull_interval) => {},
            _ = async {
                if let Some(certificate) = &state.pending_certificate {
                    certificate.ready().await;
                } else {
                    std::future::pending::<()>().await;
                }
            }, if state.waiting_certificate => {},
            _ = async {
                if let Some(refresh) = &refresh {
                    refresh.notified().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }

    state.geodata.stop().await;
    if let Some(running) = state.running {
        running.cancellation.cancel();
        running.tasks.join().await;
        if let Some((_, task)) = running.udp {
            let _ = task.await;
        }
    }
    stop_reporter.cancel();
    let _ = reporter.await;
}

async fn sync(
    binding: &Binding,
    shared: &Arc<Shared>,
    accounts: &mut Accounts,
    last_sync: &Arc<Mutex<Instant>>,
    state: &mut SyncState,
) -> Result<Option<(Duration, Duration, u64)>> {
    let SyncState {
        limited,
        node_tag,
        user_tag,
        running,
        geodata,
        pending_certificate,
        waiting_certificate,
    } = state;
    *waiting_certificate = false;
    let (node, user_update) = tokio::join!(
        binding.adapter.node(binding.id, node_tag.as_deref()),
        binding.adapter.users(binding.id, user_tag.as_deref())
    );
    let user_result = async {
        let changed = match user_update? {
            Update::Changed { value, etag } => {
                let registry = accounts.users.clone();
                *limited = tokio::task::spawn_blocking(move || {
                    let limited = value.specs.iter().any(|s| s.device_limit != 0);
                    registry.replace(value.specs).map(|()| limited)
                })
                .await??;
                accounts.password_overrides = Arc::new(value.password_overrides);
                *user_tag = etag;
                true
            }
            Update::Unchanged => false,
        };
        *last_sync.lock().expect("staleness lock poisoned") = Instant::now();
        Ok::<_, anyhow::Error>(changed)
    }
    .await;
    let current = match &node {
        Ok(Update::Changed { value, .. }) => Some(value),
        _ => running.as_ref().map(|r| &r.config),
    };
    if *limited
        && let Some(config) = current
        && let Some(fetch) = binding
            .adapter
            .device_counts(binding.id, config.pull_interval)
    {
        match fetch.await {
            Ok(counts) => accounts.users.update_device_counts(counts),
            Err(error) => log::warn!("{}: device counts: {error:#}", binding.name),
        }
    }
    let node_result = match node {
        Ok(Update::Changed {
            value: mut node,
            etag,
        }) if running.is_some() || user_result.is_ok() => {
            async {
                if let Some(lease) = certificate(binding, shared, &node)? {
                    *waiting_certificate = !lease.is_ready();
                    *pending_certificate = Some(lease);
                    if *waiting_certificate {
                        return Ok(None);
                    }
                } else {
                    *pending_certificate = None;
                }
                let minimum = node.online_min_bytes;
                let intervals = (
                    node.pull_interval,
                    node.push_interval,
                    node.report_min_bytes,
                );
                let (router, geo_change) = geodata
                    .prepare(
                        node.routing.take(),
                        &binding.geo_cache,
                        binding.proxy.clone(),
                    )
                    .await?;
                apply(binding, shared, accounts, last_sync, running, node, router).await?;
                accounts.users.set_online_min_bytes(minimum);
                if let Some(change) = geo_change {
                    geodata.activate(change, &shared.shutdown).await;
                }
                *node_tag = etag;
                *pending_certificate = None;
                Ok(Some(intervals))
            }
            .await
        }
        Ok(_) => Ok(None),
        Err(error) => Err(error.context("node synchronization")),
    };
    if user_result.as_ref().is_ok_and(|changed| *changed)
        && !matches!(node_result, Ok(Some(_)))
        && let Some(current) = running.as_ref()
        && matches!(
            current.config.protocol,
            NodeProtocol::Shadowsocks2022 { .. }
                | NodeProtocol::ShadowsocksAead { .. }
                | NodeProtocol::Anytls { .. }
                | NodeProtocol::Naive { .. }
                | NodeProtocol::Trojan
                | NodeProtocol::Vmess
                | NodeProtocol::Mieru(_)
        )
    {
        // A policy failure must not hold back the listener's user keys.
        let config = current.config.clone();
        let router = Arc::clone(&current.state.borrow().router);
        if let Err(error) = apply(
            binding, shared, accounts, last_sync, running, config, router,
        )
        .await
        {
            log::warn!("{}: user keys: {error:#}", binding.name);
        }
    }
    if let Err(error) = user_result {
        log::warn!("{}: user synchronization: {error:#}", binding.name);
    }
    node_result
}

fn certificate(binding: &Binding, shared: &Shared, node: &Node) -> Result<Option<acme::Lease>> {
    let NodeSecurity::Tls(TlsIdentity::Acme(request)) = &node.security else {
        return Ok(None);
    };
    let lease = shared
        .acme
        .reserve(&binding.acme_scope, request, Path::new("."))?;
    shared.acme.start(&lease);
    Ok(Some(lease))
}

async fn apply(
    binding: &Binding,
    shared: &Arc<Shared>,
    accounts: &Accounts,
    last_sync: &Arc<Mutex<Instant>>,
    running: &mut Option<Running>,
    node: Node,
    router: Arc<Router>,
) -> Result<()> {
    let users = &accounts.users;
    let certificate = certificate(binding, shared, &node)?;
    let live = certificate.as_ref().map(acme::Lease::live);
    let tls = match &node.security {
        NodeSecurity::Tls(TlsIdentity::Pem(pem)) => Some(Cow::Borrowed(pem)),
        NodeSecurity::Tls(TlsIdentity::SelfSigned { server_names }) => {
            let directory = binding.certificate_dir.clone();
            let label = binding.name.clone();
            let names = server_names.clone();
            let pem = tokio::task::spawn_blocking(move || {
                certificates::load_or_create(&directory, &label, names)
            })
            .await??;
            Some(Cow::Owned(pem))
        }
        _ => None,
    };
    let restricted = if let Some(names) = &node.allowed_sni {
        let resolver = if let Some(live) = live {
            live.restricted(names)?
        } else {
            let pem = tls.as_deref().context("SNI filtering requires TLS")?;
            proxy_core::security::LiveCertificate::from_pem(&pem.certificate, &pem.private_key)?
                .restricted(names)?
        };
        Some(Arc::new(resolver))
    } else {
        None
    };
    let live = restricted.as_ref().or(live);
    let pin = if binding.applied.is_some()
        && matches!(
            node.security,
            NodeSecurity::Tls(TlsIdentity::SelfSigned { .. })
        ) {
        tls.as_ref()
            .map(|identity| certificates::fingerprint(&identity.certificate))
            .transpose()?
    } else {
        None
    };
    let applied = || {
        if let Some(result) = &binding.applied {
            *result.lock().expect("listener activation lock poisoned") =
                Applied { ready: true, pin };
        }
    };
    let quic = quic::panel_config(&node.protocol, tls.as_deref(), live)?;
    let xhttp_h3 = node.transport.is_xhttp_h3();
    let quic_transport = if matches!(node.transport, proxy_config::Transport::Quic) || xhttp_h3 {
        ensure!(
            matches!(
                node.protocol,
                NodeProtocol::Vless { .. } | NodeProtocol::Trojan | NodeProtocol::Vmess
            ),
            "protocol cannot use managed QUIC transport"
        );
        Some(match (xhttp_h3, live) {
            (true, Some(live)) => proxy_core::protocol::quic::server_live(
                live,
                &[],
                false,
                proxy_config::Congestion::Cubic,
                false,
            )?,
            (false, Some(live)) => proxy_core::transport::quic::server_with_live(live)?,
            (h3, None) => {
                let pem = tls
                    .as_deref()
                    .context("managed QUIC transport requires TLS")?;
                if h3 {
                    proxy_core::protocol::quic::server_config(
                        pem.certificate.as_bytes(),
                        pem.private_key.as_bytes(),
                        &[],
                        false,
                        proxy_config::Congestion::Cubic,
                        false,
                    )?
                } else {
                    proxy_core::transport::quic::server_with_pem(
                        &pem.certificate,
                        &pem.private_key,
                    )?
                }
            }
        })
    } else {
        None
    };
    let naive = if let NodeProtocol::Naive { http2, http3 } = node.protocol {
        Some(super::naive::managed(
            http2,
            http3,
            tls.as_deref(),
            live,
            accounts.password_overrides.clone(),
        )?)
    } else {
        None
    };
    let alpn = if naive.is_some() {
        vec!["h2".to_owned()]
    } else {
        Vec::new()
    };
    let mut ingress = if quic.is_some()
        || (quic_transport.is_some() && !xhttp_h3)
        || naive.as_ref().is_some_and(|s| !s.http2)
    {
        None
    } else {
        Some(match &node.security {
            NodeSecurity::Tls(_) if live.is_some() => Ingress::with_live(
                node.transport.clone(),
                live.context("missing managed ACME certificate")?,
                &alpn,
            )?,
            NodeSecurity::Tls(_) => {
                let pem = tls.as_deref().context("managed TLS identity is missing")?;
                Ingress::with_pem(
                    node.transport.clone(),
                    &pem.certificate,
                    &pem.private_key,
                    &alpn,
                )?
            }
            NodeSecurity::Reality {
                target,
                server_names,
                private_key,
                short_ids,
            } => Ingress::with_reality(
                node.transport.clone(),
                target,
                server_names,
                private_key,
                short_ids,
            )?,
            NodeSecurity::None => Ingress::new(
                node.transport.clone(),
                &proxy_config::Security::None,
                std::path::Path::new("."),
            )?,
        })
    };
    if node.forwarding.missing_trusted_proxies() {
        log::warn!(
            "{}: ignoring trusted_x_forwarded_for without trusted_proxies",
            binding.name
        );
    }
    if node.forwarding.requires_tcp() {
        ensure!(
            quic.is_none()
                && quic_transport.is_none()
                && !matches!(node.transport, proxy_config::Transport::Mkcp(_))
                && !matches!(&node.protocol, NodeProtocol::Mieru(m) if m.network == proxy_config::MieruNetwork::Udp)
                && ingress.is_some(),
            "acceptProxyProtocol requires a TCP listener"
        );
    }
    if let Some(ingress) = &mut ingress {
        ingress.set_forwarding(node.forwarding.clone());
    }
    let anytls = match &node.protocol {
        NodeProtocol::Anytls { padding_scheme } => Some(super::anytls::InboundConfig::managed(
            users,
            padding_scheme.as_deref(),
        )?),
        _ => None,
    };
    let trojan = matches!(&node.protocol, NodeProtocol::Trojan)
        .then(|| super::passwords::managed(users, proxy_core::protocol::trojan::password_key));
    let vmess = matches!(node.protocol, NodeProtocol::Vmess).then(|| {
        let previous = running.as_ref().map(|current| current.state.borrow());
        proxy_core::protocol::vmess::Server::new(
            users.active_specs().into_iter().map(|user| user.uuid),
            previous.as_ref().and_then(|state| state.vmess.as_ref()),
        )
    });
    let mieru = if let NodeProtocol::Mieru(settings) = &node.protocol {
        let previous = running.as_ref().map(|current| current.state.borrow());
        Some(super::mieru::managed(
            users,
            settings.clone(),
            previous.as_ref().and_then(|state| state.mieru.as_ref()),
        )?)
    } else {
        None
    };
    let vless_flow = match &node.protocol {
        NodeProtocol::Vless { flow, .. } => *flow,
        _ => None,
    };
    let (protocol, shadowsocks, vless_encryption) = match &node.protocol {
        NodeProtocol::Naive { .. } => (Protocol::Naive, None, None),
        NodeProtocol::Mieru(_) => (Protocol::Mieru, None, None),
        NodeProtocol::Vmess => (Protocol::Vmess, None, None),
        NodeProtocol::Trojan => (Protocol::Trojan, None, None),
        NodeProtocol::Hysteria2 { .. } => (Protocol::Hysteria2, None, None),
        NodeProtocol::Tuic(_) => (Protocol::Tuic, None, None),
        NodeProtocol::Anytls { .. } => (Protocol::Anytls, None, None),
        NodeProtocol::Vless { decryption, .. } => {
            let encryption = decryption
                .clone()
                .map(proxy_core::protocol::vless::encryption::Server::from_profile)
                .transpose()?
                .map(Arc::new);
            (Protocol::Vless, None, encryption)
        }
        NodeProtocol::ShadowsocksAead { cipher } => {
            let previous = running
                .as_ref()
                .and_then(|current| current.state.borrow().shadowsocks.clone());
            let cipher = cipher.clone();
            let users = users.clone();
            let overrides = accounts.password_overrides.clone();
            let server = tokio::task::spawn_blocking(move || {
                let credentials = users.active_specs().into_iter().map(|user| {
                    let password = overrides
                        .get(&user.uuid)
                        .cloned()
                        .unwrap_or_else(|| user.uuid.hyphenated().to_string());
                    (user.uuid, password)
                });
                proxy_core::protocol::shadowsocks::Server::classic(
                    &cipher,
                    credentials,
                    previous.as_ref(),
                )
            })
            .await??;
            (Protocol::Shadowsocks, Some(server), None)
        }
        NodeProtocol::Shadowsocks2022 { cipher, server_key } => {
            let size = if cipher == "2022-blake3-aes-128-gcm" {
                16
            } else {
                32
            };
            let keys = users
                .active_specs()
                .into_iter()
                .map(|user| {
                    let mut text = [0; 36];
                    let uuid = user.uuid.hyphenated().encode_lower(&mut text);
                    (user.uuid, STANDARD.encode(&uuid.as_bytes()[..size]))
                })
                .collect();
            let server = proxy_core::protocol::shadowsocks::Server::new(
                node.listen,
                cipher,
                server_key.clone(),
                Some(keys),
            )?;
            (Protocol::Shadowsocks, Some(server), None)
        }
    };
    if vless_flow.is_some() && vless_encryption.is_none() {
        ingress
            .as_mut()
            .context("managed Vision requires RAW with TLS or REALITY")?
            .enable_vision()?;
    }
    let mut state = NodeState {
        name: binding.name.clone(),
        label: binding.name.clone(),
        protocol,
        tproxy: None,
        ingress,
        quic,
        quic_transport,
        anytls,
        trojan,
        vmess,
        snell: None,
        masque: None,
        naive,
        mieru,
        users: users.clone(),
        router,
        shadowsocks,
        vless_encryption,
        vless_flow,
        multiplex: Default::default(),
        xudp: Default::default(),
        udp_over_tcp: false,
        credentials: None,
        staleness: Some((last_sync.clone(), binding.max_staleness)),
    };
    if let Some(current) = running.as_mut()
        && current.addr == node.listen
        && matches!(current.config.protocol, NodeProtocol::Naive { .. })
        && state.naive.is_some()
    {
        current.update_naive(state, shared).await?;
        current.config = node;
        current._certificate = certificate;
        applied();
        return Ok(());
    }
    if let Some(current) = running.as_mut().filter(|current| {
        current.addr == node.listen
            && SocketKind::for_node(&current.state.borrow()) == SocketKind::for_node(&state)
    }) {
        let udp = if current.udp.is_none() {
            bind_shadowsocks_udp(node.listen, &state).await?
        } else {
            None
        };
        ensure!(
            current.state.borrow().quic_transport.is_some() == state.quic_transport.is_some(),
            "changing the QUIC transport type requires a different listener address or a restart"
        );
        if let (Some(endpoint), Some(proposed)) = (&current.endpoint, &state.quic_transport) {
            endpoint.set_server_config(Some(proposed.clone()));
        }
        if let (Some(endpoint), Some(proposed)) = (&current.endpoint, &state.quic) {
            let previous = current.state.borrow();
            ensure!(
                previous
                    .quic
                    .as_ref()
                    .is_some_and(|config| config.obfs == proposed.obfs),
                "changing QUIC obfuscation requires a different listener address or a restart"
            );
            endpoint.set_server_config(Some(proposed.config.clone()));
        }
        state.multiplex = current.state.borrow().multiplex.clone();
        state
            .multiplex
            .update(node.multiplex.clone(), &state.router);
        let has_shadowsocks = state.shadowsocks.is_some();
        let _ = current.state.send(Arc::new(state));
        if let Some(udp) = udp {
            current.udp = Some(spawn_shadowsocks_udp(
                udp,
                &current.state,
                shared,
                &current.cancellation,
            ));
        } else if !has_shadowsocks && let Some((stop, task)) = current.udp.take() {
            stop.cancel();
            let _ = task.await;
        }
        current.config = node;
        current._certificate = certificate;
        applied();
        return Ok(());
    }
    let listener = listeners::Bound::bind(node.listen, &state)
        .await
        .with_context(|| format!("bind {}", node.listen))?;
    let udp = bind_shadowsocks_udp(node.listen, &state).await?;
    let endpoint = listener.endpoint();
    state
        .multiplex
        .update(node.multiplex.clone(), &state.router);
    let (updates, rx) = watch::channel(Arc::new(state));
    let cancellation = shared.shutdown.child_token();
    let udp = udp.map(|server| spawn_shadowsocks_udp(server, &updates, shared, &cancellation));
    let tasks = listener_tasks::Tasks::start(listener, rx, shared, &cancellation);
    if let Some(previous) = running.replace(Running {
        addr: node.listen,
        state: updates,
        endpoint,
        tasks,
        udp,
        cancellation,
        config: node,
        _certificate: certificate,
    }) {
        previous.cancellation.cancel();
    }
    applied();
    Ok(())
}

async fn bind_shadowsocks_udp(
    address: std::net::SocketAddr,
    state: &NodeState,
) -> Result<Option<UdpServer>> {
    match &state.shadowsocks {
        Some(server) => {
            Ok(Some(server.bind_udp(address).await.with_context(|| {
                format!("bind {} UDP on {address}", state.label)
            })?))
        }
        None => Ok(None),
    }
}

fn spawn_shadowsocks_udp(
    server: UdpServer,
    states: &watch::Sender<Arc<NodeState>>,
    shared: &Arc<Shared>,
    cancellation: &CancellationToken,
) -> (CancellationToken, JoinHandle<()>) {
    let stop = cancellation.child_token();
    let task = tokio::spawn(datagrams::serve(
        server,
        states.subscribe(),
        shared.clone(),
        stop.clone(),
    ));
    (stop, task)
}
