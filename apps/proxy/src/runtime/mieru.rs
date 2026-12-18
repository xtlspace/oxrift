use std::{
    collections::{BTreeMap, HashSet},
    net::SocketAddr,
    path::Path,
    sync::Arc,
};

use anyhow::{Context, Result, ensure};
use proxy_config::{LocalUser, MieruInbound, MieruNetwork, MieruSettings};
use proxy_core::{
    Stream,
    protocol::{
        mieru::{self, Accepted, Account, Accounts},
        socks5,
    },
    relay,
    users::{Session, UserSpec, Users, synthetic_uid},
};
use tokio::{
    net::UdpSocket,
    sync::{OwnedSemaphorePermit, mpsc, watch},
    task::JoinSet,
    time::timeout,
};
use tokio_util::sync::CancellationToken;

use super::{
    connections::{NodeState, Shared},
    stream_udp,
};

pub(super) struct Inbound {
    accounts: Arc<Accounts>,
    pub(super) network: MieruNetwork,
    mtu: u16,
}

impl Inbound {
    fn new(accounts: Accounts, settings: MieruInbound) -> Result<Self> {
        Ok(Self {
            accounts: Arc::new(accounts),
            network: settings.network,
            mtu: mieru::mtu(MieruSettings {
                network: settings.network,
                mtu: settings.mtu,
            })?,
        })
    }
}

pub(super) fn local(
    users: &Users,
    group: &BTreeMap<String, LocalUser>,
    base: &Path,
    settings: MieruInbound,
) -> Result<Inbound> {
    ensure!(!group.is_empty(), "Mieru user_set is empty");
    let mut accounts = Vec::with_capacity(group.len());
    let mut specs = Vec::with_capacity(group.len());
    for (index, (name, user)) in group.iter().enumerate() {
        let password = user
            .password
            .as_ref()
            .with_context(|| format!("missing Mieru password for {name}"))?
            .read(base)?;
        let uid = index as u64 + 1;
        let uuid = synthetic_uid(uid);
        accounts.push((uuid, Account::new(name.clone(), &password)?));
        specs.push(UserSpec {
            uid,
            uuid,
            flow: None,
            speed_limit: user
                .speed_limit
                .as_deref()
                .map_or(Ok(0), super::parse_speed)?,
            device_limit: user.device_limit.unwrap_or(0),
        });
    }
    users.replace(specs)?;
    Inbound::new(
        Accounts::new(accounts, settings.require_user_hint, None),
        settings,
    )
}

pub(super) fn managed(
    users: &Users,
    settings: MieruInbound,
    previous: Option<&Inbound>,
) -> Result<Inbound> {
    let mut names = HashSet::new();
    let accounts = users
        .active_specs()
        .into_iter()
        .map(|user| {
            ensure!(names.insert(user.uid), "duplicate Mieru panel user ID");
            let mut text = [0; 36];
            let password = user.uuid.hyphenated().encode_lower(&mut text);
            Ok((user.uuid, Account::new(user.uid.to_string(), password)?))
        })
        .collect::<Result<_>>()?;
    let previous = previous.map(|previous| previous.accounts.as_ref());
    Inbound::new(
        Accounts::new(accounts, settings.require_user_hint, previous),
        settings,
    )
}

pub(super) async fn serve(
    initial: Arc<NodeState>,
    states: watch::Receiver<Arc<NodeState>>,
    shared: Arc<Shared>,
    stream: Stream,
    peer: SocketAddr,
    cancellation: CancellationToken,
    handshake: OwnedSemaphorePermit,
) -> Result<()> {
    ensure!(initial.fresh(), "panel user data is stale");
    let accounts = initial
        .mieru
        .as_ref()
        .context("missing Mieru user settings")?;
    let accepted = timeout(
        shared.handshake,
        Accepted::authenticate(stream, &accounts.accounts),
    )
    .await??;
    drop(handshake);
    let account = Arc::new(
        initial
            .users
            .connect_managed(accepted.user, peer.ip(), true)
            .await?,
    );
    let (incoming, mut streams) = mpsc::channel(16);
    let carrier = accepted.serve(incoming, shared.idle);
    tokio::pin!(carrier);
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            _ = cancellation.cancelled() => return Ok(()),
            _ = account.cancel().cancelled() => return Ok(()),
            done = &mut carrier => return done,
            _ = tasks.join_next(), if !tasks.is_empty() => {}
            Some(stream) = streams.recv() => {
                let Ok(permit) = shared.permits.clone().try_acquire_owned() else { continue; };
                let node = states.borrow().clone();
                if !node.fresh() || node.mieru.is_none() { continue; }
                let shared = shared.clone();
                let account = account.clone();
                tasks.spawn(proxy_core::network::outbound::inherit_receiver(async move {
                    let _permit = permit;
                    if let Err(error) = forward(stream, &node, &shared, peer, &account).await {
                        log::debug!("Mieru stream from {peer}: {error:#}");
                    }
                }));
            }
        }
    }
}

pub(super) async fn serve_udp(
    socket: UdpSocket,
    states: watch::Receiver<Arc<NodeState>>,
    shared: Arc<Shared>,
    cancellation: CancellationToken,
) {
    let local = socket.local_addr().ok();
    if let Some(address) = local {
        log::info!(
            "{} listening on {address} (Mieru UDP)",
            states.borrow().label
        );
    }
    let (accept, mut incoming) = mpsc::channel(32);
    let keys = || {
        let node = states.borrow();
        if !node.fresh() {
            return None;
        }
        node.mieru
            .as_ref()
            .map(|config| (config.accounts.clone(), config.mtu))
    };
    let listener = mieru::serve_packets(socket, keys, accept, shared.idle, cancellation.clone());
    tokio::pin!(listener);
    let mut jobs = JoinSet::new();
    loop {
        tokio::select! {
            _ = cancellation.cancelled() => break,
            result = &mut listener => {
                if let Err(error) = result { log::error!("Mieru UDP listener: {error:#}"); }
                break;
            }
            _ = jobs.join_next(), if !jobs.is_empty() => {}
            Some(accepted) = incoming.recv() => {
                let node = states.borrow().clone();
                if !node.fresh() { continue; }
                let Ok(permit) = shared.permits.clone().try_acquire_owned() else { continue; };
                let shared = shared.clone();
                let cancellation = cancellation.clone();
                jobs.spawn(proxy_core::network::outbound::received_on(local.map(|address| address.ip()), async move {
                    let _permit = permit;
                    let user = tokio::select! {
                        _ = cancellation.cancelled() => return,
                        session = node.users.connect_managed(accepted.user, accepted.peer.ip(), true) => {
                            let Ok(session) = session else { return; };
                            Arc::new(session)
                        }
                    };
                    tokio::select! {
                        _ = cancellation.cancelled() => {}
                        _ = user.cancel().cancelled() => {}
                        result = forward(accepted.stream, &node, &shared, accepted.peer, &user) => {
                            if let Err(error) = result {
                                log::debug!("Mieru UDP stream from {}: {error:#}", accepted.peer);
                            }
                        }
                    }
                }));
            }
        }
    }
}

async fn forward(
    mut stream: Stream,
    node: &NodeState,
    shared: &Shared,
    peer: SocketAddr,
    user: &Arc<Session>,
) -> Result<()> {
    let request = timeout(shared.handshake, socks5::read_command(&mut stream)).await??;
    match request {
        socks5::Request::Connect(destination) => {
            let result = timeout(shared.connect, node.tcp(shared, peer).prepare(&destination))
                .await
                .context("Mieru outbound connection timeout")
                .and_then(|result| result);
            let plan = match result {
                Ok(target) => target,
                Err(error) => {
                    socks5::respond(&mut stream, 5).await?;
                    return Err(error);
                }
            };
            socks5::respond(&mut stream, 0).await?;
            let mut target = node
                .tcp(shared, peer)
                .finish(plan, &mut *stream, Some(user))
                .await?;
            relay::relay(
                &mut *stream,
                &mut *target,
                &shared.budget,
                shared.idle,
                user.rate(),
                |up, down| user.count_transfer(up, down),
            )
            .await?;
        }
        socks5::Request::Associate => {
            socks5::respond(&mut stream, 0).await?;
            stream_udp::forward(
                stream,
                stream_udp::Framing::Mieru,
                None,
                node,
                shared,
                peer,
                user,
            )
            .await?;
        }
    }
    Ok(())
}
