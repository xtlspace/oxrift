use std::{collections::BTreeMap, net::SocketAddr, path::Path, sync::Arc};

use anyhow::{Context, Result, ensure};
use proxy_config::{Inbound, LocalUser, Security, Transport};
use proxy_core::{
    Stream,
    protocol::{
        anytls::{self, Acknowledgment, Incoming, PaddingScheme, Passwords},
        uot,
    },
    relay,
    users::{Session, Users},
};
use tokio::{
    sync::{OwnedSemaphorePermit, mpsc, watch},
    task::JoinSet,
    time::timeout,
};
use tokio_util::sync::CancellationToken;

use super::connections::{NodeState, Shared};

pub(super) struct InboundConfig {
    passwords: Passwords,
    padding: Arc<PaddingScheme>,
}

impl InboundConfig {
    pub(super) fn local(
        inbound: &Inbound,
        group: &BTreeMap<String, LocalUser>,
        users: &Users,
        base: &Path,
    ) -> Result<Self> {
        ensure!(
            matches!(inbound.transport, Transport::Raw)
                && matches!(
                    inbound.security,
                    Security::Tls { .. } | Security::Reality { .. }
                ),
            "AnyTLS requires its native TCP transport and TLS or REALITY"
        );
        ensure!(!group.is_empty(), "AnyTLS user_set is empty");
        ensure!(
            inbound.password.is_none() && inbound.cipher.is_none() && inbound.server_key.is_none(),
            "AnyTLS inbound credentials belong in user_set"
        );
        let passwords = super::passwords::local(group, users, base, anytls::password_key)?;
        let padding = inbound
            .anytls
            .as_ref()
            .and_then(|settings| settings.padding_scheme.as_deref());
        Self::new(passwords, padding)
    }

    pub(super) fn managed(users: &Users, padding: Option<&str>) -> Result<Self> {
        Self::new(
            super::passwords::managed(users, anytls::password_key),
            padding,
        )
    }

    fn new(passwords: Passwords, padding: Option<&str>) -> Result<Self> {
        let padding = padding
            .map(PaddingScheme::parse)
            .transpose()?
            .unwrap_or_default();
        Ok(Self {
            passwords,
            padding: Arc::new(padding),
        })
    }
}

pub(super) async fn serve(
    initial: Arc<NodeState>,
    states: watch::Receiver<Arc<NodeState>>,
    shared: Arc<Shared>,
    mut stream: Stream,
    peer: SocketAddr,
    cancellation: CancellationToken,
    handshake: OwnedSemaphorePermit,
) -> Result<()> {
    ensure!(initial.fresh(), "panel user data is stale");
    let config = initial
        .anytls
        .as_ref()
        .context("missing AnyTLS listener configuration")?;
    let user = timeout(
        shared.handshake,
        anytls::authenticate(&mut stream, &config.passwords),
    )
    .await??;
    drop(handshake);
    let account = Arc::new(initial.users.connect_managed(user, peer.ip(), true).await?);
    let (incoming, mut streams) = mpsc::channel(16);
    let carrier = anytls::serve(stream, incoming, config.padding.clone(), shared.idle);
    tokio::pin!(carrier);
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            _ = cancellation.cancelled() => return Ok(()),
            _ = account.cancel().cancelled() => return Ok(()),
            result = &mut carrier => return result,
            _ = tasks.join_next(), if !tasks.is_empty() => {}
            Some(stream) = streams.recv() => {
                let Ok(permit) = shared.permits.clone().try_acquire_owned() else { continue; };
                let node = states.borrow().clone();
                if !node.fresh() || node.anytls.is_none() { continue; }
                let shared = shared.clone();
                let account = account.clone();
                tasks.spawn(proxy_core::network::outbound::inherit_receiver(async move {
                    let _permit = permit;
                    if let Err(error) = forward(stream, &node, &shared, peer, &account).await {
                        log::debug!("AnyTLS stream from {peer}: {error:#}");
                    }
                }));
            }
        }
    }
}

async fn forward(
    incoming: Incoming,
    node: &NodeState,
    shared: &Shared,
    peer: SocketAddr,
    account: &Arc<Session>,
) -> Result<()> {
    let Incoming {
        mut stream,
        acknowledgment,
    } = incoming;
    let destination = timeout(shared.handshake, anytls::read_target(&mut stream)).await??;
    if uot::version(&destination) == Some(uot::Version::V2) {
        let fixed = timeout(
            shared.handshake,
            uot::read_request(&mut *stream, uot::Version::V2),
        )
        .await??;
        let link = match &fixed {
            Some(target) if !node.router.inspect_udp(&node.name, target) => Some(
                acknowledge(
                    acknowledgment,
                    timeout(shared.connect, node.router.udp(&node.name, peer, target)).await,
                )
                .await?,
            ),
            _ => {
                acknowledgment.send(None).await?;
                None
            }
        };
        return super::stream_udp::forward(
            stream,
            super::stream_udp::Framing::Uot(fixed),
            link,
            node,
            shared,
            peer,
            account,
        )
        .await;
    }
    let plan = acknowledge(
        acknowledgment,
        timeout(shared.connect, node.tcp(shared, peer).prepare(&destination)).await,
    )
    .await?;
    let mut target = node
        .tcp(shared, peer)
        .finish(plan, &mut *stream, Some(account))
        .await?;
    relay::relay(
        &mut *stream,
        &mut *target,
        &shared.budget,
        shared.idle,
        account.rate(),
        |up, down| account.count_transfer(up, down),
    )
    .await?;
    Ok(())
}

async fn acknowledge<T>(
    acknowledgment: Acknowledgment,
    result: Result<Result<T>, tokio::time::error::Elapsed>,
) -> Result<T> {
    let result = result
        .context("AnyTLS outbound connection timeout")
        .and_then(|value| value);
    acknowledgment
        .send(result.as_ref().err().map(|_| "outbound connection failed"))
        .await?;
    result
}
