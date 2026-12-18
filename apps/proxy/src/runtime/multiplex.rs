use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
};

use anyhow::Result;
use proxy_config::MultiplexInbound;
use proxy_core::{Stream, protocol::mux, relay, routing::Router, users::Session};
use tokio::{
    sync::Semaphore,
    task::JoinSet,
    time::{sleep, timeout},
};
use tokio_util::sync::CancellationToken;

use super::connections::{NodeState, Shared};

#[derive(Clone, Default)]
pub(super) struct Policy(Arc<Mutex<Option<Arc<Snapshot>>>>);

pub(super) struct Snapshot {
    pub(super) config: MultiplexInbound,
    router: Arc<Router>,
    limit: usize,
}

impl Policy {
    pub(super) fn current(&self) -> Option<Arc<Snapshot>> {
        self.0.lock().expect("mux policy lock poisoned").clone()
    }

    pub(super) fn update(&self, settings: Option<MultiplexInbound>, router: &Arc<Router>) {
        let snapshot = settings.filter(|settings| settings.enabled).map(|config| {
            Arc::new(Snapshot {
                limit: config.stream_limit().expect("validated mux settings"),
                config,
                router: router.clone(),
            })
        });
        *self.0.lock().expect("mux policy lock poisoned") = snapshot;
    }
}

pub(super) async fn serve(
    stream: Stream,
    node: &Arc<NodeState>,
    shared: &Arc<Shared>,
    account: Arc<Session>,
    settings: &MultiplexInbound,
    peer: SocketAddr,
    cancellation: &CancellationToken,
) -> Result<()> {
    let mut incoming = tokio::select! {
        result = timeout(shared.handshake, mux::accept(stream, settings)) => result??,
        _ = account.cancel().cancelled() => return Ok(()),
        _ = cancellation.cancelled() => return Ok(()),
    };
    let limit = settings.stream_limit()?;
    let slots = Arc::new(Semaphore::new(limit));
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            _ = account.cancel().cancelled() => return Ok(()),
            _ = cancellation.cancelled() => return Ok(()),
            _ = sleep(shared.idle), if tasks.is_empty() => return Ok(()),
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                if let Ok(Err(error)) = result {
                    log::debug!("sing-mux stream from {peer}: {error:#}");
                }
            }
            next = incoming.next() => {
                let Some(stream) = next else { return Ok(()); };
                if !node.fresh() {
                    return Ok(());
                }
                let Some(policy) = node.multiplex.current() else {
                    continue;
                };
                if limit - slots.available_permits() >= policy.limit
                    || !incoming.permits(&policy.config)
                {
                    continue;
                }
                let (Ok(slot), Ok(permit)) = (
                    slots.clone().try_acquire_owned(),
                    shared.permits.clone().try_acquire_owned(),
                ) else {
                    continue;
                };
                let (node, shared, account) = (node.clone(), shared.clone(), account.clone());
                tasks.spawn(proxy_core::network::outbound::inherit_receiver(async move {
                    let (_slot, _permit) = (slot, permit);
                    forward(stream, &node.name, &policy.router, &shared, &account, peer).await
                }));
            }
        }
    }
}

async fn forward(
    mut stream: Stream,
    inbound: &str,
    router: &Router,
    shared: &Shared,
    account: &Session,
    peer: SocketAddr,
) -> Result<()> {
    let tcp = router.tcp_ingress(inbound, peer, &shared.budget, shared.connect);
    let target = async {
        let destination = timeout(shared.handshake, mux::read_target(&mut stream)).await??;
        timeout(shared.connect, tcp.prepare(&destination)).await?
    }
    .await;
    let plan = match target {
        Ok(target) => target,
        Err(error) => {
            let _ = timeout(shared.handshake, mux::respond(&mut stream, false)).await;
            return Err(error);
        }
    };
    timeout(shared.handshake, mux::respond(&mut stream, true)).await??;
    let mut target = tcp.finish(plan, &mut *stream, Some(account)).await?;
    relay::relay(
        &mut *stream,
        &mut *target,
        &shared.budget,
        shared.idle,
        account.rate(),
        |up, down| {
            account.count_transfer(up, down);
        },
    )
    .await?;
    Ok(())
}
