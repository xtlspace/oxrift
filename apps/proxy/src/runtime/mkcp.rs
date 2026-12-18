use std::{io, sync::Arc};

use tokio::{
    net::UdpSocket,
    sync::watch,
    task::JoinSet,
    time::{sleep, timeout},
};
use tokio_util::sync::CancellationToken;

use super::connections::{NodeState, Shared, connection};

pub(super) async fn serve(
    socket: UdpSocket,
    mut states: watch::Receiver<Arc<NodeState>>,
    shared: Arc<Shared>,
    cancellation: CancellationToken,
) {
    let mut node = states.borrow_and_update().clone();
    let local = socket.local_addr().ok();
    if let Some(address) = local {
        log::info!("{} listening on {address} (mKCP)", node.label);
    }
    let Some(mut listener) = node
        .ingress
        .as_ref()
        .and_then(|ingress| ingress.mkcp_listener(socket))
    else {
        return;
    };
    let mut watch_open = true;
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = cancellation.cancelled() => break,
            changed = states.changed(), if watch_open => {
                if changed.is_err() {
                    watch_open = false;
                    continue;
                }
                let next = states.borrow_and_update().clone();
                if let (Some(current), Some(previous)) = (&next.ingress, &node.ingress) {
                    current.update_mkcp_listener(previous, &mut listener);
                }
                node = next;
            }
            _ = connections.join_next(), if !connections.is_empty() => {}
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        let Ok(permit) = shared.permits.clone().try_acquire_owned() else { continue; };
                        let Ok(handshake) = shared.handshakes.clone().try_acquire_owned() else { continue; };
                        let node = node.clone();
                        let shared = shared.clone();
                        let cancellation = cancellation.child_token();
                        connections.spawn(proxy_core::network::outbound::received_on(local.map(|address| address.ip()), async move {
                            let Some(ingress) = &node.ingress else { return; };
                            let stream = tokio::select! {
                                _ = cancellation.cancelled() => return,
                                accepted = timeout(shared.handshake, ingress.accept_mkcp(stream)) => accepted,
                            };
                            drop(handshake);
                            let Ok(Ok(stream)) = stream else { return; };
                            if let Err(error) = connection(node, shared, stream, peer.into(), cancellation, permit, || {}).await {
                                    log::debug!("mKCP connection from {peer}: {error:#}");
                                }
                        }));
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) => {
                        log::error!("mKCP listener: {error}");
                        sleep(std::time::Duration::from_millis(200)).await;
                    }
                }
            }
        }
    }
    drop(listener);
    while connections.join_next().await.is_some() {}
}
