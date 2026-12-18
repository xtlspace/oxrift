use std::sync::Arc;

use tokio::{sync::watch, task::JoinSet, time::timeout};
use tokio_util::sync::CancellationToken;

use super::connections::{NodeState, Shared};

pub(super) async fn serve(
    endpoint: quinn::Endpoint,
    states: watch::Receiver<Arc<NodeState>>,
    shared: Arc<Shared>,
    cancellation: CancellationToken,
) {
    let listen = endpoint.local_addr().ok();
    if let Some(address) = listen {
        log::info!("{} listening on {address} (HTTP/3)", states.borrow().label);
    }
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = cancellation.cancelled() => break,
            _ = connections.join_next(), if !connections.is_empty() => {}
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break; };
                let Ok(connection) = shared.permits.clone().try_acquire_owned() else {
                    incoming.refuse();
                    continue;
                };
                let Ok(handshake) = shared.handshakes.clone().try_acquire_owned() else {
                    incoming.refuse();
                    continue;
                };
                let node = states.borrow().clone();
                let states = states.clone();
                let stop = cancellation.clone();
                let shared = shared.clone();
                connections.spawn(async move {
                    let _connection = connection;
                    let peer = incoming.remote_address();
                    match timeout(shared.handshake, incoming).await {
                        Ok(Ok(connection)) => {
                            let result = proxy_core::network::outbound::received_on(connection.local_ip().or_else(|| listen.map(|address| address.ip())), async {
                            if let Some(server) = &node.naive {
                                let forward = super::naive::forward(states, &shared, stop);
                                server.h3(connection, forward, peer, move || drop(handshake)).await
                            } else if let Some(server) = &node.masque {
                                let forward = super::masque::forward(&node, &shared, stop);
                                server.h3(connection, forward, move || drop(handshake)).await
                            } else {
                                Ok(())
                            }
                            }).await;
                            if let Err(error) = result {
                                log::debug!("HTTP/3 connection from {peer}: {error:#}");
                            }
                        }
                        Ok(Err(error)) => log::debug!("HTTP/3 handshake from {peer}: {error:#}"),
                        Err(_) => log::debug!("HTTP/3 handshake timeout from {peer}"),
                    }
                });
            }
        }
    }
    endpoint.close(0u32.into(), b"");
    connections.shutdown().await;
}
