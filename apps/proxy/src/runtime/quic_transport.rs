use std::sync::Arc;

use proxy_core::{protocol::quic::StreamPair, transport::IncomingStream};
use tokio::sync::mpsc;
use tokio::{sync::watch, task::JoinSet, time::timeout};
use tokio_util::sync::CancellationToken;

use super::connections::{NodeState, Shared, connection};

pub(super) async fn serve(
    endpoint: quinn::Endpoint,
    states: watch::Receiver<Arc<NodeState>>,
    shared: Arc<Shared>,
    cancellation: CancellationToken,
) {
    let listen = endpoint.local_addr().ok();
    if let Some(address) = listen {
        log::info!("{} listening on {address} (QUIC)", states.borrow().label);
    }
    let mut carriers = JoinSet::new();
    loop {
        tokio::select! {
            _ = cancellation.cancelled() => break,
            _ = carriers.join_next(), if !carriers.is_empty() => {},
            accepted = endpoint.accept() => {
                let Some(accepted) = accepted else { break; };
                let Ok(carrier) = shared.permits.clone().try_acquire_owned() else { accepted.refuse(); continue; };
                let Ok(handshake) = shared.handshakes.clone().try_acquire_owned() else { accepted.refuse(); continue; };
                let states = states.clone();
                let shared = shared.clone();
                let cancellation = cancellation.child_token();
                carriers.spawn(async move {
                    let _carrier = carrier;
                    let conn = tokio::select! {
                        _ = cancellation.cancelled() => return,
                        connected = timeout(shared.handshake, accepted) => connected,
                    };
                    drop(handshake);
                    let Ok(Ok(conn)) = conn else { return; };
                    let mut http = states.borrow().ingress.as_ref()
                        .and_then(|ingress| ingress.accept_http3(conn.clone()));
                    let mut tasks = JoinSet::new();
                    loop {
                        tokio::select! {
                            _ = cancellation.cancelled() => break,
                            _ = tasks.join_next(), if !tasks.is_empty() => {},
                            stream = accept(&conn, &mut http) => {
                                let Some(stream) = stream else { break; };
                                let Ok(permit) = shared.permits.clone().try_acquire_owned() else { continue; };
                                let node = states.borrow().clone();
                                let shared = shared.clone();
                                let cancellation = cancellation.clone();
                                let peer = conn.remote_address();
                                let peer = node.ingress.as_ref().map_or(peer, |i| i.client_addr(peer, &stream.headers));
                                drop(stream.headers);
                                tasks.spawn(proxy_core::network::outbound::received_on(conn.local_ip().or_else(|| listen.map(|address| address.ip())), async move {
                                    let on_auth = move || {
                                        if let Some(authenticate) = stream.authenticate {
                                            authenticate();
                                        }
                                    };
                                    if let Err(error) = connection(node, shared.clone(), stream.stream, peer.into(), cancellation, permit, on_auth).await {
                                        log::debug!("QUIC stream from {peer}: {error:#}");
                                    }
                                }));
                            }
                        }
                    }
                    cancellation.cancel();
                    while tasks.join_next().await.is_some() {}
                });
            }
        }
    }
    endpoint.close(0u32.into(), b"listener closed");
    while carriers.join_next().await.is_some() {}
}

async fn accept(
    conn: &quinn::Connection,
    http: &mut Option<mpsc::Receiver<IncomingStream>>,
) -> Option<IncomingStream> {
    if let Some(http) = http {
        return http.recv().await;
    }
    let (send, receive) = conn.accept_bi().await.ok()?;
    Some(IncomingStream {
        headers: Default::default(),
        stream: Box::new(StreamPair(send, receive)),
        authenticate: None,
    })
}
