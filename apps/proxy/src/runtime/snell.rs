use std::{net::SocketAddr, sync::Arc};

use anyhow::{Context, Result};
use proxy_core::{
    Stream,
    protocol::snell::{self, Request},
    relay,
    users::synthetic_uid,
};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use super::{
    connections::{NodeState, Shared},
    stream_udp::{self, Framing},
};

pub(super) async fn serve(
    node: &NodeState,
    shared: &Shared,
    raw: Stream,
    peer: SocketAddr,
    stop: &CancellationToken,
    authenticated: impl FnOnce(),
) -> Result<()> {
    let server = node
        .snell
        .as_ref()
        .context("Snell listener is not configured")?;
    // The record codec is needed only by Snell, not by every connection task.
    let mut stream = Box::new(server.stream(raw));
    let mut request = timeout(shared.handshake, stream.request()).await??;
    authenticated();
    loop {
        match request {
            Request::Connect(destination) => {
                let result =
                    timeout(shared.connect, node.tcp(shared, peer).prepare(&destination)).await;
                let plan = match result {
                    Ok(Ok(target)) => target,
                    failure => {
                        snell::respond(&mut stream, false).await?;
                        return failure
                            .context("Snell outbound connection timeout")?
                            .map(drop);
                    }
                };
                snell::respond(&mut stream, true).await?;
                let mut target = node
                    .tcp(shared, peer)
                    .finish(plan, &mut *stream, None)
                    .await?;
                tokio::select! {
                    _ = stop.cancelled() => return Ok(()),
                    result = relay::relay(&mut *stream, &mut *target, &shared.budget, shared.idle, None, |_, _| {}) => result?,
                }
            }
            Request::Udp => {
                snell::respond(&mut stream, true).await?;
                let account = Arc::new(node.users.connect_exact(synthetic_uid(1), peer.ip())?);
                let framing = Framing::Snell(snell::max_payload(stream.version()));
                return tokio::select! {
                    _ = stop.cancelled() => Ok(()),
                    result = stream_udp::forward(stream, framing, None, node, shared, peer, &account) => result,
                };
            }
        }
        if !stream.restart() {
            return Ok(());
        }
        request = tokio::select! {
            _ = stop.cancelled() => return Ok(()),
            result = timeout(shared.idle, stream.request()) => result??,
        };
    }
}
