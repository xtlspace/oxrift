use std::net::{IpAddr, SocketAddr};

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http::{HeaderMap, Method, Request, Response, StatusCode, Uri, header};
use http_body_util::{BodyExt, Empty, combinators::UnsyncBoxBody};
use hyper::{body::Incoming, service::service_fn, upgrade::OnUpgrade};
use hyper_util::rt::{TokioIo, TokioTimer};
use proxy_core::{
    Stream,
    protocol::{Destination, address::Host},
    relay,
    routing::TcpPlan,
    users::Session,
};
use tokio::{sync::mpsc, time::timeout};
use tokio_util::sync::CancellationToken;

use super::connections::{NodeState, Shared};

type Body = UnsyncBoxBody<Bytes, hyper::Error>;
type Tunnel = (OnUpgrade, TcpPlan, Option<Session>);

pub(super) async fn serve(
    stream: Stream,
    node: &NodeState,
    shared: &Shared,
    peer: SocketAddr,
    cancellation: &CancellationToken,
    authorization: Option<&http::HeaderValue>,
) -> Result<()> {
    let (tunnels, mut tunnel) = mpsc::channel(1);
    let upstreams = cancellation.child_token();
    let _cancel_upstreams = upstreams.clone().drop_guard();
    let mut server = hyper::server::conn::http1::Builder::new();
    server
        .timer(TokioTimer::new())
        .header_read_timeout(shared.handshake)
        .max_buf_size(32 * 1024);
    let session = server
        .serve_connection(
            TokioIo::new(stream),
            service_fn(|request: Request<Incoming>| async {
                let Ok(account) = authorize(request.headers(), node, peer, authorization) else {
                    let mut denied = response(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
                    denied.headers_mut().insert(
                        header::PROXY_AUTHENTICATE,
                        http::HeaderValue::from_static(r#"Basic realm="Oxrift""#),
                    );
                    return Ok(denied);
                };
                Ok::<_, std::convert::Infallible>(
                    forward(request, node, shared, peer, &tunnels, &upstreams, account).await,
                )
            }),
        )
        .with_upgrades();
    tokio::select! {
        _ = cancellation.cancelled() => return Ok(()),
        result = session => result?,
    }
    if let Ok((upgrade, plan, account)) = tunnel.try_recv() {
        let upgrade = upgrade.await?;
        let rate = account.as_ref().and_then(Session::rate);
        let count = |up, down| {
            if let Some(account) = &account {
                account.count_transfer(up, down);
            }
        };
        let forward = async {
            let parts = upgrade
                .downcast::<TokioIo<Stream>>()
                .map_err(|_| anyhow::anyhow!("unexpected HTTP proxy upgrade transport"))?;
            let mut local = relay::with_prefix(parts.io.into_inner(), parts.read_buf);
            let mut remote = node
                .tcp(shared, peer)
                .finish(plan, &mut *local, account.as_ref())
                .await?;
            relay::relay_streams(
                &mut *local,
                &mut *remote,
                &shared.budget,
                shared.idle,
                rate,
                count,
            )
            .await?;
            Ok::<_, anyhow::Error>(())
        };
        tokio::select! {
            _ = cancellation.cancelled() => {},
            result = forward => result?,
        }
    }
    Ok(())
}

fn authorize(
    headers: &HeaderMap,
    node: &NodeState,
    peer: SocketAddr,
    internal: Option<&http::HeaderValue>,
) -> Result<Option<Session>> {
    if let Some(expected) = internal {
        let supplied = headers
            .get(header::PROXY_AUTHORIZATION)
            .context("missing proxy authorization")?;
        ensure!(
            aws_lc_rs::constant_time::verify_slices_are_equal(
                supplied.as_bytes(),
                expected.as_bytes()
            )
            .is_ok(),
            "invalid proxy authorization"
        );
        return Ok(None);
    }
    let Some(accounts) = &node.credentials else {
        return Ok(None);
    };
    let values = headers.get_all(header::PROXY_AUTHORIZATION);
    let mut values = values.iter();
    let supplied = values.next().context("missing proxy authorization")?;
    ensure!(values.next().is_none(), "duplicate proxy authorization");
    let mut fields = supplied.to_str()?.split_ascii_whitespace();
    ensure!(
        fields
            .next()
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("Basic")),
        "expected Basic proxy authentication"
    );
    let encoded = fields.next().context("missing Basic credentials")?;
    ensure!(fields.next().is_none(), "invalid Basic credentials");
    let value = STANDARD.decode(encoded)?;
    let split = value
        .iter()
        .position(|byte| *byte == b':')
        .context("invalid Basic credentials")?;
    let uuid = accounts
        .authenticate(&value[..split], &value[split + 1..])
        .context("invalid proxy credentials")?;
    Ok(Some(
        node.users.connect_exact(uuid, peer.ip().to_canonical())?,
    ))
}

async fn forward(
    mut request: Request<Incoming>,
    node: &NodeState,
    shared: &Shared,
    peer: SocketAddr,
    tunnels: &mpsc::Sender<Tunnel>,
    cancellation: &CancellationToken,
    account: Option<Session>,
) -> Response<Body> {
    let connect = request.method() == Method::CONNECT;
    let Ok(destination) = destination(request.uri(), connect) else {
        return response(StatusCode::BAD_REQUEST);
    };
    let remote = match timeout(shared.connect, async {
        let tcp = node.tcp(shared, peer);
        if connect {
            tcp.prepare(&destination).await
        } else {
            tcp.http(&destination).await.map(TcpPlan::Connected)
        }
    })
    .await
    {
        Ok(Ok(remote)) => remote,
        Ok(Err(error)) => {
            log::debug!("HTTP upstream from {peer}: {error:#}");
            return response(StatusCode::BAD_GATEWAY);
        }
        Err(_) => return response(StatusCode::GATEWAY_TIMEOUT),
    };
    if connect {
        return if tunnels
            .try_send((hyper::upgrade::on(&mut request), remote, account))
            .is_ok()
        {
            response(StatusCode::OK)
        } else {
            response(StatusCode::BAD_REQUEST)
        };
    }

    let TcpPlan::Connected(remote) = remote else {
        unreachable!("plain HTTP is routed immediately")
    };
    let authority = request
        .uri()
        .authority()
        .expect("validated proxy authority");
    let host = http::HeaderValue::from_str(authority.as_str()).expect("validated HTTP authority");
    let path = request
        .uri()
        .path_and_query()
        .map_or("/", |value| value.as_str());
    let Ok(uri) = Uri::builder().path_and_query(path).build() else {
        return response(StatusCode::BAD_REQUEST);
    };
    *request.uri_mut() = uri;
    strip_connection_headers(request.headers_mut());
    request.headers_mut().insert(header::HOST, host);
    request
        .headers_mut()
        .append(header::VIA, http::HeaderValue::from_static("1.1 oxrift"));
    request
        .headers_mut()
        .insert(header::CONNECTION, http::HeaderValue::from_static("close"));

    let (remote, account) = match account {
        Some(account) if account.rate().is_some() => (
            limited_upstream(remote, account, shared, cancellation.clone()),
            None,
        ),
        account => (remote, account),
    };
    let (mut sender, connection) =
        match hyper::client::conn::http1::handshake(TokioIo::new(remote)).await {
            Ok(value) => value,
            Err(_) => return response(StatusCode::BAD_GATEWAY),
        };
    let cancellation = cancellation.clone();
    tokio::spawn(async move {
        let _account = account;
        tokio::select! {
            _ = cancellation.cancelled() => {},
            result = connection => {
                if let Err(error) = result {
                    log::debug!("HTTP upstream stream from {peer}: {error}");
                }
            }
        }
    });

    match timeout(shared.idle, sender.send_request(request)).await {
        Ok(Ok(mut upstream)) if upstream.status() != StatusCode::SWITCHING_PROTOCOLS => {
            strip_connection_headers(upstream.headers_mut());
            upstream
                .headers_mut()
                .append(header::VIA, http::HeaderValue::from_static("1.1 oxrift"));
            upstream.map(BodyExt::boxed_unsync)
        }
        Ok(_) => response(StatusCode::BAD_GATEWAY),
        Err(_) => response(StatusCode::GATEWAY_TIMEOUT),
    }
}

fn limited_upstream(
    mut remote: Stream,
    account: Session,
    shared: &Shared,
    cancellation: CancellationToken,
) -> Stream {
    let (local, mut stream) = tokio::io::duplex(8192);
    let budget = shared.budget.clone();
    let idle = shared.idle;
    tokio::spawn(async move {
        tokio::select! {
            _ = cancellation.cancelled() => {}
            _ = relay::relay(&mut stream, &mut *remote, &budget, idle, account.rate(), |up, down| account.count_transfer(up, down)) => {}
        }
    });
    Box::new(local)
}

fn destination(uri: &Uri, connect: bool) -> Result<Destination> {
    ensure!(
        if connect {
            uri.scheme().is_none() && uri.path_and_query().is_none()
        } else {
            uri.scheme_str() == Some("http")
        },
        "unsupported HTTP request target"
    );
    let authority = uri
        .authority()
        .ok_or_else(|| anyhow::anyhow!("missing HTTP authority"))?;
    ensure!(
        !authority.as_str().contains('@'),
        "HTTP authority contains user information"
    );
    let raw = authority.host();
    let host = raw
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        .map_or_else(|_| Host::Domain(raw.to_owned()), Host::Ip);
    let suffix = &authority.as_str()[raw.len()..];
    let port = if suffix.is_empty() && !connect {
        80
    } else {
        suffix
            .strip_prefix(':')
            .ok_or_else(|| anyhow::anyhow!("missing HTTP port"))?
            .parse::<u16>()?
    };
    ensure!(!raw.is_empty() && port > 0, "invalid HTTP destination");
    Ok(Destination { host, port })
}

fn strip_connection_headers(headers: &mut HeaderMap) {
    let tokens: Vec<_> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|token| header::HeaderName::from_bytes(token.trim().as_bytes()).ok())
        .collect();
    for token in tokens {
        headers.remove(token);
    }
    for name in [
        header::CONNECTION,
        header::PROXY_AUTHENTICATE,
        header::PROXY_AUTHORIZATION,
        header::TE,
        header::TRAILER,
        header::TRANSFER_ENCODING,
        header::UPGRADE,
        header::HeaderName::from_static("keep-alive"),
        header::HeaderName::from_static("proxy-connection"),
    ] {
        headers.remove(name);
    }
}

fn response(status: StatusCode) -> Response<Body> {
    let mut response = Response::new(Empty::new().map_err(|never| match never {}).boxed_unsync());
    *response.status_mut() = status;
    response
}
