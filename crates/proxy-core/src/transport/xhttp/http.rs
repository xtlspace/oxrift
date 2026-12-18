use std::{io, sync::Arc, time::Duration};

use anyhow::Result;
use http::{Method, Request, Response, uri::PathAndQuery};
use http_body::Body as _;
use http_body_util::BodyExt;
use hyper::{
    body::Incoming,
    client::conn::{http1, http2},
    service::service_fn,
};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use proxy_config::HttpVersion;
use tokio::sync::{Mutex, mpsc};
use tokio_util::sync::CancellationToken;

use crate::Stream;

use super::{body::Body, server::Server};
use crate::transport::{IncomingStream, TcpDial};

const MAX_HEADER_BYTES: usize = 16 * 1024;

pub(super) fn serve(
    stream: Stream,
    version: HttpVersion,
    server: Arc<Server>,
    output: mpsc::Sender<IncomingStream>,
    timeout: Duration,
    authenticated: Arc<CancellationToken>,
) {
    let io = TokioIo::new(stream);
    let shutdown = output.clone();
    let service = service_fn(move |request: Request<Incoming>| {
        let server = server.clone();
        let output = output.clone();
        let authenticated = authenticated.clone();
        async move {
            let request = request.map(|body| body.map_err(io::Error::other).boxed_unsync());
            Ok::<_, std::convert::Infallible>(
                server.respond(request, output, Some(&authenticated)).await,
            )
        }
    });
    tokio::spawn(async move {
        match version {
            HttpVersion::H1 => {
                let mut builder = hyper::server::conn::http1::Builder::new();
                builder
                    .timer(TokioTimer::new())
                    .header_read_timeout(timeout)
                    .max_buf_size(MAX_HEADER_BYTES);
                tokio::select! {
                    _ = shutdown.closed() => {}
                    _ = builder.serve_connection(io, service) => {}
                }
            }
            HttpVersion::H2 => {
                let mut builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
                builder
                    .max_concurrent_streams(128)
                    .max_header_list_size(MAX_HEADER_BYTES as u32);
                tokio::select! {
                    _ = shutdown.closed() => {}
                    _ = builder.serve_connection(io, service) => {}
                }
            }
            HttpVersion::H3 => unreachable!("HTTP/3 uses QUIC"),
        }
    });
}

pub(super) struct Client {
    pub(super) dial: TcpDial,
    h1: Mutex<Vec<(crate::network::source::Source, http1::SendRequest<Body>)>>,
    h2: Mutex<crate::network::source::Cache<http2::SendRequest<Body>>>,
}

impl Client {
    pub(super) fn new(dial: TcpDial) -> Self {
        Self {
            dial,
            h1: Mutex::new(Vec::new()),
            h2: Mutex::new(crate::network::source::Cache::new()),
        }
    }

    pub(super) async fn request_h1(
        &self,
        mut request: Request<Body>,
        server: &str,
        port: u16,
    ) -> Result<Response<Body>> {
        let path = request
            .uri()
            .path_and_query()
            .cloned()
            .unwrap_or_else(|| PathAndQuery::from_static("/"));
        *request.uri_mut() = http::Uri::from(path);
        let reusable =
            request.method() == Method::POST && request.body().size_hint().exact().is_some();
        let source = crate::network::source::current();
        let cached = if reusable {
            let mut pool = self.h1.lock().await;
            pool.iter()
                .rposition(|(key, _)| *key == source)
                .map(|index| pool.swap_remove(index).1)
        } else {
            None
        };
        let mut sender = match cached {
            Some(mut sender) if !sender.is_closed() => {
                if sender.ready().await.is_ok() {
                    sender
                } else {
                    self.connect_h1(server, port).await?
                }
            }
            _ => self.connect_h1(server, port).await?,
        };
        let response = sender.send_request(request).await?;
        if reusable {
            // A packet reply has no data. Drain it before returning the carrier to the pool.
            let (parts, mut response) = response.into_parts();
            while let Some(frame) = response.frame().await {
                frame?;
            }
            let mut pool = self.h1.lock().await;
            if pool.len() < 8 && !sender.is_closed() {
                pool.push((source, sender));
            }
            return Ok(Response::from_parts(parts, super::body::empty()));
        }
        Ok(response.map(|body| body.map_err(io::Error::other).boxed_unsync()))
    }

    async fn connect_h1(&self, server: &str, port: u16) -> Result<http1::SendRequest<Body>> {
        let io = TokioIo::new(self.dial.connect(server, port).await?);
        let (sender, connection) = http1::Builder::new()
            .max_buf_size(MAX_HEADER_BYTES)
            .handshake(io)
            .await?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(sender)
    }

    pub(super) async fn request_h2(
        &self,
        request: Request<Body>,
        server: &str,
        port: u16,
    ) -> Result<Response<Body>> {
        let mut sender = {
            let source = crate::network::source::current();
            let mut cached = self.h2.lock().await;
            if let Some(sender) = cached.get(&source).filter(|sender| !sender.is_closed()) {
                sender.clone()
            } else {
                let io = TokioIo::new(self.dial.connect(server, port).await?);
                let (sender, connection) = http2::Builder::new(TokioExecutor::new())
                    .max_header_list_size(MAX_HEADER_BYTES as u32)
                    .handshake(io)
                    .await?;
                tokio::spawn(async move {
                    let _ = connection.await;
                });
                cached.put(source, sender.clone());
                sender
            }
        };
        sender.ready().await?;
        Ok(sender
            .send_request(request)
            .await?
            .map(|body| body.map_err(io::Error::other).boxed_unsync()))
    }
}
