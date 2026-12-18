use std::{io, path::Path, sync::Arc, time::Duration};

use ::http::{Request, StatusCode};
use anyhow::{Result, ensure};
use bytes::{Bytes, BytesMut};
use futures_util::{StreamExt, stream::FuturesUnordered};
use http_body_util::BodyExt;
use proxy_config::{Congestion, HttpVersion, Security, Xhttp, XhttpMode};
use tokio::{
    sync::{mpsc, oneshot},
    time::timeout,
};

use crate::{Stream, protocol::quic, transport::TcpDial};

use super::{
    body::{self, Body, Pipe, Task},
    h3, http,
    wire::{self, RequestKind, Wire},
};

const MAX_POST_IN_FLIGHT: usize = 4;

pub(in crate::transport) struct Client {
    io: Http,
    mode: XhttpMode,
    wire: Wire,
    scheme: &'static str,
    host: Option<String>,
    post_size: usize,
}

enum Http {
    H1(http::Client),
    H2(http::Client),
    H3(h3::Client),
}

#[derive(Clone)]
struct Destination {
    server: Arc<str>,
    port: u16,
}

impl Client {
    pub(in crate::transport) fn new(
        settings: &Xhttp,
        security: &Security,
        tcp: TcpDial,
        server: &str,
        base: &Path,
    ) -> Result<Self> {
        let reality = matches!(security, Security::Reality { .. });
        let host = match security {
            Security::Tls { server_name, .. } | Security::Reality { server_name, .. } => {
                server_name.clone()
            }
            Security::None => None,
        };
        let io = match settings.http_version {
            HttpVersion::H1 => Http::H1(http::Client::new(tcp)),
            HttpVersion::H2 => Http::H2(http::Client::new(tcp)),
            HttpVersion::H3 => {
                let (config, name) =
                    quic::client_config(security, server, base, false, Congestion::Cubic)?;
                Http::H3(h3::Client::new(config, name, tcp.resolver))
            }
        };
        let mode = match (settings.mode, reality) {
            (XhttpMode::Auto, true) => XhttpMode::StreamOne,
            (XhttpMode::Auto, false) => XhttpMode::PacketUp,
            (mode, _) => mode,
        };
        Ok(Self {
            io,
            mode,
            wire: Wire::new(settings),
            scheme: if matches!(security, Security::None) {
                "http"
            } else {
                "https"
            },
            host,
            post_size: settings.max_post_bytes.min(256 * 1024),
        })
    }

    pub(in crate::transport) fn open(self: &Arc<Self>, server: &str, port: u16) -> Result<Stream> {
        let destination = Destination {
            server: server.into(),
            port,
        };
        let (upload, input) = body::queue();
        let (download, ready) = oneshot::channel();
        let mut stream = Pipe::new(body::deferred(ready), upload);
        let peer = self.clone();
        if self.mode == XhttpMode::StreamOne {
            let request =
                self.request(RequestKind::Upload(None), &destination, body::queued(input))?;
            stream.own(Task::spawn(crate::network::source::current().scope(
                async move {
                    let _ = download.send(
                        peer.send(request, &destination)
                            .await
                            .map_err(io::Error::other),
                    );
                },
            )));
            return Ok(Box::new(stream));
        }
        let id = wire::session_id()?;
        let get = self.request(RequestKind::Download(&id), &destination, body::empty())?;
        let downlink = destination.clone();
        stream.own(Task::spawn(crate::network::source::current().scope(
            async move {
                let _ = download.send(peer.send(get, &downlink).await.map_err(io::Error::other));
            },
        )));
        let peer = self.clone();
        let (report_error, upload_error) = oneshot::channel();
        stream.upload_error(upload_error);
        if self.mode == XhttpMode::StreamUp {
            let request = self.request(
                RequestKind::Upload(Some(&id)),
                &destination,
                body::queued(input),
            )?;
            stream.own(Task::spawn(crate::network::source::current().scope(
                async move {
                    if let Err(error) = peer.discard(request, &destination).await {
                        let _ = report_error.send(io::Error::other(error));
                    }
                },
            )));
        } else {
            let (finish, done) = oneshot::channel();
            stream.wait_upload(done);
            stream.own(Task::spawn(crate::network::source::current().scope(
                async move {
                    let result = peer.upload_packets(&destination, &id, input).await;
                    if let Err(error) = &result {
                        let _ = report_error.send(io::Error::other(error.to_string()));
                    }
                    let _ = finish.send(result.map_err(io::Error::other));
                },
            )));
        }
        Ok(Box::new(stream))
    }

    fn request(
        &self,
        kind: RequestKind<'_>,
        dest: &Destination,
        body: Body,
    ) -> Result<Request<Body>> {
        self.wire.request(
            kind,
            self.scheme,
            self.host.as_deref().unwrap_or(&dest.server),
            body,
        )
    }

    async fn send(&self, request: Request<Body>, dest: &Destination) -> Result<Body> {
        let response = match &self.io {
            Http::H1(peer) => peer.request_h1(request, &dest.server, dest.port).await?,
            Http::H2(peer) => peer.request_h2(request, &dest.server, dest.port).await?,
            Http::H3(peer) => peer.request(request, &dest.server, dest.port).await?,
        };
        ensure!(
            response.status() == StatusCode::OK,
            "XHTTP request failed with {}",
            response.status()
        );
        Ok(response.into_body())
    }

    async fn discard(&self, request: Request<Body>, dest: &Destination) -> Result<()> {
        let mut response = self.send(request, dest).await?;
        while let Some(frame) = response.frame().await {
            frame?;
        }
        Ok(())
    }

    async fn upload_packets(
        &self,
        dest: &Destination,
        id: &str,
        mut input: mpsc::Receiver<Bytes>,
    ) -> Result<()> {
        let mut sequence = 0;
        let mut in_flight = FuturesUnordered::new();
        let mut carry = Bytes::new();
        let mut ended = false;
        // HTTP/1.1 peers often serve requests serially on each connection. Use one
        // persistent upload carrier for that version.
        let max_posts = if matches!(self.io, Http::H1(_)) {
            1
        } else {
            MAX_POST_IN_FLIGHT
        };
        while !ended || !in_flight.is_empty() {
            tokio::select! {
                result = in_flight.next(), if !in_flight.is_empty() => {
                    if let Some(result) = result { result??; }
                }
                payload = next_post(&mut input, &mut carry, self.post_size), if !ended && in_flight.len() < max_posts => {
                    let Some(payload) = payload else { ended = true; continue; };
                    let request = self.request(RequestKind::Packet(id, sequence), dest, body::full(payload))?;
                    sequence += 1;
                    in_flight.push(timeout(Duration::from_secs(15), self.discard(request, dest)));
                }
            }
        }
        Ok(())
    }
}

async fn next_post(
    input: &mut mpsc::Receiver<Bytes>,
    pending: &mut Bytes,
    limit: usize,
) -> Option<Bytes> {
    if pending.is_empty() {
        *pending = input.recv().await?;
    }
    let mut first = pending.split_to(pending.len().min(limit));
    if first.len() < limit
        && let Ok(mut next) = input.try_recv()
    {
        let mut batch = BytesMut::with_capacity(first.len() + next.len().min(limit - first.len()));
        batch.extend_from_slice(&first);
        loop {
            let count = next.len().min(limit - batch.len());
            batch.extend_from_slice(&next.split_to(count));
            if batch.len() == limit {
                *pending = next;
                break;
            }
            match input.try_recv() {
                Ok(bytes) => next = bytes,
                Err(_) => break,
            }
        }
        first = batch.freeze();
    }
    Some(first)
}
