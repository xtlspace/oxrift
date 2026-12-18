use std::{future::Future, pin::Pin, sync::Arc, task::Poll, time::Duration};

use bytes::{Bytes, BytesMut};
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::BodyExt;
use proxy_config::{Xhttp, XhttpMode};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
    time::{Instant, Interval, interval_at, timeout},
};

use tokio_util::sync::CancellationToken;

use super::IncomingStream;

use super::{
    body::{self, Body, Pipe},
    session::Sessions,
    wire::{self, Wire},
};

const PACKET_BUDGET: usize = 32 * 1024 * 1024;

pub struct Server {
    settings: Xhttp,
    wire: Wire,
    sessions: Arc<Sessions>,
    packet_budget: Arc<Semaphore>,
}

impl Server {
    pub(in crate::transport) fn new(settings: Xhttp) -> Self {
        Self {
            wire: Wire::new(&settings),
            settings,
            sessions: Sessions::new(),
            packet_budget: Arc::new(Semaphore::new(PACKET_BUDGET)),
        }
    }

    pub(super) async fn respond(
        &self,
        request: Request<Body>,
        streams: mpsc::Sender<IncomingStream>,
        authenticated: Option<&Arc<CancellationToken>>,
    ) -> Response<Body> {
        if !self.wire.host_matches(&request) {
            return rejected(StatusCode::NOT_FOUND);
        }
        let Some((session, sequence)) = self.wire.route(request.uri().path()) else {
            return rejected(StatusCode::NOT_FOUND);
        };
        if !self.wire.padding_matches(request.headers()) {
            return rejected(StatusCode::BAD_REQUEST);
        }

        match (request.method(), session, sequence) {
            (&Method::POST, None, None) if self.allows(XhttpMode::StreamOne) => {
                let (parts, body) = request.into_parts();
                self.open(body, &streams, None, parts.headers)
            }
            (&Method::GET, Some(id), None) if self.settings.mode != XhttpMode::StreamOne => {
                let Some(session) = self.sessions.get(id, true) else {
                    return rejected(StatusCode::SERVICE_UNAVAILABLE);
                };
                let Some(upload) = self.sessions.download(id, session.clone()) else {
                    return rejected(StatusCode::CONFLICT);
                };
                self.open(
                    upload,
                    &streams,
                    Some(Box::new(move || session.authenticate())),
                    request.into_parts().0.headers,
                )
            }
            (&Method::POST, Some(id), None) if self.allows(XhttpMode::StreamUp) => {
                let Some(session) = self.sessions.get(id, false) else {
                    return rejected(StatusCode::SERVICE_UNAVAILABLE);
                };
                let Some(mut done) = session.stream(request.into_body()) else {
                    return rejected(StatusCode::CONFLICT);
                };
                if let Some(carrier) = authenticated {
                    session.track_upload_carrier(carrier);
                }
                let mut ticks: Interval = interval_at(
                    Instant::now() + Duration::from_secs(30),
                    Duration::from_secs(30),
                );
                self.reply(
                    body::frames(move |cx| {
                        if Pin::new(&mut done).poll(cx).is_ready() {
                            return Poll::Ready(Ok(None));
                        }
                        ticks
                            .poll_tick(cx)
                            .map(|_| Ok(Some(Bytes::from_static(b" "))))
                    }),
                    false,
                )
            }
            (&Method::POST, Some(id), Some(sequence)) if self.allows(XhttpMode::PacketUp) => {
                let id = id.to_owned();
                let length = request
                    .headers()
                    .get(header::CONTENT_LENGTH)
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| value.parse().ok());
                let packet = timeout(
                    Duration::from_secs(15),
                    self.read_packet(request.into_body(), length),
                )
                .await;
                let bytes = match packet {
                    Ok(Ok(bytes)) => bytes,
                    Ok(Err(status)) => return rejected(status),
                    Err(_) => return rejected(StatusCode::REQUEST_TIMEOUT),
                };
                let Some(session) = self.sessions.get(&id, false) else {
                    return rejected(StatusCode::SERVICE_UNAVAILABLE);
                };
                if !session.packet(sequence, bytes) {
                    return rejected(StatusCode::CONFLICT);
                }
                if let Some(carrier) = authenticated {
                    session.track_upload_carrier(carrier);
                }
                self.reply(body::empty(), false)
            }
            _ => rejected(StatusCode::BAD_REQUEST),
        }
    }

    fn open(
        &self,
        upload: Body,
        streams: &mpsc::Sender<IncomingStream>,
        authenticate: Option<Box<dyn FnOnce() + Send>>,
        headers: http::HeaderMap,
    ) -> Response<Body> {
        let (downlink, output) = body::queue();
        if streams
            .try_send(IncomingStream {
                stream: Box::new(Pipe::new(upload, downlink)),
                authenticate,
                headers,
            })
            .is_err()
        {
            return rejected(StatusCode::SERVICE_UNAVAILABLE);
        }
        self.reply(body::queued(output), true)
    }

    async fn read_packet(&self, mut body: Body, length: Option<u64>) -> Result<Bytes, StatusCode> {
        use http_body::Body as _;
        let allowed = self.settings.max_post_bytes;
        let length = length
            .or_else(|| body.size_hint().exact())
            .unwrap_or(allowed as u64);
        if length > allowed as u64 {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        let mut permit = self
            .packet_budget
            .clone()
            .try_acquire_many_owned(length as u32)
            .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
        let mut payload = BytesMut::new();
        while let Some(frame) = body.frame().await {
            if let Ok(data) = frame.map_err(|_| StatusCode::BAD_REQUEST)?.into_data() {
                if payload.len() + data.len() > length as usize {
                    return Err(StatusCode::PAYLOAD_TOO_LARGE);
                }
                payload.extend_from_slice(&data);
            }
        }
        if payload.is_empty() {
            return Err(StatusCode::BAD_REQUEST);
        }
        drop(permit.split(length as usize - payload.len()));
        Ok(Bytes::from_owner(PacketBytes {
            payload: payload.freeze(),
            _permit: permit,
        }))
    }

    fn allows(&self, mode: XhttpMode) -> bool {
        self.settings.mode == XhttpMode::Auto
            || self.settings.mode == mode
            || self.settings.mode == XhttpMode::StreamUp && mode == XhttpMode::StreamOne
    }

    fn reply(&self, body: Body, download: bool) -> Response<Body> {
        let mut response = Response::new(body);
        let headers = response.headers_mut();
        headers.insert("x-padding", wire::padding(self.settings.padding_bytes));
        if download {
            headers.insert(
                header::CONTENT_TYPE,
                header::HeaderValue::from_static("text/event-stream"),
            );
            headers.insert(
                header::CACHE_CONTROL,
                header::HeaderValue::from_static("no-store"),
            );
            headers.insert("x-accel-buffering", header::HeaderValue::from_static("no"));
        }
        response
    }
}

struct PacketBytes {
    payload: Bytes,
    _permit: OwnedSemaphorePermit,
}

impl AsRef<[u8]> for PacketBytes {
    fn as_ref(&self) -> &[u8] {
        &self.payload
    }
}

fn rejected(status: StatusCode) -> Response<Body> {
    let mut response = Response::new(body::empty());
    *response.status_mut() = status;
    response
}
