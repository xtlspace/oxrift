use std::{
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};

use anyhow::Result;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use h2::{RecvStream, SendStream};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use proxy_config::Transport;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{Notify, Semaphore, mpsc},
};

use super::{IncomingStream, Stream};

const WINDOW: u32 = 64 * 1024;
const MAX_CHUNK: usize = 16 * 1024;
const MAX_GRPC_FRAME: usize = 1024 * 1024;

// Only advertise extra receive credit after sustained consumption. The connection
// window bounds all multiplexed streams together, even after SETTINGS is applied.
const LARGE_WINDOW: u32 = 1024 * 1024;
static LARGE_CONNECTIONS: Semaphore = Semaphore::const_new(64);

struct Demand {
    signal: Arc<Notify>,
    since: Instant,
    consumed: usize,
}

impl Demand {
    fn consume(&mut self, size: usize) {
        self.consumed += size;
        if self.consumed >= 2 * WINDOW as usize {
            let now = Instant::now();
            if now.duration_since(self.since) <= Duration::from_secs(1) {
                self.signal.notify_one();
            }
            self.since = now;
            self.consumed = 0;
        }
    }
}

pub(super) async fn accept(
    socket: Stream,
    transport: &Transport,
) -> Result<mpsc::Receiver<IncomingStream>> {
    let mut connection = h2::server::Builder::new()
        .initial_window_size(WINDOW)
        .initial_connection_window_size(2 * WINDOW)
        .max_concurrent_streams(128)
        .max_header_list_size(16 * 1024)
        .handshake(socket)
        .await?;
    let policy = transport.clone();
    let (tx, rx) = mpsc::channel(8);
    tokio::spawn(async move {
        let signal = Arc::new(Notify::new());
        let mut credit = None;
        loop {
            let next = tokio::select! {
                value = connection.accept() => value,
                _ = tx.closed() => return,
                _ = signal.notified(), if credit.is_none() => {
                    if let Ok(slot) = LARGE_CONNECTIONS.try_acquire()
                        && connection.set_initial_window_size(LARGE_WINDOW).is_ok()
                    {
                        connection.set_target_window_size(LARGE_WINDOW);
                        credit = Some(slot);
                    }
                    continue;
                }
            };
            let Some(Ok((request, mut reply))) = next else {
                return;
            };
            let format = match &policy {
                Transport::Grpc { service_name, .. } => {
                    let path = grpc_path(service_name);
                    (request.method() == Method::POST
                        && request.uri().path() == path
                        && is_grpc(request.headers()))
                    .then_some(Framing::GrpcServer)
                }
                Transport::H2 { path, hosts } => {
                    let authority = request.uri().authority().map(|value| value.host());
                    (request.uri().path() == path
                        && (hosts.is_empty()
                            || hosts.iter().any(|host| Some(host.as_str()) == authority)))
                    .then_some(Framing::Raw)
                }
                _ => None,
            };
            let Some(format) = format else {
                let _ = reply.send_response(
                    Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(())
                        .expect("static response"),
                    true,
                );
                continue;
            };
            let Ok(slot) = tx.try_reserve() else {
                reply.send_reset(h2::Reason::REFUSED_STREAM);
                continue;
            };
            let mut response = Response::new(());
            if format.is_grpc() {
                response.headers_mut().insert(
                    http::header::CONTENT_TYPE,
                    http::HeaderValue::from_static("application/grpc"),
                );
            }
            if let Ok(writer) = reply.send_response(response, false) {
                let (parts, body) = request.into_parts();
                slot.send(IncomingStream {
                    headers: parts.headers,
                    stream: Box::new(
                        HttpStream::new(Body::Ready(body), writer, format).track(signal.clone()),
                    ),
                    authenticate: None,
                });
            }
        }
    });
    Ok(rx)
}

pub(super) async fn connect(
    socket: Stream,
    transport: &Transport,
    server: &str,
    tls: bool,
) -> Result<Stream> {
    let (requests, mut connection) = h2::client::Builder::new()
        .initial_window_size(WINDOW)
        .initial_connection_window_size(2 * WINDOW)
        .max_header_list_size(16 * 1024)
        .handshake(socket)
        .await?;
    let signal = Arc::new(Notify::new());
    let demand = signal.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut connection => return,
                _ = demand.notified() => {
                    if let Ok(_credit) = LARGE_CONNECTIONS.try_acquire()
                        && connection.set_initial_window_size(LARGE_WINDOW).is_ok()
                    {
                        connection.set_target_window_size(LARGE_WINDOW);
                        let _ = connection.await;
                        return;
                    }
                }
            }
        }
    });
    let (host, path, format, method) = match transport {
        Transport::Grpc {
            service_name,
            authority,
        } => (
            authority.as_deref().unwrap_or(server),
            grpc_path(service_name),
            Framing::GrpcClient,
            Method::POST,
        ),
        Transport::H2 { path, hosts } => (
            hosts.first().map_or(server, String::as_str),
            path.clone(),
            Framing::Raw,
            Method::PUT,
        ),
        _ => anyhow::bail!("invalid HTTP/2 transport"),
    };
    let scheme = if tls { "https" } else { "http" };
    let mut request = Request::builder()
        .method(method)
        .uri(format!("{scheme}://{host}{path}"));
    if format.is_grpc() {
        request = request
            .header("content-type", "application/grpc")
            .header("te", "trailers");
    }
    let (response, writer) = requests
        .ready()
        .await?
        .send_request(request.body(())?, false)?;
    Ok(Box::new(
        HttpStream::new(Body::Waiting(response), writer, format).track(signal),
    ))
}

fn grpc_path(service: &str) -> String {
    if service.starts_with('/') {
        service.to_owned()
    } else {
        format!("/{service}/Tun")
    }
}

fn is_grpc(headers: &HeaderMap) -> bool {
    headers
        .get(http::header::CONTENT_TYPE)
        .is_some_and(|value| value.as_bytes().starts_with(b"application/grpc"))
}

#[derive(Clone, Copy)]
enum Framing {
    Raw,
    GrpcClient,
    GrpcServer,
}

impl Framing {
    fn is_grpc(self) -> bool {
        !matches!(self, Self::Raw)
    }
}

type CancelStream = Box<dyn FnOnce(SendStream<Bytes>) + Send>;

struct HttpStream {
    demand: Option<Demand>,
    body_reader: Body,
    writer: Option<SendStream<Bytes>>,
    on_cancel: Option<CancelStream>,
    format: Framing,
    input: Bytes,
    buffer: BytesMut,
    body: Bytes,
    input_done: bool,
    output_done: bool,
}

enum Body {
    Waiting(h2::client::ResponseFuture),
    Ready(RecvStream),
}

pub(crate) fn request_stream(
    response: h2::client::ResponseFuture,
    writer: SendStream<Bytes>,
) -> Stream {
    Box::new(HttpStream::new(
        Body::Waiting(response),
        writer,
        Framing::Raw,
    ))
}

pub(crate) fn accepted_stream(reader: RecvStream, writer: SendStream<Bytes>) -> Stream {
    Box::new(HttpStream::new(Body::Ready(reader), writer, Framing::Raw))
}

pub(crate) fn cancellable_stream(
    reader: RecvStream,
    writer: SendStream<Bytes>,
    on_cancel: impl FnOnce(SendStream<Bytes>) + Send + 'static,
) -> Stream {
    let mut stream = HttpStream::new(Body::Ready(reader), writer, Framing::Raw);
    stream.on_cancel = Some(Box::new(on_cancel));
    Box::new(stream)
}

impl Drop for HttpStream {
    fn drop(&mut self) {
        if !self.output_done
            && let Some(cancel) = self.on_cancel.take()
            && let Some(writer) = self.writer.take()
        {
            cancel(writer);
        }
    }
}

impl HttpStream {
    fn new(body_reader: Body, writer: SendStream<Bytes>, format: Framing) -> Self {
        Self {
            demand: None,
            body_reader,
            writer: Some(writer),
            on_cancel: None,
            format,
            input: Bytes::new(),
            buffer: BytesMut::new(),
            body: Bytes::new(),
            input_done: false,
            output_done: false,
        }
    }

    fn track(mut self, signal: Arc<Notify>) -> Self {
        self.demand = Some(Demand {
            signal,
            since: Instant::now(),
            consumed: 0,
        });
        self
    }

    fn reader(&mut self) -> &mut RecvStream {
        match &mut self.body_reader {
            Body::Ready(reader) => reader,
            Body::Waiting(_) => unreachable!("HTTP/2 response is resolved before reading"),
        }
    }
}

impl AsyncRead for HttpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Body::Waiting(response) = &mut self.body_reader {
            let response = ready!(Pin::new(response).poll(cx)).map_err(io::Error::other)?;
            if response.status() != StatusCode::OK
                || self.format.is_grpc() && !is_grpc(response.headers())
            {
                return Poll::Ready(Err(io::Error::other("HTTP/2 peer rejected the transport")));
            }
            self.body_reader = Body::Ready(response.into_body());
        }
        loop {
            if !self.body.is_empty() {
                let len = self.body.len().min(output.remaining());
                output.put_slice(&self.body[..len]);
                self.body.advance(len);
                if let Some(demand) = &mut self.demand {
                    demand.consume(len);
                }
                if !self.format.is_grpc() {
                    self.reader()
                        .flow_control()
                        .release_capacity(len)
                        .map_err(io::Error::other)?;
                }
                return Poll::Ready(Ok(()));
            }
            if self.format.is_grpc() && self.buffer.len() >= 5 {
                let length = u32::from_be_bytes(
                    self.buffer[1..5]
                        .try_into()
                        .expect("checked gRPC header length"),
                ) as usize;
                if self.buffer[0] != 0 || length > MAX_GRPC_FRAME {
                    return Poll::Ready(Err(io::Error::other("invalid gRPC frame")));
                }
                if self.buffer.len() >= 5 + length {
                    self.buffer.advance(5);
                    let msg = self.buffer.split_to(length).freeze();
                    self.body = decode_message(msg)?;
                    continue;
                }
            }
            if self.input_done {
                if !self.buffer.is_empty() {
                    return Poll::Ready(Err(io::Error::other("truncated gRPC frame")));
                }
                let trailers = ready!(self.reader().poll_trailers(cx)).map_err(io::Error::other)?;
                if trailers
                    .as_ref()
                    .and_then(|h| h.get("grpc-status"))
                    .is_some_and(|code| code != "0")
                {
                    return Poll::Ready(Err(io::Error::other(
                        "gRPC peer returned a failure status",
                    )));
                }
                return Poll::Ready(Ok(()));
            }
            if self.format.is_grpc() && !self.input.is_empty() {
                let needed = if self.buffer.len() < 5 {
                    5 - self.buffer.len()
                } else {
                    let length = u32::from_be_bytes(
                        self.buffer[1..5]
                            .try_into()
                            .expect("checked gRPC header length"),
                    ) as usize;
                    5 + length - self.buffer.len()
                };
                let length = needed.min(self.input.len());
                let mut input = std::mem::take(&mut self.input);
                self.buffer.extend_from_slice(&input[..length]);
                input.advance(length);
                self.input = input;
                self.reader()
                    .flow_control()
                    .release_capacity(length)
                    .map_err(io::Error::other)?;
                continue;
            }
            match ready!(self.reader().poll_data(cx)) {
                Some(Ok(chunk)) if self.format.is_grpc() => self.input = chunk,
                Some(Ok(chunk)) => self.body = chunk,
                Some(Err(error)) => return Poll::Ready(Err(io::Error::other(error))),
                None => self.input_done = true,
            }
        }
    }
}

impl AsyncWrite for HttpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let grpc = self.format.is_grpc();
        let extra = if grpc { 9 } else { 0 };
        let writer = self.writer.as_mut().expect("HTTP/2 writer");
        writer.reserve_capacity(input.len().min(MAX_CHUNK) + extra);
        let capacity = if writer.capacity() > extra {
            writer.capacity()
        } else {
            match ready!(writer.poll_capacity(cx)) {
                Some(Ok(value)) if value > extra => value,
                Some(Ok(_)) => {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                Some(Err(error)) => return Poll::Ready(Err(io::Error::other(error))),
                None => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "HTTP/2 stream closed",
                    )));
                }
            }
        };
        let length = input.len().min(MAX_CHUNK).min(capacity - extra);
        let data = if grpc {
            encode_message(&input[..length])
        } else {
            Bytes::copy_from_slice(&input[..length])
        };
        writer.send_data(data, false).map_err(io::Error::other)?;
        Poll::Ready(Ok(length))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.output_done {
            if matches!(self.format, Framing::GrpcServer) {
                let mut trailers = HeaderMap::new();
                trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
                self.writer
                    .as_mut()
                    .expect("HTTP/2 writer")
                    .send_trailers(trailers)
                    .map_err(io::Error::other)?;
            } else {
                self.writer
                    .as_mut()
                    .expect("HTTP/2 writer")
                    .send_data(Bytes::new(), true)
                    .map_err(io::Error::other)?;
            }
            self.output_done = true;
        }
        Poll::Ready(Ok(()))
    }
}

fn encode_message(data: &[u8]) -> Bytes {
    let mut length = data.len();
    let mut varint = [0u8; 3];
    let mut index = 0;
    while length >= 128 {
        varint[index] = (length as u8 & 0x7f) | 0x80;
        length >>= 7;
        index += 1;
    }
    varint[index] = length as u8;
    let mut message = BytesMut::with_capacity(7 + index + data.len());
    message.put_u8(0);
    message.put_u32((2 + index + data.len()) as u32);
    message.put_u8(10);
    message.extend_from_slice(&varint[..=index]);
    message.extend_from_slice(data);
    message.freeze()
}

fn decode_message(mut message: Bytes) -> io::Result<Bytes> {
    if message.is_empty() {
        return Ok(message);
    }
    if message.get_u8() != 10 {
        return Err(io::Error::other("invalid gRPC data field"));
    }
    let mut length = 0usize;
    for shift in [0, 7, 14, 21] {
        if !message.has_remaining() {
            break;
        }
        let byte = message.get_u8();
        length |= usize::from(byte & 127) << shift;
        if byte < 128 && length == message.len() {
            return Ok(message);
        }
        if byte < 128 {
            break;
        }
    }
    Err(io::Error::other("invalid gRPC data length"))
}
