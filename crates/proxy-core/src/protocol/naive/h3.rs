use std::{
    future::{Future, poll_fn},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll, ready},
    time::Duration,
};

use anyhow::{Result, ensure};
use bytes::{Buf, Bytes};
use http::{Request, Response, Version};
use qpack_h3::error::{Code, StreamError};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf, SimplexStream, WriteHalf, simplex},
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;

use crate::{Stream, dns::NodeResolver, protocol::quic, transport::h3_qpack_backend};

use super::{PADDING, STREAM_LIMIT, padding};

const CHUNK: usize = 8 * 1024;
const CLIENT_SETTINGS: &[(u64, u64)] = &[
    (0x01, 64 * 1024),  // SETTINGS_QPACK_MAX_TABLE_CAPACITY
    (0x06, 256 * 1024), // SETTINGS_MAX_FIELD_SECTION_SIZE
    (0x07, 100),        // SETTINGS_QPACK_BLOCKED_STREAMS
];

type Sender = qpack_h3::client::SendRequest<h3_qpack_backend::Open, Bytes>;
type Receive = Box<dyn FnMut(&mut TaskContext<'_>) -> Poll<io::Result<Option<Bytes>>> + Send>;

pub(super) struct Session {
    _endpoint: quinn::Endpoint,
    pub connection: quinn::Connection,
    sender: Sender,
}

impl Session {
    pub(super) async fn new(
        config: &quinn::ClientConfig,
        name: &str,
        host: &str,
        port: u16,
        resolver: &NodeResolver,
        closed: CancellationToken,
    ) -> Result<Self> {
        let address = resolver.udp_address(host, port).await?;
        let listen: IpAddr = if address.is_ipv4() {
            Ipv4Addr::UNSPECIFIED.into()
        } else {
            Ipv6Addr::UNSPECIFIED.into()
        };
        let endpoint = quic::bind_client((listen, 0).into(), address, None)?;
        let connection = endpoint
            .connect_with(config.clone(), address, name)?
            .await?;
        let (mut driver, sender) = qpack_h3::client::builder()
            .ordered_settings(CLIENT_SETTINGS)?
            .enable_dynamic_qpack(true)
            .build(h3_qpack_backend::Connection::new(connection.clone()))
            .await?;
        tokio::spawn(async move {
            let _ = poll_fn(|cx| driver.poll_close(cx)).await;
            closed.cancel();
        });
        Ok(Self {
            _endpoint: endpoint,
            connection,
            sender,
        })
    }

    pub(super) async fn get(
        &self,
        mut request: Request<()>,
        limit: usize,
    ) -> Result<Response<Vec<u8>>> {
        *request.version_mut() = Version::HTTP_3;
        let mut stream = self.sender.clone().send_request(request).await?;
        stream.finish().await?;
        let (parts, ()) = stream.recv_response().await?.into_parts();
        let mut page = Vec::new();
        if parts.status.is_success() {
            while let Some(mut data) = stream.recv_data().await? {
                let len = data.remaining();
                ensure!(
                    page.len() + len <= limit,
                    "Naive site response exceeds its size limit"
                );
                page.extend_from_slice(&data.copy_to_bytes(len));
            }
        }
        Ok(Response::from_parts(parts, page))
    }

    pub(super) async fn open(
        self: &Arc<Self>,
        mut request: Request<()>,
        after_connect: impl FnOnce(),
    ) -> Result<Stream> {
        *request.version_mut() = Version::HTTP_3;
        let mut stream = self.sender.clone().send_request(request).await?;
        after_connect();
        let response = stream.recv_response().await?;
        if !response.status().is_success() {
            stream.stop_stream(Code::H3_REQUEST_CANCELLED);
            stream.stop_sending(Code::H3_REQUEST_CANCELLED);
            anyhow::bail!("Naive peer rejected CONNECT with {}", response.status());
        }
        let enabled = response
            .headers()
            .get(PADDING)
            .is_some_and(|value| !value.is_empty());
        let (send, mut receive) = stream.split();
        Ok(padding::wrap(
            bridge(
                send,
                Box::new(move |cx| receive_bytes(receive.poll_recv_data(cx))),
                Some(self.clone()),
            ),
            enabled,
        ))
    }
}

pub(super) fn retire(error: &anyhow::Error) -> bool {
    matches!(
        error.downcast_ref::<StreamError>(),
        Some(StreamError::RemoteClosing | StreamError::ConnectionError(_))
    ) || matches!(
        error.downcast_ref::<StreamError>(),
        Some(StreamError::RemoteTerminate { code }) if *code == Code::H3_REQUEST_REJECTED
    )
}

pub(super) fn transport(
    client: bool,
    controller: proxy_config::Congestion,
) -> Arc<quinn::TransportConfig> {
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_concurrent_bidi_streams((if client { 100 } else { STREAM_LIMIT }).into())
        .max_concurrent_uni_streams((if client { 103u32 } else { 8 }).into())
        .max_idle_timeout(Some(
            Duration::from_secs(if client { 30 } else { 45 })
                .try_into()
                .expect("valid idle timeout"),
        ))
        .initial_mtu(if client { 1250 } else { 1200 })
        .stream_receive_window(((if client { 6u32 } else { 1 }) * 1024 * 1024).into())
        .receive_window(((if client { 15u32 } else { 4 }) * 1024 * 1024).into())
        .send_window(4 * 1024 * 1024)
        .datagram_receive_buffer_size(None)
        .datagram_send_buffer_size(0);
    quic::set_congestion(&mut transport, false, controller);
    Arc::new(transport)
}

pub(super) fn accepted(
    stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
) -> Stream {
    let (send, mut receive) = stream.split();
    bridge(
        send,
        Box::new(move |cx| receive_bytes(receive.poll_recv_data(cx))),
        None,
    )
}

fn receive_bytes(
    data: Poll<Result<Option<impl Buf>, impl std::error::Error + Send + Sync + 'static>>,
) -> Poll<io::Result<Option<Bytes>>> {
    Poll::Ready(Ok(ready!(data)
        .map_err(io::Error::other)?
        .map(|mut chunk| chunk.copy_to_bytes(chunk.remaining()))))
}

trait SendStream: Send + 'static {
    fn write(&mut self, bytes: Bytes) -> impl Future<Output = io::Result<()>> + Send;
    fn finish(&mut self) -> impl Future<Output = io::Result<()>> + Send;
    fn reset(&mut self);
}

impl SendStream for qpack_h3::client::RequestStream<h3_qpack_backend::Send, Bytes> {
    async fn write(&mut self, bytes: Bytes) -> io::Result<()> {
        self.send_data(bytes).await.map_err(io::Error::other)
    }

    async fn finish(&mut self) -> io::Result<()> {
        qpack_h3::client::RequestStream::finish(self)
            .await
            .map_err(io::Error::other)
    }

    fn reset(&mut self) {
        self.stop_stream(Code::H3_REQUEST_CANCELLED);
    }
}

impl SendStream for h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes> {
    async fn write(&mut self, bytes: Bytes) -> io::Result<()> {
        self.send_data(bytes).await.map_err(io::Error::other)
    }

    async fn finish(&mut self) -> io::Result<()> {
        h3::server::RequestStream::finish(self)
            .await
            .map_err(io::Error::other)
    }

    fn reset(&mut self) {
        self.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
    }
}

struct PendingSend<T: SendStream>(Option<T>);

impl<T: SendStream> Drop for PendingSend<T> {
    fn drop(&mut self) {
        if let Some(stream) = &mut self.0 {
            stream.reset();
        }
    }
}

// h3 exposes a polled reader and an async frame writer. The one-chunk pipe bounds
// queued writes and lets the connection keep reading while QUIC send credit is exhausted.
fn bridge(send: impl SendStream, receive: Receive, session: Option<Arc<Session>>) -> Stream {
    let (mut input, write) = simplex(CHUNK);
    let mut pending = PendingSend(Some(send));
    let writer = tokio::spawn(async move {
        let stream = pending.0.as_mut().expect("HTTP/3 writer");
        let mut data = [0; CHUNK];
        loop {
            let len = input.read(&mut data).await?;
            if len == 0 {
                stream.finish().await?;
                pending.0.take();
                return Ok(());
            }
            stream.write(Bytes::copy_from_slice(&data[..len])).await?;
        }
    });
    Box::new(TunnelStream {
        receive,
        input: Bytes::new(),
        write,
        writer: Some(writer),
        _session: session,
    })
}

struct TunnelStream {
    receive: Receive,
    input: Bytes,
    write: WriteHalf<SimplexStream>,
    writer: Option<JoinHandle<io::Result<()>>>,
    _session: Option<Arc<Session>>,
}

impl AsyncRead for TunnelStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() != 0 {
            while self.input.is_empty() {
                match ready!((self.receive)(cx))? {
                    Some(chunk) => self.input = chunk,
                    None => return Poll::Ready(Ok(())),
                }
            }
            let n = self.input.len().min(out.remaining());
            out.put_slice(&self.input.split_to(n));
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for TunnelStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.write).poll_write(cx, input)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.write).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        ready!(Pin::new(&mut self.write).poll_shutdown(cx))?;
        if let Some(writer) = &mut self.writer {
            let result = ready!(Pin::new(writer).poll(cx));
            self.writer = None;
            result.map_err(io::Error::other)??;
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for TunnelStream {
    fn drop(&mut self) {
        if let Some(writer) = &self.writer {
            writer.abort();
        }
    }
}
