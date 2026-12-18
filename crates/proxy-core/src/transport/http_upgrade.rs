use std::{
    future::poll_fn,
    io,
    net::Ipv6Addr,
    pin::Pin,
    task::{Context, Poll, ready},
};

use anyhow::{Context as _, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::{Buf, Bytes, BytesMut};
use http::uri::Authority;
use ring::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;

use super::Stream;

const MAX_HEAD: usize = 12 * 1024;
const MAX_HEADERS: usize = 64;

pub(super) async fn accept(
    mut stream: Stream,
    settings: &proxy_config::HttpUpgrade,
    forwarding: &super::Forwarding,
    peer: &mut std::net::SocketAddr,
) -> Result<Stream> {
    let mut head = Head::default();
    let end = poll_fn(|cx| head.poll(&mut stream, cx)).await?;
    let response = {
        let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
        let mut request = httparse::Request::new(&mut headers);
        ensure!(
            request.parse(&head.bytes[..end])?.is_complete(),
            "incomplete HTTPUpgrade request"
        );
        ensure!(
            request.version == Some(1) && request.method == Some("GET"),
            "HTTPUpgrade requires HTTP/1.1 GET"
        );
        let path = request.path.context("HTTPUpgrade path missing")?;
        ensure!(
            path.split('?').next() == Some(settings.path.as_str()),
            "HTTPUpgrade path mismatch"
        );
        let host: Authority = std::str::from_utf8(
            header(request.headers, "host").context("HTTPUpgrade Host missing")?,
        )?
        .parse()?;
        if let Some(expected) = &settings.host {
            let expected: Authority = expected.parse()?;
            ensure!(
                host.host().eq_ignore_ascii_case(expected.host())
                    && expected
                        .port_u16()
                        .is_none_or(|port| host.port_u16() == Some(port)),
                "HTTPUpgrade Host mismatch"
            );
        }
        ensure!(
            is_upgrade(request.headers),
            "invalid HTTPUpgrade request headers"
        );
        ensure!(
            header(request.headers, "transfer-encoding").is_none()
                && header(request.headers, "content-length").is_none_or(|value| value == b"0"),
            "HTTPUpgrade does not accept an HTTP request body"
        );
        if forwarding.uses_headers(peer.ip()) {
            let mut fields = http::HeaderMap::new();
            for field in request.headers.iter() {
                fields.append(
                    http::HeaderName::from_bytes(field.name.as_bytes())?,
                    http::HeaderValue::from_bytes(field.value)?,
                );
            }
            *peer = forwarding.client(*peer, &fields);
        }
        let mut response = String::from(
            "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n",
        );
        if let Some(key) = header(request.headers, "sec-websocket-key") {
            response.push_str("Sec-WebSocket-Accept: ");
            response.push_str(&derive_accept_key(key));
            response.push_str("\r\n");
        }
        response.push_str("\r\n");
        response
    };
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await?;
    Ok(with_prefix(stream, head.remainder(end)))
}

pub(super) async fn connect(
    mut stream: Stream,
    settings: &proxy_config::HttpUpgrade,
    default_host: &str,
) -> Result<Stream> {
    use std::fmt::Write;
    let host = settings.host.clone().unwrap_or_else(|| {
        if default_host.parse::<Ipv6Addr>().is_ok() {
            format!("[{default_host}]")
        } else {
            default_host.to_owned()
        }
    });
    host.parse::<Authority>()
        .context("invalid HTTPUpgrade Host")?;
    let mut request = format!(
        "GET {} HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n",
        settings.path
    );
    let accept = if settings.websocket_key {
        let mut nonce = [0; 16];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| anyhow::anyhow!("generate HTTPUpgrade key"))?;
        let key = STANDARD.encode(nonce);
        write!(
            request,
            "Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
        )?;
        Some(derive_accept_key(key.as_bytes()))
    } else {
        None
    };
    for (name, value) in &settings.headers {
        write!(request, "{name}: {value}\r\n")?;
    }
    request.push_str("\r\n");
    ensure!(
        request.len() <= MAX_HEAD,
        "HTTPUpgrade request headers are too large"
    );
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;
    let mut response = ResponseHead {
        head: Head::default(),
        accept,
    };
    if settings.fast_open {
        return Ok(Box::new(UpgradeStream {
            stream,
            response: Some(response),
            prefix: Bytes::new(),
        }));
    }
    let prefix = poll_fn(|cx| response.poll(&mut stream, cx)).await?;
    Ok(with_prefix(stream, prefix))
}

fn header<'a>(headers: &[httparse::Header<'a>], name: &str) -> Option<&'a [u8]> {
    headers
        .iter()
        .find(|header| header.name.eq_ignore_ascii_case(name))
        .map(|header| header.value)
}

fn is_upgrade(headers: &[httparse::Header<'_>]) -> bool {
    header(headers, "connection")
        .and_then(|value| std::str::from_utf8(value).ok())
        .is_some_and(|value| {
            value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
        })
        && header(headers, "upgrade").is_some_and(|value| value.eq_ignore_ascii_case(b"websocket"))
}

#[derive(Default)]
struct Head {
    bytes: BytesMut,
    scan: usize,
}

impl Head {
    fn poll(&mut self, stream: &mut Stream, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let mut chunk = [0; 4096];
        loop {
            let available = (MAX_HEAD - self.bytes.len()).min(chunk.len());
            if available == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTPUpgrade headers are too large",
                )));
            }
            let mut read = ReadBuf::new(&mut chunk[..available]);
            ready!(Pin::new(&mut **stream).poll_read(cx, &mut read))?;
            if read.filled().is_empty() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "incomplete HTTPUpgrade headers",
                )));
            }
            self.bytes.extend_from_slice(read.filled());
            if let Some(offset) = self.bytes[self.scan..]
                .windows(4)
                .position(|bytes| bytes == b"\r\n\r\n")
            {
                return Poll::Ready(Ok(self.scan + offset + 4));
            }
            self.scan = self.bytes.len().saturating_sub(3);
        }
    }

    fn remainder(&mut self, end: usize) -> Bytes {
        if end == self.bytes.len() {
            return Bytes::new();
        }
        Bytes::copy_from_slice(&self.bytes[end..])
    }
}

struct ResponseHead {
    head: Head,
    accept: Option<String>,
}

impl ResponseHead {
    fn poll(&mut self, stream: &mut Stream, cx: &mut Context<'_>) -> Poll<io::Result<Bytes>> {
        let end = ready!(self.head.poll(stream, cx))?;
        let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
        let mut response = httparse::Response::new(&mut headers);
        let parsed = response
            .parse(&self.head.bytes[..end])
            .map_err(io::Error::other)?;
        if !parsed.is_complete()
            || response.version != Some(1)
            || response.code != Some(101)
            || !is_upgrade(response.headers)
            || header(response.headers, "sec-websocket-accept").is_some_and(|value| {
                self.accept
                    .as_ref()
                    .is_none_or(|expected| value != expected.as_bytes())
            })
        {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid HTTPUpgrade response",
            )));
        }
        Poll::Ready(Ok(self.head.remainder(end)))
    }
}

fn with_prefix(stream: Stream, prefix: Bytes) -> Stream {
    if prefix.is_empty() {
        return stream;
    }
    Box::new(UpgradeStream {
        stream,
        response: None,
        prefix,
    })
}

struct UpgradeStream {
    stream: Stream,
    response: Option<ResponseHead>,
    prefix: Bytes,
}

impl AsyncRead for UpgradeStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let Self {
            stream,
            response,
            prefix,
        } = &mut *self;
        if let Some(head) = response {
            *prefix = ready!(head.poll(stream, cx))?;
            *response = None;
        }
        if !prefix.is_empty() {
            let length = output.remaining().min(prefix.len());
            output.put_slice(&prefix[..length]);
            prefix.advance(length);
            return Poll::Ready(Ok(()));
        }
        Pin::new(stream).poll_read(cx, output)
    }
}

impl AsyncWrite for UpgradeStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
