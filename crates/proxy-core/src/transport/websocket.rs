use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use anyhow::Result;
use bytes::{Buf, Bytes};
use futures_util::{Sink, Stream as _};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_tungstenite::{
    WebSocketStream, accept_hdr_async_with_config, client_async_with_config,
    tungstenite::{Message, protocol::WebSocketConfig},
};

use super::Stream;

fn config() -> WebSocketConfig {
    WebSocketConfig::default()
        .read_buffer_size(4096)
        .write_buffer_size(4096)
        .max_write_buffer_size(64 * 1024)
        .max_frame_size(Some(64 * 1024))
        .max_message_size(Some(1024 * 1024))
}

pub(super) async fn accept(
    stream: Stream,
    path: &str,
    forwarding: &super::Forwarding,
    peer: &mut std::net::SocketAddr,
) -> Result<Stream> {
    use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
    let handler = |request: &Request, response: Response| {
        if request.uri().path() == path {
            *peer = forwarding.client(*peer, request.headers());
            Ok(response)
        } else {
            let mut response = ErrorResponse::new(None);
            *response.status_mut() = http::StatusCode::NOT_FOUND;
            Err(response)
        }
    };
    let socket = accept_hdr_async_with_config(stream, handler, Some(config())).await?;
    Ok(Box::new(Websocket {
        socket,
        received: Bytes::new(),
    }))
}

pub(super) async fn connect(stream: Stream, path: &str, host: &str, tls: bool) -> Result<Stream> {
    let scheme = if tls { "wss" } else { "ws" };
    let (socket, _) =
        client_async_with_config(format!("{scheme}://{host}{path}"), stream, Some(config()))
            .await?;
    Ok(Box::new(Websocket {
        socket,
        received: Bytes::new(),
    }))
}

struct Websocket {
    socket: WebSocketStream<Stream>,
    received: Bytes,
}

impl AsyncRead for Websocket {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !self.received.is_empty() {
                let len = self.received.len().min(output.remaining());
                output.put_slice(&self.received[..len]);
                self.received.advance(len);
                return Poll::Ready(Ok(()));
            }
            match ready!(Pin::new(&mut self.socket).poll_next(cx)) {
                None | Some(Ok(Message::Close(_))) => return Poll::Ready(Ok(())),
                Some(Ok(Message::Binary(bytes))) => self.received = bytes,
                Some(Ok(Message::Text(_))) => {
                    return Poll::Ready(Err(io::Error::other("unexpected text message")));
                }
                Some(Err(error)) => return Poll::Ready(Err(io::Error::other(error))),
                _ => {}
            }
        }
    }
}

impl AsyncWrite for Websocket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut socket = Pin::new(&mut self.socket);
        ready!(socket.as_mut().poll_ready(cx)).map_err(io::Error::other)?;
        let length = input.len().min(16 * 1024);
        socket
            .start_send(Message::Binary(Bytes::copy_from_slice(&input[..length])))
            .map_err(io::Error::other)?;
        Poll::Ready(Ok(length))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket)
            .poll_flush(cx)
            .map_err(io::Error::other)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket)
            .poll_close(cx)
            .map_err(io::Error::other)
    }
}
