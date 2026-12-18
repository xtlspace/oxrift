use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use anyhow::{Result, ensure};
use proxy_config::VlessFlow;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use uuid::Uuid;

use super::{Destination, uot};
use crate::Stream;

pub mod encryption;
pub mod vision;

const VISION_FLOW: &[u8] = b"xtls-rprx-vision";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    Tcp,
    Udp,
    Xudp,
}

pub struct Request {
    pub user: Uuid,
    pub command: Command,
    pub destination: Option<Destination>,
    pub flow: Option<VlessFlow>,
}

pub async fn accept(mut stream: Stream) -> Result<(Stream, Request)> {
    // One read normally covers the entire IPv4 header. XUDP and short domains
    // can end earlier, so preserve any bytes already read after their header.
    let mut header = [0; 26];
    let n = stream.read(&mut header).await?;
    ensure!(n != 0, "missing VLESS request");
    let mut prefix = &header[..n];
    let request = read_request(&mut (&mut prefix).chain(&mut stream)).await?;
    if !prefix.is_empty() {
        stream = crate::relay::with_prefix(stream, bytes::Bytes::copy_from_slice(prefix));
    }
    Ok((stream, request))
}

pub async fn read_request(stream: &mut (impl AsyncRead + Unpin + ?Sized)) -> Result<Request> {
    // Even XUDP has a 19-byte header. Stop before any payload or destination.
    let mut header = [0; 19];
    let read = stream.read(&mut header).await?;
    ensure!(read != 0 && header[0] == 0, "unsupported VLESS version");
    stream.read_exact(&mut header[read..]).await?;
    let uuid = Uuid::from_slice(&header[1..17])?;
    let length = usize::from(header[17]);
    let (flow, command) = if length == 0 {
        (None, header[18])
    } else {
        // The first addon byte is already in the header. The command follows the addons.
        let mut tail = [0; 256];
        tail[0] = header[18];
        stream.read_exact(&mut tail[1..=length]).await?;
        (decode_flow(&tail[..length])?, tail[length])
    };
    let command = match command {
        1 => Command::Tcp,
        2 => Command::Udp,
        3 => Command::Xudp,
        _ => anyhow::bail!("unsupported VLESS command"),
    };
    let destination = match command {
        Command::Tcp => {
            let target = Destination::read_vless_endpoint(stream).await?;
            uot::validate_stream_target(&target)?;
            Some(target)
        }
        Command::Udp => Some(Destination::read_vless(stream).await?),
        Command::Xudp => None,
    };
    Ok(Request {
        user: uuid,
        command,
        destination,
        flow,
    })
}

pub async fn write_request(
    stream: &mut (impl AsyncWrite + Unpin + ?Sized),
    user: Uuid,
    destination: &Destination,
    command: Command,
) -> Result<()> {
    write_request_with_flow(stream, user, destination, command, None).await
}

pub async fn write_request_with_flow(
    stream: &mut (impl AsyncWrite + Unpin + ?Sized),
    user: Uuid,
    destination: &Destination,
    command: Command,
    flow: Option<VlessFlow>,
) -> Result<()> {
    let mut header = Vec::with_capacity(64);
    header.push(0);
    header.extend(user.as_bytes());
    let method = match command {
        Command::Tcp => 1,
        Command::Udp => 2,
        Command::Xudp => 3,
    };
    match flow {
        None => header.push(0),
        Some(VlessFlow::Vision) => {
            let length = VISION_FLOW.len() as u8;
            header.extend([length + 2, 0x0a, length]);
            header.extend_from_slice(VISION_FLOW);
        }
    }
    header.push(method);
    if method != 3 {
        destination.write_vless(&mut header);
    }
    stream.write_all(&header).await?;
    stream.flush().await?;
    Ok(())
}

fn decode_flow(mut addons: &[u8]) -> Result<Option<VlessFlow>> {
    let mut flow = None;
    while !addons.is_empty() {
        ensure!(addons.len() >= 2, "truncated VLESS addon field");
        let field = addons[0];
        let first = addons[1];
        addons = &addons[2..];
        let length = if first < 128 {
            usize::from(first)
        } else {
            ensure!(addons.first() == Some(&1), "invalid VLESS addon length");
            addons = &addons[1..];
            usize::from(first)
        };
        let (value, rest) = addons
            .split_at_checked(length)
            .ok_or_else(|| anyhow::anyhow!("truncated VLESS addon value"))?;
        addons = rest;
        match field {
            0x0a => {
                ensure!(
                    flow.is_none() && value == VISION_FLOW,
                    "unsupported VLESS flow"
                );
                flow = Some(VlessFlow::Vision);
            }
            0x12 => {}
            _ => anyhow::bail!("unsupported VLESS addon field"),
        }
    }
    Ok(flow)
}

pub async fn write_response(stream: &mut (impl AsyncWrite + Unpin + ?Sized)) -> Result<()> {
    stream.write_all(&[0, 0]).await?;
    stream.flush().await?;
    Ok(())
}

pub fn response_stream(stream: Stream) -> Stream {
    Box::new(ResponseStream {
        stream,
        response: ResponseHeader::default(),
    })
}

struct ResponseStream {
    stream: Stream,
    response: ResponseHeader,
}

#[derive(Default)]
struct ResponseHeader {
    header: [u8; 2],
    read: usize,
    skip: usize,
}

// The response header must still be consumed by ResponseStream. Only expose
// the inner transport to the relay for socket tuning.
pub(crate) fn response_transport(stream: &mut dyn std::any::Any) -> &mut dyn std::any::Any {
    if stream.is::<ResponseStream>() {
        let response = stream
            .downcast_mut::<ResponseStream>()
            .expect("VLESS response");
        &mut *response.stream
    } else {
        stream
    }
}

impl AsyncRead for ResponseStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        ready!(this.response.poll(&mut *this.stream, cx))?;
        Pin::new(&mut this.stream).poll_read(cx, output)
    }
}

impl ResponseHeader {
    fn poll(
        &mut self,
        stream: &mut (impl AsyncRead + Unpin + ?Sized),
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        while self.read < 2 {
            let mut buffer = ReadBuf::new(&mut self.header[self.read..]);
            ready!(Pin::new(&mut *stream).poll_read(cx, &mut buffer))?;
            if buffer.filled().is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            self.read += buffer.filled().len();
            if self.read == 2 {
                if self.header[0] != 0 {
                    return Poll::Ready(Err(io::Error::other("invalid VLESS response version")));
                }
                self.skip = self.header[1] as usize;
            }
        }
        while self.skip != 0 {
            let mut scratch = [0; 255];
            let mut buffer = ReadBuf::new(&mut scratch[..self.skip]);
            ready!(Pin::new(&mut *stream).poll_read(cx, &mut buffer))?;
            if buffer.filled().is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            self.skip -= buffer.filled().len();
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for ResponseStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, input)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::address::Host;

    #[tokio::test]
    async fn request_preserves_command_user_and_destination() {
        let (mut writer, mut reader) = tokio::io::duplex(128);
        let uuid = Uuid::from_u128(0x623e4567e89b42d34826426614174000);
        let address = Destination {
            host: Host::Domain("proxy.example.org".into()),
            port: 53,
        };
        write_request(&mut writer, uuid, &address, Command::Udp)
            .await
            .unwrap();
        let request = read_request(&mut reader).await.unwrap();
        assert_eq!(request.user, uuid);
        assert_eq!(request.command, Command::Udp);
        assert_eq!(request.destination, Some(address));
    }

    #[tokio::test]
    async fn response_preserves_first_payload() {
        let (mut writer, reader) = tokio::io::duplex(128);
        writer.write_all(&[0, 2, 1, 2, 3, 4, 5]).await.unwrap();
        writer.shutdown().await.unwrap();
        let mut stream = response_stream(Box::new(reader));
        let mut payload = Vec::new();
        stream.read_to_end(&mut payload).await.unwrap();
        assert_eq!(payload, [3, 4, 5]);
    }
}
