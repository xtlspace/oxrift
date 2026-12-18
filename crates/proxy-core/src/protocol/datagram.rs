use anyhow::{Result, ensure};
use bytes::{Buf, BytesMut};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::UdpSocket,
};

use crate::{
    Stream,
    protocol::{Destination, mieru, quic, shadowsocks, socks5, trojan, uot, xudp},
};

// Tokio allocates channel slots in blocks as packets arrive. Each queued
// packet also holds its own permit from the shared relay budget.
pub const BURST_PACKETS: usize = 128;

pub fn tune_receive_queue(socket: &UdpSocket) {
    // Linux accounts receive queue space in kernel bytes, including packet
    // metadata. Request headroom for listeners and busy direct routes only.
    #[cfg(target_os = "linux")]
    {
        let socket = socket2::SockRef::from(socket);
        let bytes = BURST_PACKETS * 8192;
        if socket.recv_buffer_size().is_ok_and(|n| n < bytes) {
            let _ = socket.set_recv_buffer_size(bytes / 2);
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = socket;
}

pub enum DatagramLink {
    Direct(UdpSocket),
    Socks5(Box<socks5::Datagrams>),
    Snell(Box<super::snell::Datagrams>),
    Masque(Box<super::masque::Datagrams>),
    Mieru(Box<mieru::udp::Datagrams>),
    LengthPrefixed { stream: Stream, input: BytesMut },
    Shadowsocks(Box<shadowsocks::UdpClient>),
    Quic(Box<quic::UdpAssociation>),
    Trojan(Box<trojan::Datagrams>),
    Uot(Box<uot::Datagrams>),
    Xudp(Box<xudp::Datagrams>),
}

impl DatagramLink {
    pub async fn send(&mut self, destination: &Destination, data: &[u8]) -> Result<()> {
        match self {
            Self::Direct(socket) => {
                socket.send(data).await?;
            }
            Self::LengthPrefixed { stream, .. } => {
                stream.write_u16(data.len().try_into()?).await?;
                stream.write_all(data).await?;
                stream.flush().await?;
            }
            Self::Mieru(socket) => socket.send(destination, data).await?,
            Self::Socks5(socket) => socket.send(destination, data).await?,
            Self::Snell(socket) => socket.send(destination, data).await?,
            Self::Masque(socket) => socket.send(data).await?,
            Self::Shadowsocks(socket) => socket.send(destination, data).await?,
            Self::Quic(socket) => socket.send(destination, data).await?,
            Self::Trojan(socket) => socket.send(destination, data).await?,
            Self::Uot(socket) => socket.send(destination, data).await?,
            Self::Xudp(socket) => socket.send(destination, data).await?,
        }
        Ok(())
    }

    pub async fn receive(&mut self) -> Result<DatagramBuffer> {
        self.receive_from().await.map(|(packet, _)| packet)
    }

    pub async fn receive_from(&mut self) -> Result<(DatagramBuffer, Option<Destination>)> {
        match self {
            Self::Direct(socket) => {
                let packet = receive(socket).await?;
                let peer = socket.peer_addr()?;
                let source = Destination {
                    host: super::address::Host::Ip(peer.ip()),
                    port: peer.port(),
                };
                Ok((packet, Some(source)))
            }
            Self::LengthPrefixed { stream, input } => {
                Ok((read_length_prefixed(stream, input).await?, None))
            }
            Self::Mieru(socket) => {
                let (source, packet) = socket.receive().await?;
                Ok((packet.into(), Some(source)))
            }
            Self::Socks5(socket) => {
                let (packet, source) = socket.receive().await?;
                Ok((packet, Some(source)))
            }
            Self::Snell(socket) => {
                let (packet, source) = socket.receive().await?;
                Ok((packet, Some(source)))
            }
            Self::Masque(socket) => {
                let (packet, source) = socket.receive().await?;
                Ok((packet, Some(source)))
            }
            Self::Shadowsocks(socket) => {
                let (packet, source) = socket.receive().await?;
                Ok((packet, Some(source)))
            }
            Self::Quic(socket) => {
                let (packet, source) = socket.receive().await?;
                Ok((packet.into(), Some(source)))
            }
            Self::Trojan(socket) => {
                let (packet, source) = socket.receive().await?;
                Ok((packet.into(), Some(source)))
            }
            Self::Uot(socket) => socket.receive().await,
            Self::Xudp(socket) => {
                let (packet, source) = socket.receive().await?;
                Ok((packet.into(), source))
            }
        }
    }
}

pub async fn read_length_prefixed(
    stream: &mut (impl AsyncRead + Unpin),
    input: &mut BytesMut,
) -> Result<DatagramBuffer> {
    loop {
        if input.len() >= 2 {
            let length = u16::from_be_bytes([input[0], input[1]]) as usize;
            if input.len() >= length + 2 {
                input.advance(2);
                let packet = DatagramBuffer::copy(&input[..length]);
                input.advance(length);
                return Ok(packet);
            }
            input.reserve(length + 2 - input.len());
        } else {
            input.reserve(2);
        }
        ensure!(stream.read_buf(input).await? != 0, "datagram stream closed");
    }
}

mod buffer;

pub use buffer::{DatagramBuffer, MAX_DATAGRAM, receive, receive_from, with_receive_buffer};
