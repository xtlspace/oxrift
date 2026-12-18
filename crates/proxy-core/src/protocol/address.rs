use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

use anyhow::{Result, bail, ensure};
use tokio::io::{AsyncRead, AsyncReadExt};

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Destination {
    pub host: Host,
    pub port: u16,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Host {
    Ip(IpAddr),
    Domain(String),
}

impl Destination {
    pub async fn read_socks(reader: &mut (impl AsyncRead + Unpin + ?Sized)) -> Result<Self> {
        let destination = Self::read_socks_endpoint(reader).await?;
        ensure!(destination.port > 0, "target port is zero");
        Ok(destination)
    }

    pub(crate) async fn read_socks_endpoint(
        reader: &mut (impl AsyncRead + Unpin + ?Sized),
    ) -> Result<Self> {
        let kind = reader.read_u8().await?;
        let host = Host::read(reader, kind, 3, 4).await?;
        let port = reader.read_u16().await?;
        Ok(Self { host, port })
    }

    pub(super) async fn read_uot(reader: &mut (impl AsyncRead + Unpin + ?Sized)) -> Result<Self> {
        let kind = match reader.read_u8().await? {
            0 => 1,
            1 => 4,
            2 => 3,
            other => bail!("unknown UDP-over-TCP address type {other}"),
        };
        let host = Host::read(reader, kind, 3, 4).await?;
        let port = reader.read_u16().await?;
        ensure!(port > 0, "UDP target port is zero");
        Ok(Self { host, port })
    }

    pub(super) fn write_uot(&self, output: &mut Vec<u8>) {
        let offset = output.len();
        self.write_socks(output);
        output[offset] = match self.host {
            Host::Ip(IpAddr::V4(_)) => 0,
            Host::Ip(IpAddr::V6(_)) => 1,
            Host::Domain(_) => 2,
        };
    }

    pub async fn read_vless(reader: &mut (impl AsyncRead + Unpin + ?Sized)) -> Result<Self> {
        let destination = Self::read_vless_endpoint(reader).await?;
        ensure!(destination.port > 0, "target port is zero");
        Ok(destination)
    }

    pub(super) async fn read_vless_endpoint(
        reader: &mut (impl AsyncRead + Unpin + ?Sized),
    ) -> Result<Self> {
        let mut endpoint = [0; 3];
        reader.read_exact(&mut endpoint).await?;
        let [hi, lo, kind] = endpoint;
        let port = u16::from_be_bytes([hi, lo]);
        let host = Host::read(reader, kind, 2, 3).await?;
        Ok(Self { host, port })
    }

    pub fn write_vless(&self, output: &mut Vec<u8>) {
        output.extend(self.port.to_be_bytes());
        self.host.write(output, 2, 3);
    }

    pub fn write_socks(&self, output: &mut Vec<u8>) {
        self.host.write(output, 3, 4);
        output.extend(self.port.to_be_bytes());
    }

    pub async fn connect(&self) -> std::io::Result<tokio::net::TcpStream> {
        match &self.host {
            Host::Ip(ip) => crate::network::outbound::tcp(SocketAddr::new(*ip, self.port)).await,
            Host::Domain(domain) => {
                crate::network::outbound::tcp_host(domain.as_str(), self.port).await
            }
        }
    }
}

pub(crate) async fn connect_udp_address(target: SocketAddr) -> Result<tokio::net::UdpSocket> {
    let listen = if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = crate::network::outbound::udp_async(listen.parse()?, target.ip())?;
    socket.connect(target).await?;
    Ok(socket)
}

impl Host {
    async fn read(
        reader: &mut (impl AsyncRead + Unpin + ?Sized),
        kind: u8,
        domain_kind: u8,
        ipv6_kind: u8,
    ) -> Result<Self> {
        match kind {
            1 => {
                let mut bytes = [0; 4];
                reader.read_exact(&mut bytes).await?;
                Ok(Self::Ip(Ipv4Addr::from(bytes).into()))
            }
            value if value == ipv6_kind => {
                let mut bytes = [0; 16];
                reader.read_exact(&mut bytes).await?;
                Ok(Self::Ip(Ipv6Addr::from(bytes).into()))
            }
            value if value == domain_kind => {
                let length = reader.read_u8().await? as usize;
                ensure!(length > 0, "empty hostname");
                let mut bytes = [0; 255];
                reader.read_exact(&mut bytes[..length]).await?;
                let name = std::str::from_utf8(&bytes[..length])?;
                ensure!(!name.contains(['\0', '/', ':']), "invalid hostname");
                Ok(Self::Domain(name.to_owned()))
            }
            _ => bail!("unknown address type {kind}"),
        }
    }

    fn write(&self, output: &mut Vec<u8>, domain_kind: u8, ipv6_kind: u8) {
        match self {
            Self::Ip(IpAddr::V4(ip)) => {
                output.push(1);
                output.extend(ip.octets());
            }
            Self::Ip(IpAddr::V6(ip)) => {
                output.push(ipv6_kind);
                output.extend(ip.octets());
            }
            Self::Domain(name) => {
                output.extend([domain_kind, name.len() as u8]);
                output.extend(name.as_bytes());
            }
        }
    }
}

impl fmt::Display for Destination {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            Host::Ip(ip) => write!(output, "{}", SocketAddr::new(*ip, self.port)),
            Host::Domain(host) => write!(output, "{host}:{}", self.port),
        }
    }
}
