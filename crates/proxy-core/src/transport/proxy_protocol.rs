use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::{Result, bail, ensure};
use tokio::{io::AsyncReadExt, net::TcpStream};

const SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";

pub(super) async fn read(socket: &mut TcpStream) -> Result<Option<(SocketAddr, SocketAddr)>> {
    // Read exactly the header so TLS and Vision keep the original socket.
    let mut head = [0; 16];
    socket.read_exact(&mut head[..12]).await?;
    if head.starts_with(b"PROXY ") {
        let mut line = [0; 107];
        line[..12].copy_from_slice(&head[..12]);
        let mut used = 12;
        while used < line.len() {
            let ready = socket.peek(&mut line[used..]).await?;
            ensure!(ready != 0, "truncated PROXY v1 line");
            let newline = line[used..used + ready].iter().position(|&b| b == b'\n');
            let end = used + newline.map_or(ready, |offset| offset + 1);
            socket.read_exact(&mut line[used..end]).await?;
            if newline.is_some() {
                ensure!(line[end - 2] == b'\r', "invalid PROXY line ending");
                return v1(std::str::from_utf8(&line[6..end - 2])?);
            }
            used = end;
        }
        bail!("PROXY v1 line too long");
    }
    ensure!(&head[..12] == SIGNATURE, "missing PROXY header");
    socket.read_exact(&mut head[12..]).await?;
    let len = u16::from_be_bytes([head[14], head[15]]) as usize;
    ensure!(len <= 4096, "PROXY v2 payload too long");
    let mut body = vec![0; len];
    socket.read_exact(&mut body).await?;
    if head[12] == 0x20 {
        return Ok(None);
    }
    ensure!(head[12] == 0x21, "invalid PROXY v2 command");
    let (source, destination, ports) = match head[13] {
        0 => return Ok(None),
        0x11 if len >= 12 => (
            IpAddr::from(Ipv4Addr::from(<[u8; 4]>::try_from(&body[..4])?)),
            IpAddr::from(Ipv4Addr::from(<[u8; 4]>::try_from(&body[4..8])?)),
            &body[8..12],
        ),
        0x21 if len >= 36 => (
            IpAddr::from(Ipv6Addr::from(<[u8; 16]>::try_from(&body[..16])?)),
            IpAddr::from(Ipv6Addr::from(<[u8; 16]>::try_from(&body[16..32])?)),
            &body[32..36],
        ),
        _ => bail!("invalid PROXY TCP address block"),
    };
    Ok(Some((
        SocketAddr::new(source, u16::from_be_bytes([ports[0], ports[1]])),
        SocketAddr::new(destination, u16::from_be_bytes([ports[2], ports[3]])),
    )))
}

fn v1(line: &str) -> Result<Option<(SocketAddr, SocketAddr)>> {
    let mut fields = line.split(' ');
    let family = fields.next();
    if family == Some("UNKNOWN") {
        return Ok(None);
    }
    let (Some(src), Some(dst), Some(sport), Some(dport), None) = (
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
    ) else {
        bail!("invalid PROXY v1 fields")
    };
    let source = SocketAddr::new(src.parse()?, sport.parse()?);
    let destination = SocketAddr::new(dst.parse()?, dport.parse()?);
    ensure!(
        source.is_ipv4() == destination.is_ipv4()
            && family == Some(if source.is_ipv4() { "TCP4" } else { "TCP6" }),
        "invalid PROXY address family"
    );
    Ok(Some((source, destination)))
}

pub(super) fn encode(version: u8, source: SocketAddr, destination: SocketAddr) -> Vec<u8> {
    let (src, dst) = (source.ip().to_canonical(), destination.ip().to_canonical());
    if version == 1 {
        if src.is_ipv4() != dst.is_ipv4() {
            return b"PROXY UNKNOWN\r\n".to_vec();
        }
        let family = if src.is_ipv4() { "TCP4" } else { "TCP6" };
        return format!(
            "PROXY {family} {src} {dst} {} {}\r\n",
            source.port(),
            destination.port()
        )
        .into_bytes();
    }
    let mut header = Vec::with_capacity(52);
    header.extend_from_slice(SIGNATURE);
    match (src, dst) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            header.extend_from_slice(&[0x21, 0x11, 0, 12]);
            header.extend_from_slice(&a.octets());
            header.extend_from_slice(&b.octets());
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            header.extend_from_slice(&[0x21, 0x21, 0, 36]);
            header.extend_from_slice(&a.octets());
            header.extend_from_slice(&b.octets());
        }
        _ => {
            header.extend_from_slice(&[0x20, 0, 0, 0]);
            return header;
        }
    }
    header.extend_from_slice(&source.port().to_be_bytes());
    header.extend_from_slice(&destination.port().to_be_bytes());
    header
}
