use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use anyhow::{Result, bail, ensure};
use tokio::{io::AsyncReadExt, net::TcpStream};

const SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";

pub(super) enum ProxyHeader {
    Absent,
    Local,
    Address {
        source: SocketAddr,
        destination: SocketAddr,
    },
}

pub(super) async fn read(socket: &mut TcpStream) -> Result<ProxyHeader> {
    if !has_v2_signature(socket).await? {
        return Ok(ProxyHeader::Absent);
    }
    let mut head = [0; 16];
    socket.read_exact(&mut head[..12]).await?;
    ensure!(&head[..12] == SIGNATURE, "missing PROXY v2 signature");
    socket.read_exact(&mut head[12..]).await?;
    ensure!(head[12] >> 4 == 2, "unsupported PROXY protocol version");
    let len = u16::from_be_bytes([head[14], head[15]]) as usize;
    ensure!(len <= 4096, "PROXY v2 payload too long");
    let mut body = vec![0; len];
    socket.read_exact(&mut body).await?;
    if head[12] == 0x20 {
        return Ok(ProxyHeader::Local);
    }
    ensure!(head[12] == 0x21, "invalid PROXY v2 command");
    let (source, destination, ports) = match head[13] {
        0 => return Ok(ProxyHeader::Local),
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
    Ok(ProxyHeader::Address {
        source: SocketAddr::new(source, u16::from_be_bytes([ports[0], ports[1]])),
        destination: SocketAddr::new(destination, u16::from_be_bytes([ports[2], ports[3]])),
    })
}

async fn has_v2_signature(socket: &mut TcpStream) -> Result<bool> {
    let mut buffer = [0; SIGNATURE.len()];
    loop {
        let available = socket.peek(&mut buffer).await?;
        if available == 0 {
            return Ok(false);
        }
        let available = available.min(buffer.len());
        if buffer[..available] != SIGNATURE[..available] {
            return Ok(false);
        }
        if available == SIGNATURE.len() {
            return Ok(true);
        }
        // tokio reports the same peeked bytes as readable immediately, so wait
        // before checking again until the rest of the signature arrives.
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::AsyncWriteExt,
        net::TcpListener,
    };

    async fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (client, accepted) = tokio::join!(TcpStream::connect(address), listener.accept());
        (client.unwrap(), accepted.unwrap().0)
    }

    fn source() -> SocketAddr {
        "198.51.100.10:1234".parse().unwrap()
    }

    fn destination() -> SocketAddr {
        "203.0.113.20:443".parse().unwrap()
    }

    #[tokio::test]
    async fn reads_v2_ipv4_header_and_keeps_payload() {
        let (mut client, mut server) = pair().await;
        client
            .write_all(&encode(2, source(), destination()))
            .await
            .unwrap();
        client.write_all(b"payload").await.unwrap();
        client.shutdown().await.unwrap();

        let ProxyHeader::Address {
            source: parsed_source,
            destination: parsed_destination,
        } = read(&mut server).await.unwrap()
        else {
            panic!("expected PROXY v2 address block");
        };
        assert_eq!(parsed_source, source());
        assert_eq!(parsed_destination, destination());

        let mut payload = Vec::new();
        server.read_to_end(&mut payload).await.unwrap();
        assert_eq!(payload, b"payload");
    }

    #[tokio::test]
    async fn reads_v2_ipv6_header_with_tlv() {
        let (mut client, mut server) = pair().await;
        let source: SocketAddr = "[2001:db8::1]:1234".parse().unwrap();
        let destination: SocketAddr = "[2001:db8::2]:443".parse().unwrap();
        let mut header = encode(2, source, destination);
        header.extend_from_slice(&[0x0a, 0, 1, b'x']);
        header[14..16].copy_from_slice(&(header.len() as u16 - 16).to_be_bytes());
        client.write_all(&header).await.unwrap();

        let ProxyHeader::Address {
            source: parsed_source,
            destination: parsed_destination,
        } = read(&mut server).await.unwrap()
        else {
            panic!("expected PROXY v2 address block");
        };
        assert_eq!(parsed_source, source);
        assert_eq!(parsed_destination, destination);
    }

    #[tokio::test]
    async fn reads_v2_local_header() {
        let (mut client, mut server) = pair().await;
        let mut header = SIGNATURE.to_vec();
        header.extend_from_slice(&[0x20, 0, 0, 0]);
        client.write_all(&header).await.unwrap();

        assert!(matches!(read(&mut server).await.unwrap(), ProxyHeader::Local));
    }

    #[tokio::test]
    async fn accepts_connection_without_header_without_consuming_data() {
        let (mut client, mut server) = pair().await;
        client.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
        client.shutdown().await.unwrap();

        assert!(matches!(
            read(&mut server).await.unwrap(),
            ProxyHeader::Absent
        ));
        let mut data = Vec::new();
        server.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"GET / HTTP/1.1\r\n");
    }

    #[tokio::test]
    async fn does_not_consume_v1_header() {
        let (mut client, mut server) = pair().await;
        let header = b"PROXY TCP4 198.51.100.10 203.0.113.20 1234 443\r\n";
        client.write_all(header).await.unwrap();
        client.shutdown().await.unwrap();

        assert!(matches!(
            read(&mut server).await.unwrap(),
            ProxyHeader::Absent
        ));
        let mut data = Vec::new();
        server.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, header);
    }

    #[tokio::test]
    async fn waits_for_split_v2_signature() {
        let (mut client, mut server) = pair().await;
        let header = encode(2, source(), destination());
        let (signature, rest) = header.split_at(6);
        let signature = signature.to_vec();
        let rest = rest.to_vec();
        tokio::spawn(async move {
            client.write_all(&signature).await.unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
            client.write_all(&rest).await.unwrap();
        });

        let ProxyHeader::Address {
            source: parsed_source,
            destination: parsed_destination,
        } = read(&mut server).await.unwrap()
        else {
            panic!("expected PROXY v2 address block");
        };
        assert_eq!(parsed_source, source());
        assert_eq!(parsed_destination, destination());
    }

    #[tokio::test]
    async fn rejects_invalid_v2_version() {
        let (mut client, mut server) = pair().await;
        let mut header = SIGNATURE.to_vec();
        header.extend_from_slice(&[0x31, 0x11, 0, 12]);
        header.extend_from_slice(&[0; 12]);
        client.write_all(&header).await.unwrap();

        assert!(read(&mut server).await.is_err());
    }

    #[tokio::test]
    async fn rejects_truncated_v2_header() {
        let (mut client, mut server) = pair().await;
        let header = encode(2, source(), destination());
        client.write_all(&header[..header.len() - 1]).await.unwrap();
        client.shutdown().await.unwrap();

        assert!(read(&mut server).await.is_err());
    }
}
