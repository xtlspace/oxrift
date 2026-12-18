mod udp;

use std::{
    io,
    mem::size_of,
    net::{IpAddr, SocketAddr, SocketAddrV4, SocketAddrV6},
};

pub(super) use udp::{listen as listen_udp, serve as serve_udp};

use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use proxy_core::{
    Stream,
    network::outbound,
    protocol::{Destination, address::Host},
    relay,
};
use socket2::{Domain, SockRef, Socket, Type};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_util::sync::CancellationToken;

use super::connections::{NodeState, Shared};

pub(super) fn listen_tcp(address: SocketAddr, transparent: bool) -> Result<TcpListener> {
    let socket = transparent_socket(address, Type::STREAM, socket2::Protocol::TCP, transparent)?;
    socket.listen(1024)?;
    Ok(TcpListener::from_std(socket.into())?)
}

fn transparent_socket(
    address: SocketAddr,
    kind: Type,
    protocol: socket2::Protocol,
    transparent: bool,
) -> io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(address), kind, Some(protocol))?;
    socket.set_reuse_address(true)?;
    if address.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    if transparent {
        if address.is_ipv4() {
            socket.set_ip_transparent_v4(true)?;
        } else {
            socket.set_ip_transparent_v6(true)?;
        }
    }
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    Ok(socket)
}

pub(super) async fn tcp(
    node: &NodeState,
    shared: &Shared,
    mut stream: Stream,
    peer: SocketAddr,
    cancellation: &CancellationToken,
) -> Result<()> {
    let socket = (&*stream as &dyn std::any::Any)
        .downcast_ref::<TcpStream>()
        .context("transparent ingress requires a TCP socket")?;
    let local = socket.local_addr()?;
    let sock = SockRef::from(socket);
    let original = if let Some((listen, _)) = &node.tproxy {
        ensure!(
            valid_target(local, *listen)?,
            "invalid TPROXY destination {local}"
        );
        local
    } else {
        let original = if local.is_ipv4() {
            sock.original_dst_v4()
        } else {
            sock.original_dst_v6()
        }?
        .as_socket()
        .context("REDIRECT did not supply an IP destination")?;
        ensure!(
            original != local && valid_target(original, local)?,
            "invalid REDIRECT destination {original}"
        );
        original
    };
    outbound::mark_socket(&sock, peer.ip())?;
    let destination = Destination {
        host: Host::Ip(original.ip()),
        port: original.port(),
    };
    let (prefix, sniffed) =
        if let Some(sniffer) = node.router.sniffer(&node.name, &destination, original.ip()) {
            tokio::select! {
                _ = cancellation.cancelled() => return Ok(()),
                result = sniffer.tcp(&mut *stream, destination.port, &shared.budget) => result,
            }
        } else {
            (Bytes::new(), None)
        };
    let mut remote = timeout(
        shared.connect,
        node.router
            .connect_sniffed(&node.name, peer, &destination, None, sniffed.as_ref()),
    )
    .await??;
    let forward = async {
        // Drain the charged prefix before the relay acquires its own buffers.
        if !prefix.is_empty() {
            timeout(shared.idle, remote.write_all(&prefix)).await??;
        }
        drop(prefix);
        relay::relay_streams(
            &mut *stream,
            &mut *remote,
            &shared.budget,
            shared.idle,
            None,
            |_, _| {},
        )
        .await?;
        Ok::<_, anyhow::Error>(())
    };
    tokio::select! {
        _ = cancellation.cancelled() => {},
        result = forward => result?,
    }
    Ok(())
}

fn valid_target(target: SocketAddr, listener: SocketAddr) -> io::Result<bool> {
    if target.port() == 0 || target.ip().is_unspecified() || target.ip().is_multicast() {
        return Ok(false);
    }
    if target.port() != listener.port() {
        return Ok(true);
    }
    if !listener.ip().is_unspecified() {
        return Ok(target.ip() != listener.ip());
    }
    if target.ip().is_loopback() {
        return Ok(false);
    }
    Ok(!locally_assigned(target.ip())?)
}

fn locally_assigned(ip: IpAddr) -> io::Result<bool> {
    struct Interfaces(*mut libc::ifaddrs);

    impl Drop for Interfaces {
        fn drop(&mut self) {
            unsafe { libc::freeifaddrs(self.0) }
        }
    }

    let mut head = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let interfaces = Interfaces(head);
    let mut entry = interfaces.0;
    // The linked list belongs to the getifaddrs result for the duration of the walk.
    unsafe {
        while let Some(interface) = entry.as_ref() {
            entry = interface.ifa_next;
            let Some(address) = interface.ifa_addr.as_ref() else {
                continue;
            };
            let size = match address.sa_family as libc::c_int {
                libc::AF_INET => size_of::<libc::sockaddr_in>(),
                libc::AF_INET6 => size_of::<libc::sockaddr_in6>(),
                _ => continue,
            };
            if address_from_sockaddr(interface.ifa_addr, size)
                .is_some_and(|address| address.ip() == ip)
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

unsafe fn address_from_sockaddr(
    pointer: *const libc::sockaddr,
    length: usize,
) -> Option<SocketAddr> {
    if length < size_of::<libc::sa_family_t>() {
        return None;
    }
    // The caller supplies a valid sockaddr from the kernel and its associated length.
    match unsafe { pointer.cast::<libc::sa_family_t>().read_unaligned() } as libc::c_int {
        libc::AF_INET if length >= size_of::<libc::sockaddr_in>() => {
            let address = unsafe { pointer.cast::<libc::sockaddr_in>().read_unaligned() };
            Some(
                SocketAddrV4::new(
                    address.sin_addr.s_addr.to_ne_bytes().into(),
                    u16::from_be(address.sin_port),
                )
                .into(),
            )
        }
        libc::AF_INET6 if length >= size_of::<libc::sockaddr_in6>() => {
            let address = unsafe { pointer.cast::<libc::sockaddr_in6>().read_unaligned() };
            Some(
                SocketAddrV6::new(
                    address.sin6_addr.s6_addr.into(),
                    u16::from_be(address.sin6_port),
                    u32::from_be(address.sin6_flowinfo),
                    address.sin6_scope_id,
                )
                .into(),
            )
        }
        _ => None,
    }
}
