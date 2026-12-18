use std::{
    collections::HashMap,
    io,
    mem::{size_of, zeroed},
    net::SocketAddr,
    os::fd::AsRawFd,
    sync::Arc,
};

use anyhow::{Context, Result};
use proxy_core::{
    network::outbound,
    protocol::{
        Destination,
        address::Host,
        datagram::{DatagramBuffer, receive, with_receive_buffer},
    },
};
use socket2::{SockRef, Type};
use tokio::{
    io::Interest,
    net::UdpSocket,
    sync::{OwnedSemaphorePermit, mpsc},
    task::JoinSet,
    time::timeout,
};
use tokio_util::sync::CancellationToken;

use super::{NodeState, Shared, address_from_sockaddr, transparent_socket, valid_target};

const MAX_FLOWS: usize = 1024;

struct Packet {
    data: DatagramBuffer,
    _budget: OwnedSemaphorePermit,
}

pub(in crate::runtime) fn listen(address: SocketAddr) -> Result<UdpSocket> {
    let socket = transparent_socket(address, Type::DGRAM, socket2::Protocol::UDP, true)?;
    let (level, option) = if address.is_ipv4() {
        (libc::SOL_IP, libc::IP_RECVORIGDSTADDR)
    } else {
        (libc::SOL_IPV6, libc::IPV6_RECVORIGDSTADDR)
    };
    let enabled: libc::c_int = 1;
    // The kernel attaches the original IP and port as a control message on each datagram.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            option,
            (&raw const enabled).cast(),
            size_of::<libc::c_int>() as _,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error()).context("enable UDP original destination");
    }
    Ok(UdpSocket::from_std(socket.into())?)
}

pub(in crate::runtime) async fn serve(
    socket: UdpSocket,
    node: Arc<NodeState>,
    shared: Arc<Shared>,
    cancellation: CancellationToken,
) -> Result<()> {
    let listener = socket.local_addr()?;
    log::info!("{} listening for transparent UDP on {listener}", node.label);
    let mut flows = HashMap::<(SocketAddr, SocketAddr), mpsc::Sender<Packet>>::new();
    let mut tasks = JoinSet::new();
    loop {
        let packet = tokio::select! {
            _ = cancellation.cancelled() => return Ok(()),
            done = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(Ok(Err(error))) = done {
                    log::debug!("TPROXY UDP flow ended: {error:#}");
                }
                flows.retain(|_, sender| !sender.is_closed());
                continue;
            }
            packet = recv_original(&socket) => packet?,
        };
        let Some((data, client, original)) = packet else {
            continue;
        };
        if client.port() == 0
            || client.is_ipv4() != original.is_ipv4()
            || !valid_target(original, listener)?
        {
            continue;
        }
        let Ok(budget) = shared.budget.try_packet(data.len()) else {
            continue;
        };
        let packet = Packet {
            data,
            _budget: budget,
        };
        let key = (client, original);
        if let Some(sender) = flows.get(&key).filter(|sender| !sender.is_closed()) {
            let _ = sender.try_send(packet);
            continue;
        }
        if tasks.len() >= MAX_FLOWS {
            continue;
        }
        let Ok(permit) = shared.permits.clone().try_acquire_owned() else {
            continue;
        };
        let (send, messages) = mpsc::channel(4);
        if send.try_send(packet).is_err() {
            continue;
        }
        flows.insert(key, send);
        let node = Arc::clone(&node);
        let shared = Arc::clone(&shared);
        tasks.spawn(outbound::received_on(Some(listener.ip()), async move {
            let _permit = permit;
            forward(&node, &shared, client, original, messages).await
        }));
    }
}

async fn forward(
    node: &NodeState,
    shared: &Shared,
    client: SocketAddr,
    origin: SocketAddr,
    mut messages: mpsc::Receiver<Packet>,
) -> Result<()> {
    let destination = Destination {
        host: Host::Ip(origin.ip()),
        port: origin.port(),
    };
    let (pending, sniffed) =
        if let Some(sniffer) = node.router.sniffer(&node.name, &destination, origin.ip()) {
            sniffer
                .udp(
                    &mut messages,
                    |packet| &packet.data,
                    destination.port,
                    &shared.budget,
                )
                .await
        } else {
            (Vec::new(), None)
        };
    let (mut outbound_link, destination) = timeout(
        shared.connect,
        node.router
            .udp_sniffed(&node.name, client, destination, None, sniffed.as_ref()),
    )
    .await??;
    let reply = transparent_socket(origin, Type::DGRAM, socket2::Protocol::UDP, true)?;
    outbound::mark_socket(&SockRef::from(&reply), client.ip())?;
    reply.connect(&client.into())?;
    let reply = UdpSocket::from_std(reply.into())?;
    for packet in pending {
        timeout(shared.idle, outbound_link.send(&destination, &packet.data)).await??;
    }
    loop {
        let activity = timeout(shared.idle, async {
            tokio::select! {
                from_ingress = messages.recv() => {
                    let Some(from_ingress) = from_ingress else { return Ok::<_, anyhow::Error>(false) };
                    outbound_link.send(&destination, &from_ingress.data).await?;
                }
                from_client = receive(&reply) => {
                    // TPROXY can deliver subsequent datagrams to the connected reply socket.
                    let data = from_client?;
                    outbound_link.send(&destination, &data).await?;
                }
                response = outbound_link.receive() => {
                    reply.send(&response?).await?;
                }
            }
            Ok(true)
        }).await;
        match activity {
            Ok(Ok(true)) => {}
            Ok(Err(error)) => return Err(error),
            _ => return Ok(()),
        }
    }
}

async fn recv_original(
    socket: &UdpSocket,
) -> io::Result<Option<(DatagramBuffer, SocketAddr, SocketAddr)>> {
    socket
        .async_io(Interest::READABLE, || {
            with_receive_buffer(|payload| recv_message(socket, payload))
        })
        .await
}

fn recv_message(
    socket: &UdpSocket,
    payload: &mut [u8],
) -> io::Result<Option<(DatagramBuffer, SocketAddr, SocketAddr)>> {
    // The address and ancillary buffers need alignment for sockaddr and cmsghdr.
    let mut peer: libc::sockaddr_storage = unsafe { zeroed() };
    let mut control = [0usize; 16];
    let mut data = libc::iovec {
        iov_base: payload.as_mut_ptr().cast(),
        iov_len: payload.len(),
    };
    let mut message: libc::msghdr = unsafe { zeroed() };
    message.msg_name = (&raw mut peer).cast();
    message.msg_namelen = size_of::<libc::sockaddr_storage>() as _;
    message.msg_iov = &mut data;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = size_of::<[usize; 16]>() as _;
    let length = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut message, libc::MSG_DONTWAIT) };
    if length < 0 {
        return Err(io::Error::last_os_error());
    }
    if message.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
        return Ok(None);
    }
    // recvmsg initialized the returned address and the CMSG helpers bound iteration.
    unsafe {
        let Some(peer) =
            address_from_sockaddr((&raw const peer).cast(), message.msg_namelen as usize)
        else {
            return Ok(None);
        };
        let mut header = libc::CMSG_FIRSTHDR(&message);
        while !header.is_null() {
            let info = &*header;
            if matches!(
                (info.cmsg_level, info.cmsg_type),
                (libc::SOL_IP, libc::IP_ORIGDSTADDR) | (libc::SOL_IPV6, libc::IPV6_ORIGDSTADDR)
            ) {
                let header_len = libc::CMSG_LEN(0) as usize;
                let available = (info.cmsg_len as usize).saturating_sub(header_len);
                let pointer = libc::CMSG_DATA(header);
                if let Some(destination) = address_from_sockaddr(pointer.cast(), available) {
                    return Ok(Some((
                        DatagramBuffer::copy(&payload[..length as usize]),
                        peer,
                        destination,
                    )));
                }
            }
            header = libc::CMSG_NXTHDR(&message, header);
        }
    }
    Ok(None)
}
