use std::{net::SocketAddr, vec::IntoIter};

use anyhow::Result;
use proxy_config::SniffProtocol;
use tokio::sync::mpsc;

use super::{Router, Sniffed};
use crate::{
    protocol::{
        Destination,
        datagram::{DatagramBuffer, DatagramLink},
    },
    relay::BufferBudget,
};

// One queue per logical association and original destination. Keep the original
// packets (and their budget permits) until the normal relay consumes them.
pub struct UdpPackets<T> {
    pending: IntoIter<T>,
    #[cfg(target_os = "linux")]
    burst: bool,
    incoming: mpsc::Receiver<T>,
}

impl<T> UdpPackets<T> {
    // A queue has a single destination. Never wait for more packets to form a batch.
    pub async fn send_ready(
        &mut self,
        first: T,
        link: &mut UdpTunnel,
        target: &Destination,
        payload: impl Fn(&T) -> &[u8],
        mut count: impl FnMut(usize),
    ) -> Result<()> {
        #[cfg(target_os = "linux")]
        if let DatagramLink::Direct(socket) = &link.link
            && self.pending.len() == 0
            && !self.incoming.is_empty()
        {
            // A send burst can generate replies faster than the relay drains
            // them. Raise the socket ceiling once, only on a backlogged route.
            // Include the first packet already dequeued by the caller.
            let queued = self.incoming.len() + 1;
            if !self.burst && queued >= 8 {
                self.burst = true;
                crate::protocol::datagram::tune_receive_queue(socket);
            }
            // The first packet is already owned by the caller. Keep the others
            // on the stack unless a short send forces us to save them for retry.
            let mut queue = std::iter::from_fn(|| self.incoming.try_recv().ok()).fuse();
            let rest: [_; 3] = std::array::from_fn(|_| queue.next());
            let batch = std::iter::once(&first).chain(rest.iter().flatten());
            let (sent, bytes) = send_batch(socket, batch.map(&payload))?;
            let mut unsent = rest
                .into_iter()
                .flatten()
                .skip(sent.saturating_sub(1))
                .peekable();
            if unsent.peek().is_some() {
                self.pending = unsent.collect::<Vec<_>>().into_iter();
            }
            if sent != 0 {
                count(bytes);
                // Keep the association from draining the entire backlog in a
                // single poll while the listener and reply tasks need CPU.
                if self.burst && bytes >= 8 * 1024 && !self.incoming.is_empty() {
                    tokio::task::yield_now().await;
                }
                return Ok(());
            }
        }
        let bytes = payload(&first);
        link.send(target, bytes).await?;
        count(bytes.len());
        Ok(())
    }

    pub async fn recv(&mut self) -> Option<T> {
        if let Some(packet) = self.pending.next() {
            if self.pending.len() == 0 {
                self.pending = Default::default();
            }
            return Some(packet);
        }
        self.incoming.recv().await
    }
}

impl Router {
    pub fn inspect_udp(&self, inbound: &str, target: &Destination) -> bool {
        self.proxy_sniffer(inbound, target)
            .is_some_and(|s| s.port(SniffProtocol::Quic, target.port))
    }

    pub async fn udp_packets<T>(
        &self,
        inbound: &str,
        target: &Destination,
        mut incoming: mpsc::Receiver<T>,
        payload: impl Fn(&T) -> &[u8],
        budget: &BufferBudget,
    ) -> (UdpPackets<T>, Option<Sniffed>) {
        let (pending, found) = match self.proxy_sniffer(inbound, target) {
            Some(s) => s.udp(&mut incoming, payload, target.port, budget).await,
            None => (Vec::new(), None),
        };
        (
            UdpPackets {
                pending: pending.into_iter(),
                #[cfg(target_os = "linux")]
                burst: false,
                incoming,
            },
            found,
        )
    }

    pub async fn udp_tunnel(
        &self,
        inbound: &str,
        peer: SocketAddr,
        target: &Destination,
        found: Option<&Sniffed>,
        association: Option<u64>,
    ) -> Result<UdpTunnel> {
        let (route, redirect) = self
            .udp_selection(inbound, peer, target, None, found)
            .await?;
        let link = self
            .open_udp(route, redirect.as_ref().unwrap_or(target), association)
            .await?;
        Ok(UdpTunnel::new(link, redirect))
    }
}

pub struct UdpTunnel {
    link: DatagramLink,
    redirect: Option<Destination>,
}

impl UdpTunnel {
    pub fn new(link: DatagramLink, redirect: Option<Destination>) -> Self {
        Self { link, redirect }
    }

    pub async fn send(&mut self, original: &Destination, data: &[u8]) -> Result<()> {
        self.link
            .send(self.redirect.as_ref().unwrap_or(original), data)
            .await
    }

    pub async fn receive(&mut self) -> Result<DatagramBuffer> {
        self.link.receive().await
    }

    pub async fn receive_from(&mut self) -> Result<(DatagramBuffer, Option<Destination>)> {
        let (data, source) = self.link.receive_from().await?;
        // The client still identifies this flow by the originally requested endpoint.
        Ok((
            data,
            if self.redirect.is_some() {
                None
            } else {
                source
            },
        ))
    }
}

#[cfg(target_os = "linux")]
fn send_batch<'a>(
    socket: &tokio::net::UdpSocket,
    packets: impl Iterator<Item = &'a [u8]>,
) -> std::io::Result<(usize, usize)> {
    use std::{io, os::fd::AsRawFd};
    use tokio::io::Interest;

    let result = socket.try_io(Interest::WRITABLE, || {
        // SAFETY: zero is a valid empty header. The connected destination needs no
        // sockaddr. Each header borrows a live, read-only payload for this call.
        let mut headers: [libc::mmsghdr; 4] = unsafe { std::mem::zeroed() };
        let mut vectors = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        }; 4];
        let mut count = 0;
        for ((header, vector), bytes) in headers.iter_mut().zip(&mut vectors).zip(packets) {
            count += 1;
            vector.iov_base = bytes.as_ptr().cast_mut().cast();
            vector.iov_len = bytes.len();
            header.msg_hdr.msg_iov = vector;
            header.msg_hdr.msg_iovlen = 1;
        }

        let n = unsafe {
            libc::sendmmsg(
                socket.as_raw_fd(),
                headers.as_mut_ptr(),
                count as _,
                libc::MSG_DONTWAIT as _,
            )
        };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            let sent = n as usize;
            Ok((
                sent,
                headers[..sent].iter().map(|h| h.msg_len as usize).sum(),
            ))
        }
    });
    match result {
        Err(err)
            if err.kind() == io::ErrorKind::WouldBlock
                || matches!(err.raw_os_error(), Some(libc::ENOSYS | libc::EPERM)) =>
        {
            Ok((0, 0))
        }
        result => result,
    }
}
