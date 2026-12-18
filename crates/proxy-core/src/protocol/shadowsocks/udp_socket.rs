use std::{
    io,
    net::SocketAddr,
    sync::Arc,
    task::{Context, Poll},
};

use shadowsocks::{
    net::{AcceptOpts, UdpSocket},
    relay::udprelay::{DatagramReceive, DatagramSend},
};
use tokio::io::ReadBuf;

#[derive(Clone)]
pub(super) struct SharedSocket(
    Arc<UdpSocket>,
    #[cfg(target_os = "linux")] Arc<batch::Queue>,
);

impl SharedSocket {
    pub(super) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }

    pub(super) async fn bind(address: SocketAddr) -> io::Result<Self> {
        let socket = UdpSocket::listen_with_opts(&address, AcceptOpts::default()).await?;
        crate::protocol::datagram::tune_receive_queue(&socket);
        Ok(Self(
            Arc::new(socket),
            #[cfg(target_os = "linux")]
            Default::default(),
        ))
    }
}

impl DatagramReceive for SharedSocket {
    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        self.0.poll_recv(cx, buf)
    }

    fn poll_recv_from(
        &self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<SocketAddr>> {
        #[cfg(target_os = "linux")]
        return self.1.receive(&self.0, cx, buf);
        #[cfg(not(target_os = "linux"))]
        self.0.poll_recv_from(cx, buf)
    }

    fn poll_recv_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        #[cfg(target_os = "linux")]
        if self.1.available() {
            return Poll::Ready(Ok(()));
        }
        self.0.poll_recv_ready(cx)
    }
}

impl DatagramSend for SharedSocket {
    fn poll_send(&self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.0.poll_send(cx, buf)
    }

    fn poll_send_to(
        &self,
        cx: &mut Context<'_>,
        buf: &[u8],
        target: SocketAddr,
    ) -> Poll<io::Result<usize>> {
        self.0.poll_send_to(cx, buf, target)
    }

    fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.poll_send_ready(cx)
    }
}

#[cfg(target_os = "linux")]
mod batch {
    use super::*;
    use crate::protocol::datagram::{DatagramBuffer, MAX_DATAGRAM};
    use shadowsocks::net::udp::BatchRecvMessage;
    use std::{cell::RefCell, collections::VecDeque, io::IoSliceMut, sync::Mutex, task::ready};

    // Only the listener reads this queue. Replies and configuration reloads share
    // the same socket, so prefetched datagrams must stay with it.
    #[derive(Default)]
    pub(super) struct Queue(Mutex<VecDeque<(SocketAddr, DatagramBuffer)>>);

    thread_local! {
        static EXTRA: RefCell<[Vec<u8>; 3]> = RefCell::new(std::array::from_fn(|_| vec![0; MAX_DATAGRAM]));
    }

    impl Queue {
        pub(super) fn available(&self) -> bool {
            !self.0.lock().expect("UDP queue").is_empty()
        }

        pub(super) fn receive(
            &self,
            socket: &UdpSocket,
            cx: &mut Context<'_>,
            output: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<SocketAddr>> {
            let mut queue = self.0.lock().expect("UDP queue");
            if let Some((peer, bytes)) = queue.pop_front() {
                output.put_slice(&bytes[..bytes.len().min(output.remaining())]);
                return Poll::Ready(Ok(peer));
            }
            ready!(socket.poll_recv_ready(cx))?;
            EXTRA.with_borrow_mut(|extra| {
                let [a, b, c] = extra;
                let mut slices =
                    [output.initialize_unfilled(), a, b, c].map(|buf| [IoSliceMut::new(buf)]);
                let mut messages = slices.each_mut().map(|data| BatchRecvMessage {
                    addr: SocketAddr::from(([0; 4], 0)),
                    data,
                    data_len: 0,
                });
                let count = match ready!(socket.poll_batch_recv(cx, &mut messages)) {
                    Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                        return socket.poll_recv_from(cx, output);
                    }
                    result => result?,
                };
                if count == 0 {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                for packet in &messages[1..count] {
                    queue.push_back((
                        packet.addr,
                        DatagramBuffer::copy(&packet.data[0][..packet.data_len]),
                    ));
                }
                let (peer, len) = (messages[0].addr, messages[0].data_len);
                output.advance(len);
                Poll::Ready(Ok(peer))
            })
        }
    }
}
