use std::{
    cell::RefCell,
    io,
    net::SocketAddr,
    ops::{Deref, DerefMut},
};

use tokio::net::UdpSocket;

pub const MAX_DATAGRAM: usize = 65_536;
const BUFFER_SIZES: [usize; 5] = [512, 1024, 2048, 4096, 8192];

thread_local! {
    static RECEIVE: RefCell<Option<Box<[u8]>>> = const { RefCell::new(None) };
    static PACKETS: RefCell<[Vec<u8>; BUFFER_SIZES.len()]> =
        const { RefCell::new([const { Vec::new() }; BUFFER_SIZES.len()]) };
}

// Borrow the full-size socket buffer only for synchronous receive and copying.
pub fn with_receive_buffer<T>(operation: impl FnOnce(&mut [u8]) -> T) -> T {
    RECEIVE.with_borrow_mut(|buffer| {
        operation(buffer.get_or_insert_with(|| vec![0; MAX_DATAGRAM].into_boxed_slice()))
    })
}

pub struct DatagramBuffer {
    data: Vec<u8>,
    start: usize,
}

impl DatagramBuffer {
    fn storage(size: usize) -> Vec<u8> {
        match BUFFER_SIZES
            .iter()
            .position(|&capacity| size != 0 && size <= capacity)
        {
            Some(slot) => {
                let cached = PACKETS.with_borrow_mut(|buffers| std::mem::take(&mut buffers[slot]));
                if cached.capacity() == 0 {
                    Vec::with_capacity(BUFFER_SIZES[slot])
                } else {
                    cached
                }
            }
            None => Vec::with_capacity(size),
        }
    }

    pub fn new(size: usize) -> Self {
        let mut data = Self::storage(size);
        data.resize(size, 0);
        data.into()
    }

    pub fn copy(data: &[u8]) -> Self {
        let mut packet = Self::storage(data.len());
        packet.extend_from_slice(data);
        packet.into()
    }

    pub fn advance(&mut self, length: usize) {
        assert!(length <= self.len());
        self.start += length;
    }
}

impl From<Vec<u8>> for DatagramBuffer {
    fn from(data: Vec<u8>) -> Self {
        Self { data, start: 0 }
    }
}

impl Deref for DatagramBuffer {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.data[self.start..]
    }
}

impl DerefMut for DatagramBuffer {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.data[self.start..]
    }
}

impl Drop for DatagramBuffer {
    fn drop(&mut self) {
        if let Some(slot) = BUFFER_SIZES
            .iter()
            .position(|&size| size == self.data.capacity())
        {
            let _ = PACKETS.try_with(|buffers| {
                let mut buffers = buffers.borrow_mut();
                if buffers[slot].capacity() == 0 {
                    self.data.clear();
                    buffers[slot] = std::mem::take(&mut self.data);
                }
            });
        }
    }
}

pub async fn receive(socket: &UdpSocket) -> io::Result<DatagramBuffer> {
    loop {
        socket.readable().await?;
        match with_receive_buffer(|buffer| {
            socket
                .try_recv(buffer)
                .map(|size| DatagramBuffer::copy(&buffer[..size]))
        }) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            result => return result,
        }
    }
}

pub async fn receive_from(socket: &UdpSocket) -> io::Result<(DatagramBuffer, SocketAddr)> {
    loop {
        socket.readable().await?;
        match with_receive_buffer(|buffer| {
            socket
                .try_recv_from(buffer)
                .map(|(size, source)| (DatagramBuffer::copy(&buffer[..size]), source))
        }) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            result => return result,
        }
    }
}
