use std::{
    any::Any,
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    pin::Pin,
    task::{Context, Poll, ready},
    time::Duration,
};

use tokio::{io::Interest, net::TcpStream, sync::OwnedSemaphorePermit};

use crate::{protocol::vless::vision, transport::ProxyIo};

use super::{BufferBudget, CHUNK, Direction, Flow, Prefixed, Queued, RAW_CHUNK, drive};

const START_AFTER: usize = 4 * CHUNK;

pub(super) async fn relay(
    inbound: &mut dyn ProxyIo,
    outbound: &mut dyn ProxyIo,
    budget: &BufferBudget,
    idle: Duration,
    count: impl FnMut(usize, usize),
) -> io::Result<()> {
    let mut upload = Transfer::new(budget);
    let mut download = Transfer::new(budget);
    drive(idle, count, |cx, flow| match flow {
        Flow::Upload => upload.poll(cx, inbound, outbound, budget),
        Flow::Download => download.poll(cx, outbound, inbound, budget),
    })
    .await
}

pub(super) fn eligible(stream: &dyn ProxyIo) -> bool {
    let stream = stream as &dyn Any;
    stream.is::<TcpStream>()
        || vision::supports_splice(stream)
        || stream
            .downcast_ref::<Prefixed>()
            .is_some_and(|prefix| (&*prefix.stream as &dyn Any).is::<TcpStream>())
}

fn socket(stream: &mut dyn ProxyIo, reading: bool) -> Option<&mut TcpStream> {
    let stream = stream as &mut dyn Any;
    if stream.is::<Prefixed>() {
        let prefixed = stream.downcast_mut::<Prefixed>().expect("prefixed stream");
        if reading && !prefixed.prefix.is_empty() {
            return None;
        }
        return (&mut *prefixed.stream as &mut dyn Any).downcast_mut::<TcpStream>();
    }
    if stream.is::<TcpStream>() {
        stream.downcast_mut::<TcpStream>()
    } else {
        vision::splice_socket(stream, reading)
    }
}

struct Transfer {
    fallback: Direction,
    buffered_remaining: usize,
    pipe: Option<Pipe>,
    disabled: bool,
}

impl Transfer {
    fn new(budget: &BufferBudget) -> Self {
        Self {
            fallback: Direction::new(budget),
            buffered_remaining: START_AFTER,
            pipe: None,
            disabled: false,
        }
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
        source: &mut dyn ProxyIo,
        destination: &mut dyn ProxyIo,
        budget: &BufferBudget,
    ) -> Poll<io::Result<usize>> {
        if !self.disabled
            && self.buffered_remaining == 0
            && self.fallback.queued.is_none()
            && !self.fallback.eof
        {
            if self.fallback.needs_flush {
                ready!(Pin::new(&mut *destination).poll_flush(cx))?;
                self.fallback.needs_flush = false;
            }
            let from = socket(source, true);
            let to = socket(destination, false);
            if let (Some(from), Some(to)) = (from, to) {
                if self.pipe.is_none() {
                    self.pipe = Pipe::new(budget);
                    self.disabled = self.pipe.is_none();
                }
                if let Some(pipe) = &mut self.pipe {
                    match ready!(pipe.poll(cx, from, to))? {
                        Progress::Bytes(bytes) => return Poll::Ready(Ok(bytes)),
                        Progress::Eof => {
                            self.fallback.eof = true;
                            self.pipe = None;
                        }
                        Progress::Unsupported => {
                            let pipe = self.pipe.take().expect("active splice pipe");
                            self.fallback.queued = pipe.buffered()?;
                            self.disabled = true;
                        }
                    }
                }
            }
        }
        let result = self.fallback.poll(cx, source, destination, None);
        if self.buffered_remaining != 0
            && let Poll::Ready(Ok(bytes)) = result
        {
            self.buffered_remaining = self.buffered_remaining.saturating_sub(bytes);
        }
        result
    }
}

enum Progress {
    Bytes(usize),
    Eof,
    Unsupported,
}

struct Pipe {
    input: OwnedFd,
    output: OwnedFd,
    pending: usize,
    _slot: OwnedSemaphorePermit,
    budget: OwnedSemaphorePermit,
}

impl Pipe {
    fn new(budget: &BufferBudget) -> Option<Self> {
        let slots = budget.splice_slots.as_ref()?;
        if slots.available_permits() == 0 {
            return None;
        }
        let mut descriptors = [-1; 2];
        // pipe2 returns two owned descriptors only on success.
        if unsafe { libc::pipe2(descriptors.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } != 0
        {
            return None;
        }
        let [output, input] = descriptors.map(|fd| unsafe { OwnedFd::from_raw_fd(fd) });
        // The kernel may refuse or round the resize. Charge the actual pipe capacity.
        unsafe {
            libc::fcntl(
                input.as_raw_fd(),
                libc::F_SETPIPE_SZ,
                RAW_CHUNK as libc::c_int,
            )
        };
        let capacity =
            usize::try_from(unsafe { libc::fcntl(input.as_raw_fd(), libc::F_GETPIPE_SZ) }).ok()?;
        let units = capacity.div_ceil(CHUNK).max(1) as u32;
        let slot = slots.clone().try_acquire_many_owned(units).ok()?;
        let permit = budget.try_packet(capacity).ok()?;
        Some(Self {
            input,
            output,
            pending: 0,
            _slot: slot,
            budget: permit,
        })
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
        from: &TcpStream,
        to: &TcpStream,
    ) -> Poll<io::Result<Progress>> {
        while self.pending == 0 {
            match from.try_io(Interest::READABLE, || {
                transfer(from.as_raw_fd(), self.input.as_raw_fd(), RAW_CHUNK)
            }) {
                Ok(0) => return Poll::Ready(Ok(Progress::Eof)),
                Ok(bytes) => self.pending = bytes,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    ready!(from.poll_read_ready(cx))?;
                    continue;
                }
                Err(error) if unsupported(&error) => return Poll::Ready(Ok(Progress::Unsupported)),
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
        loop {
            match to.try_io(Interest::WRITABLE, || {
                transfer(self.output.as_raw_fd(), to.as_raw_fd(), self.pending)
            }) {
                Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Ok(bytes) => {
                    self.pending -= bytes;
                    return Poll::Ready(Ok(Progress::Bytes(bytes)));
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    ready!(to.poll_write_ready(cx))?;
                    continue;
                }
                Err(error) if unsupported(&error) => return Poll::Ready(Ok(Progress::Unsupported)),
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
    }

    fn buffered(self) -> io::Result<Option<Queued>> {
        if self.pending == 0 {
            return Ok(None);
        }
        // Bytes already consumed from the source must precede the next buffered read.
        let mut data = vec![0; self.pending].into_boxed_slice();
        let mut offset = 0;
        while offset < data.len() {
            let read = syscall(|| unsafe {
                libc::read(
                    self.output.as_raw_fd(),
                    data[offset..].as_mut_ptr().cast(),
                    data.len() - offset,
                )
            })?;
            if read == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            offset += read;
        }
        Ok(Some(Queued {
            data: data.into(),
            offset: 0,
            _permit: self.budget,
            delayed: false,
        }))
    }
}

fn unsupported(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP)
    )
}

fn transfer(from: libc::c_int, to: libc::c_int, size: usize) -> io::Result<usize> {
    // Both descriptors are owned by the caller and offsets are implicit for these streams.
    syscall(|| unsafe {
        libc::splice(
            from,
            std::ptr::null_mut(),
            to,
            std::ptr::null_mut(),
            size,
            libc::SPLICE_F_NONBLOCK,
        )
    })
}

fn syscall(mut operation: impl FnMut() -> libc::ssize_t) -> io::Result<usize> {
    loop {
        let result = operation();
        if result >= 0 {
            return Ok(result as usize);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}
