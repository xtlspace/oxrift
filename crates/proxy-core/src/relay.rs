mod backlog;
mod tls_socket;
pub(crate) use tls_socket::TlsSocket;
#[cfg(target_os = "linux")]
mod splice;

pub mod stream_udp;

use std::{
    future::{Future, poll_fn},
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll, ready},
    time::Duration,
};

use bytes::{Buf, Bytes};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{Instant, Sleep, sleep_until},
};
use tokio_util::sync::PollSemaphore;

use crate::{Stream, transport::ProxyIo};

const CHUNK: usize = 8 * 1024;
const BULK_CHUNK: usize = 128 * 1024;
#[cfg(target_os = "linux")]
const RAW_CHUNK: usize = 2 * BULK_CHUNK;
const TLS_CHUNK: usize = 64 * 1024;
const POLLS_PER_DIRECTION: usize = 8;

#[derive(Clone)]
pub struct BufferBudget {
    permits: Arc<Semaphore>,
    #[cfg(target_os = "linux")]
    splice_slots: Option<Arc<Semaphore>>,
}

impl BufferBudget {
    pub fn new(bytes: usize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new((bytes / CHUNK).max(2))),
            #[cfg(target_os = "linux")]
            splice_slots: None,
        }
    }

    pub fn with_splice(self, enabled: bool) -> Self {
        #[cfg(target_os = "linux")]
        {
            Self {
                splice_slots: enabled.then(|| {
                    // Keep at least half the shared budget available to buffered relays.
                    Arc::new(Semaphore::new(
                        (self.permits.available_permits() / 2).min(512),
                    ))
                }),
                ..self
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = enabled;
            self
        }
    }

    pub fn splice_enabled(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.splice_slots.is_some()
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    pub fn try_packet(
        &self,
        bytes: usize,
    ) -> Result<OwnedSemaphorePermit, tokio::sync::TryAcquireError> {
        self.permits
            .clone()
            .try_acquire_many_owned(bytes.div_ceil(CHUNK).max(1) as u32)
    }
}

#[derive(Clone, Copy)]
pub enum Flow {
    Upload,
    Download,
}

pub struct RateLimit {
    mbps: u32,
    epoch: Instant,
    next_ns: AtomicU64,
}

impl RateLimit {
    pub fn new(mbps: u32) -> Option<Self> {
        (mbps != 0).then(|| Self {
            mbps,
            epoch: Instant::now(),
            next_ns: AtomicU64::new(0),
        })
    }

    fn elapsed_ns(&self) -> u64 {
        self.epoch.elapsed().as_nanos() as u64
    }

    pub(crate) fn pending(&self) -> bool {
        self.next_ns.load(Ordering::Relaxed) > self.elapsed_ns()
    }

    fn reserve(&self, bytes: usize) -> Option<Instant> {
        let now = self.elapsed_ns();
        let cost = (bytes as u64 * 8_000).div_ceil(u64::from(self.mbps));
        // One timeline per user across both directions and all connections.
        let previous = self
            .next_ns
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
                Some(next.max(now).saturating_add(cost))
            })
            .expect("rate reservation always succeeds");
        (previous > now).then(|| self.epoch + Duration::from_nanos(previous))
    }

    pub async fn wait(&self, bytes: usize) {
        if let Some(deadline) = self.reserve(bytes) {
            sleep_until(deadline).await;
        }
    }
}

pub async fn relay<A, B>(
    inbound: &mut A,
    outbound: &mut B,
    budget: &BufferBudget,
    idle: Duration,
    rate: Option<&RateLimit>,
    count: impl FnMut(usize, usize),
) -> io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let mut upload = Direction::<BULK_CHUNK>::new(budget);
    let mut download = Direction::<BULK_CHUNK>::new(budget);
    drive(idle, count, |cx, flow| match flow {
        Flow::Upload => upload.poll(cx, inbound, outbound, rate),
        Flow::Download => download.poll(cx, outbound, inbound, rate),
    })
    .await
}

pub async fn relay_streams(
    inbound: &mut dyn ProxyIo,
    outbound: &mut dyn ProxyIo,
    budget: &BufferBudget,
    idle: Duration,
    rate: Option<&RateLimit>,
    count: impl FnMut(usize, usize),
) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    if budget.splice_enabled()
        && rate.is_none()
        && splice::eligible(inbound)
        && splice::eligible(outbound)
    {
        return splice::relay(inbound, outbound, budget, idle, count).await;
    }
    #[cfg(target_os = "linux")]
    if rate.is_none()
        && let (Some(left), Some(right)) = (
            (inbound as &mut dyn std::any::Any).downcast_mut::<tokio::net::TcpStream>(),
            (outbound as &mut dyn std::any::Any).downcast_mut::<tokio::net::TcpStream>(),
        )
    {
        // A full raw socket read can use the entire per-poll byte allowance.
        let mut upload = Direction::<RAW_CHUNK>::new(budget);
        let mut download = Direction::<RAW_CHUNK>::new(budget);
        let mut duplex = false;
        return drive(idle, count, |cx, flow| {
            // Limit unsent bytes only on sustained two-way traffic, without capping the TCP window.
            if !duplex && upload.bulk && download.bulk {
                duplex = true;
                for socket in [&*left, &*right] {
                    let _ = socket2::SockRef::from(socket).set_tcp_notsent_lowat(BULK_CHUNK as u32);
                }
            }
            match flow {
                Flow::Upload => upload.poll(cx, left, right, None),
                Flow::Download => download.poll(cx, right, left, None),
            }
        })
        .await;
    }
    if rate.is_none() {
        tls_socket::prepare_download(outbound, budget);
    }
    if let Some(tls) = (inbound as &mut dyn std::any::Any)
        .downcast_mut::<tokio_rustls::server::TlsStream<TlsSocket>>()
    {
        let mut upload = Direction::<BULK_CHUNK>::new(budget);
        let mut download = Direction::<TLS_CHUNK>::new(budget);
        let plain_tcp = (outbound as &dyn std::any::Any).is::<tokio::net::TcpStream>();
        return drive(idle, count, |cx, flow| match flow {
            Flow::Upload => {
                // AsyncRead combines multiple TLS records in one TCP write.
                // A plain socket has no userspace write buffer to flush.
                if plain_tcp {
                    upload.needs_flush = false;
                }
                if upload.bulk {
                    tls.get_mut().0.enable_read_ahead(budget);
                }
                upload.poll(cx, tls, outbound, rate)
            }
            Flow::Download => download.poll_tls(cx, outbound, tls, rate),
        })
        .await;
    }
    relay(inbound, outbound, budget, idle, rate, count).await
}

pub fn with_prefix(stream: Stream, prefix: Bytes) -> Stream {
    if prefix.is_empty() {
        stream
    } else {
        Box::new(Prefixed { stream, prefix })
    }
}

struct Prefixed {
    stream: Stream,
    prefix: Bytes,
}

impl AsyncRead for Prefixed {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let bytes = self.prefix.len().min(buffer.remaining());
            buffer.put_slice(&self.prefix[..bytes]);
            self.prefix.advance(bytes);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut *self.stream).poll_read(cx, buffer)
    }
}

impl AsyncWrite for Prefixed {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.stream).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.stream).poll_shutdown(cx)
    }
}

async fn drive(
    idle: Duration,
    mut count: impl FnMut(usize, usize),
    mut poll_direction: impl FnMut(&mut Context<'_>, Flow) -> Poll<io::Result<usize>>,
) -> io::Result<()> {
    let mut closed = [false; 2];
    let mut deadline = Instant::now() + idle;
    let idle_timer = sleep_until(deadline);
    tokio::pin!(idle_timer);
    poll_fn(|cx| {
        let mut runnable = closed.map(|closed| !closed);
        let mut more = false;
        let mut transferred = [0; 2];
        let mut bulk_started = None;
        let mut error = None;
        // Bound both bytes and polls so a busy stream cannot monopolize a worker.
        for _ in 0..POLLS_PER_DIRECTION {
            for (direction, flow) in [Flow::Upload, Flow::Download].into_iter().enumerate() {
                if !runnable[direction] {
                    continue;
                }
                match poll_direction(cx, flow) {
                    Poll::Ready(Ok(0)) => {
                        closed[direction] = true;
                        runnable[direction] = false;
                    }
                    Poll::Ready(Ok(size)) => {
                        transferred[direction] += size;
                        if transferred[direction] >= 2 * BULK_CHUNK {
                            runnable[direction] = false;
                            more = true;
                        }
                    }
                    Poll::Ready(Err(failed)) => {
                        error.get_or_insert(failed);
                        runnable[direction] = false;
                    }
                    _ => runnable[direction] = false,
                }
            }
            if error.is_some() || runnable == [false; 2] {
                break;
            }
            // Bound busy duplex work even below the per-direction byte cap.
            // Short exchanges stay off the clock-reading path.
            if transferred[0] != 0
                && transferred[1] != 0
                && transferred[0] + transferred[1] >= BULK_CHUNK
            {
                let now = std::time::Instant::now();
                if now.duration_since(*bulk_started.get_or_insert(now))
                    >= Duration::from_micros(100)
                {
                    break;
                }
            }
        }
        // Publish both directions before yielding, including on partial failure.
        if transferred != [0; 2] {
            count(transferred[0], transferred[1]);
        }
        if let Some(error) = error {
            return Poll::Ready(Err(error));
        }
        if closed == [true; 2] {
            return Poll::Ready(Ok(()));
        }
        if transferred != [0; 2] {
            deadline = Instant::now() + idle;
        }
        if idle_timer.as_mut().poll(cx).is_ready() {
            // A timer can fire while the activity deadline is still in the future.
            if deadline <= Instant::now() {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, "relay idle")));
            }
            idle_timer.as_mut().reset(deadline);
            if idle_timer.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, "relay idle")));
            }
        }
        if more || runnable != [false; 2] {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    })
    .await
}

struct Direction<const BURST: usize = BULK_CHUNK> {
    permits: PollSemaphore,
    queued: Option<Queued>,
    rate_timer: Option<Pin<Box<Sleep>>>,
    bulk: bool,
    needs_flush: bool,
    eof: bool,
}

struct Queued {
    data: backlog::Buffer,
    offset: usize,
    _permit: OwnedSemaphorePermit,
    delayed: bool,
}

impl<const BURST: usize> Direction<BURST> {
    fn new(budget: &BufferBudget) -> Self {
        Self {
            permits: PollSemaphore::new(Arc::clone(&budget.permits)),
            queued: None,
            rate_timer: None,
            bulk: false,
            needs_flush: false,
            eof: false,
        }
    }

    fn poll_tls(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut (impl AsyncRead + Unpin + ?Sized),
        tls: &mut tokio_rustls::server::TlsStream<TlsSocket>,
        rate: Option<&RateLimit>,
    ) -> Poll<io::Result<usize>> {
        // Drain pending ciphertext before taking more plaintext from upstream.
        if tls.get_ref().1.wants_write() {
            ready!(Pin::new(&mut *tls).poll_flush(cx))?;
        }
        self.needs_flush = false;
        self.poll(cx, reader, tls, rate)
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut (impl AsyncRead + Unpin + ?Sized),
        writer: &mut (impl AsyncWrite + Unpin + ?Sized),
        rate: Option<&RateLimit>,
    ) -> Poll<io::Result<usize>> {
        if self.queued.is_some() {
            return self.poll_queued(cx, writer);
        }
        if self.needs_flush {
            ready!(Pin::new(&mut *writer).poll_flush(cx))?;
            self.needs_flush = false;
        }
        if self.eof {
            ready!(Pin::new(writer).poll_shutdown(cx))?;
            return Poll::Ready(Ok(0));
        }
        if self.bulk {
            if let Ok(permit) = self
                .permits
                .clone_inner()
                .try_acquire_many_owned((BURST / CHUNK) as u32)
            {
                return self.transfer::<BURST>(cx, reader, writer, permit, None);
            }
            // A saturated budget still allows progress using a single unit.
            self.bulk = false;
        }
        let permit = ready!(self.permits.poll_acquire(cx)).ok_or(io::ErrorKind::BrokenPipe)?;
        self.transfer::<CHUNK>(cx, reader, writer, permit, rate)
    }

    // Keep the large scratch array on the worker stack only during bulk polls.
    #[inline(never)]
    fn transfer<const N: usize>(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut (impl AsyncRead + Unpin + ?Sized),
        writer: &mut (impl AsyncWrite + Unpin + ?Sized),
        mut permit: OwnedSemaphorePermit,
        rate: Option<&RateLimit>,
    ) -> Poll<io::Result<usize>> {
        let mut scratch = [std::mem::MaybeUninit::uninit(); N];
        let mut buffer = ReadBuf::uninit(&mut scratch);
        ready!(Pin::new(reader).poll_read(cx, &mut buffer))?;
        let bytes = buffer.filled();
        self.bulk = rate.is_none() && bytes.len() >= CHUNK;
        if !bytes.is_empty() {
            if let Some(deadline) = rate.and_then(|rate| rate.reserve(bytes.len())) {
                match &mut self.rate_timer {
                    Some(timer) => timer.as_mut().reset(deadline),
                    None => self.rate_timer = Some(Box::pin(sleep_until(deadline))),
                }
                self.queued = Some(Queued {
                    data: backlog::Buffer::copy(bytes),
                    offset: 0,
                    _permit: permit,
                    delayed: true,
                });
                return self.poll_queued(cx, writer);
            }
            let count = match Pin::new(&mut *writer).poll_write(cx, bytes) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(result) => result?,
                Poll::Pending => 0,
            };
            if count < bytes.len() {
                // Slow or framed writers should not tie up a full bulk reservation.
                self.bulk = false;
                let units = (bytes.len() - count).div_ceil(CHUNK);
                if units < permit.num_permits() {
                    drop(permit.split(permit.num_permits() - units));
                }
                self.queued = Some(Queued {
                    data: backlog::Buffer::copy(&bytes[count..]),
                    offset: 0,
                    _permit: permit,
                    delayed: false,
                });
            }
            if count == 0 {
                return Poll::Pending;
            }
            self.needs_flush = true;
            return Poll::Ready(Ok(count));
        }
        self.eof = true;
        ready!(Pin::new(writer).poll_shutdown(cx))?;
        Poll::Ready(Ok(0))
    }

    fn poll_queued(
        &mut self,
        cx: &mut Context<'_>,
        writer: &mut (impl AsyncWrite + Unpin + ?Sized),
    ) -> Poll<io::Result<usize>> {
        let queued = self.queued.as_mut().expect("queued relay data");
        if queued.delayed {
            let timer = self.rate_timer.as_mut().expect("relay rate timer");
            ready!(timer.as_mut().poll(cx));
            queued.delayed = false;
        }
        let count = ready!(Pin::new(writer).poll_write(cx, &queued.data[queued.offset..]))?;
        if count == 0 {
            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
        }
        queued.offset += count;
        if queued.offset == queued.data.len() {
            self.queued = None;
        }
        self.needs_flush = true;
        Poll::Ready(Ok(count))
    }
}
