//! QUIC datagrams on the application's Tokio runtime.

use core::net::SocketAddr;
use core::num::NonZeroUsize;
use core::pin::Pin;
use core::task::{Context, Poll, ready};
use std::sync::{Arc, Mutex};
use std::{io, net::UdpSocket};

use rsnetwork::bind::quic::{Outgoing, Socket};
use rsnetwork::buffer::{Backing, BufferMut, WriteLoan};
use rsnetwork::drive::Error;
pub use rsnetwork::host::udp::{Arrival, BATCH_BYTES_MAX, Batch, Received, Report};
use rsnetwork::host::{Io, udp};
use rsnetwork::time::{Deadline, Instant};
use tokio::io::{Interest, unix::AsyncFd};
use tokio::time::Sleep;

use crate::Clock;

/// A UDP socket registered with Tokio. Each operation uses the caller-driven datagram path.
#[derive(Debug)]
pub struct Udp {
    socket: AsyncFd<udp::Udp>,
}

impl Udp {
    /// Configures a bound UDP socket and registers it with the current runtime.
    pub fn new(socket: UdpSocket) -> io::Result<Self> {
        let socket = udp::Udp::new(socket)?;
        // SAFETY: Udp owns its socket until drop. Its methods never replace or close that descriptor.
        #[expect(unsafe_code, reason = "the registration owns the same socket until deregistration")]
        let socket = unsafe { AsyncFd::register(socket) }?;
        Ok(Self { socket })
    }

    /// The socket's local address, segment limit, transmission builder, and observed counts.
    pub fn path(&self) -> &udp::Udp {
        self.socket.get_ref()
    }

    /// Waits for room, then sends whole datagrams. The batch keeps each remaining datagram.
    /// Dropping the wait preserves the batch.
    pub async fn send(&mut self, batch: &mut Batch<'_>) -> io::Result<usize> {
        if batch.remaining().is_empty() {
            return Ok(0);
        }
        self.socket
            .async_io_mut(Interest::WRITABLE, |socket| socket.send(batch))
            .await
    }

    /// Waits for one receive into the capacity of `region`, as [`udp::Udp::recv`] does, and reports
    /// its datagram boundaries, addresses, ECN, or truncation.
    pub async fn recv<B: BufferMut>(&mut self, region: &mut WriteLoan<B>) -> io::Result<Arrival> {
        self.socket
            .async_io_mut(Interest::READABLE, |socket| socket.recv(region))
            .await
    }
}

/// The socket of a QUIC endpoint of the binding: [`crate::quic::Endpoint`] drives it.
impl Socket for Udp {
    type Shared<X> = Arc<Mutex<X>>;
    type Timer = Option<Sleep>;
    type Tcp<C: Io> = crate::Socket<C>;

    fn share<X>(value: X) -> Arc<Mutex<X>> {
        Arc::new(Mutex::new(value))
    }

    fn with<X, R>(shared: &Arc<Mutex<X>>, f: impl FnOnce(&mut X) -> R) -> R {
        crate::with(shared, f)
    }

    fn local_addr(&self) -> SocketAddr {
        self.socket.get_ref().local_addr()
    }

    fn segments(&self) -> NonZeroUsize {
        self.socket.get_ref().segments()
    }

    /// Receives in the call, so the region stays in `region` while the socket waits.
    fn poll_recv(&mut self, cx: &mut Context<'_>, region: &mut Option<Backing>) -> Poll<io::Result<Arrival>> {
        loop {
            let mut ready = ready!(self.socket.poll_read_ready_mut(cx))?;
            let mut loan = WriteLoan::new(region.take().ok_or(io::ErrorKind::InvalidInput)?);
            let received = ready.try_io(|socket| socket.get_mut().recv(&mut loan));
            *region = Some(loan.into_inner());
            if let Ok(received) = received {
                return Poll::Ready(received);
            }
        }
    }

    /// Sends in the call, so the region stays in `out`.
    fn poll_send(&mut self, cx: &mut Context<'_>, out: &mut Outgoing) -> Poll<io::Result<usize>> {
        loop {
            let mut ready = ready!(self.socket.poll_write_ready_mut(cx))?;
            if let Ok(sent) = ready.try_io(|socket| out.send_with(|batch| socket.get_mut().send(batch))) {
                return Poll::Ready(sent);
            }
        }
    }

    fn expired(cx: &mut Context<'_>, deadline: Deadline, timer: Pin<&mut Option<Sleep>>) -> Result<bool, Error> {
        Ok(Clock.expired(cx, deadline, timer))
    }

    fn proceed(cx: &mut Context<'_>) -> Poll<()> {
        crate::proceed(cx)
    }

    fn now() -> Instant {
        Clock.now()
    }
}
