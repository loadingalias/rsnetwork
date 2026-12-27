//! QUIC datagrams on the application's Tokio runtime.

use core::net::SocketAddr;
use core::num::NonZeroUsize;
use core::pin::Pin;
use core::task::{Context, Poll, ready};
use std::io;
use std::sync::{Arc, Mutex};

use rsnetwork::bind::quic::{Outgoing, Socket};
use rsnetwork::buffer::{Backing, BufferMut, WriteLoan};
use rsnetwork::drive::Error;
pub use rsnetwork::host::udp::{Arrival, BATCH_BYTES_MAX, Batch, Received, Report};
use rsnetwork::host::{Io, udp};
use rsnetwork::time::{Deadline, Instant};
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::time::Sleep;

use crate::Clock;

/// A UDP socket registered with Tokio. Each operation uses the caller-driven datagram path.
#[derive(Debug)]
pub struct Udp {
    socket: UdpSocket,
    path: udp::Udp,
}

impl Udp {
    /// Configures a bound UDP socket and registers it with the current runtime.
    pub fn new(socket: std::net::UdpSocket) -> io::Result<Self> {
        Ok(Self {
            path: udp::Udp::new(&socket)?,
            socket: UdpSocket::from_std(socket)?,
        })
    }

    /// The socket's local address, segment limit, transmission builder, and observed counts.
    pub const fn path(&self) -> &udp::Udp {
        &self.path
    }

    /// Waits for room, then sends whole datagrams, as [`udp::Udp::send`] does. The batch keeps each
    /// remaining datagram. Dropping the wait preserves the batch.
    pub async fn send(&mut self, batch: &mut Batch<'_>) -> io::Result<usize> {
        let Self { socket, path } = self;
        socket.async_io(Interest::WRITABLE, || path.send(socket, batch)).await
    }

    /// Waits for one receive into the capacity of `region`, as [`udp::Udp::recv`] does, and reports
    /// its datagram boundaries, addresses, ECN, or truncation.
    pub async fn recv<B: BufferMut>(&mut self, region: &mut WriteLoan<B>) -> io::Result<Arrival> {
        let Self { socket, path } = self;
        socket.async_io(Interest::READABLE, || path.recv(socket, region)).await
    }
}

/// The result of `call`, an operation on a ready socket, or `None` when it would block: `try_io`
/// then cleared the readiness, so the next wait registers the waker.
fn done<T>(call: io::Result<T>) -> Option<io::Result<T>> {
    match call {
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => None,
        done => Some(done),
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
        self.path.local_addr()
    }

    fn segments(&self) -> NonZeroUsize {
        self.path.segments()
    }

    /// Receives in the call, so the region stays in `region` while the socket waits.
    fn poll_recv(&mut self, cx: &mut Context<'_>, region: &mut Option<Backing>) -> Poll<io::Result<Arrival>> {
        let Self { socket, path } = self;
        loop {
            ready!(socket.poll_recv_ready(cx))?;
            let mut loan = WriteLoan::new(region.take().ok_or(io::ErrorKind::InvalidInput)?);
            let received = socket.try_io(Interest::READABLE, || path.recv(socket, &mut loan));
            *region = Some(loan.into_inner());
            if let Some(received) = done(received) {
                return Poll::Ready(received);
            }
        }
    }

    /// Sends in the call, so the region stays in `out`.
    fn poll_send(&mut self, cx: &mut Context<'_>, out: &mut Outgoing) -> Poll<io::Result<usize>> {
        let Self { socket, path } = self;
        loop {
            ready!(socket.poll_send_ready(cx))?;
            let sent = socket.try_io(Interest::WRITABLE, || out.send_with(|batch| path.send(socket, batch)));
            if let Some(sent) = done(sent) {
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
