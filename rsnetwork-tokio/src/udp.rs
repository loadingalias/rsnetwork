//! QUIC datagrams on the application's Tokio runtime.

use core::future::poll_fn;
use core::net::SocketAddr;
use core::num::NonZeroUsize;
use core::pin::Pin;
use core::task::{Context, Poll, ready};
use std::io;
use std::sync::{Arc, Mutex};

use rsnetwork::bind::quic::{Outgoing, Socket};
use rsnetwork::buffer::{Backing, BufferMut, WriteLoan};
use rsnetwork::drive::Error;
#[cfg(all(
    feature = "xdp",
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
use rsnetwork::host::udp::xdp::Xdp;
pub use rsnetwork::host::udp::{Arrival, BATCH_BYTES_MAX, Batch, Received, Report};
use rsnetwork::host::{Io, udp};
use rsnetwork::time::{Deadline, Instant};
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::time::Sleep;

use crate::Clock;

#[cfg_attr(
    not(all(
        feature = "xdp",
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )),
    path = "udp/unsupported.rs"
)]
mod direct;
use direct::Direct;

/// A UDP socket registered with Tokio. Each operation uses the caller-driven datagram path.
#[derive(Debug)]
pub struct Udp {
    socket: UdpSocket,
    path: udp::Udp,
    /// The way past the network stack.
    direct: Option<Direct>,
    /// Whether the next receive looks at the socket first, and not at `direct`.
    socket_first: bool,
}

impl Udp {
    /// Configures a bound UDP socket and registers it with the current runtime.
    pub fn new(socket: std::net::UdpSocket) -> io::Result<Self> {
        Ok(Self {
            path: udp::Udp::new(&socket)?,
            socket: UdpSocket::from_std(socket)?,
            direct: None,
            socket_first: false,
        })
    }

    /// Adds the way of `xdp` past the network stack of Linux to the socket. The socket then sends
    /// each batch that [`Xdp::send`] leaves, and receives each datagram that `xdp` does not get.
    ///
    /// # Errors
    ///
    /// `InvalidInput` when the socket does not have the address of `xdp` ([`Xdp::fits`]), and the
    /// error of the registration with the current runtime.
    #[cfg(all(
        feature = "xdp",
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub fn with_xdp(mut self, xdp: Xdp) -> io::Result<Self> {
        if !xdp.fits(self.path.local_addr()) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.direct = Some(Direct::new(xdp)?);
        Ok(self)
    }

    /// The way past the network stack, with its counts.
    #[cfg(all(
        feature = "xdp",
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub fn xdp(&self) -> Option<&Xdp> {
        self.direct.as_ref().map(Direct::xdp)
    }

    /// The socket's local address, segment limit, transmission builder, and observed counts.
    pub const fn path(&self) -> &udp::Udp {
        &self.path
    }

    /// Waits for room, then sends whole datagrams, as [`udp::Udp::send`] does. The batch keeps each
    /// remaining datagram. Dropping the wait preserves the batch.
    pub async fn send(&mut self, batch: &mut Batch<'_>) -> io::Result<usize> {
        let Self {
            socket, path, direct, ..
        } = self;
        if let Some(direct) = direct {
            let sent = direct.send(batch);
            direct.flush();
            if sent > 0 {
                return Ok(sent);
            }
        }
        socket.async_io(Interest::WRITABLE, || path.send(socket, batch)).await
    }

    /// Waits for one receive into the capacity of `region`, as [`udp::Udp::recv`] does, and reports
    /// its datagram boundaries, addresses, ECN, or truncation.
    pub async fn recv<B: BufferMut>(&mut self, region: &mut WriteLoan<B>) -> io::Result<Arrival> {
        poll_fn(|cx| self.poll_arrival(cx, region)).await
    }

    fn poll_arrival<B: BufferMut>(
        &mut self,
        cx: &mut Context<'_>,
        region: &mut WriteLoan<B>,
    ) -> Poll<io::Result<Arrival>> {
        let Self {
            socket,
            path,
            direct,
            socket_first,
        } = self;
        let mut plain = |cx: &mut Context<'_>, region: &mut WriteLoan<B>| loop {
            ready!(socket.poll_recv_ready(cx))?;
            if let Some(received) = done(socket.try_io(Interest::READABLE, || path.recv(socket, region))) {
                return Poll::Ready(received);
            }
        };
        let Some(direct) = direct else {
            return plain(cx, region);
        };
        // Each way is first in its turn, so a full one does not stop the other.
        *socket_first = !*socket_first;
        if *socket_first && let Poll::Ready(received) = plain(cx, region) {
            return Poll::Ready(received);
        }
        match direct.poll_recv(cx, region) {
            Poll::Pending if !*socket_first => plain(cx, region),
            polled => polled,
        }
    }
}

impl TryFrom<std::net::UdpSocket> for Udp {
    type Error = io::Error;

    /// [`Udp::new`].
    fn try_from(socket: std::net::UdpSocket) -> io::Result<Self> {
        Self::new(socket)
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
        let mut loan = WriteLoan::new(region.take().ok_or(io::ErrorKind::InvalidInput)?);
        let polled = self.poll_arrival(cx, &mut loan);
        *region = Some(loan.into_inner());
        polled
    }

    fn receiving(&self) -> bool {
        false
    }

    /// Sends in the call, so the region stays in `out`.
    fn poll_send(&mut self, cx: &mut Context<'_>, out: &mut Outgoing) -> Poll<io::Result<usize>> {
        let Self {
            socket, path, direct, ..
        } = self;
        if let Some(direct) = direct {
            let sent = out.send_with(|batch| Ok(direct.send(batch)))?;
            if sent > 0 {
                return Poll::Ready(Ok(sent));
            }
        }
        loop {
            ready!(socket.poll_send_ready(cx))?;
            let sent = socket.try_io(Interest::WRITABLE, || out.send_with(|batch| path.send(socket, batch)));
            if let Some(sent) = done(sent) {
                return Poll::Ready(sent);
            }
        }
    }

    fn flush(&mut self) {
        if let Some(direct) = &mut self.direct {
            direct.flush();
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
