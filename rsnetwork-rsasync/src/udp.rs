//! The two UDP sockets of rsasync that a QUIC endpoint of this crate takes, and what differs
//! between the two modes: the bind, the cell of the state that the driver and the handles share,
//! and the task of the driver.

use core::cell::RefCell;
use core::net::SocketAddr;
use core::task::{Context, Poll};
use std::io;
use std::rc::Rc;
use std::sync::{Arc, Mutex, PoisonError};

use rsasync::buffer::Backing;
use rsasync::driver::{Datagrams, Refused, UdpOptions};
use rsasync::task::{JoinHandle, spawn_local, spawn_movable};
use rsasync::udp::Received;
use rsasync::{local, movable};
use rsnetwork::bind::quic::Driver;
use rsnetwork::client::establish::ConnectError;
use rsnetwork::drive::Error;

use crate::quic::Socket;
use crate::socket::refusal;

/// A UDP socket of rsasync that a QUIC endpoint of this crate takes: an
/// [`rsasync::local::UdpSocket`] of a local worker, or an [`rsasync::movable::UdpSocket`] of the
/// movable pool.
///
/// The socket sets the mode of its endpoint. An endpoint on a local socket stays on the worker
/// that made the socket, and its handles are `!Send`. An endpoint on a movable socket is `Send`:
/// its driver task moves to each worker of the pool, and each operation of the socket ends at the
/// worker that started it. Only these two types implement the trait.
pub trait Udp: sealed::Mode {}

impl Udp for local::UdpSocket {}
impl Udp for movable::UdpSocket {}

/// The output of a receive of a socket: the facts of the datagram, and the region.
pub(crate) type ReceivedFrom = (io::Result<Received>, Backing);

/// The calls of a socket that the binding uses, which the two modes give with the same meaning.
pub(crate) mod sealed {
    use super::{
        Backing, ConnectError, Context, Datagrams, Driver, Error, JoinHandle, Poll, ReceivedFrom, Refused, Socket,
        SocketAddr, UdpOptions,
    };

    /// The socket of one mode, the cell of the state that the driver and the handles share, and
    /// the task of the driver.
    pub trait Mode: Sized + 'static {
        /// The state that the driver and the handles share: with no lock on a local worker, and
        /// with a lock on the movable pool.
        type Shared<X>: Clone;
        /// The TCP stream of the mode.
        type Stream: crate::Tcp;

        /// Binds a socket: refuses when the worker cannot start the bind, and gives the result of
        /// the system.
        fn bind(address: SocketAddr, options: UdpOptions)
        -> impl Future<Output = Result<std::io::Result<Self>, Error>>;
        /// A TCP stream of the mode connected to `peer`, with the refusals of [`bind`](Self::bind).
        fn connect(peer: SocketAddr) -> impl Future<Output = Result<Self::Stream, ConnectError>>;
        fn local_addr(&self) -> SocketAddr;
        /// Turns the coalesced receive on or off, for the receives that start after this call.
        fn set_gro(&self, on: bool) -> std::io::Result<()>;
        /// Polls the receive that the socket keeps between two polls, into the region of `buffer`.
        fn poll_recv_from(
            &mut self,
            cx: &mut Context<'_>,
            buffer: &mut Option<Backing>,
        ) -> Poll<Result<ReceivedFrom, Refused<()>>>;
        /// Polls the send of the batch that the socket keeps between two polls.
        fn poll_send_batch(
            &mut self,
            cx: &mut Context<'_>,
            datagrams: &mut Datagrams,
        ) -> Poll<Result<std::io::Result<usize>, Refused<()>>>;

        fn share<X>(value: X) -> Self::Shared<X>;
        /// Calls `f` with the value of `shared`. `f` must not reach `shared` again.
        fn with<X, R>(shared: &Self::Shared<X>, f: impl FnOnce(&mut X) -> R) -> R;
        /// Spawns the task of `driver` on the worker of this thread, or on the movable pool.
        fn spawn(driver: Driver<Socket<Self>>) -> Result<JoinHandle<Result<(), Error>>, Error>
        where
            Self: super::Udp;
    }
}

/// The calls of the socket of `$mode`, which have the same names in both modes.
macro_rules! calls {
    ($mode:ident) => {
        async fn bind(address: SocketAddr, options: UdpOptions) -> Result<io::Result<Self>, Error> {
            let bound = $mode::UdpSocket::bind(address, options).map_err(|refused| refusal(refused.reason()))?;
            bound.await.map_err(|_| ENDED)
        }
        async fn connect(peer: SocketAddr) -> Result<$mode::TcpStream, ConnectError> {
            let connecting = $mode::TcpStream::connect(peer, rsasync::driver::TcpOptions::default())
                .map_err(|refused| refusal(refused.reason()))?;
            let connected = connecting.await.map_err(|_| ENDED)?;
            connected.map_err(|error| ConnectError::Io(error.kind()))
        }

        fn local_addr(&self) -> SocketAddr {
            $mode::UdpSocket::local_addr(self)
        }

        fn set_gro(&self, on: bool) -> io::Result<()> {
            $mode::UdpSocket::set_gro(self, on)
        }

        fn poll_recv_from(
            &mut self,
            cx: &mut Context<'_>,
            buffer: &mut Option<Backing>,
        ) -> Poll<Result<ReceivedFrom, Refused<()>>> {
            $mode::UdpSocket::poll_recv_from(self, cx, buffer)
        }

        fn poll_send_batch(
            &mut self,
            cx: &mut Context<'_>,
            datagrams: &mut Datagrams,
        ) -> Poll<Result<io::Result<usize>, Refused<()>>> {
            $mode::UdpSocket::poll_send_batch(self, cx, datagrams)
        }
    };
}

/// The refusal of a bind or a connect whose worker stopped.
const ENDED: Error = Error::new(rsnetwork::drive::Kind::Cancelled, "the worker of the socket stopped");

/// The error of a bind that the system refused.
pub(crate) fn bind_error(_: io::Error) -> Error {
    Error::new(
        rsnetwork::drive::Kind::Unsupported,
        "the UDP socket refused the address or the options of a QUIC endpoint",
    )
}

impl sealed::Mode for local::UdpSocket {
    type Shared<X> = Rc<RefCell<X>>;
    type Stream = local::TcpStream;

    calls!(local);

    fn share<X>(value: X) -> Self::Shared<X> {
        Rc::new(RefCell::new(value))
    }

    fn with<X, R>(shared: &Self::Shared<X>, f: impl FnOnce(&mut X) -> R) -> R {
        f(&mut shared.borrow_mut())
    }

    fn spawn(driver: Driver<Socket<Self>>) -> Result<JoinHandle<Result<(), Error>>, Error> {
        spawn_local(driver.run()).map_err(|refused| crate::movable::spawn_refusal(refused.reason()))
    }
}

impl sealed::Mode for movable::UdpSocket {
    type Shared<X> = Arc<Mutex<X>>;
    type Stream = movable::TcpStream;

    calls!(movable);

    fn share<X>(value: X) -> Self::Shared<X> {
        Arc::new(Mutex::new(value))
    }

    fn with<X, R>(shared: &Self::Shared<X>, f: impl FnOnce(&mut X) -> R) -> R {
        // Only the binding holds the lock, in calls that do not panic.
        f(&mut shared.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn spawn(driver: Driver<Socket<Self>>) -> Result<JoinHandle<Result<(), Error>>, Error> {
        spawn_movable(driver.run()).map_err(|refused| crate::movable::spawn_refusal(refused.reason()))
    }
}
