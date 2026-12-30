//! The two TCP streams of rsasync that a connection of this crate takes, and the cells of the
//! state that the handles of one connection share in each mode.

use core::cell::RefCell;
use core::net::SocketAddr;
use core::ops::Deref;
use core::task::{Context, Poll};
use std::io;
use std::rc::{self, Rc};
use std::sync::{self, Arc, Mutex, PoisonError};

use rsasync::buffer::{Backing, Lease};
use rsasync::driver::{Accepted, Reason, Refused, SendLimits, TcpOptions};
use rsasync::task::{JoinHandle, spawn_local, spawn_movable};
use rsasync::{local, movable};
use rsnetwork::bind::client::{Carry, Driver};
use rsnetwork::drive::Error;
use rsnetwork::host::shared::Streams;

use crate::Socket;

/// A TCP stream of rsasync that a connection of this crate takes: an
/// [`rsasync::local::TcpStream`] of a local worker, or an [`rsasync::movable::TcpStream`] of the
/// movable pool.
///
/// The stream sets the mode of its connection. A connection on a local stream stays on the worker
/// that made the stream, and its calls and handlers can hold `!Send` state. A connection on a
/// movable stream is `Send`: it moves with its task to each worker of the pool, and each operation
/// of the stream ends at the worker that started it, its home. Only these two types implement the
/// trait.
pub trait Tcp: sealed::Stream {}

impl Tcp for local::TcpStream {}
impl Tcp for movable::TcpStream {}

/// The calls of a stream that the binding uses, which the two modes give with the same meaning.
pub(crate) mod sealed {
    use super::{
        Accepted, Backing, Carry, Context, Deref, Driver, Error, JoinHandle, Lease, Poll, Reason, Refused, SendLimits,
        Socket, SocketAddr, Streams, Tcp, TcpOptions, io,
    };

    /// The stream of one mode, and the cells of the state that the handles of one connection
    /// share: with no lock on a local worker, and with a lock on the movable pool.
    pub trait Stream: Sized {
        /// The UDP socket that runs in the same mode.
        type Datagram: crate::Udp;
        /// A cell that the handles of one connection share.
        type Cell<X>;
        /// The pointer that the handles of one connection share.
        type Rc<X>: Clone + Deref<Target = X> + Unpin;
        /// The pointer of a handle that does not keep the connection.
        type Weak<X>;

        fn spawn_client<C>(driver: Driver<Socket<Self, C>>) -> Result<JoinHandle<Result<(), Error>>, Error>
        where
            Self: Tcp,
            C: Carry<rsnetwork::client::Http2> + Streams + Send + 'static;
        fn set_options(&self, options: TcpOptions) -> io::Result<()>;
        fn peer_addr(&self) -> io::Result<SocketAddr>;
        fn local_addr(&self) -> io::Result<SocketAddr>;
        fn set_send_limits(&mut self, limits: SendLimits) -> Result<(), Refused<()>>;
        /// Polls the receive into a buffer that the kernel selects. The stream keeps the receive
        /// and the waker of the latest poll between two polls, so a poll borrows the stream only
        /// for its call.
        fn poll_recv_selected(&mut self, cx: &mut Context<'_>) -> Poll<Result<io::Result<Backing>, Refused<()>>>;
        /// Gives `leases` to the send queue in their order. A refusal gives the number of leases that
        /// the queue took, which are empty now.
        fn admit_vectored(&mut self, leases: &mut [Lease]) -> Result<u64, Refused<usize>>;
        fn accepted(&self) -> io::Result<Accepted>;
        /// The two waits of the send queue. The queue keeps the waker of the latest poll, so poll
        /// one time and drop the future.
        fn room(&mut self, len: usize) -> impl Future<Output = io::Result<()>> + '_;
        fn settled(&mut self, end: u64) -> impl Future<Output = io::Result<()>> + '_;
        /// Starts the half-close after each send, which runs on when its future drops.
        fn shutdown_write(&mut self) -> Result<impl Future<Output = ()> + '_, Refused<()>>;
        /// Starts the close, which cancels each operation, and ends after their ends.
        fn close(self) -> Result<impl Future<Output = ()>, Reason>;

        fn cell<X>(value: X) -> Self::Cell<X>;
        /// Calls `f` with the value of `cell`. `f` must not reach `cell` again.
        fn with<X, R>(cell: &Self::Cell<X>, f: impl FnOnce(&mut X) -> R) -> R;
        fn rc<X>(value: X) -> Self::Rc<X>;
        fn downgrade<X>(rc: &Self::Rc<X>) -> Self::Weak<X>;
        fn upgrade<X>(weak: &Self::Weak<X>) -> Option<Self::Rc<X>>;
    }
}

/// The calls of the stream of `$mode`, which have the same names in both modes.
macro_rules! calls {
    ($mode:ident, $spawn:ident) => {
        type Datagram = $mode::UdpSocket;

        fn spawn_client<C>(driver: Driver<Socket<Self, C>>) -> Result<JoinHandle<Result<(), Error>>, Error>
        where
            Self: Tcp,
            C: Carry<rsnetwork::client::Http2> + Streams + Send + 'static,
        {
            $spawn(driver.run()).map_err(|refused| crate::movable::spawn_refusal(refused.reason()))
        }

        fn set_options(&self, options: TcpOptions) -> io::Result<()> {
            $mode::TcpStream::set_options(self, options)
        }

        fn peer_addr(&self) -> io::Result<SocketAddr> {
            $mode::TcpStream::peer_addr(self)
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            $mode::TcpStream::local_addr(self)
        }

        fn set_send_limits(&mut self, limits: SendLimits) -> Result<(), Refused<()>> {
            $mode::TcpStream::set_send_limits(self, limits)
        }

        fn poll_recv_selected(&mut self, cx: &mut Context<'_>) -> Poll<Result<io::Result<Backing>, Refused<()>>> {
            $mode::TcpStream::poll_recv_selected(self, cx)
        }

        fn admit_vectored(&mut self, leases: &mut [Lease]) -> Result<u64, Refused<usize>> {
            $mode::TcpStream::admit_vectored(self, leases)
        }

        fn accepted(&self) -> io::Result<Accepted> {
            $mode::TcpStream::accepted(self)
        }

        fn room(&mut self, len: usize) -> impl Future<Output = io::Result<()>> + '_ {
            $mode::TcpStream::room(self, len)
        }

        fn settled(&mut self, end: u64) -> impl Future<Output = io::Result<()>> + '_ {
            $mode::TcpStream::settled(self, end)
        }

        fn shutdown_write(&mut self) -> Result<impl Future<Output = ()> + '_, Refused<()>> {
            let shutdown = $mode::TcpStream::shutdown_write(self)?;
            Ok(async move {
                // A failed half-close changes no outcome: the connection ended.
                let _shut = shutdown.await;
            })
        }

        fn close(self) -> Result<impl Future<Output = ()>, Reason> {
            let close = $mode::TcpStream::close(self)?;
            Ok(async move {
                let _closed = close.await;
            })
        }
    };
}

impl sealed::Stream for local::TcpStream {
    type Cell<X> = RefCell<X>;
    type Rc<X> = Rc<X>;
    type Weak<X> = rc::Weak<X>;

    calls!(local, spawn_local);

    fn cell<X>(value: X) -> Self::Cell<X> {
        RefCell::new(value)
    }

    fn with<X, R>(cell: &Self::Cell<X>, f: impl FnOnce(&mut X) -> R) -> R {
        f(&mut cell.borrow_mut())
    }

    fn rc<X>(value: X) -> Self::Rc<X> {
        Rc::new(value)
    }

    fn downgrade<X>(rc: &Self::Rc<X>) -> Self::Weak<X> {
        Rc::downgrade(rc)
    }

    fn upgrade<X>(weak: &Self::Weak<X>) -> Option<Self::Rc<X>> {
        weak.upgrade()
    }
}

impl sealed::Stream for movable::TcpStream {
    type Cell<X> = Mutex<X>;
    type Rc<X> = Arc<X>;
    type Weak<X> = sync::Weak<X>;

    calls!(movable, spawn_movable);

    fn cell<X>(value: X) -> Self::Cell<X> {
        Mutex::new(value)
    }

    fn with<X, R>(cell: &Self::Cell<X>, f: impl FnOnce(&mut X) -> R) -> R {
        // Only the binding holds the lock, in calls that do not panic.
        f(&mut cell.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn rc<X>(value: X) -> Self::Rc<X> {
        Arc::new(value)
    }

    fn downgrade<X>(rc: &Self::Rc<X>) -> Self::Weak<X> {
        Arc::downgrade(rc)
    }

    fn upgrade<X>(weak: &Self::Weak<X>) -> Option<Self::Rc<X>> {
        weak.upgrade()
    }
}
