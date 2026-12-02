//! The two TCP streams of rsasync that a connection of this crate takes, and the cells of the
//! state that the handles of one connection share in each mode.

use core::cell::RefCell;
use core::net::SocketAddr;
use core::ops::Deref;
use std::io;
use std::rc::{self, Rc};
use std::sync::{self, Arc, Mutex, PoisonError};

use rsasync::buffer::{Backing, Lease};
use rsasync::driver::{Accepted, Refused, SendLimits, TcpOptions};
use rsasync::{local, movable};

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
    use super::{Accepted, Backing, Deref, Lease, Refused, SendLimits, SocketAddr, TcpOptions, io};

    /// The stream of one mode, and the cells of the state that the handles of one connection
    /// share: with no lock on a local worker, and with a lock on the movable pool.
    pub trait Stream: Sized {
        /// The receive direction of the stream.
        type Read<'a>: Read
        where
            Self: 'a;
        /// The send direction of the stream.
        type Write<'a>: Write
        where
            Self: 'a;
        /// A cell that the handles of one connection share.
        type Cell<X>;
        /// The pointer that the handles of one connection share.
        type Rc<X>: Clone + Deref<Target = X>;
        /// The pointer of a handle that does not keep the connection.
        type Weak<X>;

        fn split(&mut self) -> (Self::Read<'_>, Self::Write<'_>);
        fn set_options(&self, options: TcpOptions) -> io::Result<()>;
        fn peer_addr(&self) -> io::Result<SocketAddr>;
        fn local_addr(&self) -> io::Result<SocketAddr>;
        fn set_send_limits(&mut self, limits: SendLimits) -> Result<(), Refused<()>>;
        /// Starts the half-close, which runs on when its future drops.
        fn shutdown_write(&mut self) -> Result<impl Future<Output = ()> + '_, Refused<()>>;
        /// Starts the close, which cancels each operation, and ends after their ends.
        fn close(self) -> Result<impl Future<Output = ()>, Refused<Self>>;

        fn cell<X>(value: X) -> Self::Cell<X>;
        /// Calls `f` with the value of `cell`. `f` must not reach `cell` again.
        fn with<X, R>(cell: &Self::Cell<X>, f: impl FnOnce(&mut X) -> R) -> R;
        fn rc<X>(value: X) -> Self::Rc<X>;
        fn downgrade<X>(rc: &Self::Rc<X>) -> Self::Weak<X>;
        fn upgrade<X>(weak: &Self::Weak<X>) -> Option<Self::Rc<X>>;

        /// The read of one part of a request body that waits in a Tower reader, in a box: the one
        /// type of the binding that is `Send` only on the movable pool.
        type Waiting: Future<Output = Result<Option<rsnetwork::body::Part>, rsnetwork::drive::Error>> + Unpin;
        fn waiting(
            shared: Self::Rc<crate::shared::Shared<Self, rsnetwork::server::Http>>,
            stream: rsnetwork::message::Stream,
        ) -> Self::Waiting
        where
            Self: super::Tcp;
    }

    /// The receive direction of a stream.
    pub trait Read {
        /// Starts a receive into a buffer that the kernel selects. A drop of its future asks for no
        /// cancel: the next selected receive takes it over.
        fn recv_selected(&mut self) -> Result<impl Future<Output = Option<io::Result<Backing>>> + '_, Refused<()>>;
    }

    /// The send direction of a stream, with its send queue.
    pub trait Write {
        fn admit(&mut self, lease: Lease) -> Result<u64, Refused<Lease>>;
        fn accepted(&self) -> io::Result<Accepted>;
        fn room(&mut self, len: usize) -> impl Future<Output = io::Result<()>> + '_;
        fn settled(&mut self, end: u64) -> impl Future<Output = io::Result<()>> + '_;
        /// Starts the half-close after each send, which runs on when its future drops.
        fn shutdown_write(&mut self) -> Result<impl Future<Output = ()> + '_, Refused<()>>;
    }
}

/// The calls of the two streams and of their halves, which have the same names in both modes.
macro_rules! stream {
    ($mode:ident) => {
        impl sealed::Read for $mode::ReadHalf<'_> {
            fn recv_selected(&mut self) -> Result<impl Future<Output = Option<io::Result<Backing>>> + '_, Refused<()>> {
                let receive = $mode::ReadHalf::recv_selected(self)?;
                // An operation whose worker stopped gives no result.
                Ok(async move { receive.await.ok() })
            }
        }

        impl sealed::Write for $mode::WriteHalf<'_> {
            fn admit(&mut self, lease: Lease) -> Result<u64, Refused<Lease>> {
                $mode::WriteHalf::admit(self, lease)
            }

            fn accepted(&self) -> io::Result<Accepted> {
                $mode::WriteHalf::accepted(self)
            }

            fn room(&mut self, len: usize) -> impl Future<Output = io::Result<()>> + '_ {
                $mode::WriteHalf::room(self, len)
            }

            fn settled(&mut self, end: u64) -> impl Future<Output = io::Result<()>> + '_ {
                $mode::WriteHalf::settled(self, end)
            }

            fn shutdown_write(&mut self) -> Result<impl Future<Output = ()> + '_, Refused<()>> {
                let shutdown = $mode::WriteHalf::shutdown_write(self)?;
                Ok(async move {
                    // A failed half-close changes no outcome: the connection ended.
                    let _shut = shutdown.await;
                })
            }
        }
    };
}

stream!(local);
stream!(movable);

/// The calls of the stream of `$mode`.
macro_rules! calls {
    ($mode:ident) => {
        type Read<'a> = $mode::ReadHalf<'a>;
        type Write<'a> = $mode::WriteHalf<'a>;

        fn split(&mut self) -> (Self::Read<'_>, Self::Write<'_>) {
            $mode::TcpStream::split(self)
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

        fn shutdown_write(&mut self) -> Result<impl Future<Output = ()> + '_, Refused<()>> {
            let shutdown = $mode::TcpStream::shutdown_write(self)?;
            Ok(async move {
                let _shut = shutdown.await;
            })
        }

        fn close(self) -> Result<impl Future<Output = ()>, Refused<Self>> {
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
    type Waiting =
        core::pin::Pin<Box<dyn Future<Output = Result<Option<rsnetwork::body::Part>, rsnetwork::drive::Error>>>>;

    calls!(local);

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

    fn waiting(
        shared: Self::Rc<crate::shared::Shared<Self, rsnetwork::server::Http>>,
        stream: rsnetwork::message::Stream,
    ) -> Self::Waiting {
        Box::pin(crate::server::next_part::<Self>(shared, stream))
    }
}

impl sealed::Stream for movable::TcpStream {
    type Cell<X> = Mutex<X>;
    type Rc<X> = Arc<X>;
    type Weak<X> = sync::Weak<X>;
    type Waiting =
        core::pin::Pin<Box<dyn Future<Output = Result<Option<rsnetwork::body::Part>, rsnetwork::drive::Error>> + Send>>;

    calls!(movable);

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

    fn waiting(
        shared: Self::Rc<crate::shared::Shared<Self, rsnetwork::server::Http>>,
        stream: rsnetwork::message::Stream,
    ) -> Self::Waiting {
        Box::pin(crate::server::next_part::<Self>(shared, stream))
    }
}
