//! One connection of the core that several handles of one worker share: a server connection and
//! the exchanges of its requests.
//!
//! The connection stays in the shared state, so each call that does not wait, such as the close
//! of an exchange, changes it at once. The call that waits holds the stream and the state of the
//! transport in its future, and reaches the connection in each of its polls. A handle that changes
//! the connection wakes that call, so it moves the bytes of the change. On HTTP/1.1, the exchanges
//! of a connection run one at a time, so one call waits at a time.

use core::cell::{Cell, RefCell};
use core::fmt;
use core::mem::DropGuard;
use core::task::Waker;
use std::io;

use rsasync::local::TcpStream;
use rsnetwork::drive::{Error, Kind};
use rsnetwork::host::{Io, Pools};
use rsnetwork::time::Instant;

use super::socket::{self, Link, Parts};

/// The refusal of a call while another call of the connection waits.
const BUSY: Error = Error::new(
    Kind::Misuse,
    "another call of this connection waits: the exchanges of an HTTP/1.1 connection run one at a time",
);

/// One connection of the core on one stream, which the handles of one worker share.
pub(crate) struct Shared<C: Io> {
    connection: RefCell<C>,
    /// The stream and the state of its transport, while no call waits: the call that waits holds
    /// them. `None` after the close.
    transport: Cell<Option<(TcpStream, Link)>>,
    /// The waker of the call that waits.
    waiter: Cell<Option<Waker>>,
}

/// The parts of a call that waits: the state of the transport that it holds, and the connection.
struct Lent<'a, C: Io> {
    link: &'a mut Link,
    shared: &'a Shared<C>,
}

impl<C: Io> Parts<C> for Lent<'_, C> {
    fn with<R>(&mut self, f: impl FnOnce(&mut Link, &mut C) -> R) -> R {
        f(self.link, &mut self.shared.connection.borrow_mut())
    }

    fn wait(&mut self, waker: &Waker) {
        let known = self.shared.waiter.take().filter(|known| known.will_wake(waker));
        self.shared.waiter.set(Some(known.unwrap_or_else(|| waker.clone())));
    }
}

impl<C: Io> Shared<C> {
    /// Binds `connection` to `stream`, a stream of this worker, as
    /// [`Socket::new`](super::Socket::new) does.
    pub(crate) fn new(connection: C, mut stream: TcpStream, pools: Pools) -> io::Result<Self> {
        let link = Link::open(&mut stream, pools)?;
        Ok(Self {
            connection: RefCell::new(connection),
            transport: Cell::new(Some((stream, link))),
            waiter: Cell::new(None),
        })
    }

    /// Calls `call` with the time now until it gives a value, as
    /// [`Socket::until`](super::Socket::until) does. Refuses with [`Kind::Misuse`] while another
    /// call of the connection waits, and after the close.
    pub(crate) async fn until<T>(
        &self,
        mut call: impl FnMut(&mut C, Instant) -> Result<Option<T>, Error>,
    ) -> Result<Option<T>, Error> {
        let transport = self.transport.take().ok_or(BUSY)?;
        // The stream and its state come back at the end of the call, also at a drop of its future.
        let mut lent = DropGuard::new(transport, |transport| {
            self.waiter.set(None);
            self.transport.set(Some(transport));
        });
        let (stream, link) = &mut *lent;
        socket::drive(stream, &mut Lent { link, shared: self }, &mut call).await
    }

    /// Runs `change`, a call that does not wait, such as a cancel or the close of a stream, and
    /// wakes the call that waits, so it moves the bytes of the change.
    pub(crate) fn change<T>(&self, change: impl FnOnce(&mut C) -> T) -> T {
        let result = change(&mut self.connection.borrow_mut());
        if let Some(waker) = self.waiter.take() {
            waker.wake();
        }
        result
    }

    /// Runs `look`, a call that changes nothing that a wait depends on, such as a read of the
    /// negotiated protocol.
    pub(crate) fn look<T>(&self, look: impl FnOnce(&mut C) -> T) -> T {
        look(&mut self.connection.borrow_mut())
    }

    /// Closes the stream, as [`Socket::close`](super::Socket::close) does. Refuses with
    /// [`Kind::Misuse`] while a call waits.
    pub(crate) async fn close(&self) -> Result<(), Error> {
        let (stream, link) = self.transport.take().ok_or(BUSY)?;
        let closing = link.closing(&stream, &*self.connection.borrow());
        socket::closed(stream, closing).await;
        Ok(())
    }
}

impl<C: Io + fmt::Debug> fmt::Debug for Shared<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Shared")
            .field("connection", &self.connection)
            .finish_non_exhaustive()
    }
}

impl<C: Io> Drop for Shared<C> {
    fn drop(&mut self) {
        // The drop of the stream closes it at its home, with no future.
        if let Some((stream, link)) = self.transport.take() {
            link.closing(&stream, self.connection.get_mut());
        }
    }
}
