//! One connection of the core that several handles share: a server connection and the exchanges
//! of its requests.
//!
//! The connection stays in the shared state, so each call that does not wait, such as the close
//! of an exchange, changes it at once. The call that waits holds the stream and the state of the
//! transport in its future, and reaches the connection in each of its polls. A handle that changes
//! the connection wakes that call, so it moves the bytes of the change. On HTTP/1.1, the exchanges
//! of a connection run one at a time, so one call waits at a time.
//!
//! On a local worker the cells have no lock, because the handles stay on the worker. On the
//! movable pool each cell is a lock that only the handles of this connection take.

use core::fmt;
use core::mem::DropGuard;
use core::task::Waker;
use std::io;

use rsnetwork::drive::{Error, Kind};
use rsnetwork::host::{Io, Pools};
use rsnetwork::time::Instant;

use crate::socket::{self, Link, Parts};
use crate::tcp::Tcp;

/// The refusal of a call while another call of the connection waits.
const BUSY: Error = Error::new(
    Kind::Misuse,
    "another call of this connection waits: the exchanges of an HTTP/1.1 connection run one at a time",
);

/// One connection of the core on one stream, which the handles of the connection share. A Tower
/// reader reaches it through the sealed [`Tcp`], so it is `pub`, and no user can name it.
pub struct Shared<S: Tcp, C: Io> {
    connection: S::Cell<C>,
    /// The stream and the state of its transport, while no call waits: the call that waits holds
    /// them. `None` after the close.
    transport: S::Cell<Option<(S, Link)>>,
    /// The waker of the call that waits.
    waiter: S::Cell<Option<Waker>>,
}

/// The parts of a call that waits: the state of the transport that it holds, and the connection.
struct Lent<'a, S: Tcp, C: Io> {
    link: &'a mut Link,
    shared: &'a Shared<S, C>,
}

impl<S: Tcp, C: Io> Parts<C> for Lent<'_, S, C> {
    fn with<R>(&mut self, f: impl FnOnce(&mut Link, &mut C) -> R) -> R {
        S::with(&self.shared.connection, |connection| f(self.link, connection))
    }

    fn wait(&mut self, waker: &Waker) {
        S::with(&self.shared.waiter, |waiter| match waiter {
            Some(known) => known.clone_from(waker),
            None => *waiter = Some(waker.clone()),
        });
    }
}

impl<S: Tcp, C: Io> Shared<S, C> {
    /// Binds `connection` to `stream`, as [`Socket::new`](crate::Socket::new) does.
    pub(crate) fn new(connection: C, mut stream: S, pools: Pools) -> io::Result<Self> {
        let link = Link::open(&mut stream, pools)?;
        Ok(Self {
            connection: S::cell(connection),
            transport: S::cell(Some((stream, link))),
            waiter: S::cell(None),
        })
    }

    /// Calls `call` with the time now until it gives a value, as
    /// [`Socket::until`](crate::Socket::until) does. Refuses with [`Kind::Misuse`] while another
    /// call of the connection waits, and after the close.
    pub(crate) async fn until<T>(
        &self,
        mut call: impl FnMut(&mut C, Instant) -> Result<Option<T>, Error>,
    ) -> Result<Option<T>, Error> {
        let transport = S::with(&self.transport, Option::take).ok_or(BUSY)?;
        // The stream and its state come back at the end of the call, also at a drop of its future.
        let mut lent = DropGuard::new(transport, |transport| {
            S::with(&self.waiter, |waiter| *waiter = None);
            S::with(&self.transport, |place| *place = Some(transport));
        });
        let (stream, link) = &mut *lent;
        socket::drive(stream, &mut Lent { link, shared: self }, &mut call).await
    }

    /// Runs `change`, a call that does not wait, such as a cancel or the close of a stream, and
    /// wakes the call that waits, so it moves the bytes of the change.
    pub(crate) fn change<T>(&self, change: impl FnOnce(&mut C) -> T) -> T {
        let result = S::with(&self.connection, change);
        if let Some(waker) = S::with(&self.waiter, Option::take) {
            waker.wake();
        }
        result
    }

    /// Runs `look`, a call that changes nothing that a wait depends on, such as a read of the
    /// negotiated protocol.
    pub(crate) fn look<T>(&self, look: impl FnOnce(&mut C) -> T) -> T {
        S::with(&self.connection, look)
    }

    /// Closes the stream, as [`Socket::close`](crate::Socket::close) does. Refuses with
    /// [`Kind::Misuse`] while a call waits.
    pub(crate) async fn close(&self) -> Result<(), Error> {
        let (stream, link) = S::with(&self.transport, Option::take).ok_or(BUSY)?;
        let closing = S::with(&self.connection, |connection| link.closing(&stream, connection));
        socket::closed(stream, closing).await;
        Ok(())
    }
}

impl<S: Tcp, C: Io> fmt::Debug for Shared<S, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Shared").finish_non_exhaustive()
    }
}

impl<S: Tcp, C: Io> Drop for Shared<S, C> {
    fn drop(&mut self) {
        // The drop of the stream closes it at its home, with no future.
        if let Some((stream, link)) = S::with(&self.transport, Option::take) {
            S::with(&self.connection, |connection| link.closing(&stream, connection));
        }
    }
}
