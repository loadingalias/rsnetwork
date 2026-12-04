//! One connection of the core that many handles share: a server connection and the exchanges of
//! its requests, or an HTTP/2 client and the exchanges of its streams, each in a task of its own.
//!
//! The record of the handles that wait and the wake rules are those of
//! [`rsnetwork::host::shared`]. This binding gives its lock, the turn of its [`Socket`], and the
//! wait of the driver: the selected receive of the stream, its send queue, and a timer. The stream
//! stays in the shared state, because its receive holds no borrow between two polls (rsasync
//! R424). So each handle puts its output into the send queue in its own call.
//!
//! On a local worker the lock is a cell, because the handles stay on the worker. On the movable
//! pool it is a mutex that only the handles of this connection take, and that no wait holds.

use core::fmt;
use core::future::poll_fn;
use core::mem::DropGuard;
use core::task::{Context, Poll};
use std::io;

use rsasync::timer::Timer;
use rsnetwork::drive::Error;
pub(crate) use rsnetwork::host::shared::Waits;
use rsnetwork::host::shared::{self, Step, Streams, Transport, Turn, waking};
use rsnetwork::host::{Io, Pools};
use rsnetwork::time::Instant;

use crate::socket::{self, Interest, Socket, TURNS_PER_POLL};
use crate::tcp::Tcp;

/// The socket of a shared connection, as the record of the core drives it.
struct Link<S: Tcp, C: Io>(Socket<S, C>);

impl<S: Tcp, C: Io + Streams> Transport for Link<S, C> {
    type Connection = C;
    type Interest = Interest;

    fn connection_mut(&mut self) -> &mut C {
        self.0.connection_mut()
    }
}

/// One connection of the core on one stream, which the handles of the connection share.
pub(crate) struct Shared<S: Tcp, C: Io + Streams> {
    state: S::Cell<shared::Shared<Link<S, C>>>,
}

/// One call of a handle: its place in the record, the value that it holds while its output waits
/// for room in the send queue, and its timer.
pub(crate) struct Call<T> {
    registration: shared::Registration,
    kept: Option<T>,
    timer: Option<(u64, Timer)>,
}

impl<S: Tcp, C: Io + Streams> Shared<S, C> {
    /// Binds `connection` to `stream`, as [`Socket::new`] does.
    pub(crate) fn new(connection: C, stream: S, pools: Pools) -> io::Result<Self> {
        let socket = Socket::new(connection, stream, pools)?;
        Ok(Self {
            state: S::cell(shared::Shared::new(Link(socket))),
        })
    }

    /// Runs `look`, a call that changes nothing that a wait depends on, such as a read of the
    /// negotiated protocol.
    pub(crate) fn look<T>(&self, look: impl FnOnce(&mut C) -> T) -> T {
        S::with(&self.state, |state| look(state.transport_mut().connection_mut()))
    }

    /// Runs `change`, a call that does not wait, such as a cancel, the close of a stream, or a
    /// shutdown, as [`shared::Shared::change`] says: the driver wakes, and moves its bytes.
    pub(crate) fn change<T>(&self, change: impl FnOnce(&mut C) -> T) -> T {
        waking(|wakes| S::with(&self.state, |state| state.change(change, wakes)))
    }

    /// Calls `call` with the time now until it gives a value, as [`Socket::until`] does, for one
    /// of the handles of the connection. When it gives `None`, the handle waits for `waits`.
    ///
    /// A call whose output waits for room in the send queue holds its value, as [`Socket::turn`]
    /// says, only while no other call of the connection waits: then no other call moves that
    /// output. With another call that waits, it gives its value at once, and that call drives.
    pub(crate) async fn until<T>(
        &self,
        waits: Waits,
        mut call: impl FnMut(&mut C, Instant) -> Result<Option<T>, Error>,
    ) -> Result<Option<T>, Error> {
        // A wait that drops, also in a cancel, leaves its place, and gives its drive on.
        let mut wait = DropGuard::new(self.call(waits), |wait| self.leave(&wait));
        poll_fn(|cx| self.poll_until(cx, &mut wait, &mut call)).await
    }

    /// A new call that waits for `waits` when it gives `None`.
    pub(crate) fn call<T>(&self, waits: Waits) -> Call<T> {
        Call {
            registration: S::with(&self.state, |state| state.register(waits)),
            kept: None,
            timer: None,
        }
    }

    /// Ends `call` before its value: it leaves its place, and gives its drive on.
    pub(crate) fn leave<T>(&self, call: &Call<T>) {
        waking(|wakes| S::with(&self.state, |state| state.leave(&call.registration, wakes)));
    }

    /// One poll of [`until`](Self::until). A call that is ready left its place.
    pub(crate) fn poll_until<T>(
        &self,
        cx: &mut Context<'_>,
        wait: &mut Call<T>,
        call: &mut impl FnMut(&mut C, Instant) -> Result<Option<T>, Error>,
    ) -> Poll<Result<Option<T>, Error>> {
        let Call {
            registration: wait,
            kept,
            timer,
        } = wait;
        for _ in 0..TURNS_PER_POLL {
            let next = waking(|wakes| {
                S::with(&self.state, |state| {
                    let alone = state.alone(wait);
                    let turn = |link: &mut Link<S, C>| {
                        let turn = link.0.turn(call, kept)?;
                        Ok(match (kept.take_if(|_| !alone), turn) {
                            (Some(value), Turn::Wait(interest)) => Turn::Done(Some(value), Some(interest)),
                            (Some(value), _) => Turn::Done(Some(value), None),
                            (None, turn) => turn,
                        })
                    };
                    match state.turn(wait, cx.waker(), turn, wakes) {
                        Step::Ready(result) => Some(Poll::Ready(result)),
                        Step::Now => None,
                        Step::Pending => Some(Poll::Pending),
                        Step::Drive(interest) => match state.transport_mut().0.ready(cx, interest, timer) {
                            Ok(true) => None,
                            Ok(false) => Some(Poll::Pending),
                            Err(error) => {
                                state.leave(wait, wakes);
                                Some(Poll::Ready(Err(error)))
                            }
                        },
                    }
                })
            });
            if let Some(poll) = next {
                return poll;
            }
        }
        // The call lets the other tasks of the worker run, and goes on in its next poll.
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    /// Closes the stream, as [`Socket::close`] does. A call after it refuses.
    pub(crate) async fn close(&self) {
        if let Some((stream, closing)) = S::with(&self.state, |state| state.transport_mut().0.take()) {
            socket::closed(stream, closing).await;
        }
    }
}

impl<S: Tcp, C: Io + Streams> fmt::Debug for Shared<S, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Shared").finish_non_exhaustive()
    }
}
