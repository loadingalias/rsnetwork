//! One connection of the core that many handles share: the streams of an HTTP/2 connection, each
//! in a task of its own.
//!
//! The record of the handles that wait and the wake rules are those of
//! [`rsnetwork::host::shared`]. This binding gives its lock, a mutex that no wait holds, the turn
//! of its [`Socket`], and the wait of the driver: the readiness of the socket, a slot of the pool
//! of its thread, and its timer.

use core::future::poll_fn;
use core::mem::DropGuard;
use core::pin::{Pin, pin};
use core::task::{Context, Poll, ready};
use std::sync::{Mutex, MutexGuard, PoisonError};

use rsnetwork::drive::Error;
pub(crate) use rsnetwork::host::shared::Waits;
use rsnetwork::host::shared::{self, Step, Streams, Transport, waking};
use rsnetwork::host::{Io, SlotWait};
use rsnetwork::time::Instant;
use tokio::task::coop;
use tokio::time::Sleep;

use crate::socket::{Interest, Socket};

/// The socket of a shared connection, as the record of the core drives it.
#[derive(Debug)]
pub(crate) struct Link<C: Io>(Socket<C>);

impl<C: Io + Streams> Transport for Link<C> {
    type Connection = C;
    type Interest = Interest;

    fn connection_mut(&mut self) -> &mut C {
        self.0.connection_mut()
    }
}

/// The registration of one pending call, and its wait for a slot of the pool of its thread when
/// it drives.
#[derive(Debug)]
pub(crate) struct Registration {
    call: shared::Registration,
    slot: SlotWait,
}

/// One connection of the core on one socket, which many handles share.
#[derive(Debug)]
pub(crate) struct Shared<C: Io + Streams> {
    state: Mutex<shared::Shared<Link<C>>>,
}

/// What a binding does after one turn of a call.
enum Next<T> {
    Ready(Result<Option<T>, Error>),
    /// Turn again after the cooperative budget of the task.
    Now,
    /// Turn again at once: the socket, a slot, or the clock is ready.
    Again,
    Pending,
}

impl<C: Io + Streams> Shared<C> {
    pub(crate) fn new(socket: Socket<C>) -> Self {
        Self {
            state: Mutex::new(shared::Shared::new(Link(socket))),
        }
    }

    /// The connection and its waits. Release the lock before a wait.
    fn lock(&self) -> MutexGuard<'_, shared::Shared<Link<C>>> {
        // A panic is a defect. The other handles go on from the state that it left, as the next
        // call of one handle would.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs `look`, a call that changes nothing that a wait depends on, such as a read of the
    /// negotiated protocol.
    pub(crate) fn look<T>(&self, look: impl FnOnce(&mut C) -> T) -> T {
        look(self.lock().transport_mut().connection_mut())
    }

    /// Runs `change`, a call that does not wait, such as a cancel, the close of a stream, or a
    /// shutdown, as [`shared::Shared::change`] says: the driver wakes, and moves its bytes.
    pub(crate) fn change<T>(&self, change: impl FnOnce(&mut C) -> T) -> T {
        waking(|wakes| self.lock().change(change, wakes))
    }

    /// Calls `call` with the time now until it gives a value, as [`Socket::until`] does, for one
    /// of the handles of the connection. When it gives `None`, the handle waits for `waits`.
    pub(crate) async fn until<T>(
        &self,
        waits: Waits,
        mut call: impl FnMut(&mut C, Instant) -> Result<Option<T>, Error>,
    ) -> Result<Option<T>, Error> {
        // A wait that drops, also in a cancel, leaves its place, and gives its drive on.
        let mut wait = DropGuard::new(self.register(waits), |wait| self.unregister(&wait));
        let mut sleep = pin!(None);
        poll_fn(|cx| self.poll_until(cx, &mut wait, &mut call, sleep.as_mut())).await
    }

    pub(crate) fn register(&self, waits: Waits) -> Registration {
        Registration {
            call: self.lock().register(waits),
            slot: SlotWait::default(),
        }
    }

    pub(crate) fn unregister(&self, wait: &Registration) {
        waking(|wakes| self.lock().leave(&wait.call, wakes));
    }

    pub(crate) fn poll_until<T>(
        &self,
        cx: &mut Context<'_>,
        wait: &mut Registration,
        call: &mut impl FnMut(&mut C, Instant) -> Result<Option<T>, Error>,
        mut sleep: Pin<&mut Option<Sleep>>,
    ) -> Poll<Result<Option<T>, Error>> {
        loop {
            let next = waking(|wakes| {
                let mut state = self.lock();
                let Registration {
                    call: registration,
                    slot,
                } = wait;
                let step = state.turn(registration, cx.waker(), |link| link.0.turn(call, slot), wakes);
                match step {
                    Step::Ready(result) => Next::Ready(result),
                    Step::Now => Next::Now,
                    Step::Pending => Next::Pending,
                    Step::Drive(interest) => match state.transport().0.ready(cx, interest, sleep.as_mut(), slot) {
                        Ok(true) => Next::Again,
                        Ok(false) => Next::Pending,
                        Err(error) => {
                            state.leave(registration, wakes);
                            Next::Ready(Err(error))
                        }
                    },
                }
            });
            match next {
                Next::Ready(result) => return Poll::Ready(result),
                Next::Pending => return Poll::Pending,
                Next::Now => ready!(coop::poll_proceed(cx)).made_progress(),
                Next::Again => {}
            }
        }
    }
}
