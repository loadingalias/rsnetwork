//! The awaited calls of a runtime binding: one implementation of the clients, the server, and
//! the TLS stream, for each runtime.
//!
//! A binding implements two traits for its socket, and nothing else:
//!
//! - [`Transport`] holds the effects of the binding on one connection that one task owns. Its
//!   turn moves the bytes of the connection on the I/O path of the binding. Its wait makes the
//!   task wake at the readiness or the completion of the transport. It also gives its timer,
//!   its clock, its cooperative yield, and its close.
//! - [`Share`] holds the lock and the pointer of a connection that many handles share. An
//!   example is an HTTP/2 connection whose streams run in tasks of their own. The record of the
//!   handles that wait, and the wake rules, are those of [`host::shared`](crate::host::shared).
//!
//! Then [`client::Http1`], [`client::Http2`], [`server::Http`], and `tls::Stream` on that socket
//! have each awaited call. QUIC has its own module, `quic`, with the `tls` and `udp` features: a
//! driver for each UDP socket, which a binding runs in one task, and the handles of its
//! connections and streams, on the effects of the trait `quic::Socket`. Each call awaits the progress that it needs, so a body read moves its
//! own bytes. This module holds futures only: no executor, socket, or thread. A call adds no
//! allocation, boxed future, or clone of its own to those of the binding.
//!
//! A call does at most 32 turns in one poll. Then it lets the other tasks of its thread run, and
//! goes on in its next poll. A runtime with a cooperative budget also takes one unit of it at each
//! turn that does not wait, through [`Transport::proceed`].

use core::future::poll_fn;
use core::mem::DropGuard;
use core::pin::{Pin, pin};
use core::task::{Context, Poll, ready};
use std::io;

use crate::drive::{Error, Kind, Outstanding};
use crate::host::shared::{self, Step, Streams, Turn, Waits, waking};
use crate::host::{Io, Pools};
use crate::time::{Deadline, Instant};

#[cfg(all(
    feature = "tls",
    feature = "udp",
    any(
        all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
        all(target_os = "macos", target_arch = "aarch64")
    )
))]
pub mod auto;
pub mod client;
#[cfg(all(
    feature = "dns",
    feature = "tls",
    feature = "udp",
    any(
        all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
        all(target_os = "macos", target_arch = "aarch64")
    )
))]
pub mod dns;
#[cfg(all(
    feature = "tls",
    feature = "udp",
    any(
        all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
        all(target_os = "macos", target_arch = "aarch64")
    )
))]
pub mod quic;
pub mod server;
#[cfg(feature = "tls")]
pub mod tls;

/// The turns of one poll of a call. Then the call lets the other tasks of its thread run, and goes
/// on in its next poll.
const TURNS_PER_POLL: u32 = 32;

/// The transport of one connection on a binding, for example a TCP socket of its runtime, with
/// the connection of the core.
///
/// A binding implements it for its socket, with only the effects of the binding. These are the
/// turn that moves the bytes on its own I/O path, and the wait for the readiness or the
/// completion of the transport. They are also the timer, the clock, the cooperative yield, and
/// the close. Then the calls of this module drive each connection of the core on it. The socket
/// keeps the ownership of each region that its I/O holds, so no call takes a staging copy.
///
/// A transport that drops before the release of its connection resets the connection. So does a
/// transport that drops with output that did not go. Thus the peer cannot read the cut as the end
/// of the data.
pub trait Transport: Sized {
    /// The connection of the core whose bytes the transport moves.
    type Connection: Io;
    /// What the binding makes the transport from, for example a connected TCP stream of its
    /// runtime.
    type Stream;
    /// What the connection waits for: the events of the transport, and a deadline.
    type Interest: shared::Interest;
    /// The state of one call between its polls, for a call whose value is `T`. An example is the
    /// wait of the call for a slot of the pool. Another example is the value of the call, which
    /// waits until the transport took the output of the call.
    type Call<T>: Default;
    /// The timer of one call. Each call pins it, so a timer of the runtime that must not move can
    /// be it.
    type Timer: Default;

    /// Binds `connection`, a connection of the core on the clock of [`now`](Self::now), to
    /// `stream`. `pools` give the receive regions of the connection, and the regions that TLS
    /// seals its records into. Refuses with the error of the stream.
    fn new(connection: Self::Connection, stream: Self::Stream, pools: Pools) -> io::Result<Self>;

    /// The connection, for its calls that do not wait.
    fn connection(&self) -> &Self::Connection;

    /// The connection, for its calls that do not wait, for example a cancel.
    fn connection_mut(&mut self) -> &mut Self::Connection;

    /// One turn of a call, with no wait and no waker. It gives the connection the bytes that the
    /// transport received, calls `call` with the time now, and moves the output.
    ///
    /// Gives [`Turn::Done`] with the value of the call, also `None` when the connection released.
    /// After the close of the transport, a turn gives what `call` gives at once. Gives
    /// [`Turn::Now`] when bytes moved or the connection has more work, and [`Turn::Wait`] with
    /// what the connection waits for. A transport that sends with no call, as a send queue does,
    /// can keep the value of the call in `state`, when `hold` allows it. Then it gives the value
    /// after it took the output of the call. With [`Hold::Never`], a turn whose call gives a value
    /// gives `Done` with no interest, and moves no bytes: the call that drives moves them at its
    /// next turn, with the bytes of each call before it. Refuses with the error of `call` or of
    /// the transport.
    fn turn<T>(
        &mut self,
        call: &mut impl FnMut(&mut Self::Connection, Instant) -> Result<Option<T>, Error>,
        state: &mut Self::Call<T>,
        hold: Hold,
    ) -> Result<Turn<T, Self::Interest>, Error>;

    /// Makes `cx` wake at each event of `interest`, with `timer` for its deadline. Gives whether
    /// one of them is ready now: then the call turns again. Only one call of a connection waits
    /// for its transport at a time. Refuses when the transport cannot wait, for example with no
    /// free timer.
    fn ready<T>(
        &mut self,
        cx: &mut Context<'_>,
        interest: Self::Interest,
        timer: Pin<&mut Self::Timer>,
        state: &mut Self::Call<T>,
    ) -> Result<bool, Error>;

    /// Whether `deadline` came: else `cx` wakes at it, through `timer`. Refuses as
    /// [`ready`](Self::ready) does.
    fn expired(cx: &mut Context<'_>, deadline: Deadline, timer: Pin<&mut Self::Timer>) -> Result<bool, Error>;

    /// Takes one unit of the cooperative budget of the task, for a turn that does not wait. Gives
    /// `Pending` when the task must let the other tasks run first, after it made `cx` wake. A
    /// runtime with no such budget gives `Ready`.
    fn proceed(cx: &mut Context<'_>) -> Poll<()>;

    /// The time now, on the clock of the connection.
    fn now() -> Instant;

    /// Closes the transport now, and gives the output of the connection that the transport did
    /// not accept. The future ends after the close. After the release of a connection with no
    /// such output, the peer reads the end of the stream. Else the close resets the connection.
    fn close(&mut self) -> impl Future<Output = Outstanding> + use<Self>;
}

/// A [`Transport`] whose connection many handles share: the lock of the state that the handles
/// share, and the pointer of each handle.
///
/// Give a cell with no lock when the handles stay on one thread, and a mutex when they run on
/// several threads. No wait holds the lock: each call takes it for one turn, and releases it
/// before it wakes the other handles.
pub trait Share: Transport {
    /// A value that the handles share, under its lock: for example `Arc<Mutex<X>>`, or
    /// `Rc<RefCell<X>>` for handles that stay on one thread. A clone is one more handle of the
    /// same value.
    type Shared<X>: Clone;
    /// A pointer of a shared value that does not keep it.
    type Weak<X>;

    /// Shares `value`.
    fn share<X>(value: X) -> Self::Shared<X>;

    /// Calls `f` with the value of `shared` under its lock. `f` does not reach `shared` again.
    fn with<X, R>(shared: &Self::Shared<X>, f: impl FnOnce(&mut X) -> R) -> R;

    /// A pointer of the value of `shared` that does not keep it.
    fn downgrade<X>(shared: &Self::Shared<X>) -> Self::Weak<X>;

    /// The value of `weak`, or `None` after it dropped.
    fn upgrade<X>(weak: &Self::Weak<X>) -> Option<Self::Shared<X>>;
}

/// Whether a call can hold its value until the transport took the output of the call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hold {
    /// No other call of the connection waits, so no other call moves that output. Thus the call
    /// can hold its value until the transport took the output.
    Output,
    /// Another call of the connection waits, or an owner keeps the drive, and moves the bytes
    /// after this call: the call gives its value at once, and moves no bytes. So one move takes
    /// the output of each call before it.
    Never,
}

/// Calls `call` with the time now until it gives a value, and gives that value. This is the step
/// of each call on a connection that one task owns.
///
/// After each call that gives `None`, the transport moves the bytes of the connection, and the
/// task waits as the transport says. Gives `None` when the connection released, and a call after
/// the release gave `None` too. Refuses with the error of `call` or of the transport.
///
/// Drop the future to stop waiting: the connection keeps its state, and the next call goes on
/// from it.
pub async fn until<B: Transport, T>(
    transport: &mut B,
    mut call: impl FnMut(&mut B::Connection, Instant) -> Result<Option<T>, Error>,
) -> Result<Option<T>, Error> {
    let mut timer = pin!(B::Timer::default());
    let mut state = B::Call::default();
    poll_fn(|cx| {
        for _ in 0..TURNS_PER_POLL {
            match transport.turn(&mut call, &mut state, Hold::Output)? {
                Turn::Done(value, _) => return Poll::Ready(Ok(value)),
                Turn::Now => ready!(B::proceed(cx)),
                Turn::Wait(interest) => {
                    if !transport.ready(cx, interest, timer.as_mut(), &mut state)? {
                        return Poll::Pending;
                    }
                }
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    })
    .await
}

/// Moves the bytes of the connection of `transport` until its release: its end, after the
/// transport accepted each output. Gives the end of the connection. Each turn drives the
/// connection, as [`Io::release`] says: a close that waits for its output, and a reset of the
/// transport, end only in a drive.
async fn release<B: Transport>(transport: &mut B) -> Result<<B::Connection as Io>::End, Error> {
    let released = until(transport, |connection, now| {
        if connection.release().is_none() {
            connection.advance(now)?;
        }
        Ok(connection.release())
    })
    .await?;
    released.ok_or(Error::new(Kind::Misuse, "the connection released with no end"))
}

/// The transport of a shared connection, as the record of [`host::shared`] drives it.
///
/// [`host::shared`]: crate::host::shared
struct Link<B>(B);

impl<B: Transport<Connection: Streams>> shared::Transport for Link<B> {
    type Connection = B::Connection;
    type Interest = B::Interest;

    fn connection_mut(&mut self) -> &mut B::Connection {
        self.0.connection_mut()
    }
}

/// The state that the handles of one connection share: the transport, and the record of the
/// handles that wait.
type State<B> = shared::Shared<Link<B>>;

/// One handle of a connection that many handles share.
struct Handle<B: Share<Connection: Streams>>(B::Shared<State<B>>);

impl<B: Share<Connection: Streams>> Clone for Handle<B> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

/// One call of a handle: its place in the record, and its state between its polls.
struct Wait<B: Transport, T> {
    registration: shared::Registration,
    state: Option<B::Call<T>>,
}

/// What a handle does after one turn of its call.
enum Next<T> {
    Ready(Result<Option<T>, Error>),
    /// Turn again after one unit of the cooperative budget of the task.
    Now,
    /// Turn again at once: an event of the transport is ready.
    Again,
    Pending,
}

impl<B: Share<Connection: Streams>> Handle<B> {
    /// Binds `connection` to `stream`, as [`Transport::new`] does, for many handles.
    fn new(connection: B::Connection, stream: B::Stream, pools: Pools) -> io::Result<Self> {
        B::new(connection, stream, pools).map(Self::from_transport)
    }

    /// Shares `transport`, a transport that one task owned so far.
    fn from_transport(transport: B) -> Self {
        Self(B::share(shared::Shared::new(Link(transport))))
    }

    /// Runs `look`, a call that changes nothing that a wait depends on, such as a read of the
    /// negotiated protocol.
    fn look<R>(&self, look: impl FnOnce(&mut B::Connection) -> R) -> R {
        B::with(&self.0, |state| look(state.transport_mut().0.connection_mut()))
    }

    /// Runs `f` with the transport, under the lock, for a turn with no wait of a connection that
    /// no call waits for.
    #[cfg(all(
        feature = "tls",
        feature = "udp",
        any(
            all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
            all(target_os = "macos", target_arch = "aarch64")
        )
    ))]
    fn with_transport<R>(&self, f: impl FnOnce(&mut B) -> R) -> R {
        B::with(&self.0, |state| f(&mut state.transport_mut().0))
    }

    /// Runs `change`, a call that does not wait, such as a cancel, the close of a stream, or a
    /// shutdown. Then the driver wakes, and moves its bytes, as [`shared::Shared::change`] says.
    fn change<R>(&self, change: impl FnOnce(&mut B::Connection) -> R) -> R {
        waking(|wakes| B::with(&self.0, |state| state.change(change, wakes)))
    }

    /// Calls `call` with the time now until it gives a value, as [`until`] does, for one of the
    /// handles of the connection. When it gives `None`, the handle waits for `waits`.
    ///
    /// A call whose output waits for the transport holds its value only while no other call of the
    /// connection waits. Then no other call moves that output. With another call that waits, it
    /// gives its value at once, and that call drives.
    async fn until<T>(
        &self,
        waits: Waits,
        mut call: impl FnMut(&mut B::Connection, Instant) -> Result<Option<T>, Error>,
    ) -> Result<Option<T>, Error> {
        // A wait that drops, also in a cancel, leaves its place, and gives its drive on.
        let mut wait = DropGuard::new(self.wait(waits), |wait| self.leave(&wait.registration));
        let mut timer = pin!(B::Timer::default());
        poll_fn(|cx| {
            let Wait { registration, state } = &mut *wait;
            self.poll(cx, registration, state, &mut call, timer.as_mut())
        })
        .await
    }

    /// Calls `call` as [`until`](Self::until) does, for the owner of the I/O of the connection:
    /// its registration lasts across its calls, as [`shared::Shared::own`] says.
    async fn until_owned<T>(
        &self,
        owner: &mut shared::Registration,
        mut call: impl FnMut(&mut B::Connection, Instant) -> Result<Option<T>, Error>,
    ) -> Result<Option<T>, Error> {
        let mut state = Some(B::Call::default());
        let mut timer = pin!(B::Timer::default());
        // A cancelled request cannot wake again to move the bytes of a waiting handler.
        let mut owner = DropGuard::new(owner, |owner| self.leave(owner));
        let result = poll_fn(|cx| self.poll(cx, &mut owner, &mut state, &mut call, timer.as_mut())).await;
        DropGuard::dismiss(owner);
        result
    }

    /// The registration of the owner of the I/O of the connection.
    fn own(&self) -> shared::Registration {
        B::with(&self.0, shared::Shared::own)
    }

    /// A new call that waits for `waits` when it gives `None`.
    fn wait<T>(&self, waits: Waits) -> Wait<B, T> {
        Wait {
            registration: B::with(&self.0, |state| state.register(waits)),
            state: None,
        }
    }

    /// Ends the call of `registration` before its value: it leaves its place, and gives its drive
    /// on.
    fn leave(&self, registration: &shared::Registration) {
        waking(|wakes| B::with(&self.0, |state| state.leave(registration, wakes)));
    }

    /// One poll of [`until`](Self::until). A call that is ready left its place.
    fn poll<T>(
        &self,
        cx: &mut Context<'_>,
        registration: &mut shared::Registration,
        state: &mut Option<B::Call<T>>,
        call: &mut impl FnMut(&mut B::Connection, Instant) -> Result<Option<T>, Error>,
        mut timer: Pin<&mut B::Timer>,
    ) -> Poll<Result<Option<T>, Error>> {
        for _ in 0..TURNS_PER_POLL {
            let next = waking(|wakes| {
                B::with(&self.0, |shared| {
                    // A transport that started a call can hold its value. Never call the core twice.
                    let step = if state.is_none()
                        && let Some(step) = shared.follow(registration, cx.waker(), |core| call(core, B::now()), wakes)
                    {
                        step
                    } else {
                        let hold = if shared.alone(registration) {
                            Hold::Output
                        } else {
                            Hold::Never
                        };
                        let turn = |link: &mut Link<B>| link.0.turn(call, state.get_or_insert_default(), hold);
                        shared.turn(registration, cx.waker(), turn, wakes)
                    };
                    match step {
                        Step::Ready(result) => Next::Ready(result),
                        Step::Now => Next::Now,
                        Step::Pending => Next::Pending,
                        Step::Drive(interest) => {
                            match shared.transport_mut().0.ready(
                                cx,
                                interest,
                                timer.as_mut(),
                                state.get_or_insert_default(),
                            ) {
                                Ok(true) => Next::Again,
                                Ok(false) => Next::Pending,
                                Err(error) => {
                                    shared.leave(registration, wakes);
                                    Next::Ready(Err(error))
                                }
                            }
                        }
                    }
                })
            });
            match next {
                Next::Ready(result) => return Poll::Ready(result),
                Next::Pending => return Poll::Pending,
                Next::Now => ready!(B::proceed(cx)),
                Next::Again => {}
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    /// Closes the transport, as [`Transport::close`] does. A call after it gives what a call after
    /// the release gives.
    async fn close(&self) {
        let closed = B::with(&self.0, |state| state.transport_mut().0.close());
        // The connection released, so the output that did not go makes the close reset.
        let _unsent = closed.await;
    }
}
