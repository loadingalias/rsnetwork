//! The awaited calls of a runtime binding: one implementation of the clients, the server, and
//! the TLS stream, for each runtime.
//!
//! A binding implements the effects of its runtime on a socket.
//!
//! - [`Transport`] holds the effects of the binding on one connection that one task owns. Its
//!   turn moves the bytes of the connection on the I/O path of the binding. Its wait makes the
//!   task wake at the readiness or the completion of the transport. It also gives its timer,
//!   its clock, its cooperative yield, and its close.
//! - [`Share`] holds the lock and the pointer of a connection that many handles share. An
//!   example is an HTTP/2 connection whose streams run in tasks of their own. The record of the
//!   handles that wait, and the wake rules, are those of [`host::shared`].
//! - [`client::Spawn`] lets a shared HTTP/2 client start, cancel and join its driver task.
//!
//! Then [`client::Http1`], [`client::Http2`], [`server::Http`], and `tls::Stream` on that socket
//! have each awaited call. QUIC has its own module, `quic`, with the `tls` and `udp` features: a
//! driver for each UDP socket, which a binding runs in one task, and the handles of its
//! connections and streams, on the effects of the trait `quic::Socket`. The core holds futures
//! only. It adds no executor, socket, thread or boxed future.
//!
//! A call does at most 32 turns in one poll. Then it lets the other tasks of its thread run, and
//! goes on in its next poll. A runtime with a cooperative budget also takes one unit of it at each
//! turn that does not wait, through [`Transport::proceed`].

use core::future::poll_fn;
use core::mem::DropGuard;
use core::pin::{Pin, pin};
use core::task::{Context, Poll, ready};
use std::io;

use crate::drive::{Blocked, Error, Kind, Outstanding};
use crate::host::shared::{self, Interest as _, Sealed as _, Step, Streams, Turn, Waits, waking};
use crate::host::{self, Io, Pools};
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
#[cfg(feature = "grpc")]
pub mod grpc;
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
#[cfg(feature = "websocket")]
pub mod websocket;

/// The turns of one poll of a call. Then the call lets the other tasks of its thread run, and goes
/// on in its next poll.
const TURNS_PER_POLL: u32 = 32;

/// The refusal of a TLS handshake that waits for capacity with no deadline: a release does not wake
/// it.
const CAPACITY: Error = Error::new(
    Kind::Overload,
    "the TLS handshake waits for capacity: release capacity of its budget, and call again",
);

/// The refusal of a call that waits for a stream slot, when no other handle can close a stream.
const STREAMS: Error = Error::new(
    Kind::Overload,
    "reset streams hold each stream slot: close one of them, and call again",
);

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
    /// What the connection waits for: the events of the transport, and a deadline. With no event,
    /// only the code of the caller can end the wait. Then a call on a connection that one task owns
    /// refuses, and a call on a shared connection waits while another handle can help.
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
    /// next turn, with the bytes of each call before it. [`Hold::Owner`] does the same, and
    /// tells that no call waits for output to go. Refuses with the error of `call` or of the
    /// transport.
    fn turn<T>(
        &mut self,
        call: &mut impl FnMut(&mut Self::Connection, Instant) -> Result<Option<T>, Error>,
        state: &mut Self::Call<T>,
        hold: Hold,
    ) -> Result<Turn<T, Self::Interest>, Error>;

    /// Run another turn of the same poll at its start time. A binding that takes its own
    /// clock reading in [`turn`](Self::turn) can use that method here.
    fn turn_at<T>(
        &mut self,
        call: &mut impl FnMut(&mut Self::Connection, Instant) -> Result<Option<T>, Error>,
        state: &mut Self::Call<T>,
        hold: Hold,
        _now: Instant,
    ) -> Result<Turn<T, Self::Interest>, Error> {
        self.turn(call, state, hold)
    }

    /// Makes `cx` wake at each event of `interest`, with `timer` for its deadline. Gives whether
    /// one of them is ready now: then the call turns again. It gives the connection the bytes that
    /// came, so that turn has them.
    ///
    /// Only one call of a connection waits for its transport at a time. It asks after a turn that
    /// waits, and again after each wake, before the next turn. `interest` is always that of its
    /// last turn, and no event was ready since that turn. Refuses when the transport cannot wait,
    /// for example with no free timer.
    fn ready<T>(
        &mut self,
        cx: &mut Context<'_>,
        interest: Self::Interest,
        timer: Pin<&mut Self::Timer>,
        state: &mut Self::Call<T>,
    ) -> Result<bool, Error>;

    /// Tells the connection which bytes the transport took since the last turn, with no wait, and
    /// gives whether it took one. A transport that learns them in its turn does nothing.
    fn settle(&mut self) -> bool {
        false
    }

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
    /// The owner of the I/O calls, and no other call waits. Its call gives its value at once, as
    /// with [`Never`](Self::Never), and its next call moves the bytes. No call waits for output
    /// to go. So a turn with no value, on a connection that waits only for input, need not turn
    /// again or wake because the transport took output: the next turn learns it.
    Owner,
}

/// Calls `call` with the time now until it gives a value, and gives that value. This is the step
/// of each call on a connection that one task owns.
///
/// After each call that gives `None`, the transport moves the bytes of the connection, and the
/// task waits as the transport says. Gives `None` when the connection released, and a call after
/// the release gave `None` too. Refuses with the error of `call` or of the transport, and with
/// [`Kind::Overload`] when only the caller can end the wait: a TLS handshake waits for capacity with
/// no deadline, or reset streams hold each stream slot of an HTTP/2 connection.
///
/// Drop the future to stop waiting: the connection keeps its state, and the next call goes on
/// from it.
pub async fn until<B: Transport, T>(
    transport: &mut B,
    mut call: impl FnMut(&mut B::Connection, Instant) -> Result<Option<T>, Error>,
) -> Result<Option<T>, Error> {
    let mut timer = pin!(B::Timer::default());
    let mut state = B::Call::default();
    let mut waits = None;
    poll_fn(|cx| {
        // After a wake, the connection first takes the bytes that came, so the first turn has them.
        // A refusal comes again when the call waits.
        if let Some(interest) = waits.take() {
            let _asked = transport.ready(cx, interest, timer.as_mut(), &mut state);
        }
        for _ in 0..TURNS_PER_POLL {
            match transport.turn(&mut call, &mut state, Hold::Output)? {
                Turn::Done(value, _) => return Poll::Ready(Ok(value)),
                Turn::Now => ready!(B::proceed(cx)),
                Turn::Wait(interest) => {
                    if let Some(refused) = stuck(transport, interest) {
                        return Poll::Ready(Err(refused));
                    }
                    if !transport.ready(cx, interest, timer.as_mut(), &mut state)? {
                        waits = Some(interest);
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

/// The refusal of a wait for `interest`, when it has no event.
fn stuck<B: Transport>(transport: &B, interest: B::Interest) -> Option<Error> {
    B::Interest::default()
        .covers(interest)
        .then(|| match transport.connection().wait() {
            host::Wait::Until {
                blocked: Blocked::Streams,
                ..
            } => STREAMS,
            _ => CAPACITY,
        })
}

/// Moves the bytes of the connection of `transport` until its release: its end, after the
/// transport accepted each output. Gives the end of the connection. Each turn drives the
/// connection, as [`Io::release`] says: a close that waits for its output, and a reset of the
/// transport, end only in a drive.
async fn release<B: Transport>(transport: &mut B) -> Result<<B::Connection as Io>::End, Error> {
    let released = until(transport, releasing).await?;
    released.ok_or(Error::new(Kind::Misuse, "the connection released with no end"))
}

/// A release must drive pending output even after the last application call.
fn releasing<C: Io>(connection: &mut C, now: Instant) -> Result<Option<C::End>, Error> {
    if connection.release().is_none() {
        connection.advance(now)?;
    }
    Ok(connection.release())
}

/// The transport of a shared connection, as the record of [`host::shared`] drives it.
///
/// [`host::shared`]: crate::host::shared
struct Link<B, A> {
    socket: B,
    task: A,
}

impl<B: Transport<Connection: Streams>, A> shared::Transport for Link<B, A> {
    type Connection = B::Connection;
    type Interest = B::Interest;

    fn connection_mut(&mut self) -> &mut B::Connection {
        self.socket.connection_mut()
    }
}

/// The state that the handles of one connection share: the transport, and the record of the
/// handles that wait.
type State<B, A = ()> = shared::Shared<Link<B, A>>;

/// One handle of a connection that many handles share.
struct Handle<B: Share<Connection: Streams>, A = ()>(B::Shared<State<B, A>>);

impl<B: Share<Connection: Streams>, A> Clone for Handle<B, A> {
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
        Ok(Self::of(B::new(connection, stream, pools)?))
    }

    /// Shares the connection of `socket`.
    fn of(socket: B) -> Self {
        Self(B::share(shared::Shared::new(Link { socket, task: () })))
    }
}

impl<B: Share<Connection: Streams>, A> Handle<B, A> {
    /// Runs `look`, a call that changes nothing that a wait depends on, such as a read of the
    /// negotiated protocol.
    fn look<R>(&self, look: impl FnOnce(&mut B::Connection) -> R) -> R {
        B::with(&self.0, |state| look(state.transport_mut().socket.connection_mut()))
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
        // With an owner that moves the bytes, a call that completes needs no place and no wait.
        let settled = waking(|wakes| {
            B::with(&self.0, |shared| {
                shared.settled(
                    waits,
                    |core| {
                        let now = core.wake_time(waits).unwrap_or_else(B::now);
                        call(core, now)
                    },
                    wakes,
                )
            })
        });
        if let Some(result) = settled {
            return result.map(Some);
        }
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
    /// its registration lasts across its calls, as [`shared::Shared::own`] says, and so does
    /// `kept`, its timer, when it has one.
    async fn until_owned<T>(
        &self,
        owner: &mut shared::Registration,
        kept: Option<Pin<&mut B::Timer>>,
        mut call: impl FnMut(&mut B::Connection, Instant) -> Result<Option<T>, Error>,
    ) -> Result<Option<T>, Error> {
        let mut state = Some(B::Call::default());
        let mut own = pin!(B::Timer::default());
        let mut timer = kept.unwrap_or(own.as_mut());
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
        let mut now = None;
        for count in 0..TURNS_PER_POLL {
            let next = waking(|wakes| {
                B::with(&self.0, |shared| {
                    // A transport that started a call can hold its value. Never call the core twice.
                    let step = if state.is_none()
                        && let Some(step) = shared.follow(registration, cx.waker(), |core| call(core, B::now()), wakes)
                    {
                        step
                    } else {
                        // After a wake, the connection first takes the bytes that came, so the first
                        // turn has them. That turn always runs: the wake can also come from another
                        // call. A refusal comes again when the call waits.
                        if count == 0
                            && let Some(interest) = shared.take_interest(registration)
                        {
                            let _asked = Self::ready(shared, cx, interest, timer.as_mut(), state);
                        }
                        // The owner asks for the next request at once. Move the output and
                        // compute the wait when it runs out of requests.
                        let owner = registration.owner;
                        let hold = match (owner, shared.alone(registration)) {
                            (false, true) => Hold::Output,
                            (true, true) => Hold::Owner,
                            (_, false) => Hold::Never,
                        };
                        let turn = |link: &mut Link<B, A>| {
                            let state = state.get_or_insert_default();
                            let turn = if owner {
                                let at = *now.get_or_insert_with(|| {
                                    link.socket
                                        .connection()
                                        .wake_time(Waits::Connection)
                                        .unwrap_or_else(B::now)
                                });
                                link.socket.turn_at(call, state, hold, at)?
                            } else {
                                link.socket.turn(call, state, hold)?
                            };
                            match turn {
                                // A wait for a stream slot goes on: another handle that closes its
                                // stream wakes the call.
                                Turn::Wait(interest) if stuck(&link.socket, interest) == Some(CAPACITY) => {
                                    Err(CAPACITY)
                                }
                                turn => Ok(turn),
                            }
                        };
                        shared.turn(registration, cx.waker(), turn, wakes)
                    };
                    match step {
                        Step::Ready(result) => Next::Ready(result),
                        Step::Now => Next::Now,
                        Step::Pending => Next::Pending,
                        Step::Drive(interest) => match Self::ready(shared, cx, interest, timer.as_mut(), state) {
                            Ok(true) => Next::Again,
                            Ok(false) => Next::Pending,
                            Err(error) => {
                                shared.leave(registration, wakes);
                                Next::Ready(Err(error))
                            }
                        },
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

    /// Asks the transport for the call that drives, as [`Transport::ready`] does.
    fn ready<T>(
        shared: &mut State<B, A>,
        cx: &mut Context<'_>,
        interest: B::Interest,
        timer: Pin<&mut B::Timer>,
        state: &mut Option<B::Call<T>>,
    ) -> Result<bool, Error> {
        let socket = &mut shared.transport_mut().socket;
        let ready = socket.ready(cx, interest, timer, state.get_or_insert_default());
        // A transport can move bytes before it refuses.
        if ready != Ok(false) {
            shared.event();
        }
        ready
    }

    /// Closes the transport, as [`Transport::close`] does. A call after it gives what a call after
    /// the release gives.
    fn close(&self) -> impl Future<Output = ()> + use<B, A> {
        let closed = B::with(&self.0, |state| state.transport_mut().socket.close());
        // The connection released, so the output that did not go makes the close reset.
        async move {
            let _unsent = closed.await;
        }
    }
}
