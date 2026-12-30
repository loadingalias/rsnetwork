//! One connection of the core on one TCP stream of rsasync, local or movable.
//!
//! The stream receives into the buffers that the kernel selects from the provided buffers of the
//! worker, and the connection takes each buffer with no copy. The stream keeps one selected
//! receive, and its waiter, between the polls of the calls. So a receive that waits
//! holds no buffer and no borrow of the stream, and a call that ends leaves the receive with the
//! stream: the next call takes the bytes that came, also on another worker of the movable pool.
//!
//! Each output goes into the send queue of the stream in stream order: in the turn
//! of its call, or, with another call that waits, in the next turn of that call, together with the
//! output of each call before it. A driver of rsasync sends the queue, also while no call runs, and
//! the connection learns the exact prefix that the kernel took from the queue, with no system
//! call. So a write returns when the queue or the call that waits took its output, and a call waits
//! for the kernel only when the connection has no room.
//!
//! The socket gives the effects of rsasync to the calls of [`rsnetwork::bind`] through
//! [`Transport`] and [`Share`]. A call is a loop of two steps. [`Transport::turn`] calls the
//! connection and moves its bytes, with no waker, so each handle of a shared connection can take
//! it. [`Transport::ready`] makes one task wake at the events that the connection waits for: the
//! stream and its send queue keep one waker. After a wake, it gives the connection the buffer that
//! came, and then the call turns.

use core::num::{NonZeroU16, NonZeroUsize};
use core::pin::{Pin, pin};
use core::task::{Context, Poll};
use std::io;

use rsasync::buffer::{Backing, Buffer as _, BufferMut as _, Lease};
use rsasync::driver::{Close, Reason, SendLimits, TcpOptions};
use rsasync::task::{TimerError, timer};
use rsasync::timer::{Reason as Storage, Timer};
use rsnetwork::bind::{self, Hold, Share, Transport, ZeroCopy};
use rsnetwork::drive::{Blocked, Ecn, Endpoint, Error, Kind, Outstanding};
use rsnetwork::host::shared::{self, Turn};
use rsnetwork::host::{Io, Pools, SlotWait, Wait};
use rsnetwork::time::{Deadline, Instant};

use crate::Clock;
use crate::tcp::Tcp;

/// The refusal of a call whose output did not go into the send queue before the stream failed.
const FAILED: Error = Error::new(
    Kind::Partial,
    "the transport failed: the connection sends no more bytes",
);

/// The refusal of an operation when the worker of its driver stopped.
const ENDED: Error = Error::new(Kind::Cancelled, "the worker of the stream stopped");

/// The longest wait of one timer: a deadline after the range of the timers of the worker waits
/// in steps of this length.
const TIMER_STEP: core::time::Duration = core::time::Duration::from_secs(60 * 60);

/// The places of the send queue of each stream, and the most output regions of one call.
const REGIONS_MAX: u16 = 16;

/// The send queue of each stream. The connection bounds the bytes of its output, so the queue
/// bounds only its places: an output that finds each place in use waits for the kernel. Each
/// place costs 96 bytes of the budget of the runtime.
///
/// Only a stream of [`bulk`](Io::BULK) output has zero-copy sends: the end of the runtime resets a
/// stream with such bytes in flight. From 64 KiB in one send, a zero-copy send uses less CPU than a
/// copy send between two hosts.
const fn send_limits(bulk: bool) -> SendLimits {
    SendLimits {
        regions: NonZeroU16::new(REGIONS_MAX).expect("not zero"),
        bytes: NonZeroUsize::MAX,
        zero_copy_bytes_min: if bulk { NonZeroUsize::new(64 * 1024) } else { None },
    }
}

/// One connection of the core on one TCP stream of rsasync, with the [`Clock`]: the step of each
/// call of the binding. With a movable stream, it is `Send`, and it moves with its task.
///
/// [`until`](Self::until) calls the connection, moves its bytes, and waits until the stream or a
/// deadline can help. Thus it drives each vocabulary of the core, also a
/// [`Connection`](rsnetwork::host::Connection) of your own engine.
/// [`client::Http1`](crate::client::Http1), [`server::Http`](crate::server::Http), and
/// [`tls::Stream`](crate::tls::Stream) are calls over it.
///
/// The stream receives into the buffers that the kernel selects from the provided buffers of the
/// worker (`Builder::receive_buffers`), and the connection takes each buffer with no copy. So a
/// receive that waits holds no buffer. Its output goes into the send queue of the stream, which
/// the driver sends in order, also while no call runs.
#[derive(Debug)]
pub struct Socket<S: Tcp, C: Io> {
    connection: C,
    /// The stream, until the close.
    stream: Option<S>,
    link: Link,
}

/// The state of the transport between two calls.
#[derive(Debug)]
pub(crate) struct Link {
    endpoint: Endpoint,
    /// The regions that TLS seals its records into, from the pool of this worker.
    pools: Pools,
    /// A received buffer that the connection did not take yet. The next turn gives it first.
    held: Option<Backing>,
    /// The offset after the last byte that the send queue took, from its first byte.
    admitted: u64,
    /// The bytes that the kernel took, as the connection knows them.
    accepted: u64,
    /// The length of an output that found each place of the send queue in use.
    full: Option<usize>,
    /// The stream can give more bytes: it gave no end of input and did not fail.
    reading: bool,
    /// The stream failed: no byte comes or goes.
    failed: bool,
    /// The write side of the stream is shut down.
    shut: bool,
}

/// What a connection waits for: input of the stream (`input`), room in the send queue for an
/// output of `room` bytes, the kernel to take the byte before the offset `settled`, the decision
/// of the host trust service (`verdict`), capacity of the budget (`capacity`), a slot that returns
/// to the pool of the thread (`slot`), or `deadline`.
#[derive(Clone, Copy, Debug, Default)]
pub struct Interest {
    input: bool,
    verdict: bool,
    capacity: bool,
    slot: bool,
    room: Option<usize>,
    settled: Option<u64>,
    deadline: Option<Deadline>,
}

impl shared::Interest for Interest {
    fn covers(self, other: Self) -> bool {
        /// Whether a wait for `armed` ends at the end of a wait for `other`, or before it.
        fn first<T: PartialOrd>(armed: Option<T>, other: Option<T>) -> bool {
            other.is_none_or(|other| armed.is_some_and(|armed| armed <= other))
        }
        let at = |deadline: Deadline| deadline.instant().as_nanos();
        (self.input || !other.input)
            && (self.verdict || !other.verdict)
            && (self.capacity || !other.capacity)
            && (self.slot || !other.slot)
            && first(self.room, other.room)
            && first(self.settled, other.settled)
            && first(self.deadline.map(at), other.deadline.map(at))
    }
}

impl<S: Tcp, C: Io> Socket<S, C> {
    /// Binds `connection`, a connection of the core on the domain of the [`Clock`], to `stream`,
    /// a connected TCP stream: of the local worker of this thread, or movable. It sets
    /// `TCP_NODELAY`, because each send holds all output that is ready. `pools` give the regions that
    /// TLS seals its records into, from the pool of the worker of each call.
    ///
    /// Refuses with the error of the stream when it cannot set the option or read its two
    /// addresses. Refuses with an error of the kind `OutOfMemory` when the runtime cannot give the
    /// memory of the send queue of the stream, `AlreadyExists` when the stream has a send queue
    /// already, and `NotFound` when no driver of this thread can own the queue.
    pub fn new(connection: C, mut stream: S, pools: Pools) -> io::Result<Self> {
        let link = Link::open(&mut stream, pools, C::BULK)?;
        Ok(Self {
            connection,
            stream: Some(stream),
            link,
        })
    }

    /// The connection, for its calls that do not wait, for example its state.
    pub fn connection(&self) -> &C {
        &self.connection
    }

    /// The connection, for its calls that do not wait, for example a cancel.
    pub fn connection_mut(&mut self) -> &mut C {
        &mut self.connection
    }

    /// Calls `call` with the time now until it gives a value, and gives that value. After each
    /// call that gives `None`, it moves the bytes of the connection and waits as they say: until
    /// the stream received bytes, the kernel took output that the connection waits for, the budget
    /// gives capacity, or the next deadline comes. Gives `None` when the connection released, and a
    /// call after the release gave `None` too.
    ///
    /// After the call that gives the value, its output goes into the send queue of the stream,
    /// with no wait. After 32 turns in one poll, it lets the other tasks of the worker run.
    /// Refuses with the error of `call` or of the stream, and as [`bind::until`] does when only
    /// your code can end the wait: close an HTTP/2 stream that a reset ended, and call again.
    ///
    /// Drop the future to stop waiting: the connection keeps its state, and the next call goes
    /// on from it.
    pub async fn until<T>(
        &mut self,
        call: impl FnMut(&mut C, Instant) -> Result<Option<T>, Error>,
    ) -> Result<Option<T>, Error> {
        bind::until(self, call).await
    }

    /// Closes the stream, and gives the output of the connection that the kernel did not take.
    ///
    /// After the release of a connection with no such output, the stream shuts down its write side
    /// after the last output, so the peer reads each byte and the end of the stream, also while
    /// another descriptor holds the socket open. Else the close resets the connection, so the peer
    /// cannot read the cut as the end of the data. Then the close cancels each operation of the
    /// stream and waits for their ends.
    pub async fn close(mut self) -> Outstanding {
        Transport::close(&mut self).await
    }

    /// Takes the stream for its close, with how it closes now, or gives `None` after it.
    fn take(&mut self) -> Option<(S, Closing)> {
        let stream = self.stream.take()?;
        let closing = self.link.closing(&stream, &self.connection);
        Some((stream, closing))
    }
}

impl<S: Tcp, C: Io> Drop for Socket<S, C> {
    fn drop(&mut self) {
        // The drop of the stream closes it at its home, with no future.
        let _closing = self.take();
    }
}

impl<S: Tcp, C: Io> Transport for Socket<S, C> {
    type Connection = C;
    type Stream = S;
    type Interest = Interest;
    /// The value of a call whose output waits for room in the send queue, and the wait of the call
    /// for a slot of the pool of its thread.
    type Call<T> = (Option<T>, SlotWait);
    type Timer = Armed;

    fn new(connection: C, stream: S, pools: Pools) -> io::Result<Self> {
        Self::new(connection, stream, pools)
    }

    fn connection(&self) -> &C {
        &self.connection
    }

    fn connection_mut(&mut self) -> &mut C {
        &mut self.connection
    }

    /// A call that gave its value with output that the send queue has no room for keeps the value
    /// in `state`, and gives it when the queue took that output: a write returns when rsasync owns
    /// its bytes. A call that queued no output, such as a read, gives its value at once. With
    /// another call that waits, a call that queued output also gives its value at once, and the
    /// call that waits moves that output into the send queue.
    fn turn<T>(
        &mut self,
        call: &mut impl FnMut(&mut C, Instant) -> Result<Option<T>, Error>,
        state: &mut (Option<T>, SlotWait),
        hold: Hold,
    ) -> Result<Turn<T, Interest>, Error> {
        self.turn_at(call, state, hold, Clock.now())
    }

    fn turn_at<T>(
        &mut self,
        call: &mut impl FnMut(&mut C, Instant) -> Result<Option<T>, Error>,
        state: &mut (Option<T>, SlotWait),
        hold: Hold,
        now: Instant,
    ) -> Result<Turn<T, Interest>, Error> {
        let Self {
            connection,
            stream,
            link,
        } = self;
        let Some(stream) = stream else {
            // A shared connection closes its stream after its release, while other handles can
            // still call: such a call gives what a call after the release gives.
            return Ok(Turn::Done(call(connection, now)?, None));
        };
        link.turn(stream, connection, (call, state), hold, now)
    }

    /// The stream and its send queue keep the waker of the latest poll. The connection takes what
    /// the receive gave at once, so a call that ends now takes no bytes with it. Refuses when the
    /// driver refuses the receive or has no free timer.
    fn ready<T>(
        &mut self,
        cx: &mut Context<'_>,
        interest: Interest,
        timer: Pin<&mut Armed>,
        (_, slot): &mut (Option<T>, SlotWait),
    ) -> Result<bool, Error> {
        let Self {
            connection,
            stream,
            link,
        } = self;
        let Some(stream) = stream else {
            // The stream closed after the turn: the next turn gives the end of the call.
            return Ok(true);
        };
        if interest.input
            && let Poll::Ready(received) = stream.poll_recv_selected(cx)
        {
            // The peer can answer bytes that the connection does not know as taken.
            link.progress(stream, connection);
            match received {
                Ok(Ok(region)) if region.initialized() == 0 => {
                    link.reading = false;
                    connection.end_input();
                }
                Ok(Ok(region)) => link.give(connection, region),
                Ok(Err(_)) => link.fail(connection),
                // No task polls a local stream on another worker, so its driver ended.
                Err(refused) if refused.reason() == Reason::Resource => return Err(ENDED),
                Err(refused) => return Err(refusal(refused.reason())),
            }
            return Ok(true);
        }
        // The next turn reads the result of the queue, also its error.
        if interest
            .room
            .is_some_and(|len| pin!(stream.room(len)).poll(cx).is_ready())
            || interest
                .settled
                .is_some_and(|end| pin!(stream.settled(end)).poll(cx).is_ready())
        {
            return Ok(true);
        }
        if interest.verdict && connection.poll_verdict(cx).is_ready() {
            return Ok(true);
        }
        if interest.capacity && connection.capacity_wait().is_none_or(|wait| wait.poll(cx).is_ready()) {
            return Ok(true);
        }
        if !interest.slot {
            // A call that waits for no slot takes no turn from a call that waits.
            slot.end();
        } else if link.pools.poll_slot(cx, slot)? {
            return Ok(true);
        }
        interest
            .deadline
            .map_or(Ok(false), |deadline| expired(cx, deadline, timer.get_mut()))
    }

    fn settle(&mut self) -> bool {
        self.stream
            .as_ref()
            .is_some_and(|stream| self.link.progress(stream, &mut self.connection))
    }

    fn zero_copy(&self) -> ZeroCopy {
        let accepted = self.stream.as_ref().and_then(|stream| stream.accepted().ok());
        accepted.map_or_else(ZeroCopy::default, |accepted| ZeroCopy {
            uncopied_bytes: accepted.zero_copy_bytes,
            copied_bytes: accepted.copied_bytes,
        })
    }

    fn expired(cx: &mut Context<'_>, deadline: Deadline, timer: Pin<&mut Armed>) -> Result<bool, Error> {
        expired(cx, deadline, timer.get_mut())
    }

    /// The calls let the other tasks of the worker run after their bounded turns: rsasync has no
    /// budget of its own.
    fn proceed(_: &mut Context<'_>) -> Poll<()> {
        Poll::Ready(())
    }

    fn now() -> Instant {
        Clock.now()
    }

    /// The close cancels each operation of the stream, and the future ends after their ends.
    fn close(&mut self) -> impl Future<Output = Outstanding> + use<S, C> {
        let outstanding = self.connection.outstanding();
        let taken = self.take();
        async move {
            if let Some((stream, closing)) = taken {
                closed(stream, closing).await;
            }
            outstanding
        }
    }
}

impl<S: Tcp, C: Io> Share for Socket<S, C> {
    type Shared<X> = S::Rc<S::Cell<X>>;
    type Weak<X> = S::Weak<S::Cell<X>>;

    fn share<X>(value: X) -> Self::Shared<X> {
        S::rc(S::cell(value))
    }

    fn with<X, R>(shared: &Self::Shared<X>, f: impl FnOnce(&mut X) -> R) -> R {
        S::with(shared, f)
    }

    fn downgrade<X>(shared: &Self::Shared<X>) -> Self::Weak<X> {
        S::downgrade(shared)
    }

    fn upgrade<X>(weak: &Self::Weak<X>) -> Option<Self::Shared<X>> {
        S::upgrade(weak)
    }
}

/// Closes `stream` as `closing` says: with a half-close first after a clean release.
async fn closed<S: Tcp>(mut stream: S, closing: Closing) {
    if closing == Closing::Clean
        && let Ok(shutdown) = stream.shutdown_write()
    {
        shutdown.await;
    }
    // A close that the driver refuses closes at the drop of the stream, with no future.
    if let Ok(close) = stream.close() {
        close.await;
    }
}

/// How a stream closes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Closing {
    /// The connection released with each output: the write side shuts down after it.
    Clean,
    /// The write side shut down already, or the stream failed.
    Plain,
    /// Before the release, or with output that did not go: the close resets.
    Cut,
}

/// A timer of the worker of this thread, with the deadline that it serves.
pub(crate) type Armed = Option<(u64, Timer)>;

/// Whether `deadline` came: else `cx` wakes at it, through `timer`. Refuses as [`arm`] does.
pub(crate) fn expired(cx: &mut Context<'_>, deadline: Deadline, timer: &mut Armed) -> Result<bool, Error> {
    let at = deadline.instant().as_nanos();
    // A timer after the range of the timers of the worker fires early, so each fire looks at the
    // clock, and arms again. A timer that fires before `deadline` stays: the deadline of a busy
    // connection moves later at each wait, and only the fire arms the timer again.
    loop {
        if Clock.now().as_nanos() >= at {
            return Ok(true);
        }
        let armed = match timer {
            Some((armed, timer)) if *armed <= at => timer,
            _ => &mut timer.insert((at, arm(deadline)?)).1,
        };
        if Pin::new(armed).poll(cx).is_pending() {
            return Ok(false);
        }
        *timer = None;
    }
}

/// A timer of the worker of this thread at `deadline`, or at the end of the range of its timers.
fn arm(deadline: Deadline) -> Result<Timer, Error> {
    match timer(deadline) {
        Ok(timer) => Ok(timer),
        Err(TimerError::Storage(Storage::Range)) => {
            timer(Clock.deadline(TIMER_STEP)).map_err(|_| Error::new(Kind::Overload, "the worker has no free timer"))
        }
        Err(TimerError::Storage(Storage::Full)) => Err(Error::new(Kind::Overload, "the worker has no free timer")),
        Err(_) => Err(Error::new(
            Kind::Misuse,
            "the call runs on no worker with timers on the clock of the binding",
        )),
    }
}

/// The error of an operation that the driver refused for `reason`.
pub(crate) fn refusal(reason: Reason) -> Error {
    match reason {
        Reason::Operations | Reason::Queue | Reason::Resources | Reason::Budget | Reason::Allocation => Error::new(
            Kind::Overload,
            "the worker has no room for the operation of the stream: call again",
        ),
        Reason::Buffers => Error::new(
            Kind::Unsupported,
            "the worker has no receive buffers: build the runtime with `Builder::receive_buffers`",
        ),
        Reason::NoDriver => Error::new(
            Kind::Misuse,
            "no driver of rsasync runs on this thread: call the connection in a task of the runtime",
        ),
        _ => Error::new(
            Kind::Misuse,
            "the stream has another home: call it on the worker that made it",
        ),
    }
}

impl Link {
    /// The state of a new transport on `stream`, which it sets up with `TCP_NODELAY` and a send
    /// queue for output that is `bulk` or not.
    pub(crate) fn open<S: Tcp>(stream: &mut S, pools: Pools, bulk: bool) -> io::Result<Self> {
        stream.set_options(TcpOptions {
            no_delay: Some(true),
            ..TcpOptions::default()
        })?;
        let endpoint = Endpoint {
            peer: stream.peer_addr()?,
            local: stream.local_addr()?,
            ecn: Ecn::NotEct,
            segment: None,
        };
        stream
            .set_send_limits(send_limits(bulk))
            .map_err(|refused| match refused.reason() {
                Reason::Budget | Reason::Allocation => io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    "the runtime cannot give the memory of the send queue of the stream",
                ),
                Reason::Busy => io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "the stream has a send queue already: give the binding a stream with none",
                ),
                Reason::NoDriver => io::Error::new(
                    io::ErrorKind::NotFound,
                    "no driver of rsasync runs on this thread: make the connection in a task of the runtime",
                ),
                _ => io::Error::new(
                    io::ErrorKind::NotFound,
                    "another worker owns the stream: make the connection on the worker of the stream",
                ),
            })?;
        Ok(Self {
            endpoint,
            pools,
            held: None,
            admitted: 0,
            accepted: 0,
            full: None,
            reading: true,
            failed: false,
            shut: false,
        })
    }

    /// One turn of a call on `stream`, as [`Transport::turn`] says.
    fn turn<S: Tcp, C: Io, T>(
        &mut self,
        stream: &mut S,
        connection: &mut C,
        (call, (kept, slot)): (
            &mut impl FnMut(&mut C, Instant) -> Result<Option<T>, Error>,
            &mut (Option<T>, SlotWait),
        ),
        hold: Hold,
        now: Instant,
    ) -> Result<Turn<T, Interest>, Error> {
        // The call of this turn sees the bytes that the kernel took. Only another call that
        // waits needs one more turn for them.
        let mut moved = self.progress(stream, connection) && hold == Hold::Never;
        if let Some(region) = self.held.take() {
            self.give(connection, region);
            moved |= self.held.is_none();
        }
        // A value that waited gives no second call: the connection drives with no call, for
        // example through the TLS handshake that its plaintext waits for. A call that queued
        // output, or TLS plaintext for the seal, owes it to the queue.
        let given = match kept.take() {
            Some(value) => {
                connection.advance(now)?;
                Some((value, true))
            }
            None => {
                let before = output(connection);
                call(connection, now)?.map(|value| (value, output(connection) > before))
            }
        };
        // The call that waits seals and queues this output with that of each call before it, at
        // its next turn. With no interest, the shared record wakes it.
        if hold != Hold::Output
            && let Some((value, _)) = given
        {
            return Ok(Turn::Done(Some(value), None));
        }
        let before = (hold == Hold::Owner).then(|| connection.wait());
        self.send(stream, connection, slot)?;
        let wait = connection.wait();
        moved |= matches!(wait, Wait::Linger { .. }) && self.linger(stream, connection);
        if let Some((value, owes)) = given {
            if !owes || self.in_queue(connection) {
                return Ok(Turn::Done(Some(value), self.interest(connection, wait, true)));
            }
            // The output of the call cannot go: the call gives the failure, not its value.
            if self.failed {
                return Err(FAILED);
            }
            *kept = Some(value);
        } else if connection.release().is_some() {
            return Ok(Turn::Done(call(connection, now)?, None));
        }
        if moved || self.held.is_some() {
            return Ok(Turn::Now);
        }
        // No call waits for output to go. So a connection that waited only for input before the
        // send waits only for input after it: the seal asks for one more drive, which has no work,
        // and the next turn reads the bytes that the kernel took.
        let (wait, settles) = match before {
            Some(
                before @ Wait::Until {
                    blocked: Blocked::Input,
                    ..
                },
            ) if !matches!(wait, Wait::Ended(_)) && self.in_queue(connection) => (before, false),
            _ => (wait, true),
        };
        Ok(self.interest(connection, wait, settles).map_or(Turn::Now, Turn::Wait))
    }

    /// What the transport waits for, or `None` when the connection has work now. With `settles`,
    /// it also waits for the kernel to take the next byte.
    fn interest<C: Io>(&self, connection: &mut C, wait: Wait, settles: bool) -> Option<Interest> {
        let (input, verdict, deadline) = match wait {
            Wait::Now => return None,
            Wait::Until { blocked, deadline } => (blocked.reads(), blocked.polls(), deadline),
            Wait::Linger { deadline } => (true, false, Some(deadline)),
            Wait::Ended(_) => (false, false, None),
        };
        let capacity = connection.capacity_wait().is_some();
        Some(Interest {
            input: input && self.reading && self.held.is_none(),
            verdict,
            capacity,
            // TLS output that waits for capacity can also go into a slot.
            slot: capacity && self.pools.with(|pool| pool.acquire().is_err()) == Ok(true),
            room: self.full,
            // The next byte that the kernel takes moves the connection.
            settled: (settles && self.accepted < self.admitted).then(|| self.accepted + 1),
            deadline,
        })
    }

    /// Gives the connection the bytes that the kernel took since the last turn, with no system
    /// call. A failed write direction resets the connection. Gives whether the connection moved.
    fn progress<S: Tcp, C: Io>(&mut self, stream: &S, connection: &mut C) -> bool {
        if self.failed || self.accepted == self.admitted {
            return false;
        }
        let Ok(accepted) = stream.accepted() else {
            self.fail(connection);
            return true;
        };
        let moved = accepted.bytes > self.accepted;
        if moved {
            connection
                .accept_through(accepted.bytes)
                .expect("the kernel takes at most the bytes that the send queue took");
            self.accepted = accepted.bytes;
        }
        if accepted.error.is_some() {
            self.fail(connection);
            return true;
        }
        moved
    }

    /// Puts each output of the connection into the send queue, in stream order, until the queue
    /// has no room. A queue at rest sends the outputs of one call together. Refuses when the stream
    /// has another home.
    fn send<S: Tcp, C: Io>(&mut self, stream: &mut S, connection: &mut C, slot: &mut SlotWait) -> Result<(), Error> {
        if self.failed {
            return Ok(());
        }
        let (mut admitted, mut full) = (self.admitted, None);
        let refused = self.pools.pump(slot, |pool| {
            while let Some(first) = connection.output(pool) {
                let mut ids = [first.id; REGIONS_MAX as usize];
                let mut leases = <[Lease; REGIONS_MAX as usize]>::default();
                leases[0] = first.region;
                let mut count = 1;
                while count < leases.len()
                    && let Some(next) = connection.output(pool)
                {
                    (ids[count], leases[count]) = (next.id, next.region);
                    count += 1;
                }
                let (end, taken) = match stream.admit_vectored(&mut leases[..count]) {
                    Ok(end) => (Ok(end), count),
                    Err(refused) => (Err(refused.reason()), refused.into_inner()),
                };
                if taken > 0 {
                    admitted = connection
                        .admit(ids[taken - 1])
                        .expect("the connection offered each output that the queue took");
                }
                match end {
                    Ok(end) => assert_eq!(end, admitted, "the send queue and the connection count each byte"),
                    Err(reason) => {
                        connection
                            .ack(ids[count - 1], 0)
                            .expect("the connection offered each output that the queue refused");
                        if reason != Reason::Full {
                            return Some(reason);
                        }
                        full = Some(leases[taken].initialized());
                        return None;
                    }
                }
                // A batch with a free place took all output that was ready.
                if count < leases.len() {
                    return None;
                }
            }
            None
        })?;
        (self.admitted, self.full) = (admitted, full);
        match refused {
            None => Ok(()),
            // The failed direction gives its error and the bytes that went to the next progress.
            Some(Reason::Failed) => {
                self.progress(stream, connection);
                self.fail(connection);
                Ok(())
            }
            Some(reason) => Err(refusal(reason)),
        }
    }

    /// At the linger of the connection, after the kernel took each output, shuts down the write
    /// side one time, so the peer reads the end of the stream. Gives whether it did.
    fn linger<S: Tcp, C: Io>(&mut self, stream: &mut S, connection: &C) -> bool {
        if self.failed || self.shut || self.accepted < self.admitted || !connection.outstanding().is_empty() {
            return false;
        }
        // A dropped half-close still runs, after each send.
        self.shut = stream.shutdown_write().is_ok();
        self.shut
    }

    /// Whether the send queue took each output of the connection, also each record of the
    /// plaintext that a TLS connection took.
    fn in_queue<C: Io>(&self, connection: &C) -> bool {
        let outstanding = connection.outstanding();
        // The connection offers its regions in order, and the queue admitted each one.
        let admitted = outstanding.submitted.is_none() && outstanding.regions <= outstanding.admitted_regions;
        admitted && outstanding.unqueued_bytes == 0 && self.full.is_none()
    }

    /// Gives `region` to the connection, or holds it when the connection cannot take it now.
    fn give<C: Io>(&mut self, connection: &mut C, region: Backing) {
        let capacity = u64::try_from(region.capacity().saturating_sub(region.initialized())).unwrap_or(u64::MAX);
        self.held = connection.received(region, self.endpoint, capacity).err();
    }

    /// Records that the stream failed: the connection resets, and no byte comes or goes after it.
    fn fail<C: Io>(&mut self, connection: &mut C) {
        if !self.failed {
            self.failed = true;
            self.reading = false;
            connection.reset();
        }
    }

    /// How `stream`, the stream of `connection`, closes now. Before the release of `connection`,
    /// or with output that the kernel did not take, the close resets, so the peer cannot read the
    /// cut as the end of the data.
    fn closing<S: Tcp, C: Io>(&self, stream: &S, connection: &C) -> Closing {
        let released = connection.release().is_some() && connection.outstanding().is_empty();
        if !released {
            // A stream that refuses the option failed already, so its close sends no end either.
            let reset = TcpOptions {
                close: Some(Close::Reset),
                ..TcpOptions::default()
            };
            let _failed = stream.set_options(reset);
            Closing::Cut
        } else if self.shut || self.failed {
            Closing::Plain
        } else {
            Closing::Clean
        }
    }
}

/// The output bytes of `connection` that the transport did not accept: in its queue, and before it.
fn output<C: Io>(connection: &C) -> u64 {
    let outstanding = connection.outstanding();
    outstanding.bytes.strict_add(outstanding.unqueued_bytes)
}
