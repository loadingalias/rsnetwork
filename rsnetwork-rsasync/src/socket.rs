//! One connection of the core on one TCP stream of rsasync, local or movable.
//!
//! The stream receives into the buffers that the kernel selects from the provided buffers of the
//! worker, and the connection takes each buffer with no copy. A call keeps one selected receive
//! while the connection waits for input, and a receive that waits holds no buffer. A call that
//! ends drops its receive with no cancel, and the next call takes the bytes that came: on io_uring
//! the receive of a local stream is one multishot receive, and a movable stream keeps the receive
//! that its task dropped, also on another worker.
//!
//! Each output goes into the send queue of the stream (rsasync R419), at once and in stream order.
//! A driver of rsasync sends the queue, also while no call runs, and the connection learns the
//! exact prefix that the kernel took from the queue, with no system call. So a write returns when
//! the queue took its output, and a call waits for the kernel only when the connection has no room.

use core::future::poll_fn;
use core::num::{NonZeroU16, NonZeroUsize};
use core::pin::{Pin, pin};
use core::task::{Context, Poll, Waker};
use std::io;

use rsasync::buffer::{Backing, Buffer as _, BufferMut as _};
use rsasync::driver::{Close, Reason, SendLimits, TcpOptions};
use rsasync::task::{TimerRefused, timer};
use rsasync::timer::{Refused as Storage, Timer};
use rsnetwork::drive::{ActionId, Blocked, Ecn, Endpoint, Error, Kind, Outstanding};
use rsnetwork::host::{Io, Pools, Wait};
use rsnetwork::time::{Deadline, Instant};

use crate::Clock;
use crate::tcp::Tcp;
use crate::tcp::sealed::{Read, Write};

/// The refusal of a wait that no event of the stream or the clock can end.
const CAPACITY: Error = Error::new(
    Kind::Overload,
    "the connection waits for capacity: drop the views of its received bytes, and call again",
);

/// The refusal of a call after the close of the stream.
const CLOSED: Error = Error::new(Kind::Misuse, "the stream closed");

/// The refusal of a call whose output did not go into the send queue before the stream failed.
const FAILED: Error = Error::new(
    Kind::Partial,
    "the transport failed: the connection sends no more bytes",
);

/// The refusal of an operation when the worker of its driver stopped.
const ENDED: Error = Error::new(Kind::Cancelled, "the worker of the stream stopped");

/// The turns of one poll of a call that does not wait. Then the call lets the other tasks of the
/// worker run, and goes on in its next poll.
const TURNS_PER_POLL: u32 = 32;

/// The longest wait of one timer: a deadline after the range of the timers of the worker waits
/// in steps of this length.
const TIMER_STEP: core::time::Duration = core::time::Duration::from_secs(60 * 60);

/// The send queue of each stream. The connection bounds the bytes of its output, so the queue
/// bounds only its places: an output that finds each place in use waits for the kernel. Each
/// place costs 96 bytes of the budget of the runtime.
const SEND_LIMITS: SendLimits = SendLimits {
    regions: NonZeroU16::new(16).expect("not zero"),
    bytes: NonZeroUsize::MAX,
};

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

/// What a selected receive gave.
enum Received {
    Region(Backing),
    End,
    /// The stream failed, for example with a reset of the peer.
    Failed,
    /// The receive did not run: the call gives this error.
    Refused(Error),
}

/// The receive direction of one call, which the call asks for one receive at a time, and the
/// result of the last receive.
#[derive(Default)]
struct Receiving {
    /// The call asks for one receive.
    ask: bool,
    /// The receive runs: it was asked, and gave nothing yet.
    runs: bool,
    received: Option<Received>,
}

/// What one turn of a call gave.
enum Turn<T> {
    /// The call gave its value, or `None` after the release.
    Done(Option<T>),
    /// Turn again now: bytes moved, or the connection has more work.
    Now,
    /// Wait for an event of the stream that the turn registered, or until the deadline.
    Wait(Option<Deadline>),
}

impl<S: Tcp, C: Io> Socket<S, C> {
    /// Binds `connection`, a connection of the core on the domain of the [`Clock`], to `stream`,
    /// a connected TCP stream: of the local worker of this thread, or movable. It sets
    /// `TCP_NODELAY`, because each output region is its own send. `pools` give the regions that
    /// TLS seals its records into, from the pool of the worker of each call.
    ///
    /// Refuses with the error of the stream when it cannot set the option or read its two
    /// addresses. Refuses with an error of the kind `OutOfMemory` when the runtime cannot give the
    /// memory of the send queue of the stream, `AlreadyExists` when the stream has a send queue
    /// already, and `NotFound` when no driver of this thread can own the queue.
    pub fn new(connection: C, mut stream: S, pools: Pools) -> io::Result<Self> {
        let link = Link::open(&mut stream, pools)?;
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
    /// the stream received bytes, the kernel took output that the connection waits for, or the
    /// next deadline. Gives `None` when the connection released, and a call after the release
    /// gave `None` too.
    ///
    /// After the call that gives the value, its output goes into the send queue of the stream,
    /// with no wait. After a bounded number of turns with no wait, it lets the other tasks of the
    /// worker run. Refuses with the error of `call` or of the stream, and with
    /// [`Kind::Overload`] when the connection waits only for capacity, which no event of the
    /// stream gives back: drop the views of its received bytes, and call again.
    ///
    /// Drop the future to stop waiting: the connection keeps its state, and the next call goes
    /// on from it.
    pub async fn until<T>(
        &mut self,
        mut call: impl FnMut(&mut C, Instant) -> Result<Option<T>, Error>,
    ) -> Result<Option<T>, Error> {
        let Self {
            connection,
            stream,
            link,
        } = self;
        let stream = stream.as_mut().ok_or(CLOSED)?;
        drive(stream, &mut (link, connection), &mut call).await
    }

    /// Moves the bytes of the connection until its release: its end, after the kernel took each
    /// output. Gives the end of the connection. It gives the connection no time, so it is only
    /// for a connection whose release waits for no deadline, for example a client after its close.
    pub(crate) async fn release(&mut self) -> Result<C::End, Error> {
        let released = self.until(|connection, _| Ok(connection.release())).await?;
        released.ok_or(Error::new(Kind::Misuse, "the connection released with no end"))
    }

    /// Closes the stream, and gives the output of the connection that the kernel did not take.
    ///
    /// After the release of a connection with no such output, the stream shuts down its write side
    /// after the last output, so the peer reads each byte and the end of the stream, also while
    /// another descriptor holds the socket open. Else the close resets the connection, so the peer
    /// cannot read the cut as the end of the data. Then the close cancels each operation of the
    /// stream and waits for their ends.
    pub async fn close(mut self) -> Outstanding {
        let outstanding = self.connection.outstanding();
        if let Some(stream) = self.stream.take() {
            let closing = self.link.closing(&stream, &self.connection);
            closed(stream, closing).await;
        }
        outstanding
    }
}

impl<S: Tcp, C: Io> Drop for Socket<S, C> {
    fn drop(&mut self) {
        // The drop of the stream closes it at its home, with no future.
        if let Some(stream) = &self.stream {
            self.link.closing(stream, &self.connection);
        }
    }
}

/// Closes `stream` as `closing` says: with a half-close first after a clean release.
pub(crate) async fn closed<S: Tcp>(mut stream: S, closing: Closing) {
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
pub(crate) enum Closing {
    /// The connection released with each output: the write side shuts down after it.
    Clean,
    /// The write side shut down already, or the stream failed.
    Plain,
    /// Before the release, or with output that did not go: the close resets.
    Cut,
}

/// The connection of a call and the state of its transport, which the call reaches in each of
/// its polls, so that another handle can change the connection between two polls.
pub(crate) trait Parts<C: Io> {
    /// Calls `f` with the state of the transport and the connection.
    fn with<R>(&mut self, f: impl FnOnce(&mut Link, &mut C) -> R) -> R;

    /// Records that the call waits: a handle that changes the connection then wakes `waker`.
    fn wait(&mut self, waker: &Waker);
}

impl<C: Io> Parts<C> for (&mut Link, &mut C) {
    fn with<R>(&mut self, f: impl FnOnce(&mut Link, &mut C) -> R) -> R {
        f(self.0, self.1)
    }

    fn wait(&mut self, _: &Waker) {}
}

/// Calls `call` until it gives a value, on `stream`, as [`Socket::until`] says.
pub(crate) async fn drive<S: Tcp, C: Io, T>(
    stream: &mut S,
    parts: &mut impl Parts<C>,
    call: &mut impl FnMut(&mut C, Instant) -> Result<Option<T>, Error>,
) -> Result<Option<T>, Error> {
    let (read, mut write) = stream.split();
    let (mut read, mut receiving) = (Some(read), Receiving::default());
    // The receive lives across the polls of the call, so its waker stays with the stream. It
    // holds the read half while it runs, and gives it back with its result.
    let mut receiver = pin!(idle(receive::<S::Read<'_>>));
    let mut wake: Option<(u64, Timer)> = None;
    // The value of a call whose output waits for room in the send queue.
    let mut kept = None;
    poll_fn(|cx| {
        let mut turns = 0;
        loop {
            poll_receive(receiver.as_mut(), (&mut read, &mut receiving), cx);
            let turn = parts.with(|link, connection| {
                link.turn(
                    &mut write,
                    &mut receiving,
                    connection,
                    cx,
                    (call, &mut kept),
                    Clock.now(),
                )
            });
            // The turn gave the connection each result of the receive, so a call that ends here
            // takes no received bytes with it. A receive that still runs stays with the stream,
            // and the next call takes it over. A poll of it now could end it on its home worker,
            // and its region would drop with this call.
            let wait = match turn? {
                Turn::Done(value) => return Poll::Ready(Ok(value)),
                Turn::Now => None,
                Turn::Wait(deadline) => Some(deadline),
            };
            // A receive that the turn asked for starts now. A result that came goes to the
            // connection in the next turn, before the call can wait or end.
            if receiving.ask {
                receiving.ask = false;
                let read = read.take().expect("no receive runs: the call holds the read half");
                receiver.set(Some(receive(read)));
            }
            poll_receive(receiver.as_mut(), (&mut read, &mut receiving), cx);
            if receiving.received.is_some() {
                continue;
            }
            let Some(deadline) = wait else {
                turns += 1;
                if turns < TURNS_PER_POLL {
                    continue;
                }
                cx.waker().wake_by_ref();
                return Poll::Pending;
            };
            if let Some(deadline) = deadline {
                let at = deadline.instant().as_nanos();
                if wake.as_ref().is_none_or(|(armed, _)| *armed != at) {
                    wake = Some((at, arm(deadline)?));
                }
                if wake
                    .as_mut()
                    .is_some_and(|(_, timer)| Pin::new(timer).poll(cx).is_ready())
                {
                    wake = None;
                    continue;
                }
            }
            parts.wait(cx.waker());
            return Poll::Pending;
        }
    })
    .await
}

/// One selected receive of `read`, which gives the read half back with what it received.
async fn receive<R: Read>(mut read: R) -> (R, Received) {
    let received = match read.recv_selected() {
        Ok(receive) => match receive.await {
            Some(Ok(region)) if region.initialized() == 0 => Received::End,
            Some(Ok(region)) => Received::Region(region),
            Some(Err(_)) => Received::Failed,
            None => Received::Refused(ENDED),
        },
        Err(refused) => Received::Refused(refusal(refused.reason())),
    };
    (read, received)
}

/// No receive yet, of the type of the receives of `start`.
const fn idle<R, F>(_start: fn(R) -> F) -> Option<F> {
    None
}

/// Polls the receive that runs in `receiver`. When it ended, its read half goes back to `read`,
/// and its result to `receiving`.
fn poll_receive<R, F: Future<Output = (R, Received)>>(
    mut receiver: Pin<&mut Option<F>>,
    (read, receiving): (&mut Option<R>, &mut Receiving),
    cx: &mut Context<'_>,
) {
    let Some(receive) = receiver.as_mut().as_pin_mut() else {
        return;
    };
    if let Poll::Ready((half, received)) = receive.poll(cx) {
        receiver.set(None);
        *read = Some(half);
        receiving.runs = false;
        receiving.received = Some(received);
    }
}

/// A timer of the worker of this thread at `deadline`, or at the end of the range of its timers.
pub(crate) fn arm(deadline: Deadline) -> Result<Timer, Error> {
    match timer(deadline) {
        Ok(timer) => Ok(timer),
        Err(TimerRefused::Storage(Storage::Range)) => {
            timer(Clock.deadline(TIMER_STEP)).map_err(|_| Error::new(Kind::Overload, "the worker has no free timer"))
        }
        Err(TimerRefused::Storage(Storage::Full)) => Err(Error::new(Kind::Overload, "the worker has no free timer")),
        Err(_) => Err(Error::new(
            Kind::Misuse,
            "the call runs on no worker with timers on the clock of the binding",
        )),
    }
}

/// The error of an operation that the driver refused for `reason`.
fn refusal(reason: Reason) -> Error {
    match reason {
        Reason::Operations | Reason::Queue | Reason::Budget | Reason::Allocation => Error::new(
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
    /// queue.
    pub(crate) fn open<S: Tcp>(stream: &mut S, pools: Pools) -> io::Result<Self> {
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
            .set_send_limits(SEND_LIMITS)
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

    /// One turn of a call: it gives the connection what the stream gave, calls `call`, puts the
    /// output into the send queue, and, when nothing moved, registers `cx` for each event that
    /// the connection waits for.
    ///
    /// A call that gave its value with output that the send queue has no room for keeps the value
    /// in `kept`, and gives it when the queue took that output: a write returns when rsasync owns
    /// its bytes. A call that queued no output, such as a read, gives its value at once.
    fn turn<C: Io, T>(
        &mut self,
        stream: &mut impl Write,
        receiving: &mut Receiving,
        connection: &mut C,
        cx: &mut Context<'_>,
        (call, kept): (
            &mut impl FnMut(&mut C, Instant) -> Result<Option<T>, Error>,
            &mut Option<T>,
        ),
        now: Instant,
    ) -> Result<Turn<T>, Error> {
        let mut moved = self.progress(stream, connection);
        if let Some(region) = self.held.take() {
            self.give(connection, region);
            moved |= self.held.is_none();
        }
        if let Some(received) = receiving.received.take() {
            moved = true;
            match received {
                Received::Region(region) => self.give(connection, region),
                Received::End => {
                    self.reading = false;
                    connection.end_input();
                }
                Received::Failed => self.fail(connection),
                Received::Refused(error) => return Err(error),
            }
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
        self.send(stream, connection)?;
        if let Some((value, owes)) = given {
            if !owes || self.in_queue(connection) {
                return Ok(Turn::Done(Some(value)));
            }
            // The output of the call cannot go: the call gives the failure, not its value.
            if self.failed {
                return Err(FAILED);
            }
            *kept = Some(value);
        } else {
            moved |= self.linger(stream, connection);
            if connection.release().is_some() {
                return Ok(Turn::Done(call(connection, now)?));
            }
        }
        if moved || self.held.is_some() {
            return Ok(Turn::Now);
        }
        let deadline = match connection.wait() {
            Wait::Now => return Ok(Turn::Now),
            Wait::Until { deadline, .. } => deadline,
            Wait::Linger { deadline } => Some(deadline),
            Wait::Ended(_) => None,
        };
        // Each event that the connection waits for registers `cx`. One that is ready now moves.
        let mut waits = false;
        if self.wants_input(connection) {
            // The call starts the receive after the turn.
            if !core::mem::replace(&mut receiving.runs, true) {
                receiving.ask = true;
            }
            waits = true;
        }
        if let Some(len) = self.full {
            match pin!(stream.room(len)).poll(cx) {
                Poll::Ready(result) => {
                    self.full = None;
                    if result.is_err() {
                        self.fail(connection);
                    }
                    return Ok(Turn::Now);
                }
                Poll::Pending => waits = true,
            }
        }
        if self.accepted < self.admitted {
            // The next byte that the kernel takes moves the connection.
            if pin!(stream.settled(self.accepted + 1)).poll(cx).is_ready() {
                return Ok(Turn::Now);
            }
            waits = true;
        }
        if !waits && deadline.is_none() {
            return Err(CAPACITY);
        }
        Ok(Turn::Wait(deadline))
    }

    /// Gives the connection the bytes that the kernel took since the last turn, with no system
    /// call. A failed write direction resets the connection. Gives whether the connection moved.
    fn progress<C: Io>(&mut self, stream: &impl Write, connection: &mut C) -> bool {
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
    /// has no room. Refuses when the stream has another home.
    fn send<C: Io>(&mut self, stream: &mut impl Write, connection: &mut C) -> Result<(), Error> {
        if self.failed {
            return Ok(());
        }
        let (mut admitted, mut full) = (self.admitted, None);
        let refused = self.pools.with(|pool| {
            while let Some(output) = connection.output(pool) {
                let len = output.region.initialized();
                match stream.admit(output.region) {
                    Ok(end) => {
                        let counted = connection
                            .admit(output.id)
                            .expect("the connection offered the output that the queue took");
                        assert_eq!(end, counted, "the send queue and the connection count each byte");
                        admitted = end;
                    }
                    Err(refused) => {
                        ack(connection, output.id, 0);
                        if refused.reason() == Reason::Full {
                            full = Some(len);
                            return None;
                        }
                        return Some(refused.reason());
                    }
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
    fn linger<C: Io>(&mut self, stream: &mut impl Write, connection: &C) -> bool {
        if self.failed
            || self.shut
            || self.accepted < self.admitted
            || !matches!(connection.wait(), Wait::Linger { .. })
            || !connection.outstanding().is_empty()
        {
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

    /// Whether the connection waits for input that the stream can give.
    fn wants_input<C: Io>(&self, connection: &C) -> bool {
        self.reading
            && self.held.is_none()
            && matches!(
                connection.wait(),
                Wait::Until {
                    blocked: Blocked::Input,
                    ..
                } | Wait::Linger { .. }
            )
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
    pub(crate) fn closing<S: Tcp, C: Io>(&self, stream: &S, connection: &C) -> Closing {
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

/// Acknowledges that the stream accepted the first `sent` bytes of output `id`.
fn ack<C: Io>(connection: &mut C, id: ActionId, sent: usize) {
    connection
        .ack(id, sent)
        .expect("the stream accepts at most the bytes of the output that it took");
}
