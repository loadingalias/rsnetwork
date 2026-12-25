//! The TLS stream: an encrypted, authenticated byte stream over TCP for a protocol other than HTTP,
//! for example a database wire protocol. It runs on the TLS path of HTTP, with the same trust, key
//! exchange, record layer, close, and backing rules, and no second record path.

use core::num::NonZeroUsize;
use core::task::{Context, Poll};
use core::time::Duration;

use rstypes::buffer::{Backing, Buffer as _, BufferMut, Lease, Pool, WriteLoan};
use rstypes::capacity::Budget;
use rstypes::time::{ClockDomain, Deadline, Instant};

use super::{ClientConfig, Closure, ExportError, Limits, Negotiated, ServerConfig, Tls};
use crate::body::{Consumer, Outcome, Part, Read};
use crate::drive::{
    AckError, ActionId, Blocked, CapacityWait, Endpoint, Error, Inbound, Kind, Outbound, Output, Outstanding, Progress,
    Received, Turn, misuse,
};
use crate::host::{Connection, Engine, Io, Wait};
use crate::link::{earliest, queues};

/// The limits of a TLS stream, which the caller sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamLimits {
    /// The limits of the TLS connection.
    pub tls: Limits,
    /// The regions that each queue of the stream holds.
    pub queue: NonZeroUsize,
    /// The most time from the first call of the stream to the end of the TLS handshake. `None`
    /// turns it off.
    pub handshake_timeout: Option<Duration>,
}

/// One TLS connection over TCP that carries a byte stream in each direction, with no I/O.
///
/// A binding, or the application in a [caller-driven host](crate::host), moves the ciphertext
/// with the same calls as a [`Connection`]: [`received`](Self::received) or
/// [`receive`](Self::receive), [`output`](Self::output) and [`ack`](Self::ack), and
/// [`wait`](Self::wait) to know when to call [`drive`](Self::drive) again. Each read also drives
/// the stream, and each [`output`](Self::output) seals the written bytes into records. The
/// application makes the calls of the stream:
///
/// - **Read.** [`read_into`](Self::read_into) copies the received bytes into regions that the
///   application admits, and [`next`](Self::next) gives them as views of the received regions,
///   with no copy. The end of the stream is an [`Outcome`]: `Complete` after the `close_notify`
///   of the peer, `Truncated` when the transport ended with no `close_notify`, and `Reset` after
///   a reset. Only `Complete` proves that no byte is lost.
/// - **Write.** [`write`](Self::write) queues a view of the region of the application, with no
///   copy. [`written`](Self::written) counts the bytes that the stream took, and
///   [`sent`](Self::sent) the bytes whose records the transport accepted, so a write that ends
///   early reports its exact progress.
/// - **Close.** [`finish`](Self::finish) ends only the bytes of this end: it sends
///   `close_notify` after the bytes that it took, and the stream still reads, for example the
///   reply to a request. [`close`](Self::close) ends the stream: it sends `close_notify`, if
///   none went, and reads no more.
/// - **Evidence.** [`negotiated`](Self::negotiated) gives the key-exchange group and the
///   authentication of the peer.
#[derive(Debug)]
pub struct Stream {
    connection: Connection<Tls<Raw>>,
    clock: ClockDomain,
    read: Consumer,
    timeout: Option<Duration>,
    /// The deadline of the TLS handshake, from the first call.
    handshake: Option<Deadline>,
    /// The bytes that the stream took.
    written: u64,
    /// The application closed the stream.
    closed: bool,
    /// The failure that ended the stream before its connection did.
    end: Option<Error>,
}

impl crate::client::proxy::Proxy {
    /// Opens a TLS byte stream through CONNECT or SOCKS5. The host connects to
    /// [`Self::endpoint`]. Use the operation deadline from before the proxy lookup. The origin
    /// uses `config`. Give `address` only to a SOCKS5 proxy with local resolution of a name.
    pub fn stream(
        &self,
        (authority, address): (crate::value::Authority<'_>, Option<core::net::IpAddr>),
        config: &ClientConfig,
        (http, limits): (crate::client::Limits, StreamLimits),
        deadline: Deadline,
        budget: &Budget,
    ) -> Result<Stream, Error> {
        let name = crate::client::proxy::server_name(authority)?;
        let mut stream = Stream::connect(config, &name, limits, deadline.instant().domain(), budget)?;
        stream.connection.tunnel(self, (authority, address), http, budget)?;
        stream.handshake = Some(deadline);
        Ok(stream)
    }
}

impl Stream {
    /// Makes the client end of a stream to the server `name`, a DNS name or an IP address, for a
    /// host whose clock is `clock`. The ClientHello is ready at once.
    ///
    /// Refuses as [`Tls::client`] does, and with [`Kind::Overload`] when `budget` cannot pay.
    pub fn connect(
        config: &ClientConfig,
        name: &str,
        limits: StreamLimits,
        clock: ClockDomain,
        budget: &Budget,
    ) -> Result<Self, Error> {
        let tls = Tls::client(
            config,
            name,
            Raw::default(),
            queues(limits.queue, budget)?,
            limits.tls,
            budget,
        )?;
        Self::new(tls, limits, clock, budget)
    }

    /// Makes the server end of a stream, for a host whose clock is `clock`.
    ///
    /// Refuses as [`Tls::server`] does, and with [`Kind::Overload`] when `budget` cannot pay.
    pub fn accept(
        config: &ServerConfig,
        limits: StreamLimits,
        clock: ClockDomain,
        budget: &Budget,
    ) -> Result<Self, Error> {
        let tls = Tls::server(
            config,
            Raw::default(),
            queues(limits.queue, budget)?,
            limits.tls,
            budget,
        )?;
        Self::new(tls, limits, clock, budget)
    }

    fn new(tls: Tls<Raw>, limits: StreamLimits, clock: ClockDomain, budget: &Budget) -> Result<Self, Error> {
        let (inbound, outbound) = queues(limits.queue, budget)?;
        Ok(Self {
            connection: Connection::new(tls, inbound, outbound, Some(clock))?,
            clock,
            read: Consumer::new(),
            timeout: limits.handshake_timeout,
            handshake: None,
            written: 0,
            closed: false,
            end: None,
        })
    }

    /// Drives the stream at `now`: the handshake and the close. Call it each time that
    /// [`wait`](Self::wait) says. A received part waits for a read, so the drive gives no part that
    /// nothing reads. [`output`](Io::output) seals the written bytes. Refuses as
    /// [`read_into`](Self::read_into) does.
    pub fn drive(&mut self, now: Instant) -> Result<(), Error> {
        self.live(now)?;
        while self.pump(now)? {}
        // Let the host send a pending TLS alert before reporting the terminal handshake error.
        self.connection.release().unwrap_or(Ok(()))
    }

    /// Copies the next received bytes into the free capacity of `region`, as many as fit, or
    /// gives the outcome of the stream after its last byte. [`Read::Wait`] means that no byte
    /// arrived: wait as [`wait`](Self::wait) says, and read again. Refuses with the error of the
    /// connection when it ended with one, and with [`Kind::Misuse`] for a time on another clock.
    pub fn read_into<B: BufferMut>(&mut self, now: Instant, region: &mut WriteLoan<B>) -> Result<Read<'_>, Error> {
        self.fill(now)?;
        Ok(self.read.read_into(region))
    }

    /// Gives the next received bytes as a view of their received region, with no copy, or the
    /// end of the stream with its outcome, or `None` when no byte arrived: wait as
    /// [`wait`](Self::wait) says, and call again. Refuses as [`read_into`](Self::read_into) does.
    pub fn next(&mut self, now: Instant) -> Result<Option<Part>, Error> {
        self.fill(now)?;
        Ok(match self.read.take() {
            Some(data) => Some(Part::Data(data)),
            None => self.read.outcome().cloned().map(Part::End),
        })
    }

    /// Queues `data` as the next bytes of the stream, with no copy: the stream takes a view of
    /// its own. Before the handshake completes, the bytes wait for it. The next
    /// [`output`](Io::output) seals them into records. Refuses with [`Kind::Overload`], and takes
    /// nothing, when the queue is full: send the output, and write again. Refuses with
    /// [`Kind::Misuse`] after [`close`](Self::close), and with [`Kind::Partial`] after the
    /// transport failed.
    pub fn write(&mut self, data: &Lease, now: Instant) -> Result<(), Error> {
        self.live(now)?;
        if self.closed {
            return Err(misuse("the stream is closed"));
        }
        if self.connection.engine().finished() {
            return Err(misuse("the stream ended its bytes"));
        }
        // The bytes cannot go after the transport failed.
        if self.connection.is_reset() {
            return Err(crate::drive::TRANSPORT_FAILED);
        }
        let plaintext = self.connection.parts().0.parts().1;
        plaintext
            .push_payload(data.clone())
            .map_err(|_| Error::new(Kind::Overload, "the output queue of the stream is full"))?;
        self.written = self.written.strict_add(data.initialized() as u64);
        Ok(())
    }

    /// The bytes that [`write`](Self::write) took.
    pub fn written(&self) -> u64 {
        self.written
    }

    /// The bytes of the stream whose records the transport accepted. A record counts when each
    /// of its bytes went, so the count is exact to whole records of at most 16 KiB.
    pub fn sent(&self) -> u64 {
        self.connection
            .engine()
            .sent(self.connection.queue().accepted().bytes)
            .bytes
    }

    /// Ends the bytes of this end at `now`, and keeps the reads (RFC 8446, section 6.1): the
    /// connection sends `close_notify` after the bytes that it took, and the peer reads a clean
    /// end. The stream still gives the bytes of the peer, to its end, for example the reply to a
    /// request. Send the output as [`wait`](Self::wait) says. A [`write`](Self::write) after it
    /// refuses with [`Kind::Misuse`], and an [`export`](Self::export) with
    /// [`ExportError::Closed`]. A second call does nothing. After the end of the peer,
    /// [`close`](Self::close) the stream to release it. Refuses as [`write`](Self::write) does.
    pub fn finish(&mut self, now: Instant) -> Result<(), Error> {
        self.live(now)?;
        if self.closed {
            return Err(misuse("the stream is closed"));
        }
        if self.connection.is_reset() {
            return Err(crate::drive::TRANSPORT_FAILED);
        }
        self.connection.parts().0.finish();
        self.pump(now).map(drop)
    }

    /// Ends the stream at `now`: the connection sends `close_notify` after the bytes that it
    /// took, if [`finish`](Self::finish) sent none, and reads no more. Drive it as
    /// [`wait`](Self::wait) says, send the rest of the output, and then
    /// [`release`](Self::release) the stream. A read after it ends `Outcome::Cancelled`, unless
    /// the peer closed first.
    pub fn close(&mut self, now: Instant) -> Result<(), Error> {
        self.live(now)?;
        self.closed = true;
        self.read.end(Outcome::Cancelled);
        self.connection.parts().0.parts().0.close = true;
        self.pump(now).map(drop)
    }

    /// The [`Negotiated`] facts, including the cipher suite, or `None` before the handshake completes.
    pub fn negotiated(&self) -> Option<Negotiated<'_>> {
        self.connection.engine().negotiated()
    }

    /// Derives `output.len()` bytes of keying material with `label` and `context` from the regular
    /// exporter of the stream, as [`Tls::export`] says.
    pub fn export(&self, label: &[u8], context: &[u8], output: &mut [u8]) -> Result<(), ExportError> {
        self.connection.export(label, context, output)
    }

    /// How the input of the peer ended, or `None` before its end.
    pub fn closure(&self) -> Option<Closure> {
        self.connection.engine().closure()
    }

    /// Refuses a call after the end of the stream, and a time on another clock.
    fn live(&mut self, now: Instant) -> Result<(), Error> {
        if now.domain() != self.clock {
            return Err(misuse("the time is not on the clock of the stream"));
        }
        if self.negotiated().is_some() {
            self.handshake = None;
        } else {
            if let Some(timeout) = self.timeout.take() {
                self.handshake = earliest(self.handshake, now.checked_add(timeout).ok().map(Deadline::at));
            }
            if self
                .handshake
                .is_some_and(|deadline| deadline.is_reached(now) == Ok(true))
            {
                if self.connection.engine().opening_tunnel() {
                    self.end.get_or_insert(crate::client::proxy::SETUP_DEADLINE);
                }
                self.end.get_or_insert(Error::new(
                    Kind::Deadline,
                    "the TLS handshake did not complete before its deadline",
                ));
            }
        }
        self.end.map_or(Ok(()), Err)
    }

    /// Drives the connection until the stream has received bytes or its end for a read, or until
    /// no event comes.
    fn fill(&mut self, now: Instant) -> Result<(), Error> {
        self.live(now)?;
        while self.read.wants_data() {
            if !self.pump(now)? {
                break;
            }
        }
        match self.connection.wait() {
            Wait::Ended(Err(error)) if self.read.wants_data() => Err(error),
            _ => Ok(()),
        }
    }

    /// Drives the connection one time, and takes its event. Gives whether it took one. The engine
    /// holds the received bytes while a part waits for a read, so each part that comes has a
    /// place.
    fn pump(&mut self, now: Instant) -> Result<bool, Error> {
        self.connection.parts().0.parts().0.hold = !self.read.wants_data();
        let Some(event) = self.connection.drive(Some(now))? else {
            return Ok(false);
        };
        match event {
            Event::Data(data) => {
                let taken = self.read.data(data);
                assert!(taken.is_ok(), "the stream drives only when the reader takes a part");
            }
            Event::End => {
                let outcome = match self.closure() {
                    Some(Closure::Notified) => Outcome::Complete(None),
                    Some(Closure::Reset) => Outcome::Reset(None),
                    Some(Closure::Unnotified) | None => Outcome::Truncated,
                };
                self.read.end(outcome);
            }
        }
        Ok(true)
    }
}

impl Io for Stream {
    type End = Result<(), Error>;

    /// Drives the stream as [`drive`](Stream::drive) does.
    fn advance(&mut self, now: Instant) -> Result<(), Error> {
        self.drive(now)
    }

    /// When to call again: now, when the transport gives what the stream waits for, at the
    /// deadline of the handshake, or never after the end.
    fn wait(&self) -> Wait {
        if let Some(error) = self.end {
            return Wait::Ended(Err(error));
        }
        match self.connection.wait() {
            Wait::Until { blocked, deadline } => Wait::Until {
                blocked,
                deadline: earliest(deadline, self.handshake),
            },
            wait => wait,
        }
    }

    fn receive(&mut self, received: Received) -> Result<(), Received> {
        self.connection.receive(received)
    }

    fn region(&mut self, pool: &mut Pool) -> Result<Option<Backing>, Error> {
        self.connection.region(pool)
    }

    fn received(&mut self, region: Backing, endpoint: Endpoint, capacity: u64) -> Result<(), Backing> {
        self.connection.received(region, endpoint, capacity)
    }

    /// Records that the transport gives no more bytes. With no `close_notify` before it, the
    /// stream ends `Outcome::Truncated`.
    fn end_input(&mut self) {
        self.connection.end_input();
    }

    /// The stream ends `Outcome::Reset`, and [`sent`](Self::sent) keeps the bytes that went.
    fn reset(&mut self) {
        self.connection.reset();
    }

    fn output(&mut self, pool: &mut Pool) -> Option<Output> {
        self.connection.output(pool)
    }

    fn ack(&mut self, id: ActionId, accepted: usize) -> Result<(), AckError> {
        self.connection.ack(id, accepted)
    }

    fn admit(&mut self, id: ActionId) -> Result<u64, AckError> {
        self.connection.admit(id)
    }

    fn accept_through(&mut self, end: u64) -> Result<(), AckError> {
        self.connection.accept_through(end)
    }

    fn outstanding(&self) -> Outstanding {
        self.connection.outstanding()
    }

    fn poll_verdict(&self, cx: &mut Context<'_>) -> Poll<()> {
        self.connection.poll_verdict(cx)
    }

    fn capacity_wait(&mut self) -> Option<&mut CapacityWait> {
        self.connection.capacity_wait()
    }

    /// Gives the end of the stream when it can drop: after its end, when the transport accepted
    /// each output. At the deadline of the handshake, it does not wait for the output. Gives
    /// `None` before that.
    fn release(&self) -> Option<Result<(), Error>> {
        self.end.map(Err).or_else(|| self.connection.release())
    }
}

/// The inner engine of a stream: it gives each plaintext region when it arrives, and then the end
/// of the input. Its output is the bytes that the stream queues.
#[derive(Debug, Default)]
pub(crate) struct Raw {
    /// The reader of the stream holds a part: give none.
    hold: bool,
    /// The end of the input went to the reader.
    ended: bool,
    /// The application closed the stream: the next turn is terminal.
    close: bool,
}

/// An event of the inner engine of a stream.
#[derive(Debug)]
pub(crate) enum Event {
    /// Received bytes: a view of a region of plaintext.
    Data(Lease),
    /// The end of the input.
    End,
}

impl Engine for Raw {
    type Event = Event;

    fn drive(&mut self, inbound: &mut Inbound, _: &mut Outbound, _: Option<Instant>) -> (Option<Event>, Turn) {
        if self.close {
            return (
                None,
                Turn {
                    progress: Progress::Terminal(Ok(())),
                    deadline: None,
                },
            );
        }
        let event = if self.hold {
            None
        } else if let Some(front) = inbound.take_front() {
            Some(Event::Data(front.region))
        } else if inbound.ended() && !self.ended {
            self.ended = true;
            Some(Event::End)
        } else {
            None
        };
        let progress = match event {
            Some(_) => Progress::Pending,
            None => Progress::Blocked(Blocked::Input),
        };
        (
            event,
            Turn {
                progress,
                deadline: None,
            },
        )
    }

    fn timed(&self) -> bool {
        false
    }

    fn capacity_wait(&mut self) -> Option<&mut CapacityWait> {
        None
    }
}
