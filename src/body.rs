//! The body model of the core, which each protocol shares: the terminal outcome of a body, its
//! trailers, a consumer that reads a body into regions of the caller, bounded collection, and the
//! bodies that a sender gives.
//!
//! An engine gives a received body as views of the received regions and then its [`Outcome`].
//! Only [`Outcome::Complete`] makes the bytes a complete value: a body that ends any other way
//! stays a part. The application can keep the views, which costs no copy, or a [`Consumer`] can
//! copy them into regions that the caller admits. Collection into one region is an explicit,
//! bounded operation: no hidden buffer exists.
//!
//! ```
//! use rsnetwork::body::{Collect, Consumer, Outcome};
//! use rsnetwork::buffer::{Lease, WriteLoan};
//!
//! // The engine gave two parts of a body, and then its end.
//! let mut consumer = Consumer::new();
//! let mut region = WriteLoan::new(Vec::with_capacity(16));
//! consumer.data(Lease::from(b"hello, ".to_vec())).expect("no bytes wait");
//! assert!(matches!(consumer.collect(&mut region), Collect::More));
//! consumer.data(Lease::from(b"world".to_vec())).expect("no bytes wait");
//! consumer.end(Outcome::Complete(None));
//!
//! // The body is complete only now: after its last byte and its outcome.
//! assert!(matches!(consumer.collect(&mut region), Collect::Complete(None)));
//! assert_eq!(region.filled(), b"hello, world");
//! ```

use core::fmt;

use rstypes::buffer::{Buffer as _, BufferMut, Lease, WriteLoan};
use rstypes::capacity::{Budget, Permit};

use crate::drive::{Error, Kind};

use crate::message::{Fields, Marks};
use crate::watch::Ends;

/// The terminal outcome of a body. Only `Complete` makes the bytes a complete value.
#[derive(Clone, Debug)]
pub enum Outcome {
    /// The body ended as its framing says: at its length, after its last chunk and its trailers,
    /// or at the end of input when the end of input delimits it.
    Complete(Option<Trailers>),
    /// The input ended inside a body with a length or with chunked framing (EOF).
    Truncated,
    /// The peer reset the stream or the connection, with the code of a protocol that has one.
    Reset(Option<u64>),
    /// The application cancelled the body, or this end could not keep it: its budget or its
    /// allocator refused the storage of a part.
    Cancelled,
    /// The framing of the body broke the rules of its protocol.
    Malformed,
}

/// A part of a body that a read gives with no copy: bytes of a received region, or the end.
#[derive(Clone, Debug)]
pub enum Part {
    /// Bytes of the body: a view of a received region, with no copy.
    Data(Lease),
    /// The end of the body, with its outcome. Only `Outcome::Complete` makes the body complete.
    End(Outcome),
}

/// The trailer section of a body: a view of its field lines in the received region.
#[derive(Clone)]
pub struct Trailers {
    /// The field lines, each with its CR LF. The decoder checked each of them.
    pub(crate) lines: Lease,
    pub(crate) marks: Marks,
}

impl Trailers {
    /// The trailer fields, in their received order.
    pub fn fields(&self) -> Fields<'_> {
        Fields {
            block: self.lines.bytes(),
            known_remaining: 0,
            marks: self.marks,
        }
    }
}

impl fmt::Debug for Trailers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Trailers").finish_non_exhaustive()
    }
}

/// Reads one body into regions that the caller admits, with its terminal outcome.
///
/// The consumer holds at most one waiting part. It takes the next part only after
/// [`read_into`](Self::read_into) copied the waiting one, so the regions of the caller pace the
/// body. Each copy goes straight from the received region into the caller's region, and the
/// caller's [`WriteLoan`] records its exact extent. The outcome shows only after the last waiting
/// byte, so the body is complete only after its bytes, its trailers, and its outcome.
#[derive(Default)]
pub struct Consumer {
    /// The part whose bytes wait for a read.
    waiting: Option<Lease>,
    outcome: Option<Outcome>,
    /// The [`Inflow`] has parts that come before the outcome.
    more: bool,
    /// A read gave the outcome.
    given: bool,
    /// The body bytes that the consumer copied or gave so far.
    delivered: u64,
    ends: Ends,
}

/// What [`Consumer::read_into`] did.
#[derive(Debug)]
pub enum Read {
    /// It copied this many bytes into the region.
    Bytes(usize),
    /// Bytes wait, and the region has no free capacity: give another region.
    Full,
    /// No byte waits: give the next part of the body.
    Wait,
    /// The body ended with this outcome after its last byte.
    Done(Outcome),
}

impl Read {
    /// The result of a read that ended, or `None` for [`Wait`](Self::Wait): a binding waits for the next part then.
    pub(crate) fn ended(self) -> Option<Self> {
        (!matches!(self, Self::Wait)).then_some(self)
    }
}

/// What [`Consumer::collect`] found.
#[derive(Clone, Debug)]
pub enum Collect {
    /// The region holds each byte so far: give the next part of the body.
    More,
    /// The region holds the whole body, which is a complete value with these trailers.
    Complete(Option<Trailers>),
    /// The body is longer than the region. The region holds its first `collected` bytes, and the
    /// rest waits in the consumer.
    TooLarge {
        /// The body bytes that the region holds.
        collected: u64,
    },
    /// The body ended with an outcome that is not complete. The region holds the bytes that
    /// arrived, which are not a complete value.
    Interrupted(Outcome),
}

impl Collect {
    /// The result of a collect that ended, or `None` for [`More`](Self::More): a binding waits
    /// for the next part then.
    pub fn ended(self) -> Option<Self> {
        (!matches!(self, Self::More)).then_some(self)
    }
}

impl Consumer {
    /// Makes a consumer of one body.
    pub const fn new() -> Self {
        Self {
            waiting: None,
            outcome: None,
            more: false,
            given: false,
            delivered: 0,
            ends: Ends::NONE,
        }
    }

    /// Takes the next part of the body: a view of a received region. Gives it back while the
    /// bytes of the part before it wait, and after the end: read first.
    pub fn data(&mut self, data: Lease) -> Result<(), Lease> {
        if self.waiting.is_some() || self.outcome.is_some() {
            return Err(data);
        }
        if data.initialized() > 0 {
            self.waiting = Some(data);
        }
        Ok(())
    }

    /// Takes the terminal outcome of the body. The first outcome stays: a later one changes
    /// nothing.
    pub fn end(&mut self, outcome: Outcome) {
        self.outcome.get_or_insert(outcome);
        self.tell();
    }

    /// Ends the body because its reader left: the bytes that wait drop.
    pub(crate) fn cancel(&mut self) {
        self.waiting = None;
        self.end(Outcome::Cancelled);
    }

    /// Gives the end of the body to the hook through `ends`: now, when no byte waits before it, or
    /// after the last byte that the application reads.
    pub(crate) fn watch(&mut self, ends: Ends) {
        self.ends = ends;
        self.tell();
    }

    /// Copies the waiting bytes into the free capacity of `region`, as many as fit.
    pub fn read_into<B: BufferMut>(&mut self, region: &mut WriteLoan<B>) -> Read {
        self.read_with(|bytes| region.fill_from(bytes))
    }

    /// Copies the waiting bytes with `fill`, which gives how many it took, as
    /// [`read_into`](Self::read_into) does: also for a reader that has a slice, such as the read
    /// traits of a runtime.
    pub(crate) fn read_with(&mut self, fill: impl FnOnce(&[u8]) -> usize) -> Read {
        if let Some(waiting) = &mut self.waiting {
            let copied = fill(waiting.bytes());
            if copied == 0 {
                return Read::Full;
            }
            if waiting.narrow(copied..).is_none_or(|()| waiting.initialized() == 0) {
                self.waiting = None;
            }
            self.delivered += copied as u64;
            self.tell();
            return Read::Bytes(copied);
        }
        self.finish().map_or(Read::Wait, Read::Done)
    }

    /// Collects the waiting bytes into `region`, and the outcome after them. The free capacity of
    /// `region` is the bound of the collection.
    ///
    /// Call it after each part. It gives [`Collect::Complete`] only for a complete body. A body
    /// past the bound refuses with [`Collect::TooLarge`], and the region keeps its first bytes.
    pub fn collect<B: BufferMut>(&mut self, region: &mut WriteLoan<B>) -> Collect {
        loop {
            match self.read_into(region) {
                Read::Bytes(_) => {}
                Read::Full => {
                    return Collect::TooLarge {
                        collected: self.delivered,
                    };
                }
                Read::Wait => return Collect::More,
                Read::Done(Outcome::Complete(trailers)) => return Collect::Complete(trailers),
                Read::Done(outcome) => return Collect::Interrupted(outcome),
            }
        }
    }

    /// Whether the consumer takes the next part of the body: no byte waits, and the body has not
    /// ended. Then [`read_into`](Self::read_into) gives [`Read::Wait`].
    pub fn wants_data(&self) -> bool {
        self.waiting.is_none() && self.outcome.is_none()
    }

    /// Takes the waiting bytes as a view of their received region, with no copy, or gives `None`
    /// when no byte waits.
    pub fn take(&mut self) -> Option<Lease> {
        self.take_at_most(usize::MAX)
    }

    /// Takes at most `max` waiting bytes as [`take`](Self::take) does. The rest waits.
    pub(crate) fn take_at_most(&mut self, max: usize) -> Option<Lease> {
        let mut waiting = self.waiting.take()?;
        if waiting.initialized() > max {
            self.waiting = waiting.view(max..);
            waiting.narrow(..max)?;
        }
        self.delivered += waiting.initialized() as u64;
        self.tell();
        Some(waiting)
    }

    /// The terminal outcome of the body, after its last waiting byte, or `None` before it.
    pub fn outcome(&self) -> Option<&Outcome> {
        self.outcome.as_ref().filter(|_| self.waiting.is_none() && !self.more)
    }

    /// Gives the outcome to the hook, when no byte waits before it.
    fn tell(&mut self) {
        if self.waiting.is_none()
            && !self.more
            && let Some(outcome) = &self.outcome
        {
            self.ends.ended(outcome);
        }
    }

    /// Gives the outcome to the application.
    fn finish(&mut self) -> Option<Outcome> {
        let outcome = self.outcome().cloned();
        self.given = outcome.is_some();
        outcome
    }

    /// Takes the waiting bytes as [`take`](Self::take) does, or gives the outcome after them, or
    /// `None` when neither is ready.
    pub(crate) fn next(&mut self) -> Option<Part> {
        self.next_at_most(usize::MAX)
    }

    /// Gives at most `max` waiting bytes, or the outcome after them, as [`next`](Self::next) does.
    pub(crate) fn next_at_most(&mut self, max: usize) -> Option<Part> {
        match self.take_at_most(max) {
            Some(data) => Some(Part::Data(data)),
            None => self.finish().map(Part::End),
        }
    }

    /// Whether a read gave the outcome to the application.
    pub(crate) fn given(&self) -> bool {
        self.given
    }

    /// The body bytes that the consumer copied or gave so far.
    pub fn delivered(&self) -> u64 {
        self.delivered
    }
}

impl fmt::Debug for Consumer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Consumer")
            .field("waiting", &self.waiting.as_ref().map(|waiting| waiting.initialized()))
            .field("outcome", &self.outcome)
            .field("delivered", &self.delivered)
            .finish()
    }
}

/// A body to send.
#[derive(Clone)]
pub enum Body {
    /// No body.
    Empty,
    /// Each byte now, in one region. A sender can send it again, for example after a redirect.
    Buffered(Lease),
    /// Bytes that the application produces once, in their order, with their length if it knows
    /// it. A sender cannot send them again.
    OneShot {
        /// The length of the body, if the application knows it before the first byte.
        length: Option<u64>,
    },
}

impl Body {
    /// The length of the body, if it is known before its first byte.
    pub fn length(&self) -> Option<u64> {
        match self {
            Self::Empty => Some(0),
            Self::Buffered(bytes) => Some(bytes.initialized() as u64),
            Self::OneShot { length } => *length,
        }
    }

    /// Whether a sender can send the body again, for example after a redirect or for a retry.
    pub fn replayable(&self) -> bool {
        match self {
            Self::Empty | Self::Buffered(_) => true,
            Self::OneShot { .. } => false,
        }
    }
}

impl fmt::Debug for Body {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Body")
            .field("length", &self.length())
            .field("replayable", &self.replayable())
            .finish()
    }
}

/// The most received parts that one stream keeps as views of their received regions. A part
/// after them is copied into one charged buffer of the stream. Thus a peer that sends many small
/// parts makes the stream hold no more than its receive window, and a slow reader keeps at most
/// this many received regions of its connection.
const VIEWS: u8 = 4;

/// The received body of one stream of a multiplexed connection, HTTP/2 or QUIC: views of the
/// received regions in their order, then the bytes that the views had no place for, and the
/// consumer that gives them to the application.
///
/// The credit of a byte goes back to the peer when the application read it, through the
/// consumer, so the peer sends at most the receive window ahead of the application.
#[derive(Debug, Default)]
pub(crate) struct Inflow {
    consumer: Consumer,
    views: [Option<Lease>; VIEWS as usize],
    /// The first view, in the ring of `views`, and the number of views.
    first: u8,
    count: u8,
    /// The bytes after the views, and the charge of their capacity.
    spill: Option<(Vec<u8>, Permit)>,
    /// The bytes that the peer sent.
    received: u64,
    /// The bytes that the stream discarded, with no read: their credit goes back at once.
    discarded: u64,
    /// The bytes whose credit went back to the peer.
    credited: u64,
}

impl Inflow {
    /// Takes `data`, the next bytes of the body. Refuses with [`Kind::Overload`] when the budget
    /// cannot pay for the copy of a part that has no view: reset the stream.
    pub(crate) fn data(&mut self, data: Lease, budget: &Budget) -> Result<(), Error> {
        let len = data.initialized();
        if len == 0 {
            return Ok(());
        }
        if self.spill.is_none() && self.count < VIEWS {
            self.views[usize::from((self.first + self.count) % VIEWS)] = Some(data);
            self.count += 1;
        } else {
            let (mut bytes, charge) = match self.spill.take() {
                Some((bytes, charge)) => (bytes, Some(charge)),
                None => (Vec::new(), None),
            };
            let need = bytes.len().saturating_add(len);
            let charge = match charge {
                Some(charge) if need <= bytes.capacity() => charge,
                _ => {
                    let capacity = need.max(bytes.capacity().saturating_mul(2));
                    let more = crate::message::lease_charge(capacity, budget).ok_or_else(overload)?;
                    bytes
                        .try_reserve_exact(capacity - bytes.len())
                        .map_err(|_| overload())?;
                    more
                }
            };
            bytes.extend_from_slice(data.bytes());
            self.spill = Some((bytes, charge));
        }
        self.received = self.received.saturating_add(len as u64);
        self.feed();
        Ok(())
    }

    /// Discards `data`, which the stream does not keep because it ends: only its credit counts.
    pub(crate) fn discard(&mut self, data: Lease) {
        let len = data.initialized() as u64;
        self.received = self.received.saturating_add(len);
        self.discarded = self.discarded.saturating_add(len);
    }

    /// Whether no part and no end wait for a read.
    pub(crate) fn waits(&self) -> bool {
        self.consumer.wants_data() && !self.consumer.more
    }

    /// Takes the end of the body. The first end stays.
    pub(crate) fn end(&mut self, outcome: Outcome) {
        self.consumer.end(outcome);
        self.feed();
    }

    /// Ends the body because its reader left. The bytes that wait drop, and the next [`take_credit`](Self::take_credit)
    /// gives their credit.
    pub(crate) fn cancel(&mut self) {
        self.views = Default::default();
        self.count = 0;
        self.spill = None;
        self.discarded = self.received.saturating_sub(self.consumer.delivered());
        self.consumer.cancel();
        self.feed();
    }

    /// Whether the end of the body came, also if bytes still wait for a read.
    pub(crate) const fn ended(&self) -> bool {
        self.consumer.outcome.is_some()
    }

    /// The consumer, for the reads of the application. Call [`feed`](Self::feed) before the next read.
    pub(crate) fn consumer(&mut self) -> &mut Consumer {
        &mut self.consumer
    }

    /// Gives the consumer the next part when none waits there.
    pub(crate) fn feed(&mut self) {
        let consumer = &mut self.consumer;
        if consumer.waiting.is_some() {
            // The part before it waits for a read.
        } else if self.count > 0 {
            consumer.waiting = self.views[usize::from(self.first)].take();
            self.first = (self.first + 1) % VIEWS;
            self.count -= 1;
        } else if let Some((bytes, charge)) = self.spill.take() {
            let len = bytes.len() as u64;
            consumer.waiting = crate::message::charged(bytes, charge);
            if consumer.waiting.is_none() {
                // The allocator refused the lease, so these bytes are gone: the body ends, and
                // their credit goes back to the peer.
                self.discarded = self.discarded.saturating_add(len);
                consumer.outcome = Some(Outcome::Cancelled);
            }
        }
        consumer.more = self.count > 0 || self.spill.is_some();
        consumer.tell();
    }

    /// The bytes that the peer sent.
    pub(crate) const fn received(&self) -> u64 {
        self.received
    }

    /// The bytes that the application read or the stream discarded since the last call, at most
    /// `max`: their credit goes back to the peer.
    pub(crate) fn take_credit(&mut self, max: u64) -> u64 {
        let consumed = self.consumer.delivered().saturating_add(self.discarded);
        let due = consumed.saturating_sub(self.credited).min(max);
        self.credited += due;
        due
    }

    /// Gives back the credit `bytes` that the peer did not get, for the next call.
    pub(crate) fn untake_credit(&mut self, bytes: u64) {
        self.credited = self.credited.saturating_sub(bytes);
    }
}

fn overload() -> Error {
    Error::new(Kind::Overload, "the budget refused the copy of a part of a body")
}
