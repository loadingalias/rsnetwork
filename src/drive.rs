//! The drive interface of the core: received regions, output regions, their exact
//! acknowledgements, the result of each drive, and the errors.
//!
//! A protocol engine runs in drives: bounded synchronous calls. In each drive, the host lends the
//! engine its [`Inbound`] queue of received regions and its time, and the engine reads them in
//! place. The engine acknowledges the exact prefix that it consumed. Each byte after that prefix
//! stays with its owner for the next drive. The engine keeps a received byte after the call only
//! through a [`Lease`] view of its backing, never through a reference.
//!
//! Output goes through an [`Outbound`] queue. A socket takes one [`Output`], or several for one gather
//! write, and acknowledges the bytes it accepted. An ordered driver can admit several outputs and later
//! report the exact prefix the kernel accepted. In each case the queue retains the remaining bytes at
//! their original address.
//!
//! Each holder of a region keeps its own view: the queue, the transport, and the engine. The
//! backing stays alive and charged once while any view of it lives, and the last view releases it
//! (the design model `models/backing-release/`).
//!
//! Each drive ends with a [`Turn`]: the [`Progress`] of the engine and its next deadline. Stream
//! events are the types of each protocol engine. [`Error`] is the error of each engine and
//! binding: a [`Kind`] that names the recovery, and a fixed reason.
//!
//! ```
//! use core::net::{Ipv4Addr, SocketAddr};
//! use core::num::{NonZeroU64, NonZeroUsize};
//!
//! use rsnetwork::buffer::{Buffer as _, Lease};
//! use rsnetwork::capacity::Budget;
//! use rsnetwork::drive::{Ecn, Endpoint, Inbound, Outbound, Received};
//!
//! // One budget pays for each queue of the connection.
//! let budget = Budget::new(NonZeroU64::new(1 << 20).expect("not zero"));
//! let limit = NonZeroUsize::new(8).expect("not zero");
//!
//! // The host receives a region and queues it for the engine.
//! let mut inbound = Inbound::new(limit, &budget)?;
//! let endpoint = Endpoint {
//!     peer: SocketAddr::from((Ipv4Addr::new(192, 0, 2, 7), 50_000)),
//!     local: SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 8080)),
//!     ecn: Ecn::NotEct,
//!     segment: None,
//! };
//! let region = Lease::from(b"PING\r\nPI".to_vec());
//! inbound.push(Received { region, endpoint, capacity: 64 * 1024 }).expect("the queue has space");
//!
//! // In a drive, the engine reads the bytes in place and consumes one complete line.
//! inbound.consume(6)?;
//! // The partial line stays, at its address in the same region, for the next drive.
//! assert_eq!(inbound.front().map(|received| received.region.bytes()), Some(&b"PI"[..]));
//!
//! // The engine queues its output. The host sends it, and the transport accepts 3 bytes.
//! let mut outbound = Outbound::new(limit, &budget)?;
//! outbound.push(Lease::from(b"PONG\r\n".to_vec())).expect("the queue has space");
//! let output = outbound.submit().expect("an output is ready");
//! outbound.ack(output.id, 3)?;
//! // The next output is the rest of the same region, with no copy.
//! let rest = outbound.submit().expect("the rest is ready");
//! assert_eq!(rest.region.bytes(), b"G\r\n");
//! assert_eq!(rest.region.as_ptr(), output.region.as_ptr().wrapping_add(3));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use core::alloc::Layout;
use core::fmt;
use core::net::SocketAddr;
use core::num::NonZeroUsize;
use core::pin::Pin;
use core::task::{Context, Poll, ready};
use std::collections::VecDeque;

use rstypes::buffer::{Backing, Buffer as _, Lease, PoolError, WriteLoan};
use rstypes::capacity::{Acquirer, Budget, Permit};
use rstypes::time::Deadline;

/// The Explicit Congestion Notification (ECN) codepoint of an IP datagram (RFC 3168, section 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ecn {
    /// Not ECN-capable transport. A byte stream also has this codepoint.
    NotEct,
    /// ECN-capable transport, ECT(0).
    Ect0,
    /// ECN-capable transport, ECT(1).
    Ect1,
    /// Congestion experienced.
    Ce,
}

/// The endpoint facts of a region: of the bytes that it received, or of the datagrams that a host
/// sends from it (`host::udp::Batch`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Endpoint {
    /// The address of the peer: the source of received bytes, and the destination of sent ones.
    pub peer: SocketAddr,
    /// The local address: the destination of received bytes, and the source of sent ones.
    pub local: SocketAddr,
    /// The ECN codepoint of each datagram.
    pub ecn: Ecn,
    /// The size of each datagram when one region holds several datagrams of one size, as a
    /// coalesced receive gives them and a segmented send takes them. The last datagram can be
    /// shorter. `None` for one datagram or a byte stream.
    pub segment: Option<NonZeroUsize>,
}

/// A received region with its facts.
pub struct Received {
    /// The exact initialized bytes, and the backing that holds them. A view of the region keeps
    /// the backing alive.
    pub region: Lease,
    /// Where the bytes came from and where they went.
    pub endpoint: Endpoint,
    /// The bytes that the host can still admit after this region. An engine that grants receive
    /// credit as input arrives grants no more than this. The HTTP/2 engine grants credit only for
    /// bytes that no consumer holds: the bytes that the consumer releases with
    /// [`Connection::release`](crate::h2::Connection::release), padding, and discarded DATA.
    pub capacity: u64,
}

impl fmt::Debug for Received {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Received")
            .field("len", &self.region.initialized())
            .field("endpoint", &self.endpoint)
            .field("capacity", &self.capacity)
            .finish()
    }
}

/// The received regions of one engine that it has not consumed, in their order.
///
/// The host owns the queue and lends it to the engine for each drive. The engine reads the front
/// region in place and acknowledges the exact prefix that it consumed with
/// [`consume`](Self::consume). Each byte after the prefix stays in the queue, at its address in
/// its region, until a later drive consumes it or [`take_front`](Self::take_front) gives it to a
/// new owner.
///
/// The queue holds at most the number of regions that [`new`](Self::new) sets. The caller's budget
/// pays there for the space of each of them, and the queue takes that space when regions come.
pub struct Inbound {
    regions: VecDeque<Received>,
    limit: usize,
    /// How the transport ended, when it gives no more bytes.
    end: Option<InputEnd>,
    /// The charge of the queue memory.
    _charge: Permit,
}

/// The end of the received bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InputEnd {
    /// The peer ended its data.
    Clean,
    /// Nothing proves that the peer ended its data there.
    Truncated,
    /// The transport failed.
    Reset,
}

impl Inbound {
    /// Makes a queue for at most `limit` regions. It charges their memory to `budget`, and refuses
    /// with [`Kind::Overload`], with no allocation, when the budget cannot pay.
    pub fn new(limit: NonZeroUsize, budget: &Budget) -> Result<Self, Error> {
        let (regions, charge) = reserve(limit, budget)?;
        Ok(Self {
            regions,
            limit: limit.get(),
            end: None,
            _charge: charge,
        })
    }

    /// Records that the transport gives no more bytes after the queued regions: the peer closed
    /// its side. An engine reads the queued regions first, and then sees the end.
    pub fn end(&mut self) {
        self.end.get_or_insert(InputEnd::Clean);
    }

    /// Records that the transport ended after the queued regions, and that nothing proves that the
    /// peer ended its data there: a TLS connection with no `close_notify`. A body that only the end
    /// of the connection delimits then ends
    /// [`Outcome::Truncated`](crate::body::Outcome::Truncated), never complete.
    pub fn truncate(&mut self) {
        self.end.get_or_insert(InputEnd::Truncated);
    }

    /// Records that the transport failed after the queued regions, for example with a reset: no
    /// more bytes come, and the peer's data can continue after them. An engine reads the queued
    /// regions first, and then sees an end with no proof: a body ends
    /// [`Outcome::Reset`](crate::body::Outcome::Reset), never complete.
    pub fn reset(&mut self) {
        self.end = Some(InputEnd::Reset);
    }

    /// Whether the transport gives no more bytes after the queued regions.
    pub fn ended(&self) -> bool {
        self.end.is_some()
    }

    /// Whether the transport failed: its end is not the end of the peer's data.
    pub fn is_reset(&self) -> bool {
        self.end == Some(InputEnd::Reset)
    }

    /// Whether the peer ended its data after the queued regions.
    pub(crate) fn is_clean(&self) -> bool {
        self.end == Some(InputEnd::Clean)
    }

    /// The number of regions that the queue can take now.
    pub fn free(&self) -> usize {
        self.limit - self.regions.len()
    }

    /// Whether the queue can take a region now. It has the space for it then, so the push goes.
    pub(crate) fn room(&mut self) -> bool {
        let count = self.regions.len() + 1;
        grow(&mut self.regions, count, self.limit)
    }

    /// Adds a region after the others. Gives it back if the queue is full, or if the allocator
    /// refuses its space. An empty region has no byte to consume, so the queue drops it.
    // `Received` holds pointers, so it is above the threshold of the lint only on 64-bit targets.
    #[cfg_attr(
        target_pointer_width = "64",
        expect(
            clippy::result_large_err,
            reason = "a refusal gives the caller back its region and facts, and a box would make each refusal allocate"
        )
    )]
    pub fn push(&mut self, received: Received) -> Result<(), Received> {
        if received.region.initialized() == 0 {
            return Ok(());
        }
        if !self.room() {
            return Err(received);
        }
        self.regions.push_back(received);
        Ok(())
    }

    /// The front region, with the bytes that no drive consumed.
    pub fn front(&self) -> Option<&Received> {
        self.regions.front()
    }

    /// Acknowledges that the engine consumed the first `len` bytes of the front region.
    ///
    /// The queue keeps a view of the bytes after them, at the same address, and drops the region
    /// when no byte remains. Its backing stays alive while another view of it lives. Refuses, and
    /// changes nothing, if `len` is more than the bytes of the front region.
    pub fn consume(&mut self, len: usize) -> Result<(), AckError> {
        let Some(front) = self.regions.front_mut() else {
            return if len == 0 { Ok(()) } else { Err(AckError::TooLarge) };
        };
        if len == front.region.initialized() {
            self.regions.pop_front();
        } else {
            front.region.narrow(len..).ok_or(AckError::TooLarge)?;
        }
        Ok(())
    }

    /// Moves the next bytes of the queue into `bytes` from `have` on, until `bytes` is full. Gives
    /// whether it is.
    pub(crate) fn gather(&mut self, bytes: &mut [u8], have: &mut usize) -> bool {
        while *have < bytes.len() {
            let Some(front) = self.front() else {
                return false;
            };
            let region = front.region.bytes();
            let len = region.len().min(bytes.len() - *have);
            bytes[*have..*have + len].copy_from_slice(&region[..len]);
            *have += len;
            self.consume(len).expect("the front region holds these bytes");
        }
        true
    }

    /// Removes the front region and gives it, with exactly the bytes that no drive consumed. Use
    /// it to give the bytes of the queue to a new owner.
    pub fn take_front(&mut self) -> Option<Received> {
        self.regions.pop_front()
    }
}

impl fmt::Debug for Inbound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Inbound")
            .field("regions", &self.regions.len())
            .field("limit", &self.limit)
            .field("end", &self.end)
            .finish_non_exhaustive()
    }
}

/// The identifier of one output action. Each [`Outbound`] gives each output a new identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActionId(u64);

/// One output action: a region to give to the transport.
///
/// The region is a view of its own, so the transport can keep it until its terminal event, also
/// after the queue drops its view. Report the result with [`Outbound::ack`] or [`Outbound::admit`].
pub struct Output {
    /// The identifier that the acknowledgement names.
    pub id: ActionId,
    /// The bytes to send.
    pub region: Lease,
}

impl fmt::Debug for Output {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Output")
            .field("id", &self.id)
            .field("len", &self.region.initialized())
            .finish()
    }
}

/// The output regions of one engine that the transport has not accepted, in their order.
///
/// The host takes each [`Output`] with [`submit`](Self::submit), several for one gather write. A
/// direct socket reports its accepted bytes with [`ack`](Self::ack). An ordered driver can take
/// responsibility for the regions with [`admit`](Self::admit) and report kernel progress with
/// [`accept_through`](Self::accept_through).
///
/// The queue holds at most the number of regions that [`new`](Self::new) sets. The caller's budget
/// pays there for the space of each of them, and the queue takes that space when regions come.
pub struct Outbound {
    regions: VecDeque<Queued>,
    /// The slot that the small frames of an engine fill, one after the other. Its bytes go after
    /// `regions`. They become a region there when the host takes them, or when another region comes.
    open: Option<WriteLoan<Backing>>,
    /// The open slot goes back when its bytes went: it is the rest of a slot, or a region for one section.
    /// Else the next frame starts it again in its place.
    once: bool,
    /// The body bytes in the open slot.
    open_payload: usize,
    limit: usize,
    /// The charge of the queue memory.
    _charge: Permit,
    /// The identifier of the next output.
    next: u64,
    /// The number of regions after the admitted ones that the host took, and did not report.
    offered: usize,
    /// The number of leading regions that the driver owns and the kernel has not fully accepted.
    admitted: usize,
    /// The bytes in those regions that still await kernel acceptance.
    admitted_bytes: u64,
    /// The bytes that the queue took, since it was made.
    pushed: u64,
    /// The bytes that the transport accepted, since the queue was made.
    accepted: Accepted,
}

/// A region in an [`Outbound`] queue.
struct Queued {
    /// The region, or `None` after the driver took it: then only the driver keeps its bytes, and
    /// frees them when the kernel took them, with no call of the queue.
    region: Option<Lease>,
    /// The bytes of the region that the transport has not accepted.
    len: usize,
    /// The body bytes among them. The rest is framing.
    payload: usize,
}

/// The bytes that a transport accepted, since their queue was made: each byte, and the body bytes
/// of them. Each count only grows, so a count at one time and a count later give the bytes
/// between them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Accepted {
    /// Each byte: framing, such as a head or a chunk-size line, and body bytes.
    pub bytes: u64,
    /// The body bytes. Those of a region that also holds framing count with its last bytes. TLS
    /// records are framing, so the queue of a TLS engine counts none.
    pub payload: u64,
}

impl Outbound {
    /// Makes a queue for at most `limit` regions. It charges their memory to `budget`, and refuses
    /// with [`Kind::Overload`], with no allocation, when the budget cannot pay.
    pub fn new(limit: NonZeroUsize, budget: &Budget) -> Result<Self, Error> {
        let (regions, charge) = reserve(limit, budget)?;
        Ok(Self {
            regions,
            open: None,
            once: false,
            open_payload: 0,
            limit: limit.get(),
            _charge: charge,
            next: 0,
            offered: 0,
            admitted: 0,
            admitted_bytes: 0,
            pushed: 0,
            accepted: Accepted::default(),
        })
    }

    /// The most regions that the queue holds.
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// The number of regions that the queue can take now.
    pub fn free(&self) -> usize {
        self.limit - self.regions.len() - usize::from(self.open_len() > 0)
    }

    /// Reports all pending output, the last offer, and the portion that the driver already owns.
    pub fn outstanding(&self) -> Outstanding {
        Outstanding {
            regions: self.limit - self.free(),
            bytes: self.pushed - self.accepted.bytes,
            submitted: (self.offered > 0).then(|| ActionId(self.next - 1)),
            admitted_regions: self.admitted,
            admitted_bytes: self.admitted_bytes,
            unqueued_bytes: 0,
        }
    }

    /// Whether the queue can take `n` regions now. It has the space for them then, so each push goes.
    pub(crate) fn room(&mut self, n: usize) -> bool {
        // The open slot becomes a region before the next one.
        let count = self.regions.len() + usize::from(self.open.is_some()) + n;
        n <= self.free() && grow(&mut self.regions, count.min(self.limit), self.limit)
    }

    /// Adds a region after the others. Gives it back if the queue is full, if the allocator refuses
    /// its space, or if the ending byte offset exceeds `u64`. The queue drops empty regions.
    pub fn push(&mut self, region: Lease) -> Result<(), Lease> {
        self.queue(region, 0)
    }

    /// Adds a region of body bytes after the others, as [`push`](Self::push) does. The queue
    /// counts the body bytes that the transport accepts apart from framing.
    pub(crate) fn push_payload(&mut self, region: Lease) -> Result<(), Lease> {
        let payload = region.initialized();
        self.queue(region, payload)
    }

    fn queue(&mut self, region: Lease, payload: usize) -> Result<(), Lease> {
        let len = region.initialized();
        if len == 0 {
            return Ok(());
        }
        if !self.room(1) {
            return Err(region);
        }
        let Some(end) = self.pushed.checked_add(len as u64) else {
            return Err(region);
        };
        self.freeze();
        self.regions.push_back(Queued {
            region: Some(region),
            len,
            payload,
        });
        self.pushed = end;
        Ok(())
    }

    fn open_len(&self) -> usize {
        self.open.as_ref().map_or(0, |slot| slot.filled().len())
    }

    /// Finds `room` free bytes for the next [`fill`](Self::fill): in the open slot, or else in the one that
    /// `slot` gives. Gives `false`, and changes nothing, when the queue is full or there is no such slot.
    pub(crate) fn fits<E>(
        &mut self,
        room: usize,
        slot: impl FnOnce() -> Result<Option<Backing>, E>,
    ) -> Result<bool, E> {
        let fits = |slot: &WriteLoan<Backing>| slot.capacity() - slot.filled().len() >= room;
        if self.open.as_ref().is_some_and(fits) {
            return Ok(self.open_len() > 0 || self.room(1));
        }
        if !self.room(1) {
            return Ok(false);
        }
        let Some(slot) = slot()?.map(WriteLoan::new).filter(fits) else {
            return Ok(false);
        };
        self.freeze();
        self.open = Some(slot);
        self.once = false;
        Ok(true)
    }

    /// Lets the open slot go back when its bytes went.
    pub(crate) fn once(&mut self) -> bool {
        self.once = true;
        true
    }

    /// Adds the bytes that `write` puts into the open slot, after [`fits`](Self::fits) found their
    /// room. `payload` of them are body bytes.
    pub(crate) fn fill(&mut self, payload: usize, write: impl FnOnce(&mut WriteLoan<Backing>)) {
        // The slot stays in its place: a move right after a write waits for that write.
        let slot = self.open.as_mut().expect("`fits` found the room");
        let before = slot.filled().len();
        write(slot);
        self.pushed = self.pushed.strict_add((slot.filled().len() - before) as u64);
        self.open_payload += payload;
    }

    /// Makes the bytes of the open slot a region of the queue. The rest of the slot stays open.
    pub(crate) fn freeze(&mut self) {
        let len = self.open_len();
        if len > 0
            && let Some(slot) = self.open.take()
        {
            let (region, rest) = slot.into_inner().freeze_prefix(len).expect("the slot holds its bytes");
            self.regions.push_back(Queued {
                region: Some(region),
                len,
                payload: core::mem::take(&mut self.open_payload),
            });
            self.open = Some(WriteLoan::new(rest));
            self.once = true;
        }
    }

    /// Gives the open slot back when it has no bytes.
    pub(crate) fn rest(&mut self) {
        self.open.take_if(|slot| slot.filled().is_empty());
    }

    /// The bytes that the queue took, since it was made.
    pub(crate) fn pushed(&self) -> u64 {
        self.pushed
    }

    /// The bytes that the transport accepted, since the queue was made.
    pub fn accepted(&self) -> Accepted {
        self.accepted
    }

    /// The first `len` bytes of a queue that no host took a region of, for a caller that uses them at
    /// once, as a TLS seal does: [`consume`](Self::consume) then takes them.
    #[cfg(feature = "tls")]
    pub(crate) fn first(&self, mut len: usize) -> impl Iterator<Item = &[u8]> + Clone {
        let regions = self.regions.iter().filter_map(|queued| queued.region.as_ref());
        let parts = regions.map(Lease::bytes).chain(self.open.iter().map(WriteLoan::filled));
        parts.map_while(move |part| {
            let part = &part[..part.len().min(len)];
            len -= part.len();
            (!part.is_empty()).then_some(part)
        })
    }

    /// Offers the next region in stream order, after each region that the driver owns and each offer
    /// before it. Gives `None` when no region remains to offer. For one gather write, take several.
    pub fn submit(&mut self) -> Option<Output> {
        self.freeze();
        let region = self.regions.get(self.admitted + self.offered)?.region.clone()?;
        let id = ActionId(self.next);
        self.next = self.next.checked_add(1)?;
        self.offered += 1;
        Some(Output { id, region })
    }

    /// Acknowledges that the transport accepted the first `accepted` bytes of the offers through
    /// output `id`: of that output alone, or after a gather write, of each output of it.
    ///
    /// Give `0` when the transport accepted no byte, also when it refused the submission. The
    /// queue keeps a view of the bytes after the accepted ones for the next output. Then each later
    /// offer comes again too. Refuses, and changes nothing, if the action is invalid or the count
    /// exceeds its bytes. A positive count requires kernel acceptance of all earlier regions. A
    /// refusal can always return the offers.
    pub fn ack(&mut self, id: ActionId, accepted: usize) -> Result<(), AckError> {
        let (count, len) = self.offers(id)?;
        if accepted > len {
            return Err(AckError::TooLarge);
        }
        if accepted > 0 && self.admitted != 0 {
            return Err(AckError::OutOfOrder);
        }
        self.consume(accepted as u64);
        self.offered = if accepted < len { 0 } else { self.offered - count };
        Ok(())
    }

    /// Records that the ordered driver took the whole regions of the offers through output `id`.
    /// Gives their ending byte offset.
    ///
    /// The queue counts the bytes until kernel acceptance, and drops its leases of them: the driver
    /// owns the regions.
    pub fn admit(&mut self, id: ActionId) -> Result<u64, AckError> {
        let (count, len) = self.offers(id)?;
        for queued in self.regions.range_mut(self.admitted..self.admitted + count) {
            queued.region = None;
        }
        self.admitted_bytes = self.admitted_bytes.strict_add(len as u64);
        self.admitted += count;
        self.offered -= count;
        Ok(self.accepted.bytes.strict_add(self.admitted_bytes))
    }

    /// Records the total bytes the kernel accepted since the first output on this queue.
    ///
    /// The prefix can end inside a region. A repeated or older report adds no bytes.
    /// A report past the last admitted byte refuses and leaves the queue intact.
    pub fn accept_through(&mut self, end: u64) -> Result<(), AckError> {
        let bytes = end.saturating_sub(self.accepted.bytes);
        if bytes > self.admitted_bytes {
            return Err(AckError::TooLarge);
        }
        let retired = self.consume(bytes);
        self.admitted -= retired;
        self.admitted_bytes -= bytes;
        Ok(())
    }

    /// The number and the bytes of the offers through output `id`. The offers have the last
    /// identifiers that the queue gave.
    fn offers(&self, id: ActionId) -> Result<(usize, usize), AckError> {
        if id.0 >= self.next {
            return Err(AckError::Unknown);
        }
        let offered = self.regions.range(self.admitted..self.admitted + self.offered);
        let through = (self.next - self.offered as u64..=id.0).zip(offered);
        match through.fold((0, 0), |(count, len), (_, queued)| (count + 1, len + queued.len)) {
            (0, _) => Err(AckError::Duplicate),
            offers => Ok(offers),
        }
    }

    /// Advances a checked prefix over at most the queue's region limit and returns the number of retired regions.
    pub(crate) fn consume(&mut self, mut bytes: u64) -> usize {
        let mut retired = 0;
        while bytes != 0 {
            if self.regions.is_empty() {
                // A TLS record took bytes of the open slot in place.
                if bytes == self.open_len() as u64 {
                    self.accepted.bytes = self.accepted.bytes.strict_add(bytes);
                    let payload = core::mem::take(&mut self.open_payload) as u64;
                    self.accepted.payload = self.accepted.payload.strict_add(payload);
                    // A slot that stays costs no locked operation of its pool.
                    self.open.take_if(|slot| {
                        clear(slot);
                        self.once
                    });
                    return retired;
                }
                self.freeze();
            }
            let front = self
                .regions
                .front_mut()
                .expect("the accepted prefix fits the queued regions");
            let take = front.len.min(usize::try_from(bytes).unwrap_or(usize::MAX));
            self.accepted.bytes = self.accepted.bytes.strict_add(take as u64);
            // The body bytes of a region that also holds framing count with its last bytes.
            let left = front.payload.min(front.len - take);
            self.accepted.payload = self.accepted.payload.strict_add((front.payload - left) as u64);
            front.payload = left;
            if take == front.len {
                self.regions.pop_front();
                retired += 1;
            } else {
                front.len -= take;
                if let Some(region) = &mut front.region {
                    region.narrow(take..).expect("the suffix is within the region");
                }
            }
            bytes -= take as u64;
        }
        // The transport has each byte, so the next frame starts the slot again, in warm memory.
        if self.free() == self.limit {
            self.open = None;
        }
        retired
    }
}

/// Takes the bytes out of `slot`, so the next ones start at its first byte.
#[expect(unsafe_code, reason = "a loan with no filled byte needs no initialized byte")]
fn clear(slot: &mut WriteLoan<Backing>) {
    // SAFETY: a length of zero is in each capacity and covers no byte.
    unsafe { slot.set_filled(0) };
}

impl fmt::Debug for Outbound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Outbound")
            .field("regions", &self.outstanding().regions)
            .field("limit", &self.limit)
            .field("offered", &self.offered)
            .field("admitted", &self.admitted)
            .finish_non_exhaustive()
    }
}

/// The output of a connection that the transport has not accepted: the regions of its
/// [`Outbound`] queue, and the bytes that its engine holds before that queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outstanding {
    /// The regions that the queue holds.
    pub regions: usize,
    /// The bytes of these regions.
    pub bytes: u64,
    /// The last offer that awaits an acknowledgement or admission.
    pub submitted: Option<ActionId>,
    /// The leading regions that the driver owns and the kernel has not fully accepted.
    pub admitted_regions: usize,
    /// The remaining bytes in those regions. The total in [`bytes`](Self::bytes) includes them.
    pub admitted_bytes: u64,
    /// The bytes that the engine took for output and did not queue yet, and that can still go:
    /// TLS plaintext that waits for its seal, also during the handshake, and records that wait
    /// for a place in the queue. Zero for an engine with no seal.
    pub unqueued_bytes: u64,
}

impl Outstanding {
    /// Whether the transport accepted each output.
    pub fn is_empty(&self) -> bool {
        self.regions == 0 && self.submitted.is_none() && self.unqueued_bytes == 0
    }
}

/// Makes an empty queue of at most `limit` items, whose space `budget` pays for until the permit
/// drops. It has space for the first items, so an allocator that refuses more makes the queue
/// shorter, and stops no connection.
pub(crate) fn reserve<T>(limit: NonZeroUsize, budget: &Budget) -> Result<(VecDeque<T>, Permit), Error> {
    let mut items = VecDeque::new();
    places::<T>(limit.get(), budget)
        .filter(|_| grow(&mut items, 1, limit.get()))
        .map(|charge| (items, charge))
        .ok_or(Error::new(Kind::Overload, "the budget or the memory refused the queue"))
}

/// Charges `budget` for the space of `n` items, and allocates nothing: [`grow`] takes the space as
/// the items come. A tuple pays for one list of each of its types. Gives `None` when the budget
/// refuses.
pub(crate) fn places<T>(n: usize, budget: &Budget) -> Option<Permit> {
    budget.reserve(Layout::array::<T>(n).ok()?.size() as u64).ok()
}

/// A list of `T` whose space [`grow`] takes.
pub(crate) trait List<T>: Default + Extend<T> + IntoIterator<Item = T> {
    /// The count of its items, and of the items that it has space for.
    fn size(&self) -> (usize, usize);
    /// Takes the space for `more` items after its items. Gives `false` when the allocator refuses.
    fn take(&mut self, more: usize) -> bool;
}

impl<T> List<T> for Vec<T> {
    fn size(&self) -> (usize, usize) {
        (self.len(), self.capacity())
    }

    #[cold]
    fn take(&mut self, more: usize) -> bool {
        self.try_reserve_exact(more).is_ok()
    }
}

impl<T> List<T> for VecDeque<T> {
    fn size(&self) -> (usize, usize) {
        (self.len(), self.capacity())
    }

    #[cold]
    fn take(&mut self, more: usize) -> bool {
        self.try_reserve_exact(more).is_ok()
    }
}

/// Whether `list` has the space for `count` items. When it has less, it takes two times the space, at
/// least for 2 items and at most for the `limit` items that its [`places`] paid for. Gives `false`,
/// and changes nothing, when `count` passes `limit` or the allocator refuses.
pub(crate) fn grow<T>(list: &mut impl List<T>, count: usize, limit: usize) -> bool {
    let (len, space) = list.size();
    count <= space
        || count <= limit && {
            let space = space.saturating_mul(2).max(count).max(2).min(limit);
            list.take(space - len)
        }
}

/// The place of stream `id` in `list`, which is in the order of the identifiers, or the place where it
/// goes. The oldest stream often ends first. Two identifiers differ by at least `step`, so the distance to
/// the first one gives the place of a stream with no gap before it. A new stream goes to the end. Only the
/// others need the search.
#[inline]
pub(crate) fn place<T>(list: &VecDeque<T>, id: u64, step: u64, key: impl Fn(&T) -> u64) -> Result<usize, usize> {
    if list.front().is_some_and(|first| key(first) == id) {
        return Ok(0);
    }
    search(list, id, step, key)
}

#[inline(never)]
fn search<T>(list: &VecDeque<T>, id: u64, step: u64, key: impl Fn(&T) -> u64) -> Result<usize, usize> {
    let Some(ahead) = id.checked_sub(list.front().map_or(id, &key)) else {
        return Err(0);
    };
    let at = usize::try_from(ahead / step).unwrap_or(usize::MAX);
    match list.get(at) {
        Some(item) if key(item) == id => Ok(at),
        None if list.back().is_none_or(|last| key(last) < id) => Err(list.len()),
        _ => list.binary_search_by_key(&id, key),
    }
}

/// Gives the free space of `list` back: the next [`grow`] takes it again.
pub(crate) fn rest<T, L: List<T>>(list: &mut L) {
    let ((len, space), mut fitted) = (list.size(), L::default());
    if len < space && fitted.take(len) {
        fitted.extend(core::mem::take(list));
        *list = fitted;
    }
}

/// Makes an empty `Vec` with space for `n` items. It charges that memory to `budget` before it
/// allocates, and the permit pays for the memory until it drops. Gives `None` when the budget or
/// the allocator refuses.
pub(crate) fn storage<T>(n: usize, budget: &Budget) -> Option<(Vec<T>, Permit)> {
    let charge = places::<T>(n, budget)?;
    let mut items = Vec::new();
    items.try_reserve_exact(n).ok()?;
    Some((items, charge))
}

/// Gives `None` when `result` refused with [`Kind::Overload`]: the output queue or the budget has
/// no room, and the work waits for the next drive. A binding sends the output and calls again.
pub fn queued<T>(result: Result<T, Error>) -> Result<Option<T>, Error> {
    match result {
        Err(error) if error.kind() == Kind::Overload => Ok(None),
        result => result.map(Some),
    }
}

/// The refusal of the table of the streams of a connection.
pub(crate) const NO_PLACE: Error = Error::new(
    Kind::Overload,
    "the budget or the memory refused the table of the streams",
);

/// The refusal of a call for a stream that is not open.
pub(crate) const NOT_OPEN: Error = misuse("the stream is not open");

/// A refusal of a call that the state of the connection does not permit.
pub(crate) const fn misuse(reason: &'static str) -> Error {
    Error::new(Kind::Misuse, reason)
}

/// Refuses entropy that a fork copied: both processes would draw the same bytes.
#[cfg(any(feature = "dns", feature = "websocket"))]
pub(crate) fn seeded_here(entropy: &rscrypto::ChaCha20Rng) -> Result<(), Error> {
    if entropy.origin().is_current() {
        Ok(())
    } else {
        Err(misuse("the entropy was seeded in another process"))
    }
}

/// A refused acknowledgement. It changed nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AckError {
    /// The action had its acknowledgement before.
    Duplicate,
    /// No action has this identifier: the queue did not give it.
    Unknown,
    /// The byte count exceeds the available input region, output region, or admitted prefix.
    TooLarge,
    /// The host reported accepted bytes after an earlier region that still awaits kernel acceptance.
    OutOfOrder,
}

impl AckError {
    /// The fixed text of the refusal.
    const fn reason(self) -> &'static str {
        match self {
            Self::Duplicate => "the action had its acknowledgement before",
            Self::Unknown => "no action has this identifier",
            Self::TooLarge => "the acknowledgement exceeds the available bytes",
            Self::OutOfOrder => "an earlier output still awaits kernel acceptance",
        }
    }
}

impl fmt::Display for AckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason())
    }
}

impl core::error::Error for AckError {}

impl From<AckError> for Error {
    fn from(error: AckError) -> Self {
        Self::new(Kind::Misuse, error.reason())
    }
}

/// The refusal of a pool of regions, for example the receive regions of a socket. A call that
/// makes a pool can then refuse with `?`.
impl From<PoolError> for Error {
    fn from(refused: PoolError) -> Self {
        match refused {
            PoolError::Budget(_) => Self::new(Kind::Overload, "the budget refused the regions of a pool"),
            PoolError::Layout => Self::new(Kind::Misuse, "the regions of a pool have no valid layout"),
            _ => Self::new(Kind::Overload, "the memory for the regions of a pool is not available"),
        }
    }
}

/// The result of one drive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Turn {
    /// What the engine needs next.
    pub progress: Progress,
    /// The earliest deadline of the engine's timers. Drive the engine again when it is reached,
    /// also if nothing else arrives. A new or earlier deadline replaces the host's wait on the
    /// same turn. A turn with [`Progress::Pending`] can give none: the next drive gives it.
    pub deadline: Option<Deadline>,
}

/// The limits of the work of one drive, which the caller sets. One drive call is one turn.
///
/// An engine counts its work in each turn. At a limit, it stops between two steps and gives
/// [`Progress::Pending`]: work remains, so drive again with no wait for input. An event ends the
/// turn at once. A head or a trailer section that the engine starts to read in a turn ends in that
/// turn, because its own limit bounds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TurnLimits {
    /// The most received bytes that one turn reads: framing, discarded bytes, and body bytes.
    pub bytes: u64,
    /// The most frames that one turn decodes, for example the chunks of an HTTP/1.1 body.
    pub frames: usize,
    /// The most entries of its state that one turn visits, for example the sent packets that an
    /// ACK walks, or the streams whose notices it clears. An engine that keeps no such state
    /// visits none.
    pub visits: usize,
}

impl TurnLimits {
    /// 256 KiB, 1,024 frames, and 4,096 visits. Provisional until a measurement qualifies them.
    pub const DEFAULT: Self = Self {
        bytes: 256 * 1024,
        frames: 1024,
        visits: 4096,
    };
}

/// The work of an engine in one turn.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Work {
    bytes: u64,
    pub(crate) frames: usize,
    visits: usize,
}

impl Work {
    /// Counts `bytes` received bytes and `frames` frames.
    pub(crate) fn add(&mut self, bytes: usize, frames: usize) {
        self.bytes = self.bytes.saturating_add(bytes as u64);
        self.frames = self.frames.saturating_add(frames);
    }

    /// Counts one visit of an entry of the state, or gives `false` at a limit of `limits`: the
    /// visit then waits for the next turn.
    #[cfg_attr(
        not(feature = "tls"),
        expect(dead_code, reason = "only the QUIC engine, which needs TLS, counts visits")
    )]
    pub(crate) fn visit(&mut self, limits: &TurnLimits) -> bool {
        if self.reached(limits) {
            return false;
        }
        self.visits += 1;
        true
    }

    /// Whether the work reached a limit of `limits`. A turn makes at least one visit, and an engine
    /// that keeps no such state counts none.
    pub(crate) fn reached(&self, limits: &TurnLimits) -> bool {
        self.bytes >= limits.bytes || self.frames >= limits.frames || self.visits >= limits.visits.max(1)
    }
}

/// What an engine needs after a drive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    /// The engine can do nothing more until the host gives what the variant names.
    Blocked(Blocked),
    /// The engine stopped at a limit of the drive, and it has more work. Drive it again, with no
    /// wait for input.
    Pending,
    /// The engine ended: `Ok` when it completed, and the error when it failed.
    Terminal(Result<(), Error>),
}

/// What blocks an engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Blocked {
    /// More received bytes.
    Input,
    /// The acknowledgement of its outstanding output. The engine reads no byte before it.
    Output,
    /// More received bytes, or the acknowledgement of its outstanding output, whichever comes
    /// first: for example, HTTP/2 DATA waits for room while the engine reads on. Go on receiving,
    /// because the peer can wait for that before it receives itself.
    InputOrOutput,
    /// This many more bytes of capacity.
    /// [`Io::capacity_wait`](crate::host::Io::capacity_wait) lends the wait that wakes a task when
    /// the budget gives them.
    Capacity(u64),
    /// A free stream slot: the engine reads no new stream of the peer until the application
    /// closes a stream that a reset ended, with
    /// [`h2::Connection::close`](crate::h2::Connection::close).
    Streams,
    /// The verdict of the host trust service on the chain of the server, which a client with the
    /// host trust profile (`tls::Trust::Host`) asks for in its handshake.
    /// [`Io::poll_verdict`](crate::host::Io::poll_verdict) wakes a task when it comes. A
    /// connection over TCP reads no byte before it. A QUIC connection goes on with its datagrams.
    Verdict,
    /// What the parent connection of an attached channel (`quic::attached`) tells it.
    /// [`Io::poll_verdict`](crate::host::Io::poll_verdict) wakes a task when it comes. Until then,
    /// the TCP stream of the channel goes on.
    Parent {
        /// Go on receiving. Without it, the consumer reads the bytes that wait first.
        reads: bool,
    },
}

impl Blocked {
    /// Whether more received bytes can help, so the host goes on receiving.
    pub const fn reads(self) -> bool {
        matches!(self, Self::Input | Self::InputOrOutput | Self::Parent { reads: true })
    }

    /// Whether [`Io::poll_verdict`](crate::host::Io::poll_verdict) wakes a task when the cause
    /// ends.
    pub const fn polls(self) -> bool {
        matches!(self, Self::Verdict | Self::Parent { .. })
    }

    /// This cause for an engine with other work that waits for output to go. No output helps a
    /// handshake that waits for its verdict.
    pub(crate) const fn or_output(self) -> Self {
        match self {
            Self::Verdict => Self::Verdict,
            _ if self.reads() => Self::InputOrOutput,
            _ => Self::Output,
        }
    }
}

/// The wait of a connection for capacity of its budget, which starts when the budget cannot pay for
/// a head, a trailer section, a header block, a step of a TLS handshake, or a TLS record.
/// [`Io::capacity_wait`](crate::host::Io::capacity_wait) lends it, and so does a QUIC connection.
///
/// The connections that wait for one budget go on in the order of their first polls. A release gives
/// its units to the first one, then to the next one while they are enough, and wakes only the tasks
/// of these. So poll the wait until it is ready, [`stop`](Self::stop) it, or drop the connection:
/// a place that no task polls holds back each connection behind it.
#[derive(Debug)]
pub struct CapacityWait {
    budget: Budget,
    need: Need,
    /// The charge of the place of a wait. The connection pays for it at its start, because the
    /// budget is full when a wait starts.
    _charge: Permit,
}

/// The units that a connection needs before it can go on.
#[derive(Debug)]
enum Need {
    None,
    /// The budget refused these units. The first poll makes the place of the connection in the
    /// order. From then on, only a poll gives them: no connection passes one that waits longer.
    Units {
        units: u64,
        place: Option<Pin<Box<Acquirer>>>,
    },
    /// The budget gave the units, and the next turn takes them.
    Given(Permit),
    /// The allocator refused the place, so the next turn refuses.
    Refused,
}

impl CapacityWait {
    /// Makes the wait of one connection, with no need. Refuses with [`Kind::Overload`].
    pub(crate) fn new(budget: &Budget) -> Result<Self, Error> {
        let charge = budget
            .reserve(size_of::<Acquirer>() as u64)
            .map_err(|_| Error::new(Kind::Overload, "the budget refused the wait for capacity"))?;
        Ok(Self {
            budget: budget.clone(),
            need: Need::None,
            _charge: charge,
        })
    }

    /// The permit of `units`. Gives `None` when the budget cannot pay now: the connection then waits
    /// for the units. Refuses when no wait can give them, with `above` for a need above the bound of
    /// the budget.
    pub(crate) fn permit(&mut self, units: u64, above: Error) -> Result<Option<Permit>, Error> {
        if units > self.budget.bound() {
            return Err(above);
        }
        if let Need::Units {
            units: need,
            place: Some(_),
        } = &mut self.need
        {
            *need = units;
            return Ok(None);
        }
        let given = match core::mem::replace(&mut self.need, Need::None) {
            // The units that the connection no longer needs go back first.
            Need::Given(mut permit) => permit.split(units).ok(),
            Need::Refused => {
                return Err(Error::new(
                    Kind::Overload,
                    "the allocator refused the wait for capacity",
                ));
            }
            _ => None,
        };
        let permit = given.or_else(|| self.budget.reserve(units).ok());
        if permit.is_none() {
            self.need = Need::Units { units, place: None };
        }
        Ok(permit)
    }

    /// An empty buffer with space for `len` bytes, and its charge of `units`, as
    /// [`permit`](Self::permit) gives it.
    pub(crate) fn buffer(&mut self, len: usize, units: u64) -> Result<Option<(Vec<u8>, Permit)>, Error> {
        const ABOVE: Error = Error::new(
            Kind::Overload,
            "the budget is smaller than one head, trailer section, header block, or TLS record",
        );
        let Some(charge) = self.permit(units, ABOVE)? else {
            return Ok(None);
        };
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(len).map_err(|_| {
            Error::new(
                Kind::Overload,
                "the allocator refused a head, a trailer section, a header block, or a TLS record",
            )
        })?;
        Ok(Some((bytes, charge)))
    }

    /// Ready when the budget gave the capacity: drive the connection, which takes it. Else the task
    /// of the latest poll wakes when the budget gives it. The first poll takes the place of the
    /// connection in the order. From then on, a drive goes on only after a poll that is ready.
    pub fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if let Need::Units { units, place } = &mut self.need {
            if place.is_none() {
                *place = Box::try_new(self.budget.acquirer()).ok().map(Box::into_pin);
            }
            let given = match place {
                Some(place) => ready!(place.as_mut().poll_acquire(cx, *units)).ok(),
                None => None,
            };
            // `permit` refused a need above the bound, so only the allocator refuses.
            self.need = given.map_or(Need::Refused, Need::Given);
        }
        Poll::Ready(())
    }

    /// The wait, while the budget did not give what the connection needs.
    pub(crate) fn waiting(&mut self) -> Option<&mut Self> {
        matches!(self.need, Need::Units { .. }).then_some(self)
    }

    /// The first of the `waits` of one connection. Each other one gives up its place until the next
    /// drive, because the task polls only the first one.
    #[cfg(feature = "tls")]
    pub(crate) fn first<const N: usize>(waits: [Option<&mut Self>; N]) -> Option<&mut Self> {
        let mut waits = waits.into_iter().flatten();
        let first = waits.next();
        waits.for_each(Self::stop);
        first
    }

    /// Ends the wait: the place of the connection in the order goes, and the units that the budget
    /// gave go back. The next drive that needs capacity starts a new wait.
    pub fn stop(&mut self) {
        self.need = Need::None;
    }
}

/// The error of an engine or a binding: a [`Kind`], which names the recovery, and a fixed reason.
///
/// The reason is fixed text of the code that refused. Thus no error holds peer text, a
/// credential, or a body, and its `Display` and `Debug` output show only the kind and the reason.
///
/// ```
/// use rsnetwork::drive::{Error, Kind};
///
/// let error = Error::new(Kind::Overload, "the connection has no free stream");
/// assert_eq!(error.kind(), Kind::Overload);
/// assert_eq!(error.to_string(), "overload: the connection has no free stream");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    kind: Kind,
    reason: &'static str,
}

impl Error {
    /// Makes an error of `kind`. Give a fixed text as the reason, never text from a peer.
    pub const fn new(kind: Kind, reason: &'static str) -> Self {
        Self { kind, reason }
    }

    /// The kind of the error.
    pub const fn kind(&self) -> Kind {
        self.kind
    }

    /// The fixed reason.
    pub const fn reason(&self) -> &'static str {
        self.reason
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind, self.reason)
    }
}

impl core::error::Error for Error {}

/// The refusal of a call that queues output after the transport failed: its bytes cannot go.
pub(crate) const TRANSPORT_FAILED: Error = Error::new(
    Kind::Partial,
    "the transport failed: the connection sends no more bytes",
);

/// The end of a connection whose transport reset before its TLS handshake completed.
pub(crate) const HANDSHAKE_RESET: Error =
    Error::new(Kind::Partial, "the transport reset before the TLS handshake completed");

/// The kind of an [`Error`]. Each kind has its own recovery.
// The eight bytes fill the padding of an `Error`. A result moves right after its store, and the load of
// eight bytes waits for a store of one.
#[repr(u64)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// The caller broke a contract of the API, or gave a configuration that cannot work. Correct
    /// the code or the configuration. A retry gives the same error.
    Misuse,
    /// The peer sent bytes that the protocol forbids. Refuse the message, and close the
    /// connection when the protocol cannot find the next message.
    Malformed,
    /// A trust check failed, for example a certificate chain or a name. Never downgrade.
    Trust,
    /// The peer or the operation needs a capability that this build or this peer does not have.
    Unsupported,
    /// A limit or a budget refused the work. Retry later, or with more capacity.
    Overload,
    /// The deadline came before the operation completed.
    Deadline,
    /// The caller cancelled the operation.
    Cancelled,
    /// Only a part of the data arrived or went before the end.
    Partial,
    /// The operation ended with no proof of whether the peer completed it. Retry it only if
    /// it is safe to do two times.
    Uncertain,
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Misuse => "misuse or configuration",
            Self::Malformed => "malformed peer input",
            Self::Trust => "trust failure",
            Self::Unsupported => "unsupported capability",
            Self::Overload => "overload",
            Self::Deadline => "deadline",
            Self::Cancelled => "cancellation",
            Self::Partial => "partial delivery",
            Self::Uncertain => "uncertain remote completion",
        })
    }
}
