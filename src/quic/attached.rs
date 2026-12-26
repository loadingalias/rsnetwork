//! Attached channels: a byte stream for payloads that the application sealed before, on a TCP stream
//! that is attached to an authenticated parent QUIC connection. A channel has no transport
//! confidentiality and no transport integrity. The parent carries its final size, its reset, and the
//! read point of its consumer in frames of a provisional extension, which a transport parameter
//! negotiates.
//!
//! One end opens a channel, connects a TCP stream for it, and sends. The other end takes the TCP
//! stream, reads the bytes, and checks the tag of each frame:
//!
//! ```
//! use core::num::NonZeroUsize;
//!
//! use rsnetwork::buffer::{Buffer as _, Lease};
//! use rsnetwork::capacity::Budget;
//! use rsnetwork::drive::Error;
//! use rsnetwork::host::{Connection as Path, Io as _};
//! use rsnetwork::quic::Connection;
//! use rsnetwork::quic::attached::{Channel, Outcome, Part, PayloadsSealed};
//! use rsnetwork::time::Instant;
//!
//! /// Opens a channel on `parent`, and queues `sealed`, the frames that the application sealed.
//! fn send(parent: &mut Connection, sealed: &Lease, budget: &Budget) -> Result<Path<Channel>, Error> {
//!     let queue = NonZeroUsize::new(16).expect("not zero");
//!     let mut channel = Channel::open(parent, PayloadsSealed, queue, budget)?;
//!     channel.write(sealed)?;
//!     channel.finish()?;
//!     // The parent tells the final size to the peer.
//!     channel.sync(parent)?;
//!     Ok(channel)
//! }
//!
//! /// Reads the next bytes of the peer. `open` takes them, opens each frame that they complete, and
//! /// gives `false` when a tag does not match.
//! fn receive(
//!     channel: &mut Path<Channel>,
//!     parent: &mut Connection,
//!     open: impl FnOnce(&[u8]) -> bool,
//!     now: Instant,
//! ) -> Result<Option<Outcome>, Error> {
//!     // The channel takes the bytes of its TCP stream, and what its parent told it.
//!     channel.advance(now)?;
//!     let end = match channel.read() {
//!         Some(Part::Data(bytes)) if open(bytes.bytes()) => None,
//!         Some(Part::Data(_)) => {
//!             channel.integrity_failed();
//!             Some(Outcome::Integrity)
//!         }
//!         Some(Part::End(outcome)) => Some(outcome),
//!         None => None,
//!     };
//!     channel.sync(parent)?;
//!     Ok(end)
//! }
//! ```

use core::fmt;
use core::num::NonZeroUsize;
use core::ops::Range;
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rscrypto::HmacSha256Tag;
use rstypes::buffer::{Buffer as _, Lease};
use rstypes::capacity::{Budget, Credit};
use rstypes::time::{Deadline, Instant};

use super::frame::{self, Frame};
use super::packet::Side;
use super::params::Parameters;
use super::reassembly::{Refused, grow};
use super::recovery::{Output, Record};
use super::stream::{Event, Stop};
use super::{Connection, ConnectionId, ErrorCode, Reader, VARINT_MAX};
use crate::drive::{Blocked, CapacityWait, Error, Inbound, Kind, Outbound, Progress, Turn, misuse, storage};
use crate::host::{self, Engine};

/// The identifier of a channel in its parent. The lowest bit names the end that opened it, as in
/// a stream identifier: 0 for the client, and 1 for the server. An identifier is never used two
/// times in one parent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChannelId(pub(super) u64);

impl ChannelId {
    /// The identifier with the value `id`, or `None` above 2^62 - 1.
    pub const fn new(id: u64) -> Option<Self> {
        if id <= VARINT_MAX { Some(Self(id)) } else { None }
    }

    /// The value of the identifier.
    pub const fn get(self) -> u64 {
        self.0
    }

    /// The end that opened the channel.
    pub const fn initiator(self) -> Side {
        if self.0 & 1 == 0 { Side::Client } else { Side::Server }
    }

    /// The count of the channels that its end opened before it.
    pub(super) const fn sequence(self) -> u64 {
        self.0 >> 1
    }
}

/// How a direction of a channel ended at one end. Each direction keeps the first outcome that it
/// has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The direction completed. For the bytes that this end received: its consumer read each byte
    /// up to the final size of the peer. For the bytes that it sent: the consumer of the peer read
    /// each of them.
    Complete,
    /// An application reset the channel with this error code: of this end, or of the peer.
    Reset(u64),
    /// The parent ended first: it closed, or its owner retired it.
    ParentEnd,
    /// An application found changed bytes with the tags of its frames, and reported it. The bytes
    /// of the channel are not valid.
    Integrity,
    /// An end refused the channel: it passed a limit, or a budget refused its state.
    Refused,
    /// Only a part of the bytes arrived: the TCP stream of an end closed before the final size, or
    /// the parent ended before the consumer of the peer read each byte that this end sent.
    Partial,
    /// The TCP stream failed, for example with a reset, and no end reset the channel.
    PathFailed,
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Complete => f.write_str("the channel completed"),
            Self::Reset(code) => write!(f, "an application reset the channel with the code {code:#x}"),
            Self::ParentEnd => f.write_str("the parent connection of the channel ended"),
            Self::Integrity => f.write_str("an application found changed bytes in the channel"),
            Self::Refused => f.write_str("an end refused the channel"),
            Self::Partial => f.write_str("the channel ended before each of its bytes arrived"),
            Self::PathFailed => f.write_str("the TCP stream of the channel failed"),
        }
    }
}

/// The declaration that opens a channel: the application sealed each payload before, which means
/// that it encrypted and authenticated the payload under its own keys. A channel has no transport
/// confidentiality, so bytes that are not sealed are open to each observer of the path.
#[derive(Clone, Copy, Debug)]
pub struct PayloadsSealed;

/// What the transport protects on the path of a channel. The parent authenticates the final size,
/// the reset, and the read point.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Protection {
    /// The transport encrypts the bytes of the channel.
    pub confidentiality: bool,
    /// The transport detects a changed byte of the channel. Where it does not, only the tags of
    /// the application do.
    pub integrity: bool,
}

/// What one side of a channel tells the other: a parent its channel, and a channel its parent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Told {
    /// The final size of the bytes that the sender of these facts gives.
    final_size: Option<u64>,
    /// The read point of its consumer. `None` before the first one: it can be 0, for a direction
    /// of no bytes.
    read: Option<u64>,
    /// The early end of the channel.
    end: Option<Outcome>,
}

/// What a parent tells one channel. The TCP stream of the channel can run in another task, which
/// wakes when a fact changes.
#[derive(Clone, Default)]
struct Facts(Arc<Mutex<Known>>);

#[derive(Default)]
struct Known {
    told: Told,
    waker: Option<Waker>,
}

impl Facts {
    fn lock(&self) -> MutexGuard<'_, Known> {
        // No code panics with the lock.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn told(&self) -> Told {
        self.lock().told
    }

    fn tell(&self, change: impl FnOnce(&mut Told)) {
        let mut known = self.lock();
        change(&mut known.told);
        let waker = known.waker.take();
        drop(known);
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

/// The frames of a channel: the bits of the frames that wait, and the record of a frame in a
/// packet.
mod bit {
    pub(super) const FINAL_SIZE: u8 = 1;
    /// A read point before the final size of the peer. A later frame replaces a lost one.
    pub(super) const READ_POINT: u8 = 1 << 1;
    /// The read point at the final size of the peer.
    pub(super) const READ_END: u8 = 1 << 2;
    pub(super) const RESET: u8 = 1 << 3;
}

/// The bytes that the consumer reads between two read-point frames before the final size.
const READ_POINT_STEP: u64 = 1 << 20;

/// The time that an end waits for the final size of the peer after its TCP stream ended. The peer
/// closes the stream when it has each outcome, and then the end can overtake the last frame of the
/// parent. A final size that comes later still completes the channel.
const FINAL_SIZE_WAIT: Duration = Duration::from_secs(1);

const NO_ROOM: Error = Error::new(Kind::Overload, "the budget refused the state of an attached channel");
const RETIRED: Error = Error::new(Kind::Cancelled, "the owner retired the parent connection");
const GONE: Error = Error::new(
    Kind::Partial,
    "no TCP stream can attach to the channel: it ended, it has its stream, or this end opened it",
);

/// The control state of one channel in its parent.
struct Entry {
    id: ChannelId,
    /// The application of this end has the channel: it opened it, or it accepted it.
    held: bool,
    /// What this end tells the peer, and what the peer told this end.
    tells: Told,
    facts: Facts,
    /// The frames that wait for a packet, the frames that this end decided to send, and the
    /// frames that the peer acknowledged.
    owed: u8,
    asked: u8,
    acknowledged: u8,
}

/// The charge of one entry: its place, and the allocation of its facts with its two counts.
const ENTRY_BYTES: usize = size_of::<Entry>() + size_of::<([usize; 2], Mutex<Known>)>();

/// The sequences of the channels of the peer that this end saw: each one below `next`, without
/// the ranges of `unseen`.
#[derive(Default)]
struct Seen {
    next: u64,
    unseen: Vec<Range<u64>>,
}

impl Seen {
    fn has(&self, sequence: u64) -> bool {
        sequence < self.next && !self.unseen.iter().any(|range| range.contains(&sequence))
    }

    /// Marks `sequence`, which this end did not see before. `unseen` has room for one more range.
    fn mark(&mut self, sequence: u64) {
        if sequence >= self.next {
            if sequence > self.next {
                self.unseen.push(self.next..sequence);
            }
            self.next = sequence + 1;
        } else if let Some(at) = self.unseen.iter().position(|range| range.contains(&sequence)) {
            let range = self.unseen[at].clone();
            let parts = [range.start..sequence, sequence + 1..range.end];
            self.unseen
                .splice(at..=at, parts.into_iter().filter(|part| !part.is_empty()));
        }
    }
}

/// The channels of a connection: the control state that the frames of the parent carry.
pub(super) struct Channels {
    side: Side,
    /// The most channels that the peer has open at one time, or `None` when this end takes no
    /// frame of attached channels. The peer has the same limit for this end in `peer_max`.
    local_max: Option<u64>,
    peer_max: Option<u64>,
    /// In the order of the identifiers.
    entries: Vec<Entry>,
    /// The sequence of the next channel that this end opens.
    next: u64,
    seen: Seen,
    retired: bool,
    /// A frame of an entry waits for a packet.
    owing: bool,
    /// The identity of this parent for its channels, from the first channel.
    key: Option<u64>,
    credit: Credit,
}

impl Channels {
    pub(super) fn new(side: Side, max: Option<u32>, budget: &Budget) -> Self {
        Self {
            side,
            local_max: max.map(u64::from),
            peer_max: None,
            entries: Vec::new(),
            next: 0,
            seen: Seen::default(),
            retired: false,
            owing: false,
            key: None,
            credit: budget.credit(0),
        }
    }

    /// The parameter of this end.
    pub(super) const fn offered(&self) -> Option<u64> {
        self.local_max
    }

    /// The identity of this parent, which each channel of it keeps: no two parents of a process
    /// have the same one.
    fn key(&mut self) -> u64 {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        *self.key.get_or_insert_with(|| NEXT.fetch_add(1, Ordering::Relaxed))
    }

    /// The identity of this parent, or `None` before its first channel.
    pub(super) const fn identity(&self) -> Option<u64> {
        self.key
    }

    /// Takes the limit of the peer from its transport parameters, when the handshake completes.
    pub(super) fn peer(&mut self, parameters: &Parameters) {
        self.peer_max = parameters.attached_channels_max;
    }

    /// The limit of the peer for the channels of this end, when both ends offered the extension.
    fn negotiated(&self) -> Result<u64, Error> {
        self.local_max.and(self.peer_max).ok_or(Error::new(
            Kind::Unsupported,
            "the parent connection did not negotiate attached channels",
        ))
    }

    fn find(&self, id: ChannelId) -> Result<usize, usize> {
        self.entries.binary_search_by_key(&id, |entry| entry.id)
    }

    /// The channels that `side` opened.
    fn count(&self, side: Side) -> u64 {
        self.entries.iter().filter(|entry| entry.id.initiator() == side).count() as u64
    }

    /// Makes the entry of channel `id` at `at`. A refusal changes nothing.
    fn insert(&mut self, at: usize, id: ChannelId, held: bool) -> Result<(), Refused> {
        let entries = &mut self.entries;
        grow(
            (entries.len(), entries.capacity(), ENTRY_BYTES),
            &mut self.credit,
            |more| entries.try_reserve_exact(more).is_ok(),
        )?;
        let entry = Entry {
            id,
            held,
            tells: Told::default(),
            facts: Facts(Arc::try_new(Mutex::default()).map_err(|_| Refused::Budget)?),
            owed: 0,
            asked: 0,
            acknowledged: 0,
        };
        self.entries.insert(at, entry);
        Ok(())
    }

    /// The identifier of the next channel of this end. Refuses when the parent takes none now.
    fn next_id(&self) -> Result<ChannelId, Error> {
        let peer_max = self.negotiated()?;
        if self.retired {
            return Err(RETIRED);
        }
        if self.count(self.side) >= peer_max {
            return Err(Error::new(
                Kind::Overload,
                "the peer takes no more attached channels now",
            ));
        }
        ChannelId::new(self.next << 1 | u64::from(self.side == Side::Server))
            .ok_or(misuse("the parent connection used each channel identifier"))
    }

    /// Opens channel `id` of this end, the one of [`next_id`](Self::next_id).
    fn open(&mut self, id: ChannelId) -> Result<Facts, Error> {
        let at = self.find(id).unwrap_or_else(|at| at);
        self.insert(at, id, true).map_err(|_| NO_ROOM)?;
        self.next += 1;
        Ok(self.entries[at].facts.clone())
    }

    /// The place of channel `id` of the peer, whose TCP stream can still attach: `Err` before its
    /// first frame. Refuses when no stream can attach to it.
    pub(super) fn waiting(&self, id: ChannelId) -> Result<Result<usize, usize>, Error> {
        self.negotiated()?;
        if self.retired {
            return Err(RETIRED);
        }
        let found = self.find(id);
        let waits = match found {
            Ok(at) => !self.entries[at].held && self.entries[at].tells.end.is_none(),
            Err(_) => !self.seen.has(id.sequence()),
        };
        if waits && id.initiator() != self.side {
            Ok(found)
        } else {
            Err(GONE)
        }
    }

    /// Gives channel `id` of the peer to the application of this end, with what the peer tells
    /// about it.
    fn accept(&mut self, id: ChannelId) -> Result<Facts, Error> {
        let at = match self.waiting(id)? {
            Ok(at) => at,
            Err(at) => {
                self.announce(id, at).map_err(|refused| match refused {
                    Refused::Bound => Error::new(Kind::Overload, "this end has its most attached channels of the peer"),
                    Refused::Budget => NO_ROOM,
                })?;
                at
            }
        };
        self.entries[at].held = true;
        Ok(self.entries[at].facts.clone())
    }

    /// Makes the entry of channel `id` of the peer, which no entry has, at `at`. Gives `false`
    /// for a channel that ended before, and refuses at the limit of this end.
    fn announce(&mut self, id: ChannelId, at: usize) -> Result<bool, Refused> {
        if self.seen.has(id.sequence()) {
            return Ok(false);
        }
        let max = self.local_max.unwrap_or(0);
        let peer = if self.side == Side::Client {
            Side::Server
        } else {
            Side::Client
        };
        // The peer can open a channel for one that ended before its last acknowledgement comes, so
        // this end has room for both. An honest peer leaves no more sequences with no frame than it
        // has channels.
        if self.count(peer) >= 2 * max || self.seen.unseen.len() as u64 > max {
            return Err(Refused::Bound);
        }
        let unseen = &mut self.seen.unseen;
        grow(
            (unseen.len(), unseen.capacity(), size_of::<Range<u64>>()),
            &mut self.credit,
            |more| unseen.try_reserve_exact(more).is_ok(),
        )?;
        self.insert(at, id, false)?;
        self.seen.mark(id.sequence());
        if self.retired {
            self.end_at(at, Outcome::ParentEnd);
        }
        Ok(true)
    }

    /// Ends each channel with the parent-end outcome. The parent takes no channel after it.
    pub(super) fn retire(&mut self) {
        if core::mem::replace(&mut self.retired, true) {
            return;
        }
        for at in 0..self.entries.len() {
            self.end_at(at, Outcome::ParentEnd);
            self.entries[at]
                .facts
                .tell(|told| told.end = told.end.or(Some(Outcome::ParentEnd)));
        }
    }

    /// A frame of the entry at `at` waits, when this end did not decide to send it before.
    fn ask(&mut self, at: usize, frame: u8) {
        let entry = &mut self.entries[at];
        if entry.asked & frame == 0 {
            entry.asked |= frame;
            entry.owed |= frame;
            self.owing = true;
        }
    }

    /// Takes what channel `id` of this end tells the peer now. The early end is its last fact.
    fn update(&mut self, id: ChannelId, tells: Told) {
        let Ok(at) = self.find(id) else { return };
        let entry = &mut self.entries[at];
        if entry.tells.end.is_some() {
            return;
        }
        if tells.read > entry.tells.read {
            entry.owed |= bit::READ_POINT;
            self.owing = true;
        }
        let read_end = tells.read.is_some() && tells.read == entry.facts.told().final_size;
        entry.tells = Told { end: None, ..tells };
        if tells.final_size.is_some() {
            self.ask(at, bit::FINAL_SIZE);
        }
        if read_end {
            self.ask(at, bit::READ_END);
        }
        if let Some(end) = tells.end {
            self.end_at(at, end);
        }
    }

    /// Ends the channel of the entry at `at` early at this end, and tells the peer in a reset
    /// frame.
    fn end_at(&mut self, at: usize, outcome: Outcome) {
        assert!(outcome != Outcome::Complete, "a reset frame carries an early end");
        let entry = &mut self.entries[at];
        if entry.tells.end.is_none() {
            entry.tells.end = Some(outcome);
            self.ask(at, bit::RESET);
        }
    }

    /// The entry of channel `id`, which a frame of type `frame` of the peer names: the frame
    /// makes it for a new channel of the peer. `None` for a channel that ended.
    fn named(&mut self, id: u64, frame: u64) -> Result<Option<usize>, Stop> {
        // RFC 9000, section 19.21: a frame of an extension needs its transport parameter.
        if self.negotiated().is_err() {
            return Err(Stop::Violation(ErrorCode::PROTOCOL_VIOLATION, frame));
        }
        let id = ChannelId(id);
        match self.find(id) {
            Ok(at) => Ok(Some(at)),
            // The peer cannot name a channel of this end that this end did not open.
            Err(_) if id.initiator() == self.side => {
                if id.sequence() < self.next {
                    Ok(None)
                } else {
                    Err(Stop::Violation(ErrorCode::PROTOCOL_VIOLATION, frame))
                }
            }
            Err(at) => Ok(self.announce(id, at)?.then_some(at)),
        }
    }

    /// A frame with the final size of the bytes of the peer.
    pub(super) fn final_in(&mut self, id: u64, size: u64) -> Result<(), Stop> {
        if let Some(at) = self.named(id, frame::CHANNEL_FINAL_SIZE)? {
            let facts = &self.entries[at].facts;
            match facts.told().final_size {
                None => facts.tell(|told| told.final_size = Some(size)),
                Some(known) if known == size => {}
                // A frame that changes the final size is an error of the parent (RFC 9000, section
                // 4.5).
                Some(_) => {
                    return Err(Stop::Violation(ErrorCode::FINAL_SIZE_ERROR, frame::CHANNEL_FINAL_SIZE));
                }
            }
        }
        Ok(())
    }

    /// A frame with the read point of the consumer of the peer.
    pub(super) fn read_in(&mut self, id: u64, offset: u64) -> Result<(), Stop> {
        if let Some(at) = self.named(id, frame::CHANNEL_READ_POINT)? {
            let facts = &self.entries[at].facts;
            // A frame of an older packet names an older read point.
            if facts.told().read < Some(offset) {
                facts.tell(|told| told.read = Some(offset));
                self.settle(at);
            }
        }
        Ok(())
    }

    /// A reset frame: the peer ended the channel early. This end answers with its own end, so the
    /// code of an application also reaches a peer that only saw the cut of its TCP stream.
    /// Gives the event of a channel whose TCP stream did not attach.
    pub(super) fn reset_in(&mut self, id: u64, outcome: Outcome) -> Result<Option<Event>, Stop> {
        let Some(at) = self.named(id, frame::CHANNEL_RESET)? else {
            return Ok(None);
        };
        let entry = &self.entries[at];
        let waited = !entry.held && entry.tells.end.is_none();
        let channel = entry.id;
        entry.facts.tell(|told| told.end = told.end.or(Some(outcome)));
        self.end_at(at, outcome);
        self.settle(at);
        Ok(waited.then_some(Event::ChannelEnded { channel, outcome }))
    }

    /// Whether a frame of a channel waits for a packet.
    pub(super) const fn pending(&self) -> bool {
        self.owing
    }

    /// Writes the frames that wait into the packet of `builder`, as many as fit.
    pub(super) fn write(&mut self, builder: &mut Output<'_, '_>) {
        if !self.owing {
            return;
        }
        for entry in &mut self.entries {
            // One frame carries the read point.
            if entry.owed & bit::READ_END != 0 {
                entry.owed &= !bit::READ_POINT;
            }
            // The final size and the last read point go with the reset, so a direction that
            // completed keeps its outcome, also when the packet before was lost.
            if entry.owed & bit::RESET != 0 {
                entry.owed |= entry.asked & !entry.acknowledged;
            }
            while entry.owed != 0 {
                let frame = 1 << entry.owed.trailing_zeros();
                let channel = entry.id.0;
                let fields = match frame {
                    bit::FINAL_SIZE => {
                        let size = entry.tells.final_size;
                        size.map(|final_size| Frame::ChannelFinalSize { channel, final_size })
                    }
                    bit::RESET => {
                        let end = entry.tells.end;
                        end.map(|outcome| Frame::ChannelReset { channel, outcome })
                    }
                    _ => {
                        let read = entry.tells.read;
                        read.map(|offset| Frame::ChannelReadPoint { channel, offset })
                    }
                };
                if let Some(fields) = fields
                    && builder.track(&fields, Record::Channel(entry.id, frame)).is_err()
                {
                    return;
                }
                entry.owed &= !frame;
            }
        }
        self.owing = false;
    }

    /// The peer acknowledged the packet of a frame of channel `id`.
    pub(super) fn acknowledged(&mut self, id: ChannelId, frame: u8) {
        if let Ok(at) = self.find(id) {
            self.entries[at].acknowledged |= frame;
            self.settle(at);
        }
    }

    /// The packet of a frame of channel `id` is lost: the frame goes out again from the state of
    /// the channel now. A later frame replaces a read point before the final size.
    pub(super) fn lost(&mut self, id: ChannelId, frame: u8) {
        if let Ok(at) = self.find(id) {
            let entry = &mut self.entries[at];
            if frame != bit::READ_POINT && entry.acknowledged & frame == 0 {
                entry.owed |= frame;
                self.owing = true;
            }
        }
    }

    /// Frees the entry at `at` when the peer has each fact of this end, and this end each fact of
    /// the peer: the early end, or the final size and the last read point of both directions.
    fn settle(&mut self, at: usize) {
        let entry = &self.entries[at];
        let told = entry.facts.told();
        let both = bit::FINAL_SIZE | bit::READ_END;
        let complete = entry.acknowledged & both == both && told.read == entry.tells.final_size;
        if complete || entry.acknowledged & bit::RESET != 0 && told.end.is_some() {
            self.entries.remove(at);
        }
    }
}

impl Drop for Channels {
    /// A channel does not outlive its parent.
    fn drop(&mut self) {
        self.retire();
    }
}

/// The label of the proof of an attachment. No application can use it: it has the prefix
/// [`RESERVED_LABEL_PREFIX`](crate::tls::RESERVED_LABEL_PREFIX).
const LABEL: &[u8] = b"EXPERIMENTAL-rsnetwork-attached-tcp";
/// The context of the proof: a connection ID of the parent after its length, with zeros up to the
/// longest one, and the identifier of the channel.
const CONTEXT_BYTES: usize = 1 + ConnectionId::MAX + size_of::<u64>();
/// The first bytes of the TCP stream of a channel: the context, and the proof.
const ATTACHMENT_BYTES: usize = CONTEXT_BYTES + HmacSha256Tag::LENGTH;

/// The bytes that attach a TCP stream to channel `id` of `parent`, which the accepting end finds
/// with its connection ID `cid`. Only the two ends of `parent` can derive the proof, and an
/// identifier attaches one time, so the context is used one time.
fn attachment(parent: &Connection, cid: ConnectionId, id: ChannelId) -> Result<[u8; ATTACHMENT_BYTES], Error> {
    let mut bytes = [0; ATTACHMENT_BYTES];
    let (context, proof) = bytes.split_at_mut(CONTEXT_BYTES);
    context[0] = cid.len;
    context[1..=ConnectionId::MAX].copy_from_slice(&cid.bytes);
    context[1 + ConnectionId::MAX..].copy_from_slice(&id.0.to_be_bytes());
    parent.attest(LABEL, context, proof)?;
    Ok(bytes)
}

/// A part of the bytes of the peer on a channel.
pub enum Part {
    /// The next bytes, as a view of the region that the TCP stream received.
    Data(Lease),
    /// The end of the bytes: [`Outcome::Complete`] after the last byte, or the early end of the
    /// channel.
    End(Outcome),
}

impl fmt::Debug for Part {
    /// The data is peer bytes, so only its length shows.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Data(data) => f.debug_tuple("Data").field(&data.initialized()).finish(),
            Self::End(outcome) => f.debug_tuple("End").field(outcome).finish(),
        }
    }
}

const ENDED: Error = Error::new(Kind::Partial, "the channel ended before the end of its bytes");
const ARRIVING: Error = misuse("the TCP stream has no channel: attach it first");
const PROOF: Error = Error::new(
    Kind::Trust,
    "the attachment of the TCP stream names no channel of the parent",
);
const CUT: Error = Error::new(Kind::Partial, "the TCP stream ended before its attachment");
const LATE: Error = Error::new(
    Kind::Deadline,
    "the attachment of the TCP stream did not come before its deadline",
);

/// One end of an attached channel, as the engine of its TCP stream: a reliable, ordered byte
/// stream with no transport confidentiality and no transport integrity ([`Channel::PROTECTION`]),
/// for payloads that the application sealed before.
///
/// The [`host::Connection`] of the channel has its calls, and it moves the bytes of the TCP stream
/// as each other connection does, on [`host::Tcp`] or on a binding. The parent QUIC connection
/// carries the final size, the reset, and the read point. Give the parent what changed with `sync`
/// after each call, and drive the channel again after its parent received a frame:
/// [`Io::poll_verdict`](host::Io::poll_verdict) wakes a task for it.
///
/// - **Identity.** The end that opens the channel sends a proof first, from the regular exporter
///   of its parent. It names the parent and the channel, and it attaches one TCP stream one time.
///   The channel has no identity of its own: `negotiated` gives the evidence of its parent, and
///   each call with another connection refuses.
/// - **Lifetime.** The channel ends when its parent closes, and when the owner of the parent
///   retires it with [`Connection::retire`].
/// - **Integrity.** Each tag of the application covers the identifier of the channel and the
///   position of its frame. A read accepts the part before it, so check each frame that a part
///   completes before the next read, and report a failure with `integrity_failed`.
pub struct Channel(Stage);

enum Stage {
    /// An accepted TCP stream, until its attachment names its channel.
    Arriving(Arriving),
    Attached(Attached),
}

/// The attachment of the peer, as far as it arrived.
struct Arriving {
    bytes: [u8; ATTACHMENT_BYTES],
    have: usize,
    deadline: Deadline,
}

impl Arriving {
    /// The connection ID of the parent and the channel that the whole attachment names.
    fn names(&self) -> Option<(ConnectionId, ChannelId)> {
        if self.have < ATTACHMENT_BYTES {
            return None;
        }
        let mut reader = Reader::new(&self.bytes[1 + ConnectionId::MAX..]);
        let id = ChannelId::new(u64::from_be_bytes(reader.array()?))?;
        Some((ConnectionId::new(Reader::new(&self.bytes).prefixed()?)?, id))
    }

    fn drive(&mut self, inbound: &mut Inbound, now: Option<Instant>) -> Turn {
        let whole = inbound.gather(&mut self.bytes, &mut self.have);
        let progress = if whole {
            Progress::Blocked(Blocked::Input)
        } else if inbound.ended() {
            Progress::Terminal(Err(CUT))
        } else if now.is_some_and(|now| self.deadline.is_reached(now) == Ok(true)) {
            Progress::Terminal(Err(LATE))
        } else {
            Progress::Blocked(Blocked::Input)
        };
        Turn {
            progress,
            deadline: Some(self.deadline),
        }
    }
}

/// The state of a channel on its TCP stream.
struct Attached {
    id: ChannelId,
    /// The identity of the parent.
    parent: u64,
    facts: Facts,
    /// The facts of the last drive, and what the parent has from this end.
    told: Told,
    synced: Told,
    written: u64,
    finished: bool,
    /// The read point: the bytes of the peer that the consumer accepted.
    read: u64,
    /// The bytes of the part that the consumer has now. The next read accepts them.
    part: u64,
    /// The outcome of the bytes of this end, and of the bytes of the peer.
    sent: Option<Outcome>,
    received: Option<Outcome>,
    /// The early end that this end tells the peer.
    end: Option<Outcome>,
    /// The end of the wait for the final size, after the TCP stream ended.
    cut: Option<Deadline>,
}

impl Attached {
    /// Completes each direction whose consumer read to the final size.
    fn settle(&mut self) {
        // With no byte, the peer has nothing to read.
        if self.finished && (self.written == 0 || self.told.read == Some(self.written)) {
            self.sent.get_or_insert(Outcome::Complete);
        }
        if self.told.final_size == Some(self.read) {
            self.received.get_or_insert(Outcome::Complete);
        }
    }

    /// Ends each direction that has no outcome with `outcome`. The consumer does not accept the
    /// part that it has.
    fn stop(&mut self, outcome: Outcome) {
        if self.received.is_none() {
            self.part = 0;
            self.received = Some(outcome);
        }
        self.sent.get_or_insert(outcome);
    }

    /// Ends the channel early at this end, and tells the peer.
    fn fail(&mut self, outcome: Outcome) {
        if self.sent.is_none() || self.received.is_none() {
            self.end.get_or_insert(outcome);
            self.stop(outcome);
        }
    }

    /// The wait for the final size after the TCP stream ended, or `None` when it is over.
    fn final_size_wait(&mut self, now: Instant) -> Option<Deadline> {
        let end = Deadline::at(now.checked_add(FINAL_SIZE_WAIT).unwrap_or(now));
        let end = *self.cut.get_or_insert(end);
        (end.is_reached(now) == Ok(false)).then_some(end)
    }

    /// Takes what the parent told, and the end of the TCP stream.
    fn drive(&mut self, inbound: &mut Inbound, now: Option<Instant>) -> Turn {
        self.told = self.facts.told();
        let Told { final_size, read, end } = self.told;
        let got = self.read + self.part;
        // The bytes that the consumer has cannot go back, and the peer cannot read a byte that this
        // end did not send.
        if final_size.is_some_and(|size| size < got) || read > Some(self.written) {
            self.fail(Outcome::Integrity);
        }
        self.settle();
        if let Some(end) = end {
            if end == Outcome::ParentEnd && read.unwrap_or(0) < self.written {
                self.sent.get_or_insert(Outcome::Partial);
            }
            self.stop(end);
        }
        // The bytes past the final size, or after an early end, have no place in the channel.
        while self.received.is_some() && inbound.take_front().is_some() {}
        if self.sent.is_some() && self.received.is_some() {
            return Turn {
                progress: Progress::Terminal(Ok(())),
                deadline: None,
            };
        }
        let reset = inbound.is_reset();
        let short = inbound.ended() && inbound.front().is_none() && final_size != Some(got);
        let deadline = match now {
            Some(now) if short && !reset && final_size.is_none() => self.final_size_wait(now),
            _ => None,
        };
        if short && deadline.is_none() || reset && self.sent.is_none() {
            // The parent brings the outcome with the answer of the peer, whose application can have
            // reset the channel.
            self.end
                .get_or_insert(if reset { Outcome::PathFailed } else { Outcome::Partial });
        }
        Turn {
            progress: Progress::Blocked(Blocked::Parent {
                reads: inbound.free() > 0,
            }),
            deadline,
        }
    }

    /// What this end tells the peer now. Before the final size, the read point goes in steps.
    fn tells(&self) -> Told {
        let synced = self.synced.read;
        let due = self.received == Some(Outcome::Complete) || self.read - synced.unwrap_or(0) >= READ_POINT_STEP;
        Told {
            final_size: self.finished.then_some(self.written),
            read: if due { Some(self.read) } else { synced },
            end: self.end,
        }
    }
}

impl fmt::Debug for Channel {
    /// The attachment holds a proof, so it does not show.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Stage::Attached(channel) = &self.0 else {
            return f.write_str("Arriving");
        };
        f.debug_struct("Channel")
            .field("id", &channel.id)
            .field("written", &channel.written)
            .field("read", &channel.read)
            .field("sent", &channel.sent)
            .field("received", &channel.received)
            .finish_non_exhaustive()
    }
}

impl Engine for Channel {
    type Event = !;

    const BULK: bool = true;

    /// Takes what the parent told since the last drive, and the end of the TCP stream. The end of
    /// the engine is `Ok` when each direction has its outcome.
    fn drive(&mut self, inbound: &mut Inbound, _: &mut Outbound, now: Option<Instant>) -> (Option<!>, Turn) {
        let turn = match &mut self.0 {
            Stage::Arriving(arriving) => arriving.drive(inbound, now),
            Stage::Attached(channel) => channel.drive(inbound, now),
        };
        (None, turn)
    }

    fn timed(&self) -> bool {
        true
    }

    fn poll_verdict(&self, cx: &mut Context<'_>) -> Poll<()> {
        let Stage::Attached(channel) = &self.0 else {
            return Poll::Ready(());
        };
        let mut known = channel.facts.lock();
        if known.told != channel.told {
            return Poll::Ready(());
        }
        known.waker = Some(cx.waker().clone());
        Poll::Pending
    }

    fn capacity_wait(&mut self) -> Option<&mut CapacityWait> {
        None
    }
}

impl Channel {
    /// What the transport protects on the path of a channel: nothing. Only the tags of the
    /// application detect a changed byte.
    pub const PROTECTION: Protection = Protection {
        confidentiality: false,
        integrity: false,
    };

    fn new(id: ChannelId, parent: u64, facts: Facts) -> Self {
        Self(Stage::Attached(Attached {
            id,
            parent,
            facts,
            told: Told::default(),
            synced: Told::default(),
            written: 0,
            finished: false,
            read: 0,
            part: 0,
            sent: None,
            received: None,
            end: None,
            cut: None,
        }))
    }

    /// Opens a channel on `parent`, which negotiated attached channels. Connect a TCP stream to the
    /// peer, and move the output of the channel on it: the first bytes attach the stream to the
    /// channel. The output queue holds `queue` regions, charged to `budget`.
    ///
    /// Refuses with [`Kind::Unsupported`] when an end did not offer attached channels, with
    /// [`Kind::Cancelled`] after the parent ended or its owner retired it, and with
    /// [`Kind::Overload`] at the channel limit of the peer and when `budget` cannot pay.
    pub fn open(
        parent: &mut Connection,
        _sealed: PayloadsSealed,
        queue: NonZeroUsize,
        budget: &Budget,
    ) -> Result<host::Connection<Self>, Error> {
        let (table, live) = parent.channels();
        live?;
        let id = table.next_id()?;
        // The consumer reads one region at a time. The kernel holds the bytes after it.
        let (inbound, mut outbound) = (Inbound::new(NonZeroUsize::MIN, budget)?, Outbound::new(queue, budget)?);
        let (mut bytes, charge) = storage(ATTACHMENT_BYTES, budget).ok_or(NO_ROOM)?;
        bytes.extend_from_slice(&attachment(parent, parent.remote_cid(), id)?);
        let bytes = crate::message::charged(bytes, charge).ok_or(NO_ROOM)?;
        let queued = outbound.push(bytes);
        assert!(queued.is_ok(), "an empty queue takes the attachment");
        let clock = Some(parent.clock());
        let (table, _) = parent.channels();
        let facts = table.open(id)?;
        host::Connection::new(Self::new(id, table.key(), facts), inbound, outbound, clock)
    }

    /// Takes a TCP stream that the peer connected for a channel. It has no channel until its
    /// attachment came, at `deadline` at the latest: drive the connection until its `parent` names
    /// the QUIC connection, and then give that connection to its `attach`. The clock of the host
    /// is the clock of `deadline`. Refuses with [`Kind::Overload`] when `budget` cannot pay.
    pub fn accept(deadline: Deadline, budget: &Budget) -> Result<host::Connection<Self>, Error> {
        let arriving = Self(Stage::Arriving(Arriving {
            bytes: [0; ATTACHMENT_BYTES],
            have: 0,
            deadline,
        }));
        // A stream with no proof gets the smallest state.
        let (inbound, outbound) = crate::link::queues(NonZeroUsize::MIN, budget)?;
        host::Connection::new(arriving, inbound, outbound, Some(deadline.instant().domain()))
    }
}

/// The calls of an attached channel.
impl host::Connection<Channel> {
    fn attached(&self) -> Result<&Attached, Error> {
        match &self.engine().0 {
            Stage::Attached(channel) => Ok(channel),
            Stage::Arriving(_) => Err(ARRIVING),
        }
    }

    fn attached_mut(&mut self) -> Result<&mut Attached, Error> {
        match &mut self.queues().0.0 {
            Stage::Attached(channel) => Ok(channel),
            Stage::Arriving(_) => Err(ARRIVING),
        }
    }

    /// The connection ID of the parent that the attachment of the TCP stream names, or `None`
    /// before it came and after [`attach`](Self::attach): the parent is the connection that has it
    /// ([`Connection::is_local_id`]). A peer can write any ID, so only `attach` proves it.
    pub fn parent(&self) -> Option<ConnectionId> {
        match &self.engine().0 {
            Stage::Arriving(arriving) => arriving.names().map(|(parent, _)| parent),
            Stage::Attached(_) => None,
        }
    }

    /// Checks the attachment of the TCP stream against `parent`, and accepts the channel that it
    /// names, as [`Channel::open`] opens one. The bytes that this end writes then wait in a queue
    /// of `queue` regions, charged to `budget`.
    ///
    /// Refuses with [`Kind::Trust`] when the attachment does not prove an end of `parent`, and
    /// with [`Kind::Partial`] when its channel ended or has its stream. Refuses as `open` does.
    /// When `budget` cannot pay for the queue, the peer gets [`Outcome::Refused`]. After a refusal,
    /// close the TCP stream.
    pub fn attach(
        &mut self,
        parent: &mut Connection,
        _sealed: PayloadsSealed,
        queue: NonZeroUsize,
        budget: &Budget,
    ) -> Result<ChannelId, Error> {
        let Stage::Arriving(arriving) = &self.engine().0 else {
            return Err(misuse("the TCP stream has its channel"));
        };
        let (cid, id) = arriving.names().ok_or(PROOF)?;
        if !parent.is_local_id(cid) {
            return Err(PROOF);
        }
        let proof = |bytes: &[u8; ATTACHMENT_BYTES]| {
            let (_, proof) = bytes.split_last_chunk().expect("the proof ends the attachment");
            HmacSha256Tag::from_bytes(*proof)
        };
        let expected = attachment(parent, cid, id)?;
        // The time of the check tells nothing of the proof.
        if !proof(&arriving.bytes).ct_eq(&proof(&expected)).declassify() {
            return Err(PROOF);
        }
        let (table, live) = parent.channels();
        live?;
        let facts = table.accept(id)?;
        let channel = Channel::new(id, table.key(), facts);
        let (engine, _, outbound) = self.queues();
        *outbound = Outbound::new(queue, budget).inspect_err(|_| {
            let end = Some(Outcome::Refused);
            table.update(id, Told { end, ..Told::default() });
        })?;
        *engine = channel;
        Ok(id)
    }

    /// The identifier of the channel in its parent, or `None` before [`attach`](Self::attach).
    pub fn id(&self) -> Option<ChannelId> {
        self.attached().ok().map(|channel| channel.id)
    }

    /// Refuses a connection that is not the parent of this channel.
    fn check(&self, parent: &Connection) -> Result<&Attached, Error> {
        let channel = self.attached()?;
        if parent.channel_key() == Some(channel.parent) {
            Ok(channel)
        } else {
            Err(misuse("the connection is not the parent of the channel"))
        }
    }

    /// The security evidence of the channel, which is the evidence of `parent`: its peer, and
    /// what its handshake negotiated. Refuses with [`Kind::Misuse`] for another connection.
    pub fn negotiated<'a>(&self, parent: &'a Connection) -> Result<Option<crate::tls::Negotiated<'a>>, Error> {
        self.check(parent)?;
        Ok(parent.negotiated())
    }

    /// Queues a view of `data` for the TCP stream, with no copy.
    ///
    /// Refuses with [`Kind::Overload`], and takes nothing, when the queue is full: send the output,
    /// and write again. Refuses with [`Kind::Misuse`] after [`finish`](Self::finish) and past
    /// 2^62 - 1 bytes, and with [`Kind::Partial`] after the channel ended.
    pub fn write(&mut self, data: &Lease) -> Result<(), Error> {
        let (Channel(Stage::Attached(channel)), _, outbound) = self.queues() else {
            return Err(ARRIVING);
        };
        if channel.finished {
            return Err(misuse("the channel has its final size"));
        }
        if channel.sent.is_some() {
            return Err(ENDED);
        }
        let written = channel
            .written
            .checked_add(data.initialized() as u64)
            .filter(|&written| written <= VARINT_MAX)
            .ok_or(misuse("a channel carries at most 2^62 - 1 bytes"))?;
        outbound
            .push_payload(data.clone())
            .map_err(|_| Error::new(Kind::Overload, "the output queue of the channel is full"))?;
        channel.written = written;
        Ok(())
    }

    /// Ends the bytes of this end: the parent tells their count to the peer as the final size. The
    /// channel still reads, and its TCP stream stays open until each direction has its outcome. An
    /// end that writes nothing finishes too, so its peer knows it. A second call does nothing.
    /// Refuses with [`Kind::Partial`] after the channel ended.
    pub fn finish(&mut self) -> Result<(), Error> {
        let channel = self.attached_mut()?;
        if channel.sent.is_some() && !channel.finished {
            return Err(ENDED);
        }
        channel.finished = true;
        channel.settle();
        Ok(())
    }

    /// The bytes that [`write`](Self::write) took.
    pub fn written(&self) -> u64 {
        self.attached().map_or(0, |channel| channel.written)
    }

    /// The bytes of this end that the consumer of the peer read, as its last read point says. A
    /// byte that TCP delivered is not a byte that the peer read.
    pub fn delivered(&self) -> u64 {
        self.attached().map_or(0, |channel| channel.told.read.unwrap_or(0))
    }

    /// The outcome of the bytes that this end sent: [`Outcome::Complete`] when the consumer of
    /// the peer read each byte up to the final size, the early end of the channel, or `None`
    /// before both.
    pub fn delivery(&self) -> Option<Outcome> {
        self.attached().ok()?.sent
    }

    /// The next part of the bytes of the peer, or `None` when no part waits. This call accepts
    /// the part that the call before gave: the read point passes it. Read to the end of the bytes,
    /// or the peer does not complete.
    pub fn read(&mut self) -> Option<Part> {
        let (Channel(Stage::Attached(channel)), inbound, _) = self.queues() else {
            return None;
        };
        channel.read += core::mem::take(&mut channel.part);
        channel.settle();
        if let Some(outcome) = channel.received {
            return Some(Part::End(outcome));
        }
        let data = inbound.take_front()?.region;
        // The drive ended a channel whose final size is below the read point.
        let left = channel.told.final_size.map_or(u64::MAX, |size| size - channel.read);
        let data = match usize::try_from(left) {
            Ok(left) if left < data.initialized() => data.view(..left)?,
            _ => data,
        };
        channel.part = data.initialized() as u64;
        Some(Part::Data(data))
    }

    /// Ends the channel early with the error code `code` of the application. Each end gets
    /// [`Outcome::Reset`] with it, and a direction that completed keeps its outcome. Refuses with
    /// [`Kind::Misuse`] for a code above 2^62 - 1.
    pub fn reset(&mut self, code: u64) -> Result<(), Error> {
        if code > VARINT_MAX {
            return Err(misuse("an error code is at most 2^62 - 1"));
        }
        self.attached_mut()?.fail(Outcome::Reset(code));
        Ok(())
    }

    /// Reports that a tag of the application did not match the bytes of the channel. Each end
    /// gets [`Outcome::Integrity`], and the part that the consumer has is not accepted.
    pub fn integrity_failed(&mut self) {
        if let Ok(channel) = self.attached_mut() {
            channel.fail(Outcome::Integrity);
        }
    }

    /// Gives `parent` what changed at this end: the final size, the read point, and an early end.
    ///
    /// Refuses with [`Kind::Misuse`] when `parent` is not the parent of this channel.
    pub fn sync(&mut self, parent: &mut Connection) -> Result<(), Error> {
        let channel = self.check(parent)?;
        let (id, tells) = (channel.id, channel.tells());
        if tells != channel.synced {
            parent.channels().0.update(id, tells);
            self.attached_mut()?.synced = tells;
        }
        Ok(())
    }
}

/// What a binding asks before it locks the parent.
#[cfg(all(
    feature = "udp",
    any(
        all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
        all(target_os = "macos", target_arch = "aarch64")
    )
))]
impl host::Connection<Channel> {
    /// Whether the peer or the parent ended the channel early.
    pub(crate) fn is_over(&self) -> bool {
        self.attached().is_ok_and(|channel| channel.facts.told().end.is_some())
    }

    /// Whether [`sync`](Self::sync) has something for the parent.
    pub(crate) fn due(&self) -> bool {
        self.attached().is_ok_and(|channel| channel.tells() != channel.synced)
    }
}
