//! Attached channels: a byte stream for payloads that the application sealed before, attached to
//! an authenticated parent QUIC connection. A channel has no transport confidentiality. The
//! parent carries its final size, its reset, and the read point of its consumer in frames of a
//! provisional extension, which a transport parameter negotiates.
//!
//! One end opens a channel and sends, and the other end reads each frame and checks its tag:
//!
//! ```
//! use core::num::NonZeroUsize;
//!
//! use rsnetwork::buffer::{Buffer as _, Lease};
//! use rsnetwork::capacity::Budget;
//! use rsnetwork::drive::Error;
//! use rsnetwork::quic::Connection;
//! use rsnetwork::quic::attached::{Channel, Form, Outcome, Part, PayloadsSealed};
//!
//! /// Opens a channel on `parent`, and queues `sealed`, the frames that the application sealed.
//! fn send(parent: &mut Connection, sealed: &Lease, budget: &Budget) -> Result<Channel, Error> {
//!     let queue = NonZeroUsize::new(16).expect("not zero");
//!     let mut channel = Channel::open(parent, PayloadsSealed, Form::Tcp, queue, budget)?;
//!     channel.write(sealed)?;
//!     channel.finish()?;
//!     // The parent tells the final size to the peer.
//!     channel.sync(parent)?;
//!     Ok(channel)
//! }
//!
//! /// Reads the next frame of the peer. `verify` checks the tag of the application.
//! fn receive(
//!     channel: &mut Channel,
//!     parent: &mut Connection,
//!     verify: impl Fn(&[u8]) -> bool,
//! ) -> Result<Option<Outcome>, Error> {
//!     let end = match channel.read() {
//!         Some(Part::Data(frame)) if verify(frame.bytes()) => None,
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
use std::collections::VecDeque;

use rstypes::buffer::{Buffer as _, Lease};
use rstypes::capacity::{Budget, Credit, Permit};

use super::frame::{self, Frame};
use super::packet::Side;
use super::params::Parameters;
use super::reassembly::{Refused, grow};
use super::recovery::{Output, Record};
use super::stream::{Event, Stop};
use super::{Connection, ErrorCode, VARINT_MAX};
use crate::drive::{Error, Kind, misuse, storage};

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

/// How an end of a channel ended. Each end keeps the first outcome that it has.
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
    /// The parent ended before the consumer of the peer read each byte that this end sent.
    Partial,
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Complete => f.write_str("the channel completed"),
            Self::Reset(code) => write!(f, "an application reset the channel with the code {code:#x}"),
            Self::ParentEnd => f.write_str("the parent connection of the channel ended"),
            Self::Integrity => f.write_str("an application found changed bytes in the channel"),
            Self::Refused => f.write_str("an end refused the channel"),
            Self::Partial => f.write_str("the parent ended before the peer read each byte of the channel"),
        }
    }
}

/// The declaration that opens a channel: the application sealed each payload before, which means
/// that it encrypted and authenticated the payload under its own keys. A channel has no transport
/// confidentiality, so bytes that are not sealed are open to each observer of the path.
#[derive(Clone, Copy, Debug)]
pub struct PayloadsSealed;

/// The path that carries the bytes of a channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    /// A TCP stream that is attached to the parent.
    Tcp,
    /// A flow of side datagrams of the parent, each with a tag.
    Datagram,
}

impl Form {
    /// What the transport protects on this path. No form has transport confidentiality.
    pub const fn protection(self) -> Protection {
        Protection {
            confidentiality: false,
            integrity: matches!(self, Self::Datagram),
        }
    }
}

/// What the transport protects on the path of a channel. The parent authenticates the final size,
/// the reset, and the read point in each form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Protection {
    /// The transport encrypts the bytes of the channel. No form does.
    pub confidentiality: bool,
    /// The transport detects a changed byte of the channel. Where it does not, only the tags of
    /// the application do.
    pub integrity: bool,
}

/// What a frame of the peer changed in a channel. [`Event::Channel`] gives it: give it to
/// [`Channel::update`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Update {
    /// The final size of the bytes of the peer.
    FinalSize(u64),
    /// The bytes of this end that the consumer of the peer read.
    ReadPoint(u64),
    /// The peer ended the channel early, with this outcome.
    Ended(Outcome),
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

const NO_ROOM: Error = Error::new(Kind::Overload, "the budget refused the state of an attached channel");
const RETIRED: Error = Error::new(Kind::Cancelled, "the owner retired the parent connection");

/// What the peer told about a channel.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Told {
    final_size: Option<u64>,
    /// `None` before the first read-point frame: a frame can name 0, for a direction of no bytes.
    read: Option<u64>,
}

/// The control state of one channel in its parent.
struct Entry {
    id: ChannelId,
    /// The application of this end has the channel: it opened it, or it accepted it.
    held: bool,
    final_size: Option<u64>,
    /// The read point of the consumer of this end, and the last one that went into a packet.
    read: u64,
    read_sent: u64,
    /// The outcome with which this end ended the channel early.
    end: Option<Outcome>,
    /// The frames that wait for a packet, the frames that this end decided to send, and the
    /// frames that the peer acknowledged.
    owed: u8,
    asked: u8,
    acknowledged: u8,
    peer: Told,
}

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
            (entries.len(), entries.capacity(), size_of::<Entry>()),
            &mut self.credit,
            |more| entries.try_reserve_exact(more).is_ok(),
        )?;
        self.entries.insert(
            at,
            Entry {
                id,
                held,
                final_size: None,
                read: 0,
                read_sent: 0,
                end: None,
                owed: 0,
                asked: 0,
                acknowledged: 0,
                peer: Told::default(),
            },
        );
        Ok(())
    }

    /// Opens a channel of this end.
    pub(super) fn open(&mut self) -> Result<ChannelId, Error> {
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
        let id = ChannelId::new(self.next << 1 | u64::from(self.side == Side::Server))
            .ok_or(misuse("the parent connection used each channel identifier"))?;
        let at = self.find(id).unwrap_or_else(|at| at);
        self.insert(at, id, true).map_err(|_| NO_ROOM)?;
        self.next += 1;
        Ok(id)
    }

    /// Gives channel `id` of the peer to the application of this end, with what the peer told
    /// about it before.
    pub(super) fn accept(&mut self, id: ChannelId) -> Result<Told, Error> {
        self.negotiated()?;
        if self.retired {
            return Err(RETIRED);
        }
        let used = misuse("the channel ended, or its identifier was used before");
        if id.initiator() == self.side {
            return Err(misuse("an end accepts only the channels of its peer"));
        }
        let at = match self.find(id) {
            Ok(at) if !self.entries[at].held => at,
            Ok(_) => return Err(used),
            Err(at) => match self.announce(id, at) {
                Ok(true) => at,
                Ok(false) => return Err(used),
                Err(Refused::Bound) => {
                    return Err(Error::new(
                        Kind::Overload,
                        "this end has its most attached channels of the peer",
                    ));
                }
                Err(Refused::Budget) => return Err(NO_ROOM),
            },
        };
        self.entries[at].held = true;
        self.read_due(at);
        Ok(self.entries[at].peer)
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
        // An honest peer leaves no more sequences with no frame than it has channels.
        if self.count(peer) >= max || self.seen.unseen.len() as u64 > max {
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
            self.end(id, Outcome::ParentEnd);
        }
        Ok(true)
    }

    /// Ends each channel with the parent-end outcome. The parent takes no channel after it.
    pub(super) fn retire(&mut self) {
        self.retired = true;
        for at in 0..self.entries.len() {
            self.end_at(at, Outcome::ParentEnd);
        }
    }

    pub(super) const fn retired(&self) -> bool {
        self.retired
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

    /// The read point of the entry at `at` goes out when it reached the final size of the peer,
    /// or passed the last one by [`READ_POINT_STEP`].
    fn read_due(&mut self, at: usize) {
        let entry = &mut self.entries[at];
        if !entry.held || entry.end.is_some() {
            return;
        }
        if entry.peer.final_size == Some(entry.read) {
            self.ask(at, bit::READ_END);
        } else if entry.read - entry.read_sent >= READ_POINT_STEP {
            entry.owed |= bit::READ_POINT;
            self.owing = true;
        }
    }

    /// The final size of the bytes of this end on channel `id`.
    pub(super) fn set_final(&mut self, id: ChannelId, size: u64) {
        if let Ok(at) = self.find(id)
            && self.entries[at].end.is_none()
        {
            self.entries[at].final_size = Some(size);
            self.ask(at, bit::FINAL_SIZE);
        }
    }

    /// The read point of the consumer of this end on channel `id`.
    pub(super) fn set_read(&mut self, id: ChannelId, offset: u64) {
        if let Ok(at) = self.find(id) {
            self.entries[at].read = offset;
            self.read_due(at);
        }
    }

    /// Ends channel `id` early at this end with `outcome`, which the peer gets in a reset frame.
    pub(super) fn end(&mut self, id: ChannelId, outcome: Outcome) {
        if let Ok(at) = self.find(id) {
            self.end_at(at, outcome);
        }
    }

    fn end_at(&mut self, at: usize, outcome: Outcome) {
        assert!(
            !matches!(outcome, Outcome::Complete | Outcome::Partial),
            "a reset frame carries an early end that the peer does not know"
        );
        let entry = &mut self.entries[at];
        if entry.end.is_none() {
            entry.end = Some(outcome);
            // The other frames of the channel have no reader after its end.
            entry.owed = 0;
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

    /// The event of `update` for the application that has the entry at `at`.
    fn event(&self, at: usize, update: Update) -> Option<Event> {
        let entry = &self.entries[at];
        entry.held.then_some(Event::Channel {
            channel: entry.id,
            update,
        })
    }

    /// A frame with the final size of the bytes of the peer.
    pub(super) fn final_in(&mut self, id: u64, size: u64) -> Result<Option<Event>, Stop> {
        let Some(at) = self.named(id, frame::CHANNEL_FINAL_SIZE)? else {
            return Ok(None);
        };
        match self.entries[at].peer.final_size {
            None => self.entries[at].peer.final_size = Some(size),
            Some(known) if known == size => return Ok(None),
            // A frame that changes the final size is an error of the parent (RFC 9000, section
            // 4.5).
            Some(_) => {
                return Err(Stop::Violation(ErrorCode::FINAL_SIZE_ERROR, frame::CHANNEL_FINAL_SIZE));
            }
        }
        self.read_due(at);
        Ok(self.event(at, Update::FinalSize(size)))
    }

    /// A frame with the read point of the consumer of the peer.
    pub(super) fn read_in(&mut self, id: u64, offset: u64) -> Result<Option<Event>, Stop> {
        let Some(at) = self.named(id, frame::CHANNEL_READ_POINT)? else {
            return Ok(None);
        };
        // A frame of an older packet names an older read point.
        if self.entries[at].peer.read >= Some(offset) {
            return Ok(None);
        }
        self.entries[at].peer.read = Some(offset);
        let event = self.event(at, Update::ReadPoint(offset));
        self.settle(at);
        Ok(event)
    }

    /// A reset frame: the peer ended the channel, so this end has no more to tell about it.
    pub(super) fn reset_in(&mut self, id: u64, outcome: Outcome) -> Result<Option<Event>, Stop> {
        let Some(at) = self.named(id, frame::CHANNEL_RESET)? else {
            return Ok(None);
        };
        let event = self.event(at, Update::Ended(outcome));
        self.entries.remove(at);
        Ok(event)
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
            while entry.owed != 0 {
                let frame = 1 << entry.owed.trailing_zeros();
                let channel = entry.id.0;
                let fields = match frame {
                    bit::FINAL_SIZE => entry
                        .final_size
                        .map(|final_size| Frame::ChannelFinalSize { channel, final_size }),
                    bit::RESET => entry.end.map(|outcome| Frame::ChannelReset { channel, outcome }),
                    _ => Some(Frame::ChannelReadPoint {
                        channel,
                        offset: entry.read,
                    }),
                };
                if let Some(fields) = fields
                    && builder.track(&fields, Record::Channel(entry.id, frame)).is_err()
                {
                    return;
                }
                entry.owed &= !frame;
                if frame & (bit::READ_POINT | bit::READ_END) != 0 {
                    entry.read_sent = entry.read;
                }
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
            let current = entry.end.is_none() || frame == bit::RESET;
            if current && frame != bit::READ_POINT && entry.acknowledged & frame == 0 {
                entry.owed |= frame;
                self.owing = true;
            }
        }
    }

    /// Frees the entry at `at` when the peer has each fact of this end, and this end each fact of
    /// the peer: the reset, or the final size and the last read point of both directions.
    fn settle(&mut self, at: usize) {
        let entry = &self.entries[at];
        let both = bit::FINAL_SIZE | bit::READ_END;
        let complete = entry.acknowledged & both == both && entry.peer.read == entry.final_size;
        if entry.acknowledged & bit::RESET != 0 || complete {
            self.entries.remove(at);
        }
    }
}

/// A part of the bytes of the peer on a channel.
pub enum Part {
    /// The next bytes, as a view of the region that the path gave.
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

/// One end of an attached channel: a reliable, ordered byte stream with no I/O and no transport
/// confidentiality, for payloads that the application sealed before.
///
/// The path of its [`Form`] moves the bytes: it takes each region to send from
/// [`output`](Self::output), and gives each received region to [`input`](Self::input), in order.
/// The parent QUIC connection carries the final size, the reset, and the read point. Give each
/// [`Event::Channel`] of the parent to [`update`](Self::update), and call [`sync`](Self::sync)
/// after each call that changes the channel and after each event of the parent.
///
/// - **Identity.** The channel has no identity of its own: [`negotiated`](Self::negotiated) gives
///   the evidence of its parent, and each call with another connection refuses.
/// - **Lifetime.** The channel ends when its parent closes, and when the owner of the parent
///   retires it with [`Connection::retire`].
/// - **Integrity.** Each tag of the application covers the identifier of the channel and the
///   position of its frame. A read accepts the part before it, so check the tag of each part
///   before the next read, and report a failure with [`integrity_failed`](Self::integrity_failed).
pub struct Channel {
    id: ChannelId,
    /// The identity of the parent.
    parent: u64,
    form: Form,
    /// The entries of each queue.
    queue: usize,
    /// The regions that wait for the path, and the regions of the peer that wait for the consumer.
    output: VecDeque<Lease>,
    input: VecDeque<Lease>,
    _queues: [Permit; 2],
    written: u64,
    finished: bool,
    /// The read point: the bytes of the peer that the consumer accepted.
    read: u64,
    /// The bytes of the part that the consumer has now. The next read accepts them.
    part: u64,
    /// The consumer read the end of the bytes of the peer.
    read_end: bool,
    peer: Told,
    /// The early end of the channel at this end, and whether the parent must tell it to the peer.
    end: Option<Outcome>,
    tell: bool,
    /// The parent has the final size, and this read point.
    told_final: bool,
    told_read: u64,
}

impl fmt::Debug for Channel {
    /// The queues hold bytes of the channel, so only their counts show.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Channel")
            .field("id", &self.id)
            .field("form", &self.form)
            .field("written", &self.written)
            .field("read", &self.read)
            .field("output", &self.output.len())
            .field("input", &self.input.len())
            .field("end", &self.end)
            .finish_non_exhaustive()
    }
}

impl Channel {
    /// Opens a channel on `parent`, which negotiated attached channels, for the path of `form`.
    /// Each queue holds `queue` regions, charged to `budget`.
    ///
    /// Refuses with [`Kind::Unsupported`] when an end did not offer attached channels, with
    /// [`Kind::Cancelled`] after the parent ended or its owner retired it, and with
    /// [`Kind::Overload`] at the channel limit of the peer and when `budget` cannot pay.
    pub fn open(
        parent: &mut Connection,
        _sealed: PayloadsSealed,
        form: Form,
        queue: NonZeroUsize,
        budget: &Budget,
    ) -> Result<Self, Error> {
        let queues = queues(queue, budget).ok_or(NO_ROOM)?;
        let (table, live) = parent.channels();
        live?;
        let id = table.open()?;
        Ok(Self::new(id, table.key(), form, queue.get(), queues))
    }

    /// Accepts channel `id`, which the peer opened, as [`open`](Self::open) does. The path of the
    /// form names the channel: the peer can send its frames before.
    ///
    /// Refuses as `open` does, and with [`Kind::Misuse`] for a channel of this end, and for an
    /// identifier that the parent used before. When `budget` cannot pay, the peer gets
    /// [`Outcome::Refused`].
    pub fn accept(
        parent: &mut Connection,
        id: ChannelId,
        _sealed: PayloadsSealed,
        form: Form,
        queue: NonZeroUsize,
        budget: &Budget,
    ) -> Result<Self, Error> {
        let (table, live) = parent.channels();
        live?;
        let told = table.accept(id)?;
        let Some(queues) = queues(queue, budget) else {
            table.end(id, Outcome::Refused);
            return Err(NO_ROOM);
        };
        let mut channel = Self::new(id, table.key(), form, queue.get(), queues);
        if let Some(size) = told.final_size {
            channel.update(Update::FinalSize(size));
        }
        if let Some(read) = told.read {
            channel.update(Update::ReadPoint(read));
        }
        Ok(channel)
    }

    fn new(id: ChannelId, parent: u64, form: Form, queue: usize, (output, input, charges): Queues) -> Self {
        Self {
            id,
            parent,
            form,
            queue,
            output,
            input,
            _queues: charges,
            written: 0,
            finished: false,
            read: 0,
            part: 0,
            read_end: false,
            peer: Told::default(),
            end: None,
            tell: false,
            told_final: false,
            told_read: 0,
        }
    }

    /// The identifier of the channel in its parent.
    pub const fn id(&self) -> ChannelId {
        self.id
    }

    /// What the transport protects on the path of the channel: no confidentiality in each form.
    pub const fn protection(&self) -> Protection {
        self.form.protection()
    }

    /// Refuses a connection that is not the parent of this channel.
    fn check(&self, parent: &Connection) -> Result<(), Error> {
        if parent.channel_key() == Some(self.parent) {
            Ok(())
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

    /// Queues a view of `data` for the path, with no copy.
    ///
    /// Refuses with [`Kind::Overload`], and takes nothing, when the queue is full: let the path
    /// take its output, and write again. Refuses with [`Kind::Misuse`] after
    /// [`finish`](Self::finish) and past 2^62 - 1 bytes, and with [`Kind::Partial`] after the
    /// channel ended.
    pub fn write(&mut self, data: &Lease) -> Result<(), Error> {
        if self.end.is_some() {
            return Err(ENDED);
        }
        if self.finished {
            return Err(misuse("the channel has its final size"));
        }
        if self.output.len() == self.queue {
            return Err(Error::new(Kind::Overload, "the output queue of the channel is full"));
        }
        self.written = self
            .written
            .checked_add(data.initialized() as u64)
            .filter(|&written| written <= VARINT_MAX)
            .ok_or(misuse("a channel carries at most 2^62 - 1 bytes"))?;
        if data.initialized() != 0 {
            self.output.push_back(data.clone());
        }
        Ok(())
    }

    /// Ends the bytes of this end: the parent tells their count to the peer as the final size.
    /// The channel still reads. Refuses with [`Kind::Partial`] after the channel ended.
    pub fn finish(&mut self) -> Result<(), Error> {
        if self.end.is_some() {
            return Err(ENDED);
        }
        self.finished = true;
        Ok(())
    }

    /// The bytes that [`write`](Self::write) took.
    pub const fn written(&self) -> u64 {
        self.written
    }

    /// The bytes of this end that the consumer of the peer read, as its last read point says. A
    /// byte that the path delivered is not a byte that the peer read.
    pub fn delivered(&self) -> u64 {
        self.peer.read.unwrap_or(0)
    }

    /// The outcome of the bytes that this end sent: [`Outcome::Complete`] when the consumer of
    /// the peer read each byte up to the final size, the early end of the channel, or `None`
    /// before both.
    pub fn delivery(&self) -> Option<Outcome> {
        if self.finished && self.peer.read == Some(self.written) {
            Some(Outcome::Complete)
        } else {
            self.end
        }
    }

    /// The next part of the bytes of the peer, or `None` when no part waits. This call accepts
    /// the part that the call before gave: the read point passes it.
    pub fn read(&mut self) -> Option<Part> {
        self.read += core::mem::take(&mut self.part);
        if self.read_end {
            return Some(Part::End(Outcome::Complete));
        }
        if let Some(end) = self.end {
            return Some(Part::End(end));
        }
        // `update` ended the channel for a final size below the read point.
        let left = self.peer.final_size.map_or(u64::MAX, |size| size - self.read);
        if left == 0 {
            // Bytes at or past the final size have no place in the channel.
            self.input.clear();
            self.read_end = true;
            return Some(Part::End(Outcome::Complete));
        }
        let data = self.input.pop_front()?;
        let data = match usize::try_from(left) {
            Ok(left) if left < data.initialized() => data.view(..left)?,
            _ => data,
        };
        self.part = data.initialized() as u64;
        Some(Part::Data(data))
    }

    /// Ends the channel early with the error code `code` of the application. Each end gets
    /// [`Outcome::Reset`] with it. Refuses with [`Kind::Misuse`] for a code above 2^62 - 1.
    pub fn reset(&mut self, code: u64) -> Result<(), Error> {
        if code > VARINT_MAX {
            return Err(misuse("an error code is at most 2^62 - 1"));
        }
        self.abort(Outcome::Reset(code), true);
        Ok(())
    }

    /// Reports that a tag of the application did not match the bytes of the channel. Each end
    /// gets [`Outcome::Integrity`], and the part that the consumer has is not accepted.
    pub fn integrity_failed(&mut self) {
        self.abort(Outcome::Integrity, true);
    }

    /// Ends each direction that is not complete with `outcome`. A direction that completed keeps
    /// its outcome.
    fn abort(&mut self, outcome: Outcome, tell: bool) {
        let complete = self.read_end && self.delivery() == Some(Outcome::Complete);
        if self.end.is_none() && !complete {
            self.end = Some(outcome);
            self.tell = tell;
            self.part = 0;
            self.output.clear();
            self.input.clear();
        }
    }

    /// The parent ended: a channel with bytes that the peer did not read has a partial delivery.
    fn parent_ended(&mut self) {
        let unread = self.delivered() < self.written;
        self.abort(if unread { Outcome::Partial } else { Outcome::ParentEnd }, false);
    }

    /// The next region for the path of the form, in order, or `None` when none waits.
    pub fn output(&mut self) -> Option<Lease> {
        self.output.pop_front()
    }

    /// Whether [`input`](Self::input) takes a region now.
    pub fn input_room(&self) -> bool {
        self.input.len() < self.queue
    }

    /// Takes the next bytes that the path of the form received, in order. After the end of the
    /// channel, the bytes drop.
    ///
    /// Refuses with [`Kind::Overload`], and takes nothing, when the queue is full: the consumer
    /// reads first.
    pub fn input(&mut self, data: Lease) -> Result<(), Error> {
        if self.end.is_some() || self.read_end || data.initialized() == 0 {
            return Ok(());
        }
        if !self.input_room() {
            return Err(Error::new(Kind::Overload, "the input queue of the channel is full"));
        }
        self.input.push_back(data);
        Ok(())
    }

    /// Applies `update`, which an [`Event::Channel`] of the parent gave for this channel.
    pub fn update(&mut self, update: Update) {
        match update {
            // The bytes that the consumer has cannot go back.
            Update::FinalSize(size) if size < self.read + self.part => self.abort(Outcome::Integrity, true),
            Update::FinalSize(size) => self.peer.final_size = Some(size),
            // The peer names bytes that this end did not send.
            Update::ReadPoint(read) if read > self.written => self.abort(Outcome::Integrity, true),
            Update::ReadPoint(read) => self.peer.read = self.peer.read.max(Some(read)),
            Update::Ended(Outcome::ParentEnd) => self.parent_ended(),
            Update::Ended(outcome) => self.abort(outcome, false),
        }
    }

    /// Gives `parent` what changed at this end: the final size, the read point, and an early end.
    /// A parent that ended, or that its owner retired, ends the channel.
    ///
    /// Refuses with [`Kind::Misuse`] when `parent` is not the parent of this channel.
    pub fn sync(&mut self, parent: &mut Connection) -> Result<(), Error> {
        self.check(parent)?;
        let (table, live) = parent.channels();
        if live.is_err() || table.retired() {
            self.parent_ended();
            return Ok(());
        }
        if let Some(end) = self.end {
            if core::mem::take(&mut self.tell) {
                table.end(self.id, end);
            }
            return Ok(());
        }
        if self.finished && !core::mem::replace(&mut self.told_final, true) {
            table.set_final(self.id, self.written);
        }
        if self.read > self.told_read {
            self.told_read = self.read;
            table.set_read(self.id, self.read);
        }
        Ok(())
    }
}

type Queues = (VecDeque<Lease>, VecDeque<Lease>, [Permit; 2]);

/// The two queues of a channel, of `queue` regions each, charged to `budget`.
fn queues(queue: NonZeroUsize, budget: &Budget) -> Option<Queues> {
    let (output, first) = storage(queue.get(), budget)?;
    let (input, second) = storage(queue.get(), budget)?;
    Some((output.into(), input.into(), [first, second]))
}
