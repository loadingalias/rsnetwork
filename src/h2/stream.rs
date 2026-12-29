//! The stream layer of the HTTP/2 engine: the stream states of RFC 9113, section 5.1, the stream
//! identifiers and the concurrency limit (sections 5.1.1 and 5.1.2), flow control at the stream
//! level and at the connection level (sections 5.2 and 6.9), the parts of a message (section
//! 8.1), and the drain after a GOAWAY (section 6.8).
//!
//! The table holds each stream that is open or half-closed. Push is off, so only a client opens
//! streams, with odd identifiers. A stream with no entry is idle when its identifier is even or
//! above the highest identifier that the client used, and closed otherwise. The last
//! `SETTINGS_MAX_CONCURRENT_STREAMS` closed streams keep how they closed, which decides what a
//! later DATA or HEADERS frame of the peer on them means (section 5.1): after a reset of the
//! endpoint the frame is ignored, after a reset of the peer it is a stream error `STREAM_CLOSED`,
//! and after the end of both sides it is a connection error `STREAM_CLOSED`. The reset of that
//! stream error is the last frame of the endpoint on the stream (section 5.4.2), so the endpoint
//! ignores each later frame on it. A header block on a closed stream that the record does not
//! hold is a connection error `PROTOCOL_ERROR` (section 5.1.1), and DATA on it a connection error
//! `STREAM_CLOSED`. An ignored header block decodes and is discarded, and ignored DATA counts
//! toward the connection window. WINDOW_UPDATE and RST_STREAM on a closed stream change nothing
//! (sections 5.1 and 6.9).
//!
//! A stream that a reset closed keeps only its identifier, which holds its slot: the open and the
//! held streams together stay within the endpoint's `SETTINGS_MAX_CONCURRENT_STREAMS`. The slot is
//! free when the application closes the stream, after its handler ended. Thus the handlers in
//! flight never pass the limit, however fast the peer opens and resets streams.
//!
//! The send scheduler sends the body of each stream from its own slot: one chunk, which the
//! application gives. The [`Schedule`] of the streams whose chunk can go out orders them by their
//! priority (RFC 9218), one DATA frame for each visit. A stream with no send window leaves it until
//! a WINDOW_UPDATE gives it credit. Thus the output queue holds only frames that can go now, and a
//! slow consumer of the peer holds back only its own stream.
//!
//! A server takes the priority of a request from its `priority` field, and from the PRIORITY_UPDATE
//! frames of the client, which can come before the request: the update of an idle stream waits
//! until the stream opens, and it wins over the field. The streams of a client share the
//! connection in turn, as incremental streams of one urgency.

use std::collections::VecDeque;

use rstypes::buffer::{Buffer as _, Lease};
use rstypes::capacity::{Budget, Permit};

use super::connection::{FULL, Fault};
use super::frame::{ErrorCode, MAX_STREAM, MIN_FRAME_SIZE};
use super::schedule::Schedule;
use super::{Role, Settings};
use crate::drive::{Error, Kind, NOT_OPEN, grow, place, places, rest};
use crate::hpack::FieldLine;
use crate::priority::Priority;

/// The initial flow-control window of RFC 9113, section 6.9.2: of the connection, and of each
/// stream until the peer applies another `SETTINGS_INITIAL_WINDOW_SIZE`.
pub(super) const INITIAL_WINDOW: u32 = 65_535;

/// The largest flow-control window: 2^31 - 1.
const MAX: i64 = MAX_STREAM as i64;

/// The most DATA bytes of one visit of the send scheduler: one frame of 16,384 bytes, the
/// smallest `SETTINGS_MAX_FRAME_SIZE`, so each peer takes it. It is the DATA size of nghttp2.
const QUANTUM: i64 = MIN_FRAME_SIZE as i64;

/// The most bytes that go before a chunk in its first DATA frame: the 5-byte prefix of a gRPC
/// message.
pub(crate) const PREFIX: usize = 5;

/// The bytes that go before a chunk, in the header slot of its DATA frame, so the chunk needs no
/// copy and no frame of its own. A window smaller than the prefix splits it over frames.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Prefix {
    bytes: [u8; PREFIX],
    len: usize,
}

impl Prefix {
    /// The prefix `bytes`, at most [`PREFIX`] of them.
    pub(crate) fn new(bytes: &[u8]) -> Self {
        assert!(bytes.len() <= PREFIX, "a prefix has at most {PREFIX} bytes");
        let mut prefix = Self {
            bytes: [0; PREFIX],
            len: bytes.len(),
        };
        prefix.bytes[..bytes.len()].copy_from_slice(bytes);
        prefix
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// Takes the first `count` bytes, at most all of them, and keeps the rest.
    fn take(&mut self, count: usize) -> Self {
        let taken = Self::new(&self.bytes()[..count.min(self.len)]);
        self.bytes.copy_within(taken.len..self.len, 0);
        self.len -= taken.len;
        taken
    }
}

/// The priority of each stream of a client: its request bodies share the connection in turn.
const UPLOAD: Priority = Priority {
    incremental: true,
    ..Priority::DEFAULT
};

/// How a stream closed (RFC 9113, section 5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Closed {
    /// The endpoint reset it, so the frames that the peer sent before it read the reset come.
    Ours,
    /// The peer reset it.
    Peer,
    /// Both sides sent END_STREAM.
    Ended,
}

/// The part of a message that one side of a stream sends next (RFC 9113, section 8.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Part {
    /// The header section, after zero or more interim responses.
    Head,
    /// DATA frames, or the trailer section.
    Body,
    /// Nothing: the side sent END_STREAM.
    Done,
}

/// The receive credit of one level: the stream or the connection. The three counts, with the data
/// bytes of a DATA frame that did not go up yet, sum to the capacity that the consumer admitted,
/// so no grant passes it.
#[derive(Clone, Copy, Debug)]
struct Credit {
    /// The DATA bytes that the peer can still send, as this endpoint counts them.
    window: i64,
    /// The bytes that went up to the consumer, which it did not release yet.
    held: i64,
    /// The bytes that are free again, which no WINDOW_UPDATE gave back yet.
    free: i64,
}

impl Credit {
    const fn new(capacity: i64) -> Self {
        Self {
            window: capacity,
            held: 0,
            free: 0,
        }
    }

    /// Counts a DATA frame of `flow` bytes, of which `data` bytes go up later. The rest, such as
    /// the padding, is free at once.
    const fn take(&mut self, flow: i64, data: i64) {
        self.window -= flow;
        self.free += flow - data;
    }

    /// Counts `bytes` bytes that the consumer released.
    const fn release(&mut self, bytes: i64) {
        self.held -= bytes;
        self.free += bytes;
    }

    /// The increment of the next WINDOW_UPDATE: the free bytes, once they reach the credit that
    /// the peer still has. This is the rule of nghttp2, so no small increment goes out.
    fn due(&self) -> Option<u32> {
        if self.free > 0 && self.free >= self.window {
            u32::try_from(self.free).ok()
        } else {
            None
        }
    }

    /// Counts the WINDOW_UPDATE of `increment` that went out.
    fn grant(&mut self, increment: u32) {
        self.window += i64::from(increment);
        self.free -= i64::from(increment);
        assert!(
            self.free >= 0 && self.window <= MAX,
            "a grant gives back only free bytes, within 2^31 - 1"
        );
    }
}

/// The send slot of a stream: the chunk of its body that waits to go out.
#[derive(Debug)]
enum Body {
    /// No chunk waits.
    Idle,
    /// A chunk waits. `queued` tells whether the schedule holds the stream: a stream with no send
    /// window leaves it.
    Chunk {
        prefix: Prefix,
        data: Lease,
        end_stream: bool,
        queued: bool,
    },
    /// The chunk went into the output queue, and its `Event::Sent` waits.
    Sent,
}

/// One stream that is open or half-closed.
#[derive(Debug)]
struct Stream {
    id: u32,
    sending: Part,
    receiving: Part,
    /// The DATA bytes that the endpoint can send. It is negative after the peer makes its
    /// `SETTINGS_INITIAL_WINDOW_SIZE` smaller (section 6.9.2).
    window: i64,
    credit: Credit,
    body: Body,
    /// The priority of the stream's body in the schedule.
    priority: Priority,
}

impl Stream {
    const fn new(id: u32, sending: Part, receiving: Part, (window, credit): (i64, i64), priority: Priority) -> Self {
        Self {
            id,
            sending,
            receiving,
            window,
            credit: Credit::new(credit),
            body: Body::Idle,
            priority,
        }
    }
}

/// The shutdown of the endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Drain {
    /// The endpoint sent no GOAWAY.
    Open,
    /// A server sent a GOAWAY with the last stream 2^31 - 1 and a PING. At the PING's
    /// acknowledgement, it sends the GOAWAY with its last stream (section 6.8).
    Notice,
    /// The endpoint sent its GOAWAY with this last stream.
    Sent(u32),
}

/// What the engine does with a decoded header block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Section {
    /// It goes up as a header section.
    Head,
    /// It goes up as the trailer section, which ends the body.
    Trailers,
    /// It is discarded: its stream is closed, or the endpoint ignores it after its GOAWAY.
    Discard,
    /// The engine resets the stream with this code, with no event: a new stream before it goes
    /// up, or a closed stream that has no exchange.
    Refuse(ErrorCode),
    /// The engine resets the stream with this code, a stream error (section 5.4.2).
    Reset(ErrorCode),
}

/// What the engine does with a DATA frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Flow {
    /// Its data goes up.
    Deliver,
    /// It is discarded: its stream is closed.
    Discard,
    /// It is discarded, and the engine resets the stream with this code.
    Reset(ErrorCode),
    /// It is discarded, and the engine resets its closed stream with this code, with no event:
    /// the stream has no exchange.
    Refuse(ErrorCode),
}

/// The streams of one connection, and its flow-control windows.
pub(super) struct Streams {
    role: Role,
    /// The open and half-closed streams, in the order of their identifiers.
    table: VecDeque<Stream>,
    /// The streams that a reset ended, whose handlers did not end. Each keeps its slot until the
    /// application closes it, so a peer that resets streams starts no more handlers than the
    /// limit (CVE-2023-44487), also when it makes the endpoint reset them (CVE-2025-8671).
    held: VecDeque<(u32, Closed)>,
    /// The last closed streams that no longer hold a slot, oldest first: at most `limit`.
    closed: VecDeque<(u32, Closed)>,
    /// The streams whose chunk can go out, in the order of their next visit.
    schedule: Schedule,
    /// The priorities that PRIORITY_UPDATE frames gave to idle streams of the client, until they
    /// open (RFC 9218, section 7). With the open streams, they stay within `limit`.
    retained: VecDeque<(u32, Priority)>,
    /// The streams whose chunk went out, in order, for their `Event::Sent`.
    sent: VecDeque<u32>,
    /// The most streams of the table and of `held` together: the endpoint's
    /// `SETTINGS_MAX_CONCURRENT_STREAMS`.
    limit: usize,
    _charge: Permit,
    /// The highest stream identifier that the client used. Each client stream at or below it
    /// with no entry is closed.
    highest: u32,
    /// The highest stream of the peer whose header section went up: the last stream of each
    /// GOAWAY of the endpoint.
    pub(super) last_stream: u32,
    /// The DATA bytes that the endpoint can send on the connection.
    window: i64,
    credit: Credit,
    /// The peer's `SETTINGS_INITIAL_WINDOW_SIZE`: the send window of each new stream.
    send_initial: i64,
    /// The receive window of each new stream: 65,535 until the peer acknowledges the endpoint's
    /// settings, and then the endpoint's `SETTINGS_INITIAL_WINDOW_SIZE`.
    recv_initial: i64,
    local_initial: i64,
    /// The last stream of the peer's last GOAWAY.
    peer_goaway: Option<u32>,
    pub(super) drain: Drain,
    /// A stream that both sides ended also keeps its slot until the application closes it.
    pub(super) hold_done: bool,
}

impl Streams {
    /// Makes the streams of a connection of `role` with the endpoint's settings `local` and a
    /// connection receive window of `connection_window`. It charges a table of
    /// `max_concurrent_streams` entries, and as many held and closed streams, entries of each buffer
    /// of the scheduler, and retained priorities, to `budget`. [`room`](Self::room) takes their
    /// space.
    pub(super) fn new(role: Role, local: &Settings, connection_window: u32, budget: &Budget) -> Result<Self, Error> {
        /// An entry of each list: `u32` for the turns, the groups, and `sent`.
        type Entries = (Stream, [(u32, Closed); 2], [u32; 3], (u32, Priority));
        let limit = usize::try_from(local.max_concurrent_streams).unwrap_or(usize::MAX);
        let charge = places::<Entries>(limit, budget)
            .ok_or(Error::new(Kind::Overload, "the budget refused the stream table"))?;
        Ok(Self {
            role,
            table: VecDeque::new(),
            held: VecDeque::new(),
            closed: VecDeque::new(),
            schedule: Schedule::default(),
            retained: VecDeque::new(),
            sent: VecDeque::new(),
            limit,
            _charge: charge,
            highest: 0,
            last_stream: 0,
            window: i64::from(INITIAL_WINDOW),
            credit: Credit::new(i64::from(connection_window)),
            send_initial: i64::from(INITIAL_WINDOW),
            recv_initial: i64::from(INITIAL_WINDOW),
            local_initial: i64::from(local.initial_window_size),
            peer_goaway: None,
            drain: Drain::Open,
            hold_done: false,
        })
    }

    /// The increment of the WINDOW_UPDATE on stream 0 that raises the connection window from
    /// 65,535 to the capacity that the caller admitted, at the start.
    pub(super) fn initial_grant(&self) -> Option<u32> {
        u32::try_from(self.credit.window - i64::from(INITIAL_WINDOW))
            .ok()
            .filter(|&increment| increment > 0)
    }

    /// Whether each list that can hold one more open stream has its place. A stream that is not open
    /// or held is in no list but `closed`, so the lists take no space at another time.
    fn room(&mut self) -> bool {
        let (count, limit) = (self.table.len() + self.held.len() + 1, self.limit);
        // The lists grow together, and `sent` is the last one.
        count <= self.sent.capacity()
            || grow(&mut self.table, count, limit)
                && grow(&mut self.held, count, limit)
                && self.schedule.grow(count, limit)
                && grow(&mut self.sent, count, limit)
    }

    /// Whether the lists hold space that no stream needs: none is open or held.
    pub(super) fn rests(&self) -> bool {
        self.held.capacity() > 0 && self.table.is_empty() && self.held.is_empty()
    }

    /// Gives the space of each empty list back. The record of the closed streams stays.
    pub(super) fn rest(&mut self) {
        rest(&mut self.table);
        rest(&mut self.held);
        rest(&mut self.sent);
        rest(&mut self.retained);
        self.schedule.rest();
    }

    fn find(&self, id: u32) -> Option<usize> {
        place(&self.table, id.into(), 2, |stream| stream.id.into()).ok()
    }

    /// Whether a stream with no entry is idle: no side can have used it. Push is off, so each
    /// even stream is idle.
    const fn idle(&self, id: u32) -> bool {
        id.is_multiple_of(2) || id > self.highest
    }

    /// Removes the stream at `index` from the table and from the scheduler. Its chunk drops.
    fn remove(&mut self, index: usize) -> Stream {
        let stream = self.table.remove(index).expect("the stream is in the table");
        match stream.body {
            Body::Chunk { queued: true, .. } => self.schedule.leave(stream.id, stream.priority),
            Body::Sent => self.sent.retain(|&id| id != stream.id),
            Body::Idle | Body::Chunk { .. } => {}
        }
        stream
    }

    /// Removes the stream at `index` when both of its sides sent END_STREAM. With `hold_done`, its
    /// slot stays held until the application closes it.
    fn close_done(&mut self, index: usize) {
        let stream = &self.table[index];
        if stream.sending == Part::Done && stream.receiving == Part::Done && !matches!(stream.body, Body::Sent) {
            self.end_at(index, Closed::Ended);
        }
    }

    /// Ends the stream at `index` as `closed`. With `hold_done`, its slot stays held until the
    /// application closes it.
    fn end_at(&mut self, index: usize, closed: Closed) {
        if self.hold_done {
            self.hold(index, closed);
        } else {
            let stream = self.remove(index);
            self.record(stream.id, closed);
        }
    }

    /// Whether stream `id` is open or half-closed.
    pub(super) fn is_open(&self, id: u32) -> bool {
        self.find(id).is_some()
    }

    /// Whether stream `id` holds a slot until the application closes it.
    pub(super) fn is_held(&self, id: u32) -> bool {
        self.held.iter().any(|&(held, _)| held == id)
    }

    /// Ends the stream at `index` with a reset of the peer or of the endpoint. The stream is
    /// closed, and its slot stays held until the application closes it.
    fn hold(&mut self, index: usize, closed: Closed) {
        let stream = self.remove(index);
        assert!(
            self.table.len() + self.held.len() < self.limit,
            "the open and the held streams together fit in the limit"
        );
        self.held.push_back((stream.id, closed));
    }

    /// Records how stream `id` closed, in place of the oldest record when the record has no more
    /// space.
    fn record(&mut self, id: u32, closed: Closed) {
        let count = self.closed.len() + 1;
        if grow(&mut self.closed, count, self.limit) || self.closed.pop_front().is_some() {
            self.closed.push_back((id, closed));
        }
    }

    /// How stream `id`, with no entry and not idle, closed, from its slot or from the record, for a
    /// frame of the peer on it. The endpoint answers a frame on a stream that the peer reset with
    /// its own reset, its last frame on the stream (section 5.4.2), so the record changes to that
    /// reset. After a GOAWAY of the endpoint, a stream above its last stream is ignored as a reset
    /// of the endpoint is (section 6.8).
    fn closed(&mut self, id: u32) -> Option<Closed> {
        if matches!(self.drain, Drain::Sent(last) if id > last) {
            return Some(Closed::Ours);
        }
        let (_, closed) = self
            .held
            .iter_mut()
            .chain(&mut self.closed)
            .find(|entry| entry.0 == id)?;
        let was = *closed;
        if was == Closed::Peer {
            *closed = Closed::Ours;
        }
        Some(was)
    }

    /// Frees the slot of stream `id`, which a reset ended, when its handler ended.
    pub(super) fn free(&mut self, id: u32) -> Result<(), Error> {
        let index = self.held.iter().position(|&(held, _)| held == id).ok_or(Error::new(
            Kind::Misuse,
            "the stream holds no slot: no reset ended it, or it was closed",
        ))?;
        if let Some((id, closed)) = self.held.swap_remove_back(index) {
            self.record(id, closed);
        }
        Ok(())
    }

    /// Acts on a decoded header block on stream `id`, whose first line is `first`. `acknowledged`
    /// tells whether the peer acknowledged the endpoint's settings, so that it knows the
    /// concurrency limit. A block that opens a stream of the client gives it `priority`, the
    /// priority of its `priority` field.
    pub(super) fn headers(
        &mut self,
        id: u32,
        end_stream: bool,
        (interim, priority): (bool, Priority),
        acknowledged: bool,
    ) -> Result<Section, Fault> {
        let Some(index) = self.find(id) else {
            return self.open_remote(id, end_stream, priority, acknowledged);
        };
        let stream = &mut self.table[index];
        let interim = stream.receiving == Part::Head && interim;
        let (section, next) = match stream.receiving {
            // Section 5.1: half-closed (remote).
            Part::Done => (Section::Reset(ErrorCode::STREAM_CLOSED), None),
            // Section 8.1: the trailer section ends the stream.
            Part::Body if end_stream => (Section::Trailers, Some(Part::Done)),
            Part::Body => (Section::Reset(ErrorCode::PROTOCOL_ERROR), None),
            // Section 8.1: an interim response cannot end the stream, and the final response
            // comes after it.
            Part::Head if interim && end_stream => (Section::Reset(ErrorCode::PROTOCOL_ERROR), None),
            Part::Head if interim => (Section::Head, Some(Part::Head)),
            Part::Head => (Section::Head, Some(if end_stream { Part::Done } else { Part::Body })),
        };
        match next {
            Some(part) => {
                stream.receiving = part;
                self.close_done(index);
            }
            None => self.hold(index, Closed::Ours),
        }
        Ok(section)
    }

    /// The section that a header block on stream `id` can give, before its decode: `Head`,
    /// `Trailers`, or `Discard` when no section of the block can go up, as [`headers`](Self::headers)
    /// finds after it. Then the block only keeps the HPACK state, and needs no head.
    pub(super) fn expects(&self, id: u32, end_stream: bool) -> Section {
        match self.find(id).map(|index| self.table[index].receiving) {
            Some(Part::Head) => Section::Head,
            Some(Part::Body) if end_stream => Section::Trailers,
            Some(_) => Section::Discard,
            None if self.idle(id) => Section::Head,
            None => Section::Discard,
        }
    }

    /// Whether a HEADERS frame on stream `id` opens a new stream of the peer that must wait for
    /// a free slot: the peer is within its limit, and streams that a reset ended hold the other
    /// slots. A stream that the endpoint discards after its GOAWAY needs no slot.
    pub(super) fn waits(&self, id: u32) -> bool {
        let discarded = matches!(self.drain, Drain::Sent(last) if id > last);
        self.role == Role::Server
            && !id.is_multiple_of(2)
            && id > self.highest
            && !discarded
            && self.table.len() < self.limit
            && self.table.len() + self.held.len() >= self.limit
    }

    /// Acts on a header block on a stream with no entry: a new stream of the client on a server,
    /// a closed stream, or an idle stream that the peer cannot open.
    fn open_remote(
        &mut self,
        id: u32,
        end_stream: bool,
        priority: Priority,
        acknowledged: bool,
    ) -> Result<Section, Fault> {
        if !self.idle(id) {
            return match self.closed(id) {
                Some(Closed::Ours) => Ok(Section::Discard),
                Some(Closed::Peer) => Ok(Section::Refuse(ErrorCode::STREAM_CLOSED)),
                Some(Closed::Ended) => Err(Fault::peer(
                    ErrorCode::STREAM_CLOSED,
                    "a header block came on a stream that both sides ended",
                )),
                None => Err(Fault::peer(
                    ErrorCode::PROTOCOL_ERROR,
                    "a header block came on a closed stream below the last stream of the peer",
                )),
            };
        }
        if self.role == Role::Client || id.is_multiple_of(2) {
            return Err(Fault::peer(
                ErrorCode::PROTOCOL_ERROR,
                "a header block came on an idle stream that the peer cannot open",
            ));
        }
        // Section 5.1.1: each client stream below it that is still idle is now closed. The update
        // that the stream got while it was idle applies now.
        self.highest = id;
        let mut update = None;
        self.retained.retain(|&(retained, priority)| {
            if retained == id {
                update = Some(priority);
            }
            retained > id
        });
        if let Drain::Sent(last) = self.drain
            && id > last
        {
            return Ok(Section::Discard);
        }
        // Section 5.1.2: a peer that knows the limit gets PROTOCOL_ERROR, and a peer that cannot
        // know it yet gets REFUSED_STREAM, which permits a retry. The rule of nghttp2 and Go.
        if self.table.len() >= self.limit {
            self.record(id, Closed::Ours);
            return Ok(Section::Refuse(if acknowledged {
                ErrorCode::PROTOCOL_ERROR
            } else {
                ErrorCode::REFUSED_STREAM
            }));
        }
        assert!(
            self.table.len() + self.held.len() < self.limit,
            "a new stream waits at its HEADERS frame until a slot is free"
        );
        if !self.room() {
            self.record(id, Closed::Ours);
            return Ok(Section::Refuse(ErrorCode::REFUSED_STREAM));
        }
        let receiving = if end_stream { Part::Done } else { Part::Body };
        let windows = (self.send_initial, self.recv_initial);
        let stream = Stream::new(id, Part::Head, receiving, windows, update.unwrap_or(priority));
        self.table.push_back(stream);
        self.last_stream = id;
        Ok(Section::Head)
    }

    /// Acts on the header of a DATA frame of `flow` bytes, with its padding, on stream `id`,
    /// whose data is `data` bytes. Each DATA frame counts toward the connection window (section
    /// 6.9), and its bytes that do not go up are free at once. Gives the increment of a
    /// WINDOW_UPDATE on the stream that is due: none for a frame with `end_stream`, after which
    /// the peer sends no DATA.
    pub(super) fn data(
        &mut self,
        id: u32,
        flow: u32,
        data: u32,
        end_stream: bool,
    ) -> Result<(Flow, Option<u32>), Fault> {
        let (flow, data) = (i64::from(flow), i64::from(data));
        if self.idle(id) {
            return Err(Fault::peer(ErrorCode::PROTOCOL_ERROR, "DATA came on an idle stream"));
        }
        if flow > self.credit.window {
            return Err(Fault::peer(
                ErrorCode::FLOW_CONTROL_ERROR,
                "DATA is past the connection window",
            ));
        }
        let mut grant = None;
        let verdict = match self.find(id) {
            None => match self.closed(id) {
                Some(Closed::Ours) => Flow::Discard,
                Some(Closed::Peer) => Flow::Refuse(ErrorCode::STREAM_CLOSED),
                Some(Closed::Ended) | None => {
                    return Err(Fault::peer(ErrorCode::STREAM_CLOSED, "DATA came on a closed stream"));
                }
            },
            Some(index) => {
                let stream = &mut self.table[index];
                let code = match stream.receiving {
                    Part::Body if flow > stream.credit.window => Some(ErrorCode::FLOW_CONTROL_ERROR),
                    Part::Body => None,
                    // Section 8.1.1: DATA before the header section is malformed.
                    Part::Head => Some(ErrorCode::PROTOCOL_ERROR),
                    // Section 5.1: half-closed (remote).
                    Part::Done => Some(ErrorCode::STREAM_CLOSED),
                };
                match code {
                    Some(code) => {
                        self.hold(index, Closed::Ours);
                        Flow::Reset(code)
                    }
                    None => {
                        stream.credit.take(flow, data);
                        grant = stream.credit.due().filter(|_| !end_stream);
                        if let Some(increment) = grant {
                            stream.credit.grant(increment);
                        }
                        Flow::Deliver
                    }
                }
            }
        };
        self.credit.take(flow, if verdict == Flow::Deliver { data } else { 0 });
        Ok((verdict, grant))
    }

    /// Counts `bytes` data bytes of a DATA frame on stream `id` whose header [`data`](Self::data)
    /// delivered, and gives whether they go up. The consumer holds them from now on. They are free
    /// at once when the stream no longer receives: the application reset it inside the frame.
    pub(super) fn receive(&mut self, id: u32, bytes: u32) -> bool {
        let bytes = i64::from(bytes);
        match self.find(id).filter(|&index| self.table[index].receiving == Part::Body) {
            Some(index) => {
                self.table[index].credit.held += bytes;
                self.credit.held += bytes;
                true
            }
            None => {
                self.credit.free += bytes;
                false
            }
        }
    }

    /// Records the END_STREAM of a DATA frame on stream `id`.
    pub(super) fn end(&mut self, id: u32) {
        if let Some(index) = self.find(id) {
            self.table[index].receiving = Part::Done;
            self.close_done(index);
        }
    }

    /// Acts on a RST_STREAM on stream `id`, and gives whether it ended a stream (section 6.4).
    pub(super) fn reset(&mut self, id: u32) -> Result<bool, Fault> {
        if self.idle(id) {
            return Err(Fault::peer(
                ErrorCode::PROTOCOL_ERROR,
                "RST_STREAM came on an idle stream",
            ));
        }
        Ok(self.find(id).map(|index| self.hold(index, Closed::Peer)).is_some())
    }

    /// Acts on a WINDOW_UPDATE of `increment` on stream `id`, or on the connection for 0
    /// (section 6.9). A stream whose chunk waits for credit goes back into the ring of the
    /// scheduler. Gives the code of a stream error.
    pub(super) fn window(&mut self, id: u32, increment: u32) -> Result<Option<ErrorCode>, Fault> {
        let increment = i64::from(increment);
        if id == 0 {
            if self.window + increment > MAX {
                return Err(Fault::peer(
                    ErrorCode::FLOW_CONTROL_ERROR,
                    "a WINDOW_UPDATE takes the connection window past 2^31 - 1",
                ));
            }
            self.window += increment;
            return Ok(None);
        }
        if self.idle(id) {
            return Err(Fault::peer(
                ErrorCode::PROTOCOL_ERROR,
                "WINDOW_UPDATE came on an idle stream",
            ));
        }
        // Section 5.1: a stream that sent its end can ignore the frame.
        let Some(index) = self.find(id).filter(|&index| self.table[index].sending != Part::Done) else {
            return Ok(None);
        };
        let stream = &mut self.table[index];
        if stream.window + increment > MAX {
            self.hold(index, Closed::Ours);
            return Ok(Some(ErrorCode::FLOW_CONTROL_ERROR));
        }
        stream.window += increment;
        self.requeue(index);
        Ok(None)
    }

    /// Acts on a WINDOW_UPDATE of 0 on stream `id`, and gives whether it ended a stream with a
    /// stream error (section 6.9).
    pub(super) fn zero_window(&mut self, id: u32) -> Result<bool, Fault> {
        if self.idle(id) {
            return Err(Fault::peer(
                ErrorCode::PROTOCOL_ERROR,
                "WINDOW_UPDATE came on an idle stream",
            ));
        }
        Ok(self.find(id).map(|index| self.hold(index, Closed::Ours)).is_some())
    }

    /// Applies the peer's `SETTINGS_INITIAL_WINDOW_SIZE` of `initial` at the end of a SETTINGS
    /// frame, in which its largest value was `peak`. Each send window changes by the difference
    /// (section 6.9.2), and a window past 2^31 - 1 at any value is a connection error.
    pub(super) fn settings(&mut self, peak: u32, initial: u32) -> Result<(), Fault> {
        let (peak, initial) = (i64::from(peak), i64::from(initial));
        if peak == self.send_initial && initial == self.send_initial {
            return Ok(());
        }
        let mut sending = self.table.iter_mut().filter(|stream| stream.sending != Part::Done);
        if sending.any(|stream| stream.window + peak - self.send_initial > MAX) {
            return Err(Fault::peer(
                ErrorCode::FLOW_CONTROL_ERROR,
                "SETTINGS_INITIAL_WINDOW_SIZE takes a stream window past 2^31 - 1",
            ));
        }
        for index in 0..self.table.len() {
            let stream = &mut self.table[index];
            if stream.sending != Part::Done {
                stream.window += initial - self.send_initial;
                self.requeue(index);
            }
        }
        self.send_initial = initial;
        Ok(())
    }

    /// Applies the endpoint's `SETTINGS_INITIAL_WINDOW_SIZE` at the peer's acknowledgement:
    /// the peer applied it to each stream before it sent the acknowledgement.
    pub(super) fn acknowledged(&mut self) {
        let difference = self.local_initial - self.recv_initial;
        for stream in &mut self.table {
            stream.credit.window += difference;
        }
        self.recv_initial = self.local_initial;
    }

    /// Acts on a GOAWAY of the peer with `last` as its last stream (section 6.8). Each stream of
    /// a client above it ends, and the client can retry it on a new connection.
    pub(super) fn goaway(&mut self, last: u32) -> Result<(), Fault> {
        if self.peer_goaway.is_some_and(|earlier| last > earlier) {
            return Err(Fault::peer(
                ErrorCode::PROTOCOL_ERROR,
                "a GOAWAY has a larger last stream than the GOAWAY before it",
            ));
        }
        self.peer_goaway = Some(last);
        if self.role == Role::Client {
            for stream in self.table.iter().filter(|stream| stream.id > last) {
                if let Body::Chunk { queued: true, .. } = stream.body {
                    self.schedule.leave(stream.id, stream.priority);
                }
            }
            self.table.retain(|stream| stream.id <= last);
            self.sent.retain(|&id| id <= last);
        }
        Ok(())
    }

    /// A GOAWAY went or came. The connection ends when the last stream closes.
    pub(super) fn draining(&self) -> bool {
        self.peer_goaway.is_some() || matches!(self.drain, Drain::Sent(_))
    }

    /// Whether a stream is open or half-closed.
    pub(super) fn active(&self) -> bool {
        !self.table.is_empty()
    }

    /// The identifier of the next stream of a client that can send at most `peer_limit`
    /// concurrent streams. The stream then has its place.
    pub(super) fn next(&mut self, peer_limit: u32) -> Result<u32, Error> {
        if self.role == Role::Server {
            return Err(Error::new(Kind::Misuse, "a server opens no stream: push is off"));
        }
        if self.peer_goaway.is_some() || self.drain != Drain::Open {
            return Err(Error::new(
                Kind::Overload,
                "the connection takes no new stream after a GOAWAY: use a new connection",
            ));
        }
        if self.table.len() >= self.limit.min(usize::try_from(peer_limit).unwrap_or(usize::MAX)) {
            return Err(Error::new(Kind::Overload, "the connection has its most streams open"));
        }
        if self.table.len() + self.held.len() >= self.limit {
            return Err(Error::new(
                Kind::Overload,
                "each free stream is held by a reset stream: close it when its handler ends",
            ));
        }
        let id = if self.highest == 0 { 1 } else { self.highest + 2 };
        if id > MAX_STREAM {
            return Err(Error::new(
                Kind::Overload,
                "the connection has no free stream identifier: use a new connection",
            ));
        }
        if !self.room() {
            return Err(Error::new(Kind::Overload, "the memory for the stream is not available"));
        }
        Ok(id)
    }

    /// Records the stream `id` that the endpoint opened with a header block, after
    /// [`next`](Self::next) gave it.
    pub(super) fn opened(&mut self, id: u32, end_stream: bool) {
        assert!(id > self.highest, "a stream opens above each earlier stream");
        self.highest = id;
        let sending = if end_stream { Part::Done } else { Part::Body };
        let stream = Stream::new(id, sending, Part::Head, (self.send_initial, self.recv_initial), UPLOAD);
        self.table.push_back(stream);
    }

    /// Checks that the endpoint can send a header section on stream `id`: an interim response
    /// (`interim`), the header section, or the trailer section, which ends the stream.
    pub(super) fn sendable(&self, id: u32, interim: bool, end_stream: bool) -> Result<(), Error> {
        let stream = &self.table[self.open_index(id)?];
        match (stream.sending, interim, end_stream) {
            (Part::Head, true, true) => Err(Error::new(Kind::Misuse, "an interim response cannot end the stream")),
            (Part::Body, _, true) if !matches!(stream.body, Body::Idle) => Err(Error::new(
                Kind::Misuse,
                "a chunk of the body waits: send the trailer section after its Event::Sent",
            )),
            (Part::Head, ..) | (Part::Body, _, true) => Ok(()),
            (Part::Body, ..) => Err(Error::new(Kind::Misuse, "a trailer section must end the stream")),
            (Part::Done, ..) => Err(Error::new(Kind::Misuse, "the stream sent its end")),
        }
    }

    /// Records a header section that the endpoint sent on stream `id`.
    pub(super) fn sent(&mut self, id: u32, interim: bool, end_stream: bool) {
        if let Some(index) = self.find(id) {
            let stream = &mut self.table[index];
            stream.sending = match (end_stream, interim) {
                (true, _) => Part::Done,
                (false, true) => Part::Head,
                (false, false) => Part::Body,
            };
            self.close_done(index);
        }
    }

    /// Checks that the endpoint can send DATA on stream `id`, and gives whether a chunk of `len`
    /// bytes goes into its send slot: an empty DATA frame with `end_stream` needs no slot and no
    /// credit (section 6.9.1), so it goes out at once.
    pub(super) fn sendable_data(&self, id: u32, len: usize, end_stream: bool) -> Result<bool, Error> {
        let stream = &self.table[self.open_index(id)?];
        match stream.sending {
            Part::Head => Err(Error::new(Kind::Misuse, "send the header section first")),
            Part::Done => Err(Error::new(Kind::Misuse, "the stream sent its end")),
            Part::Body if !matches!(stream.body, Body::Idle) => Err(Error::new(
                Kind::Misuse,
                "a chunk of the body waits: give the next one after its Event::Sent",
            )),
            Part::Body if len == 0 && !end_stream => {
                Err(Error::new(Kind::Misuse, "a chunk has bytes or ends the stream"))
            }
            Part::Body => Ok(len > 0),
        }
    }

    /// Puts `prefix` and `data` into the send slot of stream `id`, which
    /// [`sendable_data`](Self::sendable_data) checked. The stream joins the schedule when it has
    /// send credit.
    pub(super) fn chunk(&mut self, id: u32, prefix: Prefix, data: Lease, end_stream: bool) {
        if let Some(index) = self.find(id) {
            self.table[index].body = Body::Chunk {
                prefix,
                data,
                end_stream,
                queued: false,
            };
            self.requeue(index);
        }
    }

    /// Puts the stream at `index` back into the schedule when its chunk waits outside it and its
    /// send window has credit.
    fn requeue(&mut self, index: usize) {
        let stream = &mut self.table[index];
        if let Body::Chunk {
            queued: queued @ false, ..
        } = &mut stream.body
            && stream.window > 0
        {
            *queued = true;
            self.schedule.join(stream.id, stream.priority);
        }
    }

    /// Gives the stream at `index` the priority `priority`: in the schedule, it moves to the place
    /// of that priority.
    fn reprioritize(&mut self, index: usize, priority: Priority) {
        let stream = &mut self.table[index];
        if stream.priority == priority {
            return;
        }
        let queued = matches!(stream.body, Body::Chunk { queued: true, .. });
        if queued {
            self.schedule.leave(stream.id, stream.priority);
        }
        stream.priority = priority;
        if queued {
            self.schedule.join(stream.id, priority);
        }
    }

    /// Gives stream `id`, which is open, the priority that the application of a server chose
    /// (RFC 9218, section 8). A later PRIORITY_UPDATE of the client changes it again.
    pub(super) fn prioritize(&mut self, id: u32, priority: Priority) -> Result<(), Error> {
        let index = self.open_index(id)?;
        self.reprioritize(index, priority);
        Ok(())
    }

    /// Acts on a PRIORITY_UPDATE of the client for stream `id` with `priority` (RFC 9218, section
    /// 7.1), which names an odd stream. An open stream takes it, an idle stream gets it when it
    /// opens, and a closed stream discards it. An update that would make the idle streams with a
    /// priority and the open streams more than the endpoint's `SETTINGS_MAX_CONCURRENT_STREAMS` is
    /// a connection error.
    pub(super) fn priority_update(&mut self, id: u32, priority: Priority) -> Result<(), Fault> {
        if let Some(index) = self.find(id) {
            self.reprioritize(index, priority);
            return Ok(());
        }
        let discarded = matches!(self.drain, Drain::Sent(last) if id > last);
        if !self.idle(id) || discarded {
            return Ok(());
        }
        if let Some(retained) = self.retained.iter_mut().find(|(retained, _)| *retained == id) {
            retained.1 = priority;
            return Ok(());
        }
        if self.retained.len() + self.table.len() >= self.limit {
            return Err(Fault::peer(
                ErrorCode::PROTOCOL_ERROR,
                "PRIORITY_UPDATE frames give more idle streams a priority than the stream limit permits",
            ));
        }
        // With no space, the stream opens with the priority of its `priority` field.
        let count = self.retained.len() + 1;
        if grow(&mut self.retained, count, self.limit) {
            self.retained.push_back((id, priority));
        }
        Ok(())
    }

    /// The index of stream `id` of the schedule, which holds only streams of the table.
    fn ringed(&self, id: u32) -> usize {
        self.find(id).expect("each stream of a ring is in the table")
    }

    /// Whether a stream of the schedule can send when the output queue has room: the schedule has
    /// a stream, and the connection window has credit.
    pub(super) fn ready(&self) -> bool {
        !self.schedule.is_empty() && self.window > 0
    }

    /// The next DATA frame of the scheduler: the front stream of the schedule sends at most
    /// [`QUANTUM`] bytes of its chunk, its prefix first, within the two send windows, and its turn
    /// ends. Gives the stream, the bytes of the prefix and of the chunk, and whether the frame
    /// ends the stream. A stream that has no send window leaves the schedule. Gives `None` when
    /// the schedule is empty or the connection window has no credit.
    pub(super) fn next_frame(&mut self) -> Option<(u32, Prefix, Lease, bool)> {
        while let Some(id) = self.schedule.front() {
            if self.window <= 0 {
                return None;
            }
            let index = self.ringed(id);
            let stream = &mut self.table[index];
            assert!(
                matches!(stream.body, Body::Chunk { queued: true, .. }),
                "each stream of the schedule has a chunk that waits"
            );
            let Body::Chunk {
                prefix,
                data,
                end_stream,
                queued,
            } = &mut stream.body
            else {
                return None;
            };
            if stream.window <= 0 {
                // The peer made its initial window smaller: the stream waits for credit, and the
                // turn goes on with the next stream of its group.
                *queued = false;
                self.schedule.leave(id, stream.priority);
                continue;
            }
            // Each chunk in the ring has a byte, so the frame has at least one.
            let sent = i64::try_from(data.initialized().saturating_add(prefix.len))
                .unwrap_or(MAX)
                .min(QUANTUM)
                .min(self.window)
                .min(stream.window);
            let head = prefix.take(usize::try_from(sent).unwrap_or_default());
            let len = usize::try_from(sent).unwrap_or_default() - head.len;
            let left = data.initialized() - len + prefix.len;
            // The last frame of a chunk takes its lease, with no new count.
            let part = if left == 0 {
                core::mem::replace(data, Lease::from(&[][..]))
            } else {
                let part = data.view(..len)?;
                data.narrow(len..)?;
                part
            };
            self.window -= sent;
            stream.window -= sent;
            let end = *end_stream && left == 0;
            // The stream keeps its place while the rest of its chunk has credit.
            let stays = left > 0 && stream.window > 0;
            self.schedule.advance(stays);
            if left > 0 {
                *queued = stays;
            } else {
                // A chunk that ends the stream closes it at its `Event::Sent`.
                if end {
                    stream.sending = Part::Done;
                }
                stream.body = Body::Sent;
                assert!(
                    self.sent.len() < self.limit,
                    "each stream waits for one Event::Sent at most"
                );
                self.sent.push_back(id);
            }
            return Some((id, head, part, end));
        }
        None
    }

    /// The next stream whose chunk went into the output queue, for its `Event::Sent`. Its send
    /// slot is free again.
    pub(super) fn take_sent(&mut self) -> Option<u32> {
        let id = self.sent.pop_front()?;
        let index = self.ringed(id);
        self.table[index].body = Body::Idle;
        self.close_done(index);
        Some(id)
    }

    /// Checks that the endpoint can reset stream `id` with `code`.
    pub(super) fn resettable(&self, id: u32, code: ErrorCode) -> Result<(), Error> {
        self.open_index(id)?;
        // Section 8.7: each stream of a server's table went up, so it cannot be refused.
        if self.role == Role::Server && code == ErrorCode::REFUSED_STREAM {
            return Err(Error::new(
                Kind::Misuse,
                "a stream whose header section went up cannot be refused",
            ));
        }
        Ok(())
    }

    /// Ends stream `id`, which the endpoint reset. Its chunk drops. With `hold_done`, its slot
    /// stays held until the application closes it.
    pub(super) fn close(&mut self, id: u32) {
        if let Some(index) = self.find(id) {
            self.end_at(index, Closed::Ours);
        }
    }

    /// Releases `bytes` bytes of stream `id` that the consumer held, and gives the WINDOW_UPDATE
    /// frames that return their credit: at most `room` of them. Refuses, and changes nothing,
    /// when the consumer holds fewer bytes or the frames need more room.
    pub(super) fn release(&mut self, id: u32, bytes: u32, room: usize) -> Result<[Option<(u32, u32)>; 2], Error> {
        let bytes = i64::from(bytes);
        let more = Error::new(Kind::Misuse, "the consumer released more bytes than it holds");
        if bytes > self.credit.held {
            return Err(more);
        }
        let mut connection = self.credit;
        connection.release(bytes);
        let mut stream = None;
        if let Some(index) = self.find(id) {
            let mut credit = self.table[index].credit;
            if bytes > credit.held {
                return Err(more);
            }
            credit.release(bytes);
            stream = Some((index, credit));
        }
        // A stream whose peer sent its end needs no credit.
        let stream_grant = stream
            .filter(|&(index, _)| self.table[index].receiving == Part::Body)
            .and_then(|(_, credit)| credit.due());
        let grants = [
            stream_grant.map(|increment| (id, increment)),
            connection.due().map(|increment| (0, increment)),
        ];
        if grants.iter().flatten().count() > room {
            return Err(FULL);
        }
        if let Some((index, mut credit)) = stream {
            if let Some(increment) = stream_grant {
                credit.grant(increment);
            }
            self.table[index].credit = credit;
        }
        if let Some((_, increment)) = grants[1] {
            connection.grant(increment);
        }
        self.credit = connection;
        Ok(grants)
    }

    /// The increment of a WINDOW_UPDATE that returns the free credit of the connection, when it
    /// is due.
    pub(super) fn connection_due(&self) -> Option<u32> {
        self.credit.due()
    }

    /// Counts the WINDOW_UPDATE of `increment` on the connection that went out.
    pub(super) fn connection_granted(&mut self, increment: u32) {
        self.credit.grant(increment);
    }

    fn open_index(&self, id: u32) -> Result<usize, Error> {
        self.find(id).ok_or(NOT_OPEN)
    }
}

/// Whether a header section with the first line `first` is an interim response: a status of 1xx
/// (RFC 9110, section 15.2). Its pseudo-header fields come first (RFC 9113, section 8.3), and a
/// response has one: `:status`.
pub(super) fn interim(first: Option<FieldLine<'_>>) -> bool {
    first.is_some_and(|line| line.name == b":status" && line.value.len() == 3 && line.value[0] == b'1')
}
