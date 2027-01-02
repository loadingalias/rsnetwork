//! The HTTP/2 engine of one connection: its frame and connection layer, on which the stream layer
//! of `stream` acts.

use core::fmt;
use core::num::{NonZeroU32, NonZeroUsize};
use core::time::Duration;
use std::collections::VecDeque;

use rstypes::buffer::{Backing, Buffer as _, Lease};
use rstypes::capacity::{Budget, Permit};
use rstypes::time::{Deadline, Instant};

use super::frame::{
    self, ACK, ENABLE_PUSH, END_HEADERS, END_STREAM, Entries, ErrorCode, Fixed, Frame, FrameError, HEAD, Head,
    INITIAL_WINDOW_SIZE, Kind, MAX_STREAM, MIN_FRAME_SIZE, NO_RFC7540_PRIORITIES, PREFACE, flag,
};
use super::message::{self, Discard, Heads, Refusal};
use super::stream::{self, Drain, Flow, INITIAL_WINDOW, PREFIX, Prefix, Section, Streams};
use super::{Limits, Role, SETTINGS_TIMEOUT, Settings};
use crate::body::Trailers;
use crate::drive::{
    Blocked, CapacityWait, Error, Inbound, Kind as ErrorKind, NOT_OPEN, Outbound, Progress, Received, Turn, TurnLimits,
    Work, grow, reserve,
};
use crate::hpack::{self, DecodeError, Decoder, Encoder, FieldLine};
use crate::link::{Slots, heads};
use crate::message::{RequestHead, ResponseHead, Shared, Version};
use crate::priority::Priority;

/// The size of the frame slot. The frames that the connection writes go into it one after the other, so
/// a batch of them is one region of the output, and over TLS one record.
const SLOT: usize = 16 * 1024;

/// The room that a call finds before it writes control frames. The preface of a client needs the
/// most: its 24 bytes, a SETTINGS frame of eight settings, and a WINDOW_UPDATE, 94 bytes.
const CONTROL: usize = 96;

/// The longest part of a body that the slot takes after its frame header. The copy of so few bytes
/// costs less than a region of their own.
const COPIED: usize = 1024;

/// The longest value of a PRIORITY_UPDATE that the connection reads. A priority of RFC 9218 needs
/// at most 6 bytes, `u=7, i`. A longer value is ignored, as a value that does not parse is: the
/// connection keeps no more of it.
const PRIORITY_VALUE_MAX: usize = 64;

/// DATA frames fill at most the limit of the output queue divided by this value: one half. The other
/// half stays free between drives for the calls of the application (header sections, the grants of
/// `release`, resets, and pings) and for the answers of the next drive: the reserved progress of the
/// design. Without it, each drive fills the room that the transport freed, and each call refuses
/// while a body waits.
const DATA_SHARE: usize = 2;

/// The bytes of the slot that DATA frames leave free for the same calls and answers.
const RESERVED: usize = 1024;

/// The initial `SETTINGS_HEADER_TABLE_SIZE`. The peer's encoder can use it until the peer
/// acknowledges the settings of the preface (RFC 9113, section 4.3.1).
const INITIAL_TABLE: usize = 4096;

/// The opaque data of the PING of a server's shutdown. Its acknowledgement tells that the peer
/// read the first GOAWAY, so the server sends the GOAWAY with its last stream (RFC 9113, section
/// 6.8).
pub const SHUTDOWN_PING: [u8; 8] = *b"shutdown";

/// One HTTP/2 connection, with no I/O: its frames, its streams, and its flow control.
///
/// [`new`](Self::new) queues the connection preface. In each drive, the connection reads the
/// frames in the host's [`Inbound`] queue and gives one [`Event`]. It checks each frame (RFC 9113,
/// sections 4 to 6), applies and acknowledges the peer's SETTINGS frames, answers each PING,
/// joins and decodes each header block, and applies the rules of each stream state (section 5.1)
/// and of flow control at the stream and the connection level (sections 5.2 and 6.9). Then it
/// sends the chunks that [`data`](Self::data) gave, one DATA frame for each visit, in the order of
/// their priority (RFC 9218, section 10). A server takes the priority of each request from its
/// `priority` field and from the PRIORITY_UPDATE frames of the client, and
/// [`prioritize`](Self::prioritize) changes it.
///
/// A frame that breaks RFC 9113 is a connection error: the connection queues a GOAWAY with the
/// code of the error and the last stream that it gave up, and the turn is terminal when the GOAWAY
/// is in the queue. A stream error resets only its stream, with RST_STREAM. A frame of a type that
/// neither RFC 9113 nor RFC 9218 defines is discarded, also its payload with no copy, unless it
/// interrupts a header block.
///
/// The connection keeps at most one answer that the output queue has no room for: a SETTINGS
/// acknowledgement, a PING answer, a RST_STREAM, a WINDOW_UPDATE, or a GOAWAY. It reads no frame
/// while it keeps one, so a peer that does not read cannot make it keep more. It writes its frames
/// one after the other into a slot of 16 KiB. So a batch of small frames is one region of the output.
///
/// The budget pays for the slot and for the state of each stream from [`new`](Self::new) on. The
/// connection takes their memory as frames and streams come, and gives it back when no stream was open
/// for [`hpack::REST_DELAY`].
///
/// `X` is what the client and the server of this crate keep with each stream, in the record that the
/// connection has of it.
pub struct Connection<X = ()> {
    role: Role,
    /// The settings that the endpoint sent.
    local: Settings,
    /// The peer acknowledged them.
    acknowledged: bool,
    /// The settings of the peer, which the endpoint applies.
    peer: Settings,
    /// The peer sent the SETTINGS frame of its preface.
    preface: bool,
    /// The peer's `SETTINGS_NO_RFC7540_PRIORITIES` as `value == 1`, after a SETTINGS frame that
    /// had it. It cannot change (RFC 9218, section 2.1).
    peer_priorities: Option<bool>,
    decoder: Decoder,
    encoder: Encoder,
    /// The limits of the decoder.
    header: hpack::Limits,
    /// The received heads, which come back for the next section.
    heads: Heads,
    turn: TurnLimits,
    frames: Slots,
    budget: Budget,
    /// Pays for the join of each header block, or waits until the budget can pay.
    capacity: CapacityWait,
    read: Read,
    carry: Carry,
    /// The header block that the connection reads.
    block: Option<Assembly>,
    /// The answer that waits for room in the output queue.
    owed: Option<Owed>,
    /// The streams, each with what the application keeps of it, and the flow-control windows.
    pub(crate) streams: Streams<X>,
    /// The largest `SETTINGS_INITIAL_WINDOW_SIZE` of the peer in the SETTINGS frame that the
    /// connection reads, with the value before the frame.
    window_peak: u32,
    settings_timeout: Option<Duration>,
    /// The deadline of the acknowledgement of the endpoint's settings.
    deadline: Option<Deadline>,
    /// The time at which the connection rests: [`hpack::REST_DELAY`] after the first drive that found
    /// no open stream, while it has memory to give back.
    rest: Option<Deadline>,
    /// The end of the connection.
    end: Option<Result<(), Error>>,
    /// The frames in the output that carry DATA or end a stream, when the application tracks
    /// their delivery.
    marks: Option<Marks>,
}

/// A frame in the output that carries DATA or ends a stream, for the delivery of each stream.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Mark {
    pub(crate) stream: u32,
    /// The bytes that the output queue took, up to the end of the frame.
    pub(crate) end: u64,
    /// The DATA bytes of the frame.
    pub(crate) payload: u32,
    pub(crate) end_stream: bool,
}

/// The marks of the frames that the transport has not accepted, in their order.
struct Marks {
    ring: VecDeque<Mark>,
    limit: NonZeroUsize,
    _charge: Permit,
}

/// The checked head of a received header section (RFC 9113, section 8).
#[derive(Clone, Debug)]
pub enum Message {
    /// A request, on a new stream of a server.
    Request(RequestHead),
    /// A response, on a stream of a client: an interim (1xx) response, with more to come, or
    /// the final response.
    Response(ResponseHead),
}

/// An event of the connection.
pub enum Event {
    /// A header section on a stream: a HEADERS frame and its CONTINUATION frames, decoded into the
    /// head of its message, which the application owns.
    Headers {
        /// The stream.
        stream: u32,
        /// The flag END_STREAM of the HEADERS frame: the message has no body.
        end_stream: bool,
        /// The head, or why the section has none. The decode kept the HPACK state in step, so
        /// the connection continues: refuse the stream.
        message: Result<Message, Refusal>,
    },
    /// The trailer section of a stream (RFC 9113, section 8.1). It ends the body.
    Trailers {
        /// The stream.
        stream: u32,
        /// The checked fields, or why the section has none: then the message is not complete.
        trailers: Result<Trailers, Refusal>,
    },
    /// Bytes of a DATA frame: a view of a received region, with no copy. A frame can give more
    /// than one event, one for each region that holds its bytes. Give the bytes back to flow
    /// control with [`Connection::release`] when the consumer is done with them.
    Data {
        /// The stream.
        stream: u32,
        /// The bytes, which can be empty.
        data: Lease,
        /// The frame had the flag END_STREAM, and this is its last event: the body is complete.
        end_stream: bool,
    },
    /// RST_STREAM: the peer ended a stream. The stream keeps its slot until
    /// [`Connection::close`], when its handler ends.
    Reset {
        /// The stream.
        stream: u32,
        /// Why the stream ends.
        code: ErrorCode,
    },
    /// The chunk that [`Connection::data`] gave to the stream is all in the output queue. Give
    /// the next chunk of the body, or the trailer section.
    Sent {
        /// The stream.
        stream: u32,
    },
    /// The peer's SETTINGS frame, applied. The connection queued its acknowledgement.
    Settings(Settings),
    /// The answer to a PING of the endpoint, with its opaque data.
    PingAck([u8; 8]),
    /// GOAWAY: the peer processes no stream of the endpoint after `last_stream`. The additional
    /// debug data of the frame is discarded.
    GoAway {
        /// The last stream of the endpoint that the peer processed or can process.
        last_stream: u32,
        /// Why the peer ends the connection.
        code: ErrorCode,
    },
    /// A frame of the peer on a stream is a stream error (RFC 9113, section 5.4.2), for example
    /// DATA past the stream window. The connection reset the stream with RST_STREAM of the code,
    /// and the stream ended. Its body is malformed. The stream keeps its slot until
    /// [`Connection::close`], when its handler ends.
    StreamError {
        /// The stream.
        stream: u32,
        /// The code of the error.
        code: ErrorCode,
    },
}

impl fmt::Debug for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Headers {
                stream,
                end_stream,
                message,
            } => f
                .debug_struct("Headers")
                .field("stream", stream)
                .field("end_stream", end_stream)
                .field("message", message)
                .finish(),
            Self::Trailers { stream, trailers } => f
                .debug_struct("Trailers")
                .field("stream", stream)
                .field("complete", &trailers.is_ok())
                .finish(),
            Self::Data {
                stream,
                data,
                end_stream,
            } => f
                .debug_struct("Data")
                .field("stream", stream)
                .field("len", &data.initialized())
                .field("end_stream", end_stream)
                .finish(),
            Self::Reset { stream, code } => f
                .debug_struct("Reset")
                .field("stream", stream)
                .field("code", code)
                .finish(),
            Self::Sent { stream } => f.debug_struct("Sent").field("stream", stream).finish(),
            Self::Settings(settings) => f.debug_tuple("Settings").field(settings).finish(),
            Self::PingAck(_) => f.write_str("PingAck"),
            Self::GoAway { last_stream, code } => f
                .debug_struct("GoAway")
                .field("last_stream", last_stream)
                .field("code", code)
                .finish(),
            Self::StreamError { stream, code } => f
                .debug_struct("StreamError")
                .field("stream", stream)
                .field("code", code)
                .finish(),
        }
    }
}

/// The place of the connection in its input.
#[derive(Clone, Copy, Debug)]
enum Read {
    /// The server reads the client preface: this many of its bytes matched.
    Preface(usize),
    /// Before the header and the fixed fields of a frame.
    Frame,
    /// The variable part of a frame: this many more bytes.
    Body(Head, Fixed, u32),
    /// The padding of a frame: this many more bytes.
    Padding(Head, Fixed, u32),
}

/// The bytes of a frame header with its fixed fields, of a setting, or of the value of a PRIORITY_UPDATE that
/// cross two regions.
#[derive(Clone, Copy, Debug)]
struct Carry {
    bytes: [u8; PRIORITY_VALUE_MAX],
    len: usize,
}

impl Default for Carry {
    fn default() -> Self {
        Self {
            bytes: [0; PRIORITY_VALUE_MAX],
            len: 0,
        }
    }
}

/// A header block that the connection reads.
#[derive(Debug)]
struct Assembly {
    stream: u32,
    end_stream: bool,
    /// The bytes of the fragments, and 9 bytes for each CONTINUATION frame: the size that the
    /// block bound `work` limits. Thus empty CONTINUATION frames cannot continue a block forever.
    size: usize,
    /// The fragments, when the block does not decode in place.
    join: Option<Join>,
}

/// The joined fragments of a header block, and the charge that pays for them.
struct Join {
    bytes: Vec<u8>,
    _permit: Permit,
}

impl fmt::Debug for Join {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Join")
            .field("len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

/// An answer that waits for room in the output queue.
#[derive(Clone, Copy)]
enum Owed {
    SettingsAck,
    PingAck([u8; 8]),
    /// A RST_STREAM on a stream, with its code.
    Reset(u32, ErrorCode),
    /// A WINDOW_UPDATE on a stream, with its increment.
    Window(u32, u32),
    /// A GOAWAY with its code and its last stream.
    GoAway(ErrorCode, u32),
}

impl fmt::Debug for Owed {
    /// Shows no PING data, which is peer bytes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SettingsAck => f.write_str("SettingsAck"),
            Self::PingAck(_) => f.write_str("PingAck"),
            Self::Reset(stream, code) => f.debug_tuple("Reset").field(stream).field(code).finish(),
            Self::Window(stream, increment) => f.debug_tuple("Window").field(stream).field(increment).finish(),
            Self::GoAway(code, last_stream) => f.debug_tuple("GoAway").field(code).field(last_stream).finish(),
        }
    }
}

/// A connection error: its RFC 9113 code, the kind of the local error, and a fixed reason.
#[derive(Clone, Copy, Debug)]
pub(super) struct Fault {
    code: ErrorCode,
    kind: ErrorKind,
    reason: &'static str,
}

impl Fault {
    /// A connection error that the peer caused.
    pub(super) const fn peer(code: ErrorCode, reason: &'static str) -> Self {
        Self {
            code,
            kind: ErrorKind::Malformed,
            reason,
        }
    }

    /// The connection error of a frame that a check of the codec refused.
    const fn frame(code: ErrorCode) -> Self {
        Self::peer(
            code,
            match code {
                ErrorCode::FRAME_SIZE_ERROR => "a frame has a size that its type or SETTINGS_MAX_FRAME_SIZE forbids",
                ErrorCode::FLOW_CONTROL_ERROR => "a setting is past the largest flow-control window",
                _ => "a frame breaks a rule of RFC 9113",
            },
        )
    }
}

/// What a step of the reader found.
enum Next<T> {
    /// An event, and what its taker gave.
    Event(Option<T>),
    Wait(Blocked),
    /// The turn reached a limit, and work remains.
    Limit,
}

impl Connection {
    /// Makes the connection of `role` within `limits` and drives within `turn`, and queues its
    /// preface in `outbound`: for a client the 24 bytes of [`PREFACE`] and a SETTINGS frame, and
    /// for a server a SETTINGS frame. The frame has each setting that is not its initial value,
    /// in the order of the identifiers, then for a client `SETTINGS_ENABLE_PUSH` 0, and then
    /// `SETTINGS_NO_RFC7540_PRIORITIES` 1 (RFC 9218, section 2.1). When
    /// `limits.connection_window` is above 65,535, a WINDOW_UPDATE on stream 0 follows, which
    /// raises the connection window to it.
    ///
    /// It charges its HPACK tables, its stream table, and its frame slot to `budget`, which also
    /// pays for the join of each header block later. The decoder table holds at least 4096 bytes,
    /// because the peer's encoder can use 4096 until the peer acknowledges the settings. Refuses
    /// with [`Kind::Misuse`](crate::drive::Kind::Misuse) when a limit is past its range or the
    /// output queue has fewer than 3 entries, and with
    /// [`Kind::Overload`](crate::drive::Kind::Overload) when the budget, the memory, or the free
    /// room of the queue refuses. A refusal keeps no memory and no charge.
    pub fn new(
        role: Role,
        limits: Limits,
        turn: TurnLimits,
        outbound: &mut Outbound,
        budget: &Budget,
    ) -> Result<Self, Error> {
        Self::with(role, limits, turn, outbound, budget)
    }
}

impl<X: Default> Connection<X> {
    /// Makes the connection of `role` for the application API, which keeps `X` with each stream: a stream that
    /// ended holds its slot until [`close_at`](Self::close_at), and a server tracks the delivery of each stream.
    pub(crate) fn held(
        role: Role,
        limits: Limits,
        turn: TurnLimits,
        outbound: &mut Outbound,
        budget: &Budget,
    ) -> Result<Self, Error> {
        let mut connection = Self::with(role, limits, turn, outbound, budget)?;
        connection.streams.hold_done = true;
        if role == Role::Server {
            connection.track(outbound, budget)?;
        }
        Ok(connection)
    }

    fn with(
        role: Role,
        limits: Limits,
        turn: TurnLimits,
        outbound: &mut Outbound,
        budget: &Budget,
    ) -> Result<Self, Error> {
        let local = limits.settings;
        let misuse = |reason| Err(Error::new(ErrorKind::Misuse, reason));
        if local.initial_window_size > MAX_STREAM {
            return misuse("SETTINGS_INITIAL_WINDOW_SIZE is past 2^31 - 1");
        }
        if !(MIN_FRAME_SIZE..=frame::MAX_LENGTH).contains(&local.max_frame_size) {
            return misuse("SETTINGS_MAX_FRAME_SIZE is outside 2^14 to 2^24 - 1");
        }
        if !(INITIAL_WINDOW..=MAX_STREAM).contains(&limits.connection_window) {
            return misuse("the connection window is outside 65,535 to 2^31 - 1");
        }
        if outbound.limit() < 3 {
            return misuse("the output queue has fewer than 3 entries");
        }
        let size = |value: u32| usize::try_from(value).unwrap_or(usize::MAX);
        let header = hpack::Limits {
            table_bytes: size(local.header_table_size).max(INITIAL_TABLE),
            list_bytes: size(local.max_header_list_size),
            work: limits.work,
        };
        let mut connection = Self {
            role,
            local,
            acknowledged: false,
            peer: Settings::INITIAL,
            preface: false,
            peer_priorities: None,
            decoder: Decoder::new(header, budget)?,
            encoder: Encoder::new(limits.encoder_table_bytes, budget)?,
            heads: Heads::new(header.list_bytes, budget)?,
            header,
            turn,
            frames: Slots::new(NonZeroU32::MIN, SLOT, budget)?,
            budget: budget.clone(),
            capacity: CapacityWait::new(budget)?,
            read: match role {
                Role::Client => Read::Frame,
                Role::Server => Read::Preface(0),
            },
            carry: Carry::default(),
            block: None,
            owed: None,
            streams: Streams::new(role, &local, limits.connection_window, budget)?,
            window_peak: INITIAL_WINDOW,
            settings_timeout: Some(SETTINGS_TIMEOUT),
            deadline: None,
            rest: None,
            end: None,
            marks: None,
        };
        // The settings that differ from their initial values, the push setting, and the
        // priorities of RFC 9218, which the endpoint uses in place of those of RFC 7540.
        let mut settings = [0; 48];
        let mut len = 0;
        let push = (role == Role::Client).then_some((ENABLE_PUSH, 0));
        for (id, value) in local
            .entries()
            .into_iter()
            .zip(Settings::INITIAL.entries())
            .filter(|((_, value), (_, initial))| value != initial)
            .map(|(entry, _)| entry)
            .chain(push)
            .chain([(NO_RFC7540_PRIORITIES, 1)])
        {
            settings[len..len + 2].copy_from_slice(&id.to_be_bytes());
            settings[len + 2..len + 6].copy_from_slice(&value.to_be_bytes());
            len += 6;
        }
        let settings =
            Entries::new(&settings[..len]).ok_or(Error::new(ErrorKind::Misuse, "a setting is not 6 bytes"))?;
        if !connection.frames.fits(outbound, CONTROL)? {
            return Err(Error::new(
                ErrorKind::Overload,
                "the output queue has no room for the preface",
            ));
        }
        if role == Role::Client {
            outbound.fill(0, |out| {
                out.fill_from(PREFACE.as_slice());
            });
        }
        put(outbound, &Frame::Settings { ack: false, settings });
        if let Some(increment) = connection.streams.initial_grant() {
            put(outbound, &Frame::WindowUpdate { stream: 0, increment });
        }
        Ok(connection)
    }

    /// Sets the settings timeout: the most time from the first drive to the acknowledgement of the
    /// endpoint's settings. At the deadline, the connection ends with `SETTINGS_TIMEOUT`. `None`
    /// turns it off. The default is [`SETTINGS_TIMEOUT`].
    pub fn settings_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.settings_timeout = timeout;
        self
    }

    /// The wait for the capacity of the join of a header block, as
    /// [`Io::capacity_wait`](crate::host::Io::capacity_wait) lends it.
    pub fn capacity_wait(&mut self) -> Option<&mut CapacityWait> {
        self.capacity.waiting()
    }

    /// The settings of the peer that the connection applies: their initial values until the
    /// peer's SETTINGS frame.
    pub fn peer_settings(&self) -> Settings {
        self.peer
    }

    /// Whether the peer enabled extended CONNECT (RFC 8441, section 3), or `None` before the end of
    /// its first SETTINGS frame.
    pub(crate) fn peer_connects(&self) -> Option<bool> {
        let settled = self.preface && !matches!(self.read, Read::Body(_, Fixed::Settings, _));
        settled.then_some(self.peer.enable_connect_protocol)
    }

    /// Reads the frames in `inbound`, and gives the next event and the [`Turn`].
    ///
    /// A header block decodes into the head of its message, which the event gives. Drive again
    /// after each event, and after more bytes
    /// arrive. When the turn is terminal, send the rest of `outbound`, and then close the
    /// connection.
    pub fn drive(
        &mut self,
        inbound: &mut Inbound,
        outbound: &mut Outbound,
        now: Option<Instant>,
    ) -> (Option<Event>, Turn) {
        self.drive_with(inbound, outbound, now, |_, _, event| Some(event))
    }

    /// Drives as [`drive`](Self::drive) does, and gives each event to `take`, with the streams and the place of
    /// its stream, until it gives a value. Thus a server takes each event of a turn in one drive. An event of
    /// the connection has no place that counts.
    pub(crate) fn drive_with<T>(
        &mut self,
        inbound: &mut Inbound,
        outbound: &mut Outbound,
        now: Option<Instant>,
        mut take: impl FnMut(&mut Streams<X>, usize, Event) -> Option<T>,
    ) -> (Option<T>, Turn) {
        self.expire(now);
        let mut event = None;
        let mut work = Work::default();
        let mut delivered = false;
        let mut progress = loop {
            if self.end.is_some() {
                break Progress::Pending;
            }
            if !self.streams.active() && self.streams.draining() {
                if self.answered(inbound, outbound) {
                    self.finish();
                }
                break Progress::Blocked(Blocked::Output);
            }
            match self.step(inbound, outbound, &mut work, &mut take) {
                Ok(Next::Event(taken)) => {
                    event = taken;
                    if event.is_some() || work.reached(&self.turn) {
                        break Progress::Pending;
                    }
                    delivered = true;
                }
                Ok(Next::Wait(blocked)) => break Progress::Blocked(blocked),
                Ok(Next::Limit) => break Progress::Pending,
                Err(fault) => {
                    self.fail(fault);
                    break Progress::Pending;
                }
            }
        };
        // The reader's answers go first. No frame follows the GOAWAY of a connection error.
        if self.end.is_none() && self.owed.is_none() {
            match self.send(outbound) {
                // A frame waits for room, and the reader goes on: else two ends that both send large
                // bodies would each wait for the other one to read.
                Ok(true) if let Progress::Blocked(blocked) = progress => {
                    progress = Progress::Blocked(blocked.or_output())
                }
                Ok(_) => {}
                Err(fault) => self.fail(fault),
            }
            while event.is_none()
                && let Some((stream, at)) = self.take_sent()
            {
                event = take(&mut self.streams, at, Event::Sent { stream });
                delivered = true;
            }
        }
        // The server can free a slot or close the last stream of a drain when it handles this batch.
        if event.is_some()
            || (delivered && (progress == Progress::Blocked(Blocked::Streams) || self.streams.draining()))
        {
            progress = Progress::Pending;
        }
        if event.is_none()
            && let Some(end) = self.end
        {
            self.capacity.stop();
            // The GOAWAY of a connection error goes out before the end.
            progress = if self.answered(inbound, outbound) {
                Progress::Terminal(end)
            } else {
                Progress::Blocked(Blocked::Output)
            };
        }
        if !self.acknowledged
            && self.deadline.is_none()
            && let (Some(timeout), Some(now)) = (self.settings_timeout, now)
        {
            self.deadline = now.checked_add(timeout).ok().map(Deadline::at);
        }
        self.rest(outbound, now);
        let deadline = match (self.deadline, self.rest) {
            (Some(settings), Some(rest)) if rest.instant().as_nanos() < settings.instant().as_nanos() => Some(rest),
            (settings, rest) => settings.or(rest),
        };
        let deadline = deadline.filter(|_| self.end.is_none());
        (event, Turn { progress, deadline })
    }

    /// Gives back the memory of the frame slot, of the lists of the streams, and of the lines that the
    /// encoder keeps while its table has no room, when no stream was open for
    /// [`hpack::REST_DELAY`]. The delay starts at the first drive that finds no open stream, and a
    /// stream that opens ends it: a stream of the peer stays open until the response went, and
    /// [`open`](Self::open) ends it for a stream of a client. It needs the time of the host.
    fn rest(&mut self, outbound: &mut Outbound, now: Option<Instant>) {
        let Some(now) = now.filter(|_| self.idle()) else {
            self.rest = None;
            return;
        };
        if hpack::rest_due(&mut self.rest, now) {
            self.frames.rest();
            self.heads.rest();
            outbound.rest();
            self.streams.rest();
            self.encoder.rest();
        }
    }

    /// Takes the head of a message back, so the next one needs no allocation. A head that drops frees its memory.
    pub fn recycle(&mut self, message: Message) {
        self.heads.recycle(match message {
            Message::Request(head) => head.into_multiplexed(),
            Message::Response(head) => head.into_multiplexed(),
        });
    }

    /// Whether no stream is open, and the connection has memory to give back.
    fn idle(&self) -> bool {
        !self.streams.active()
            && (self.frames.holds() || self.heads.holds() || self.streams.rests() || self.encoder.rests())
    }

    /// Whether the next drive starts the delay of the rest: the last stream closed after the last drive.
    pub(crate) fn rests(&self) -> bool {
        self.rest.is_none() && self.idle()
    }

    /// Whether the connection gave its memory back, and took none since.
    pub(crate) fn at_rest(&self) -> bool {
        !self.frames.holds()
    }

    /// Ends the connection with a GOAWAY, after `refused`: the application has no memory for a stream.
    pub(crate) fn overload(&mut self, refused: Error) {
        self.fail(Fault {
            code: ErrorCode::INTERNAL_ERROR,
            kind: refused.kind(),
            reason: refused.reason(),
        });
    }

    /// Sends a PING with `opaque`. Its answer comes as [`Event::PingAck`]. During the shutdown of
    /// a server, the connection takes the answer to a PING with [`SHUTDOWN_PING`] as its own.
    pub fn ping(&mut self, outbound: &mut Outbound, opaque: [u8; 8]) -> Result<(), Error> {
        self.writable(outbound)?;
        self.control(outbound, &Frame::Ping { ack: false, opaque })
    }

    /// Gives the response on `stream` of a server the priority `priority`, which the application
    /// chose (RFC 9218, section 8). From the next frame, the send scheduler orders the stream by
    /// it. A later PRIORITY_UPDATE of the client changes it again: the latest signal wins.
    ///
    /// Refuses, and changes nothing, for a client, and when the stream is not open
    /// ([`Kind::Misuse`](crate::drive::Kind::Misuse)).
    pub fn prioritize(&mut self, stream: u32, priority: Priority) -> Result<(), Error> {
        if self.role == Role::Client {
            return Err(Error::new(
                ErrorKind::Misuse,
                "a client asks for a priority with priority_update",
            ));
        }
        self.streams.prioritize(stream, priority)
    }

    /// Sends a PRIORITY_UPDATE that asks the server to send the response on `stream` with
    /// `priority` (RFC 9218, section 7.1). It sends nothing when the SETTINGS of the server did not
    /// have `SETTINGS_NO_RFC7540_PRIORITIES` 1, because such a server ignores the frame (section
    /// 2.1.1).
    ///
    /// Refuses, and writes nothing, for a server, after the end of the connection, and when the
    /// stream is not open ([`Kind::Misuse`](crate::drive::Kind::Misuse)), and when the output
    /// queue has no room ([`Kind::Overload`](crate::drive::Kind::Overload)).
    pub fn priority_update(&mut self, outbound: &mut Outbound, stream: u32, priority: Priority) -> Result<(), Error> {
        if self.role == Role::Server {
            return Err(Error::new(ErrorKind::Misuse, "a server sends no PRIORITY_UPDATE"));
        }
        if self.end.is_some() {
            return Err(Error::new(ErrorKind::Misuse, "the connection ended"));
        }
        self.streams.opened_at(stream)?;
        if self.preface && self.peer_priorities != Some(true) {
            return Ok(());
        }
        self.writable(outbound)?;
        let field = priority.field();
        let update = Frame::PriorityUpdate {
            prioritized: stream,
            value: field.value(),
        };
        self.control(outbound, &update)
    }

    /// Opens a stream of a client with a request: a header block, as [`headers`](Self::headers)
    /// sends it, on the next free odd stream. Gives the stream.
    ///
    /// Refuses, and writes and changes nothing, for a server, when the stream table or the peer's
    /// `SETTINGS_MAX_CONCURRENT_STREAMS` has no free stream, after a GOAWAY went or came, when no
    /// stream identifier is free, and in each case where `headers` refuses.
    pub fn open<'a>(
        &mut self,
        outbound: &mut Outbound,
        lines: impl Iterator<Item = FieldLine<'a>> + Clone,
        end_stream: bool,
    ) -> Result<u32, Error> {
        self.writable(outbound)?;
        let stream = self.streams.next(self.peer.max_concurrent_streams)?;
        self.block(outbound, stream, (None, lines), end_stream, &[])?;
        self.streams.opened(stream, end_stream);
        // The stream can close before the next drive: the rest delay starts again after it.
        self.rest = None;
        Ok(stream)
    }

    /// Sends a header section on an open `stream`: a HEADERS frame, and CONTINUATION frames when
    /// the block is larger than the peer's `SETTINGS_MAX_FRAME_SIZE`. `end_stream` sets the flag
    /// END_STREAM. A server sends its response with it: interim (1xx) responses, and then the
    /// final response. After the final response or the request, a header section is the trailer
    /// section, which ends the stream.
    ///
    /// The frames go out as one region, with no copy: in the frame slot, or, for a section that can be
    /// longer than the slot, in a region of its own, which the budget pays for. Refuses, and writes and
    /// changes nothing, when the output queue has no room, when the budget cannot pay
    /// ([`Kind::Overload`](crate::drive::Kind::Overload)), when the stream is not open or sent its
    /// end, when an interim response has `end_stream`, and when a trailer section does not.
    pub fn headers<'a>(
        &mut self,
        outbound: &mut Outbound,
        stream: u32,
        lines: impl Iterator<Item = FieldLine<'a>> + Clone,
        end_stream: bool,
    ) -> Result<(), Error> {
        self.writable(outbound)?;
        let interim = stream::interim(lines.clone().next());
        let at = self.streams.opened_at(stream)?;
        self.streams.sendable(at, interim, end_stream)?;
        if end_stream && !self.mark_room() {
            return Err(FULL);
        }
        self.block(outbound, stream, (None, lines), end_stream, &[])?;
        if end_stream {
            self.mark(outbound, stream, 0, true);
        }
        self.streams.sent(at, interim, end_stream, 0);
        Ok(())
    }

    /// Sends the response section of `head` and `fields` on the stream at `at` of a server, as
    /// [`headers`](Self::headers) does. `end` is the whole body that ends the stream: at most
    /// [`COPIED`] bytes go in the region of the section, when no chunk waits before them and the windows
    /// have the credit. Gives whether the stream sent its end. Else give the body to
    /// [`prefixed`](Self::prefixed).
    pub(crate) fn respond<'a>(
        &mut self,
        outbound: &mut Outbound,
        at: usize,
        (head, fields): (&'a hpack::Response<'_>, impl Iterator<Item = FieldLine<'a>> + Clone),
        end: Option<&[u8]>,
    ) -> Result<bool, Error> {
        self.writable(outbound)?;
        if !self.streams[at].is_open() {
            return Err(NOT_OPEN);
        }
        self.streams.sendable(at, false, false)?;
        let stream = self.streams[at].id;
        let body = end.filter(|body| body.len() <= COPIED && self.streams.takes(at, body.len()));
        if body.is_some() && !self.mark_room() {
            return Err(FULL);
        }
        let ends = body.is_some_and(<[u8]>::is_empty);
        let len = self.block(outbound, stream, (Some(head), fields), ends, body.unwrap_or_default())?;
        let whole = ends || len > 0;
        if whole {
            self.mark(outbound, stream, narrow(len), true);
        }
        self.streams.sent(at, false, whole, len);
        Ok(whole)
    }

    /// Writes a header block on `stream` as its frames, and then `body` as the DATA frame that ends the
    /// stream, when it has a byte, in one region. Gives the bytes of `body` that went: all, or none when only
    /// the block has room.
    fn block<'a>(
        &mut self,
        outbound: &mut Outbound,
        stream: u32,
        (head, lines): (
            Option<&'a hpack::Response<'_>>,
            impl Iterator<Item = FieldLine<'a>> + Clone,
        ),
        end_stream: bool,
        mut body: &[u8],
    ) -> Result<usize, Error> {
        let max = self.peer.max_frame_size as usize;
        let needed = self.encoder.needed(head, lines.clone());
        // The most frames, at the smallest `SETTINGS_MAX_FRAME_SIZE`.
        let heads_len = (needed / MIN_FRAME_SIZE as usize + 1).saturating_mul(HEAD);
        let block_room = needed.saturating_add(heads_len);
        loop {
            let room = block_room + if body.is_empty() { 0 } else { HEAD + body.len() };
            // A section that can be longer than the slot gets a region of its own.
            let fits = if room > SLOT {
                let mut own = heads(room, &self.budget).map_err(|_| LONG)?;
                outbound.fits(room, || Ok::<_, Error>(own.acquire().ok()))? && outbound.once()
            } else {
                self.fits(outbound, room)
            };
            if fits {
                break;
            }
            if body.is_empty() {
                return Err(FULL);
            }
            body = &[];
        }
        // The block goes after the room of its frame headers. Then each fragment moves to its place
        // behind its own header. The fragment of a short block is there already.
        outbound.fill(body.len(), |out| {
            let filled = out.fill_with(|free| {
                let free = free[..block_room].write_filled(0);
                let block = self.encoder.block(head, lines, &mut free[heads_len..]);
                let (mut at, mut end) = (0, 0);
                loop {
                    let len = (block - at).min(max);
                    let (kind, first) = match at {
                        0 => (Kind::Headers, flag(end_stream, END_STREAM)),
                        _ => (Kind::Continuation, 0),
                    };
                    let head = Head {
                        length: narrow(len),
                        kind,
                        flags: first | flag(at + len == block, END_HEADERS),
                        stream,
                    };
                    free[end..end + HEAD].copy_from_slice(&head.encode());
                    if heads_len + at > end + HEAD {
                        free.copy_within(heads_len + at..heads_len + at + len, end + HEAD);
                    }
                    (at, end) = (at + len, end + HEAD + len);
                    if at == block {
                        break;
                    }
                }
                &mut free[..end]
            });
            assert!(filled >= HEAD, "the frames start at the first free byte");
            if !body.is_empty() {
                let head = Head {
                    length: narrow(body.len()),
                    kind: Kind::Data,
                    flags: END_STREAM,
                    stream,
                };
                head.write(out);
                out.fill_from(body);
            }
        });
        Ok(body.len())
    }

    /// Gives `data`, the next chunk of the body of `stream`, to the send scheduler, with no copy.
    /// `end_stream` ends the body with the last byte of the chunk. In each drive, the scheduler
    /// sends DATA frames of at most 16,384 bytes in the order of the priorities of the streams,
    /// within the two send windows, as views of `data`. At most 1 KiB of it goes out as a copy, in
    /// one region with the frames around it. When the chunk is all in the output queue, the drive
    /// gives [`Event::Sent`]: give the next chunk then. A chunk with `end_stream` gives it too. A
    /// stream holds one chunk at a time, so a stream that waits for credit holds back only itself.
    ///
    /// An empty `data` with `end_stream` needs no credit, so its DATA frame goes into the output
    /// queue at once. Refuses, and changes nothing, after the end of the connection, when the
    /// stream is not open, sent its end, or sent no header section, from an earlier `data` to its
    /// `Event::Sent`, and for an empty `data` with no `end_stream`
    /// ([`Kind::Misuse`](crate::drive::Kind::Misuse)). The empty frame also refuses when the
    /// output queue has no room ([`Kind::Overload`](crate::drive::Kind::Overload)).
    pub fn data(&mut self, outbound: &mut Outbound, stream: u32, data: Lease, end_stream: bool) -> Result<(), Error> {
        self.prefixed(outbound, stream, Prefix::default(), data, end_stream)
    }

    /// Gives `data` to the send scheduler as [`data`](Self::data) does, after `prefix`, which the
    /// first DATA frame carries in its header slot: one frame for both, and no copy of `data`.
    pub(crate) fn prefixed(
        &mut self,
        outbound: &mut Outbound,
        stream: u32,
        prefix: Prefix,
        data: Lease,
        end_stream: bool,
    ) -> Result<(), Error> {
        if self.end.is_some() {
            return Err(Error::new(ErrorKind::Misuse, "the connection ended"));
        }
        let at = self.streams.opened_at(stream)?;
        if self
            .streams
            .sendable_data(at, prefix.bytes().len() + data.initialized(), end_stream)?
        {
            self.streams.chunk(at, prefix, data, end_stream);
            return Ok(());
        }
        // The empty frame goes after the answer that waits, so the frames stay in their order.
        self.writable(outbound)?;
        if !self.mark_room() {
            return Err(FULL);
        }
        let end = Frame::Data {
            stream,
            data: &[],
            end_stream: true,
            padding: None,
        };
        self.control(outbound, &end)?;
        self.mark(outbound, stream, 0, true);
        self.streams.sent(at, false, true, 0);
        Ok(())
    }

    /// Moves the answers that wait and the DATA frames of the send scheduler into `outbound`, with
    /// no input and no time, as a drive does. Then [`take_sent`](Self::take_sent) gives each stream
    /// whose chunk went, as the `Event::Sent` of a drive does. A server calls it after it queued a
    /// response, so the response goes out with no drive.
    pub(crate) fn send_now(&mut self, outbound: &mut Outbound) {
        if self.end.is_some() || !self.flush(outbound) {
            return;
        }
        if let Err(fault) = self.send(outbound) {
            self.fail(fault);
        }
    }

    /// The next stream whose chunk went into the output queue, and its place, for its `Event::Sent`.
    pub(crate) fn take_sent(&mut self) -> Option<(u32, usize)> {
        if self.end.is_some() {
            return None;
        }
        self.streams.take_sent()
    }

    /// Writes the DATA frames of the send scheduler into `outbound` while they fill at most their
    /// share of [`DATA_SHARE`]. A frame takes at most two entries: its header with the prefix of its
    /// chunk, and a view of the chunk. Gives whether a frame waits for room: DATA, or the credit of
    /// the connection, which [`flush`](Self::flush) sends.
    fn send(&mut self, outbound: &mut Outbound) -> Result<bool, Fault> {
        while self.streams.ready()
            && self.mark_room()
            && outbound.free() >= 2 + outbound.limit() / DATA_SHARE
            && self.fits(outbound, HEAD + PREFIX + COPIED + RESERVED)
        {
            let Some((stream, prefix, part, end_stream)) = self.streams.next_frame() else {
                return Ok(false);
            };
            let payload = prefix.bytes().len() + part.initialized();
            let head = Head {
                length: narrow(payload),
                kind: Kind::Data,
                flags: flag(end_stream, END_STREAM),
                stream,
            };
            let copied = if part.initialized() > COPIED { &[] } else { part.bytes() };
            outbound.fill(prefix.bytes().len() + copied.len(), |out| {
                head.write(out);
                out.fill_from(prefix.bytes());
                out.fill_from(copied);
            });
            if part.initialized() > COPIED {
                outbound.push_payload(part).map_err(|_| internal())?;
            }
            self.mark(outbound, stream, narrow(payload), end_stream);
        }
        Ok(self.streams.ready() || self.streams.connection_due().is_some())
    }

    /// Resets an open `stream` with RST_STREAM of `code`, and ends it (RFC 9113, section 6.4).
    /// The connection discards each later frame of the peer on it, and keeps the HPACK state and
    /// the connection window in step.
    ///
    /// Refuses, and queues nothing, when the output queue has no room, when the stream is not open,
    /// and for a server with `REFUSED_STREAM`: each stream that a server knows went up to it, so it is
    /// not "unprocessed" (section 8.7).
    pub fn reset(&mut self, outbound: &mut Outbound, stream: u32, code: ErrorCode) -> Result<(), Error> {
        let at = self.streams.opened_at(stream)?;
        // Section 8.7: each stream of a server's table went up, so it cannot be refused.
        if self.role == Role::Server && code == ErrorCode::REFUSED_STREAM {
            return Err(Error::new(
                ErrorKind::Misuse,
                "a stream whose header section went up cannot be refused",
            ));
        }
        self.reset_at(outbound, at, code)
    }

    /// Resets the open stream at `at`, as [`reset`](Self::reset) does. A server gives `REFUSED_STREAM` for a request
    /// that it did not process, so the client can send it again (RFC 9113, section 8.7).
    pub(crate) fn reset_at(&mut self, outbound: &mut Outbound, at: usize, code: ErrorCode) -> Result<(), Error> {
        self.writable(outbound)?;
        let stream = self.streams[at].id;
        self.control(outbound, &Frame::RstStream { stream, code })?;
        self.streams.close(at);
        Ok(())
    }

    /// Closes `stream`, which a reset ended, when its handler ends: after [`Event::Reset`] or
    /// [`Event::StreamError`]. Until then, the stream keeps its slot in the stream table, so a
    /// peer that opens and resets streams at line rate starts at most `max_concurrent_streams`
    /// handlers (CVE-2023-44487). It sends nothing.
    ///
    /// Refuses, and changes nothing, when no reset holds the slot of the stream: the stream is
    /// open, or it was closed.
    pub fn close(&mut self, stream: u32) -> Result<(), Error> {
        self.streams.free(stream)
    }

    /// Frees the slot of the stream at `at`, which ended, as [`close`](Self::close) does.
    pub(crate) fn close_at(&mut self, at: usize) {
        // Nothing asks for the delivery of a closed stream.
        if let Some(marks) = &mut self.marks {
            let stream = self.streams[at].id;
            while marks.ring.pop_back_if(|mark| mark.stream == stream).is_some() {}
        }
        self.streams.free_at(at);
    }

    /// Records a [`Mark`] for each frame that carries DATA or ends a stream, from now on: at most
    /// two for each entry of `outbound`, charged to `budget`. A batch of small frames can fill them:
    /// then DATA and the end of a stream wait until the transport accepts output.
    fn track(&mut self, outbound: &Outbound, budget: &Budget) -> Result<(), Error> {
        let limit = NonZeroUsize::new(outbound.limit().saturating_mul(2)).unwrap_or(NonZeroUsize::MIN);
        let (ring, _charge) = reserve(limit, budget)?;
        self.marks = Some(Marks { ring, limit, _charge });
        Ok(())
    }

    /// Takes the first mark whose frame is in the first `accepted` bytes of the output.
    pub(crate) fn take_mark(&mut self, accepted: u64) -> Option<Mark> {
        let marks = self.marks.as_mut()?;
        marks.ring.pop_front_if(|mark| mark.end <= accepted)
    }

    /// The first mark whose frame the transport did not accept whole.
    pub(crate) fn front_mark(&self) -> Option<Mark> {
        self.marks.as_ref()?.ring.front().copied()
    }

    /// Whether a new mark has room: always, when the application tracks no delivery.
    fn mark_room(&mut self) -> bool {
        self.marks.as_mut().is_none_or(|marks| {
            let count = marks.ring.len() + 1;
            grow(&mut marks.ring, count, marks.limit.get())
        })
    }

    /// Records the frame on `stream` that ends with the last byte of `outbound`.
    fn mark(&mut self, outbound: &Outbound, stream: u32, payload: u32, end_stream: bool) {
        if let Some(marks) = &mut self.marks {
            assert!(
                marks.ring.len() < marks.ring.capacity(),
                "each push of a marked frame makes the room of its mark"
            );
            marks.ring.push_back(Mark {
                stream,
                end: outbound.pushed(),
                payload,
                end_stream,
            });
        }
    }

    /// Releases `bytes` data bytes of `stream` that the consumer is done with: the bytes of
    /// [`Event::Data`] that it copied out or dropped. The connection gives their credit back to
    /// the peer at the stream and the connection level, with a WINDOW_UPDATE when the free
    /// credit reaches the credit that the peer still has. No other credit goes to the peer, so
    /// the peer can send at most the windows that the limits admit.
    ///
    /// Release the bytes of a stream that ended too. Refuses, and changes nothing, when the
    /// consumer of the stream or of the connection holds fewer bytes, and when the output queue has no
    /// room for the frames.
    pub fn release(&mut self, outbound: &mut Outbound, stream: u32, bytes: u32) -> Result<(), Error> {
        self.writable(outbound)?;
        let room = if self.fits(outbound, CONTROL) { 2 } else { 0 };
        for (stream, increment) in self.streams.release(stream, bytes, room)?.into_iter().flatten() {
            put(outbound, &Frame::WindowUpdate { stream, increment });
        }
        Ok(())
    }

    /// Starts the shutdown of the connection (RFC 9113, section 6.8): no new stream opens, each
    /// open stream completes, and then the connection ends with no error.
    ///
    /// A client sends GOAWAY with `NO_ERROR` and the last stream 0. A server first sends GOAWAY
    /// with `NO_ERROR` and the last stream 2^31 - 1, and a PING with [`SHUTDOWN_PING`]. At its
    /// answer, the server sends GOAWAY with the last stream that went up, and discards each later
    /// stream. Thus no request in flight is lost. Refuses, and queues nothing, when the output
    /// queue has no room. A second call changes nothing.
    pub fn shutdown(&mut self, outbound: &mut Outbound) -> Result<(), Error> {
        self.writable(outbound)?;
        if self.streams.drain != Drain::Open {
            return Ok(());
        }
        let (last_stream, drain) = match self.role {
            Role::Client => (self.streams.last_stream, Drain::Sent(self.streams.last_stream)),
            Role::Server => (MAX_STREAM, Drain::Notice),
        };
        let goaway = Frame::GoAway {
            last_stream,
            code: ErrorCode::NO_ERROR,
            debug: &[],
        };
        self.control(outbound, &goaway)?;
        if drain == Drain::Notice {
            // `CONTROL` holds both frames.
            let opaque = SHUTDOWN_PING;
            put(outbound, &Frame::Ping { ack: false, opaque });
        }
        self.streams.drain = drain;
        Ok(())
    }

    /// The end of the connection. A drive gives it only when the last output found room.
    pub(crate) const fn end(&self) -> Option<Result<(), Error>> {
        self.end
    }

    /// Refuses a write after the end of the connection, and sends the answer that waits first, so
    /// that the order of the frames stays.
    fn writable(&mut self, outbound: &mut Outbound) -> Result<(), Error> {
        if self.end.is_some() {
            return Err(Error::new(ErrorKind::Misuse, "the connection ended"));
        }
        if self.flush(outbound) { Ok(()) } else { Err(FULL) }
    }

    /// Whether `outbound` has room for the frames of one more small response: in the frame slot, or else in the
    /// one that `more` gives.
    pub(crate) fn has_room(&mut self, outbound: &mut Outbound, more: impl FnOnce() -> Option<Backing>) -> bool {
        const ROOM: usize = HEAD + PREFIX + COPIED + RESERVED;
        self.fits(outbound, ROOM) || outbound.fits(ROOM, || Ok::<_, !>(more())) == Ok(true) && outbound.once()
    }

    /// Finds `room` free bytes for frames in `outbound`. With no memory for a slot, the connection cannot
    /// answer, so it ends, and no GOAWAY can tell it to the peer.
    fn fits(&mut self, outbound: &mut Outbound, room: usize) -> bool {
        self.frames.fits(outbound, room).unwrap_or_else(|refused| {
            self.owed = None;
            self.end.get_or_insert(Err(refused));
            false
        })
    }

    /// Queues the control frame `frame`. Refuses when the output queue is full.
    fn control(&mut self, outbound: &mut Outbound, frame: &Frame<'_>) -> Result<(), Error> {
        if !self.fits(outbound, CONTROL) {
            return Err(FULL);
        }
        put(outbound, frame);
        Ok(())
    }

    /// Queues the answer that waits, and then the free credit of the connection when it is due.
    /// Gives whether no answer waits.
    fn flush(&mut self, outbound: &mut Outbound) -> bool {
        if let Some(owed) = self.owed {
            let frame = match owed {
                Owed::SettingsAck => Frame::Settings {
                    ack: true,
                    settings: Entries::default(),
                },
                Owed::PingAck(opaque) => Frame::Ping { ack: true, opaque },
                Owed::Reset(stream, code) => Frame::RstStream { stream, code },
                Owed::Window(stream, increment) => Frame::WindowUpdate { stream, increment },
                Owed::GoAway(code, last_stream) => Frame::GoAway {
                    last_stream,
                    code,
                    debug: &[],
                },
            };
            if self.control(outbound, &frame).is_err() {
                return false;
            }
            // The peer's table limit holds from the acknowledgement on, and each later block of the
            // encoder goes after it.
            if matches!(owed, Owed::SettingsAck) {
                self.encoder.set_peer_limit(self.peer.header_table_size as usize);
            }
            self.owed = None;
        }
        // No frame follows the GOAWAY of a connection error. A grant that finds no room waits for
        // a later flush.
        if self.end.is_none()
            && let Some(increment) = self.streams.connection_due()
            && self
                .control(outbound, &Frame::WindowUpdate { stream: 0, increment })
                .is_ok()
        {
            self.streams.connection_granted(increment);
        }
        true
    }

    /// Whether the reader can go on, after a [`flush`](Self::flush): no answer waits for room. After
    /// a reset of the transport, no frame can go, so none waits.
    fn answered(&mut self, inbound: &Inbound, outbound: &mut Outbound) -> bool {
        self.flush(outbound) || inbound.is_reset()
    }

    /// Ends the connection with `fault`: a GOAWAY with its code waits for the output queue.
    fn fail(&mut self, fault: Fault) {
        self.owed = Some(Owed::GoAway(fault.code, self.streams.last_stream));
        self.end = Some(Err(Error::new(fault.kind, fault.reason)));
    }

    /// Ends a connection that has no open stream after a GOAWAY: the endpoint sends its own
    /// GOAWAY first, if it did not yet (RFC 9113, section 6.8).
    fn finish(&mut self) {
        if !matches!(self.streams.drain, Drain::Sent(_)) {
            let last_stream = self.streams.last_stream;
            self.owed = Some(Owed::GoAway(ErrorCode::NO_ERROR, last_stream));
            self.streams.drain = Drain::Sent(last_stream);
        }
        self.end = Some(Ok(()));
    }

    /// Ends the connection at `now` when the peer did not acknowledge the settings by their
    /// deadline. The timeout needs the time of the host.
    fn expire(&mut self, now: Option<Instant>) {
        if self.acknowledged || self.end.is_some() || self.settings_timeout.is_none() {
            return;
        }
        let Some(now) = now else {
            self.end = Some(Err(Error::new(
                ErrorKind::Unsupported,
                "the settings timeout needs the time of the host",
            )));
            return;
        };
        match self.deadline.map(|deadline| deadline.is_reached(now)) {
            None | Some(Ok(false)) => {}
            Some(Ok(true)) => self.fail(Fault {
                code: ErrorCode::SETTINGS_TIMEOUT,
                kind: ErrorKind::Deadline,
                reason: "the peer did not acknowledge the settings before their deadline",
            }),
            Some(Err(_)) => {
                self.end = Some(Err(Error::new(
                    ErrorKind::Misuse,
                    "the time of the host is on another clock than the deadline",
                )));
            }
        }
    }

    /// Reads frames from `inbound` until an event, a wait, or a limit of the turn.
    fn step<T>(
        &mut self,
        inbound: &mut Inbound,
        outbound: &mut Outbound,
        work: &mut Work,
        take: &mut impl FnMut(&mut Streams<X>, usize, Event) -> Option<T>,
    ) -> Result<Next<T>, Fault> {
        loop {
            if !self.answered(inbound, outbound) {
                return Ok(Next::Wait(Blocked::Output));
            }
            match self.read {
                Read::Preface(matched) => {
                    let Some(front) = inbound.front() else {
                        return Ok(self.wait(inbound, matched == 0));
                    };
                    let bytes = front.region.bytes();
                    let take = (PREFACE.len() - matched).min(bytes.len());
                    if bytes[..take] != PREFACE[matched..matched + take] {
                        return Err(Fault::peer(ErrorCode::PROTOCOL_ERROR, "the client preface is wrong"));
                    }
                    consume(inbound, take, work)?;
                    self.read = match matched + take {
                        24 => Read::Frame,
                        matched => Read::Preface(matched),
                    };
                }
                Read::Frame => {
                    let Some(bytes) = peek(&mut self.carry, HEAD, inbound, work)? else {
                        let boundary = self.carry.len == 0 && self.block.is_none();
                        return Ok(self.wait(inbound, boundary));
                    };
                    let head = Head::parse(bytes.first_chunk().copied().ok_or(internal())?);
                    let len = HEAD + self.begin(&head)?;
                    if head.kind == Kind::Headers && self.streams.waits(head.stream) {
                        // The frame stays, and a later drive reads it again.
                        return Ok(Next::Wait(Blocked::Streams));
                    }
                    let Some(bytes) = peek(&mut self.carry, len, inbound, work)? else {
                        return Ok(self.wait(inbound, false));
                    };
                    let fixed = Fixed::parse(&head, &bytes[HEAD..]);
                    self.took(len, inbound, work)?;
                    work.add(0, 1);
                    match fixed {
                        Ok(fixed) => {
                            let rest = head.length - narrow(len - HEAD);
                            let variable = rest - u32::from(fixed.padding());
                            // A header block that the front region holds, with its padding, decodes in place.
                            if head.kind == Kind::Headers
                                && head.flags & END_HEADERS != 0
                                && variable as usize <= self.header.work
                                && let Some(front) = inbound.front()
                                && let Some(block) = front.region.bytes().get(..rest as usize)
                            {
                                let end_stream = head.flags & END_STREAM != 0;
                                let next = self.section(head.stream, end_stream, &block[..variable as usize], take);
                                consume(inbound, rest as usize, work)?;
                                return next;
                            }
                            if let Some((at, event)) = self.fixed(&head, fixed, variable)? {
                                return Ok(Next::Event(take(&mut self.streams, at, event)));
                            }
                        }
                        // A WINDOW_UPDATE of 0 on a stream.
                        Err(FrameError::Stream(code)) => {
                            if let Some(at) = self.streams.zero_window(head.stream)? {
                                let event = self.reset_by_error(head.stream, code);
                                return Ok(Next::Event(take(&mut self.streams, at, event)));
                            }
                        }
                        Err(error) => return Err(fault(error)),
                    }
                }
                Read::Body(head, fixed @ Fixed::Data { .. }, 0) => {
                    self.read = Read::Padding(head, fixed, u32::from(fixed.padding()));
                }
                Read::Body(head, fixed @ Fixed::Data { .. }, left) => {
                    let Some(front) = inbound.front() else {
                        return Ok(self.wait(inbound, false));
                    };
                    let len = (left as usize).min(front.region.initialized());
                    let data = front.region.view(..len).ok_or(internal())?;
                    consume(inbound, len, work)?;
                    let left = left - narrow(len);
                    // The padding after the last bytes of the data can be in the same region.
                    let mut padding = if left == 0 { u32::from(fixed.padding()) } else { 0 };
                    let complete = left == 0 && skip(inbound, &mut padding, work)?;
                    self.read = match (left, complete) {
                        (0, true) => Read::Frame,
                        (0, false) => Read::Padding(head, fixed, padding),
                        (left, _) => Read::Body(head, fixed, left),
                    };
                    if let Some((at, event)) =
                        self.delivered(head.stream, data, complete && head.flags & END_STREAM != 0)
                    {
                        return Ok(Next::Event(take(&mut self.streams, at, event)));
                    }
                }
                Read::Body(head, fixed @ (Fixed::Headers { .. } | Fixed::Continuation), left) => {
                    let padding = u32::from(fixed.padding());
                    if left == 0 {
                        self.read = Read::Padding(head, fixed, padding);
                        continue;
                    }
                    let Some(front) = inbound.front() else {
                        return Ok(self.wait(inbound, false));
                    };
                    let assembly = self.block.as_mut().ok_or(internal())?;
                    if assembly.join.is_none() {
                        // A last fragment joins only its own bytes. A block that continues
                        // reserves the bound of a block, which no later fragment passes.
                        let units = if head.flags & END_HEADERS != 0 {
                            left as usize
                        } else {
                            self.header.work
                        };
                        let joined = self.capacity.buffer(units, units as u64).map_err(|refused| Fault {
                            code: ErrorCode::INTERNAL_ERROR,
                            kind: refused.kind(),
                            reason: refused.reason(),
                        })?;
                        let Some((bytes, permit)) = joined else {
                            return Ok(Next::Wait(Blocked::Capacity(units as u64)));
                        };
                        assembly.join = Some(Join { bytes, _permit: permit });
                    }
                    let join = assembly.join.as_mut().ok_or(internal())?;
                    let len = (left as usize).min(front.region.initialized());
                    join.bytes.extend_from_slice(&front.region.bytes()[..len]);
                    consume(inbound, len, work)?;
                    self.read = match left - narrow(len) {
                        0 => Read::Padding(head, fixed, padding),
                        left => Read::Body(head, fixed, left),
                    };
                }
                Read::Body(head, Fixed::Settings, left) => {
                    if left == 0 {
                        self.read = Read::Frame;
                        self.streams.settings(self.window_peak, self.peer.initial_window_size)?;
                        self.owed = Some(Owed::SettingsAck);
                        return Ok(Next::Event(take(&mut self.streams, 0, Event::Settings(self.peer))));
                    }
                    let Some(setting) = peek(&mut self.carry, 6, inbound, work)? else {
                        return Ok(self.wait(inbound, false));
                    };
                    let setting = setting.first_chunk().copied().ok_or(internal())?;
                    self.took(6, inbound, work)?;
                    let (id, value) = frame::setting_of(setting);
                    frame::check_setting(id, value).map_err(fault)?;
                    if self.role == Role::Client && id == ENABLE_PUSH && value == 1 {
                        return Err(Fault::peer(ErrorCode::PROTOCOL_ERROR, "the server enabled push"));
                    }
                    if id == NO_RFC7540_PRIORITIES {
                        // RFC 9218, section 2.1: the value cannot change, the rule of nghttp2.
                        if self.peer_priorities.is_some_and(|uses| uses != (value == 1)) {
                            return Err(Fault::peer(
                                ErrorCode::PROTOCOL_ERROR,
                                "the peer changed SETTINGS_NO_RFC7540_PRIORITIES",
                            ));
                        }
                        self.peer_priorities = Some(value == 1);
                    }
                    self.peer.apply(id, value);
                    if id == INITIAL_WINDOW_SIZE {
                        self.window_peak = self.window_peak.max(value);
                    }
                    self.read = Read::Body(head, Fixed::Settings, left - 6);
                }
                Read::Body(head, Fixed::PriorityUpdate(prioritized), left) => {
                    let len = left as usize;
                    if len > PRIORITY_VALUE_MAX {
                        self.read = Read::Body(head, Fixed::Unknown, left);
                        continue;
                    }
                    let Some(value) = peek(&mut self.carry, len, inbound, work)? else {
                        return Ok(self.wait(inbound, false));
                    };
                    let priority = Priority::parse(value);
                    self.took(len, inbound, work)?;
                    self.read = Read::Frame;
                    // A value that does not parse is ignored (RFC 9218, section 7), as nghttp2
                    // does.
                    if let Some(priority) = priority {
                        self.streams.priority_update(prioritized, priority)?;
                    }
                }
                Read::Body(head, fixed, left) => {
                    // The debug data of a GOAWAY, the payload of an unknown type, the value of a
                    // PRIORITY_UPDATE past its bound, and a DATA payload that the stream layer
                    // discards: discarded, with no copy.
                    let mut left = left;
                    if !skip(inbound, &mut left, work)? {
                        self.read = Read::Body(head, fixed, left);
                        return Ok(self.wait(inbound, false));
                    }
                    self.read = Read::Frame;
                    if let Fixed::GoAway { last_stream, code } = fixed {
                        self.streams.goaway(last_stream)?;
                        let event = Event::GoAway { last_stream, code };
                        return Ok(Next::Event(take(&mut self.streams, 0, event)));
                    }
                }
                Read::Padding(head, fixed, padding) => {
                    let mut padding = padding;
                    if !skip(inbound, &mut padding, work)? {
                        self.read = Read::Padding(head, fixed, padding);
                        return Ok(self.wait(inbound, false));
                    }
                    self.read = Read::Frame;
                    match fixed {
                        Fixed::Data { .. } if head.flags & END_STREAM != 0 => {
                            let empty = Lease::from(<&[u8]>::default());
                            if let Some((at, event)) = self.delivered(head.stream, empty, true) {
                                return Ok(Next::Event(take(&mut self.streams, at, event)));
                            }
                        }
                        Fixed::Headers { .. } | Fixed::Continuation if head.flags & END_HEADERS != 0 => {
                            let assembly = self.block.take().ok_or(internal())?;
                            let bytes = assembly.join.as_ref().map_or(&[][..], |join| &join.bytes[..]);
                            return self.section(assembly.stream, assembly.end_stream, bytes, take);
                        }
                        _ => {}
                    }
                }
            }
            if work.reached(&self.turn) {
                return Ok(Next::Limit);
            }
        }
    }

    /// Checks a frame header before its payload: the order of the frames, and the checks of the
    /// codec. Gives the length of its fixed fields.
    fn begin(&self, head: &Head) -> Result<usize, Fault> {
        if let Some(assembly) = &self.block
            && (head.kind != Kind::Continuation || head.stream != assembly.stream)
        {
            return Err(Fault::peer(
                ErrorCode::PROTOCOL_ERROR,
                "a frame interrupted a header block",
            ));
        }
        if !self.preface && (head.kind != Kind::Settings || head.flags & ACK != 0) {
            return Err(Fault::peer(
                ErrorCode::PROTOCOL_ERROR,
                "the preface of the peer does not start with a SETTINGS frame",
            ));
        }
        let fixed = head.check(self.local.max_frame_size).map_err(fault)?;
        match head.kind {
            Kind::PushPromise => Err(Fault::peer(ErrorCode::PROTOCOL_ERROR, "push is disabled")),
            Kind::Continuation if self.block.is_none() => Err(Fault::peer(
                ErrorCode::PROTOCOL_ERROR,
                "a CONTINUATION frame does not follow a header block",
            )),
            _ => Ok(fixed),
        }
    }

    /// Acts on the fixed fields of a frame, and sets the place of its variable part of `variable`
    /// bytes. Gives the event of a frame that has no variable part, and the place of its stream.
    fn fixed(&mut self, head: &Head, fixed: Fixed, variable: u32) -> Result<Option<(usize, Event)>, Fault> {
        self.read = Read::Body(*head, fixed, variable);
        let event = match fixed {
            Fixed::Data { .. } => {
                let end_stream = head.flags & END_STREAM != 0;
                let (flow, at, grant) = self.streams.data(head.stream, head.length, variable, end_stream)?;
                if let Some(increment) = grant {
                    self.owed = Some(Owed::Window(head.stream, increment));
                }
                match flow {
                    Flow::Deliver => None,
                    Flow::Discard | Flow::Reset(_) | Flow::Refuse(_) => {
                        // The rest of the frame, with its padding, is discarded with no copy.
                        let rest = variable + u32::from(fixed.padding());
                        self.read = Read::Body(*head, Fixed::Unknown, rest);
                        match flow {
                            Flow::Reset(code) => at.map(|at| (at, self.reset_by_error(head.stream, code))),
                            Flow::Refuse(code) => {
                                self.owed = Some(Owed::Reset(head.stream, code));
                                None
                            }
                            Flow::Deliver | Flow::Discard => None,
                        }
                    }
                }
            }
            Fixed::Headers { .. } | Fixed::Continuation => {
                // A CONTINUATION frame follows a HEADERS frame of its block (`begin`).
                let size = self
                    .block
                    .as_ref()
                    .map_or(0, |block| block.size.saturating_add(HEAD))
                    .saturating_add(variable as usize);
                if size > self.header.work {
                    return Err(Fault {
                        code: ErrorCode::COMPRESSION_ERROR,
                        kind: ErrorKind::Overload,
                        reason: "a header block is larger than its bound",
                    });
                }
                match &mut self.block {
                    Some(block) => block.size = size,
                    None => {
                        self.block = Some(Assembly {
                            stream: head.stream,
                            end_stream: head.flags & END_STREAM != 0,
                            size,
                            join: None,
                        });
                    }
                }
                None
            }
            Fixed::Settings if head.flags & ACK != 0 => {
                if self.acknowledged {
                    return Err(Fault::peer(
                        ErrorCode::PROTOCOL_ERROR,
                        "a SETTINGS acknowledgement has no SETTINGS frame",
                    ));
                }
                self.acknowledged = true;
                self.deadline = None;
                self.decoder.set_limit(self.local.header_table_size as usize);
                self.streams.acknowledged();
                self.read = Read::Frame;
                None
            }
            Fixed::Settings => {
                self.preface = true;
                self.window_peak = self.peer.initial_window_size;
                None
            }
            Fixed::Ping(opaque) => {
                self.read = Read::Frame;
                if head.flags & ACK == 0 {
                    self.owed = Some(Owed::PingAck(opaque));
                    None
                } else if self.streams.drain == Drain::Notice && opaque == SHUTDOWN_PING {
                    // The peer read the first GOAWAY of the shutdown, so each stream that it
                    // opens later is above the last stream.
                    let last_stream = self.streams.last_stream;
                    self.owed = Some(Owed::GoAway(ErrorCode::NO_ERROR, last_stream));
                    self.streams.drain = Drain::Sent(last_stream);
                    None
                } else {
                    Some((0, Event::PingAck(opaque)))
                }
            }
            Fixed::RstStream(code) => {
                self.read = Read::Frame;
                let stream = head.stream;
                let at = self.streams.reset(stream)?;
                at.map(|at| (at, Event::Reset { stream, code }))
            }
            Fixed::WindowUpdate(increment) => {
                self.read = Read::Frame;
                let at = self.streams.window(head.stream, increment)?;
                at.map(|at| (at, self.reset_by_error(head.stream, ErrorCode::FLOW_CONTROL_ERROR)))
            }
            Fixed::Priority(_) => {
                self.read = Read::Frame;
                None
            }
            // RFC 9218, section 7.1: only a client sends it. Push is off, so an even stream is a
            // push stream in the idle state.
            Fixed::PriorityUpdate(_) if self.role == Role::Client => {
                return Err(Fault::peer(ErrorCode::PROTOCOL_ERROR, "a server sent PRIORITY_UPDATE"));
            }
            Fixed::PriorityUpdate(prioritized) if prioritized.is_multiple_of(2) => {
                return Err(Fault::peer(
                    ErrorCode::PROTOCOL_ERROR,
                    "a PRIORITY_UPDATE names a push stream, and push is off",
                ));
            }
            // The value is the variable part.
            Fixed::PriorityUpdate(_) => None,
            Fixed::GoAway { .. } | Fixed::Unknown | Fixed::PushPromise { .. } => None,
        };
        Ok(event)
    }

    /// Decodes the header block `block` of `stream` into the head of its section: a request, a
    /// response, or the trailer section of a stream that receives its body. A block that no
    /// section can take, and a head that the budget cannot pay for, take no line: the block still
    /// keeps the HPACK state in step.
    ///
    /// Gives the event of the section, or `Next::Limit` when no event goes up: one header block
    /// decodes in each drive.
    fn section<T>(
        &mut self,
        stream: u32,
        end_stream: bool,
        block: &[u8],
        take: &mut impl FnMut(&mut Streams<X>, usize, Event) -> Option<T>,
    ) -> Result<Next<T>, Fault> {
        let entry = (stream, self.streams.open(stream));
        let section = match (self.streams.expects(entry, end_stream), self.role) {
            (Section::Trailers, _) => Some(message::Section::Trailers),
            (Section::Head, Role::Server) => Some(message::Section::Request),
            (Section::Head, Role::Client) => Some(message::Section::Response),
            _ => None,
        };
        let mut head = match section {
            Some(section) => self.heads.head(section),
            // No event goes up, so the refusal is never read.
            None => Err(Refusal::Malformed),
        };
        let decoded = match head.as_mut().ok().and_then(Shared::alone) {
            Some(head) => self.decoder.decode(block, &mut self.heads.sink(head)),
            None => self.decoder.decode(block, &mut Discard),
        };
        let head = match decoded {
            Ok(()) => head,
            Err(DecodeError::TooLarge) => Err(Refusal::TooLarge),
            Err(DecodeError::Malformed) => {
                return Err(Fault::peer(
                    ErrorCode::COMPRESSION_ERROR,
                    "a header block breaks RFC 7541",
                ));
            }
            Err(DecodeError::Overload) => {
                return Err(Fault {
                    code: ErrorCode::COMPRESSION_ERROR,
                    kind: ErrorKind::Overload,
                    reason: "a header block needs more work than its limit",
                });
            }
            Err(DecodeError::Memory) => {
                return Err(Fault {
                    code: ErrorCode::INTERNAL_ERROR,
                    kind: ErrorKind::Overload,
                    reason: "the memory of the dynamic table is not available",
                });
            }
        };
        let interim = head.as_ref().is_ok_and(|head| head.interim());
        // The priority of a request (RFC 9218, section 5), which a new stream of a server takes.
        let priority = match (&head, self.role) {
            (Ok(head), Role::Server) => head.priority(),
            _ => Priority::DEFAULT,
        };
        let (section, at) = self
            .streams
            .headers(entry, end_stream, (interim, priority), self.acknowledged)?;
        let event = match section {
            Section::Head => {
                let message = head.and_then(|head| match self.role {
                    Role::Server => self
                        .heads
                        .request(&head, self.local.enable_connect_protocol)
                        .map(|()| Message::Request(RequestHead::multiplexed(head, Version::Http2, false))),
                    Role::Client => self
                        .heads
                        .response(&head)
                        .map(|()| Message::Response(ResponseHead::multiplexed(head, Version::Http2))),
                });
                Event::Headers {
                    stream,
                    end_stream,
                    message,
                }
            }
            Section::Trailers => {
                let trailers = head.and_then(|head| self.heads.trailers(head)).map(|lines| Trailers {
                    lines,
                    marks: crate::message::Marks::Tab,
                });
                Event::Trailers { stream, trailers }
            }
            Section::Discard => return Ok(Next::Limit),
            Section::Refuse(code) => {
                self.owed = Some(Owed::Reset(stream, code));
                return Ok(Next::Limit);
            }
            Section::Reset(code) => self.reset_by_error(stream, code),
        };
        Ok(Next::Event(take(&mut self.streams, at, event)))
    }

    /// The event of DATA bytes that the peer sent on `stream`, and the place of the stream, or `None` when the
    /// stream no longer receives: the application reset it inside the frame.
    fn delivered(&mut self, stream: u32, data: Lease, end_stream: bool) -> Option<(usize, Event)> {
        let at = self.streams.receive(stream, narrow(data.initialized()))?;
        if end_stream {
            self.streams.end(at);
        }
        let event = Event::Data {
            stream,
            data,
            end_stream,
        };
        Some((at, event))
    }

    /// Queues the RST_STREAM of a stream error of `code` on `stream`, which the stream layer
    /// ended, and gives its event.
    fn reset_by_error(&mut self, stream: u32, code: ErrorCode) -> Event {
        self.owed = Some(Owed::Reset(stream, code));
        Event::StreamError { stream, code }
    }

    /// Consumes the `len` bytes that [`peek`] gave.
    fn took(&mut self, len: usize, inbound: &mut Inbound, work: &mut Work) -> Result<(), Fault> {
        if core::mem::take(&mut self.carry.len) > 0 {
            return Ok(());
        }
        consume(inbound, len, work)
    }

    /// The result of a read that needs more input: a wait, or the end when the transport gives no
    /// more bytes. The end at a frame boundary (`boundary`) ends the connection with no error.
    fn wait<T>(&mut self, inbound: &Inbound, boundary: bool) -> Next<T> {
        if inbound.ended() && inbound.front().is_none() {
            self.end = Some(match (boundary, self.streams.active()) {
                (true, false) => Ok(()),
                (true, true) => Err(Error::new(ErrorKind::Partial, "the connection ended with open streams")),
                (false, _) => Err(Error::new(ErrorKind::Partial, "the connection ended inside a frame")),
            });
        }
        Next::Wait(Blocked::Input)
    }
}

impl<X> fmt::Debug for Connection<X> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connection")
            .field("role", &self.role)
            .field("local", &self.local)
            .field("acknowledged", &self.acknowledged)
            .field("peer", &self.peer)
            .field("read", &self.read)
            .field("block", &self.block)
            .field("owed", &self.owed)
            .field("end", &self.end)
            .finish_non_exhaustive()
    }
}

/// The connection error of a frame that a check of the codec refused.
const fn fault(error: FrameError) -> Fault {
    match error {
        FrameError::Connection(code) | FrameError::Stream(code) => Fault::frame(code),
    }
}

/// The next `len` bytes of `inbound`: in place, or joined in `carry` when they cross two regions. Gives `None` when
/// more bytes must come.
fn peek<'a>(
    carry: &'a mut Carry,
    len: usize,
    inbound: &'a mut Inbound,
    work: &mut Work,
) -> Result<Option<&'a [u8]>, Fault> {
    let whole = |front: &Received| front.region.initialized() >= len;
    if carry.len == 0 && inbound.front().is_some_and(whole) {
        return Ok(inbound.front().map(|front| &front.region.bytes()[..len]));
    }
    let have = carry.len;
    let joined = inbound.gather(&mut carry.bytes[..len], &mut carry.len);
    work.add(carry.len - have, 0);
    Ok(joined.then_some(&carry.bytes[..len]))
}

/// Consumes `len` bytes of the front region and counts them.
fn consume(inbound: &mut Inbound, len: usize, work: &mut Work) -> Result<(), Fault> {
    inbound.consume(len).map_err(|_| internal())?;
    work.add(len, 0);
    Ok(())
}

/// Consumes up to `left` bytes from the front regions, and gives whether no byte is left.
fn skip(inbound: &mut Inbound, left: &mut u32, work: &mut Work) -> Result<bool, Fault> {
    while *left > 0 {
        let Some(front) = inbound.front() else { return Ok(false) };
        let len = (*left as usize).min(front.region.initialized());
        consume(inbound, len, work)?;
        *left -= narrow(len);
    }
    Ok(true)
}

/// A length that a `u32` value bounds, as a `u32`.
#[expect(
    clippy::cast_possible_truncation,
    reason = "each caller gives a length that is at most a u32 value: a frame length or a part of one"
)]
const fn narrow(len: usize) -> u32 {
    len as u32
}

/// Writes `frame` into the slot of `outbound`, which has its room.
fn put(outbound: &mut Outbound, frame: &Frame<'_>) {
    outbound.fill(0, |out| frame.write(out).expect("the slot has the room of the frame"));
}

/// The refusal of a full output queue, or while the queue has the bytes of the frame slot.
pub(super) const FULL: Error = Error::new(ErrorKind::Overload, "the output queue is full");

/// The refusal of a header section that needs a region of its own. No output frees that region, so
/// a call does not wait for it.
pub(super) const LONG: Error = Error::new(
    ErrorKind::Overload,
    "the budget cannot pay for the region of a long header section",
);

/// A state that the reader cannot reach.
const fn internal() -> Fault {
    Fault {
        code: ErrorCode::INTERNAL_ERROR,
        kind: ErrorKind::Misuse,
        reason: "the connection reached a state that it cannot reach",
    }
}
