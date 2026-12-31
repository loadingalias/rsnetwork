//! The HTTP/3 connection on the stream and flow-control state of one QUIC connection.

use core::fmt;
use core::mem;
use std::collections::VecDeque;

use crate::body::{Outcome, Part as BodyPart, Trailers};
use crate::buffer::{Buffer as _, Lease, WriteLoan};
use crate::capacity::{Budget, Permit};
use crate::diagnostic::qlog::{H3Fields, H3Frame, Initiator, Trace};
use crate::drive::{Error as HostError, Kind, grow, place, places, rest};
use crate::h2::message::{Discard, Heads, Refusal, Section};
use crate::link::{Slots, earliest};
use crate::message::{Marks, RequestHead, ResponseHead, Shared, Version, charged, copied, region};
use crate::priority::Priority;
use crate::qpack;
use crate::quic::{self, StreamId, frame::Direction, packet::Side};
use crate::time::{Deadline, Instant};
use crate::value::MethodKind;

use super::frame::{self, Integer, Kind as Frame, Part, Stream, StreamType};
use super::send::{CONTROL, CRITICAL_STREAMS, DECODER, ENCODER, HEADER, Output, URGENCIES, integer};

/// Local limits for an HTTP/3 connection. QUIC owns stream and connection flow control.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Concurrent requests that the application can own.
    pub requests: usize,
    /// Maximum encoded bytes of one received field section.
    pub field_section_bytes: usize,
    /// Aggregate capacity of blocked field sections and the stream bytes held behind them.
    pub blocked_bytes: usize,
    /// Bytes for SETTINGS, each control frame with one identifier, and each outgoing critical
    /// stream buffer. The connection also keeps room for one frame of this size. Thus a response
    /// head that fits in it goes out while the budget is full.
    pub control_bytes: usize,
    /// Local QPACK decoder limits, including the maximum decoded field size.
    pub decoder: qpack::Limits,
    /// Local limits on the QPACK encoder.
    pub encoder: qpack::EncoderLimits,
    /// A server takes extended CONNECT requests, which ask for a protocol on their stream, for
    /// example WebSocket (RFC 9220). For a client, it has no effect.
    pub enable_connect_protocol: bool,
}

impl Limits {
    /// 100 requests, field sections of 64 KiB, QPACK tables of 4,096 bytes, and 16 blocked streams,
    /// with no extended CONNECT.
    pub const DEFAULT: Self = Self {
        requests: 100,
        field_section_bytes: 64 << 10,
        control_bytes: 4096,
        blocked_bytes: 256 << 10,
        decoder: qpack::Limits {
            table_bytes: 4096,
            blocked_streams: 16,
            list_bytes: 64 << 10,
            work: 64 << 10,
        },
        encoder: qpack::EncoderLimits {
            table_bytes: 4096,
            sections: 100,
        },
        enable_connect_protocol: false,
    };

    /// Each setting that this end sends, with its identifier: the capacity of the QPACK table, the
    /// largest decoded field section, the blocked streams, and extended CONNECT.
    pub(super) fn settings(&self) -> [(u64, u64); 4] {
        let decoder = &self.decoder;
        [
            (1, decoder.table_bytes as u64),
            (6, decoder.list_bytes as u64),
            (7, decoder.blocked_streams as u64),
            (8, u64::from(self.enable_connect_protocol)),
        ]
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// HTTP/3 and QPACK application codes used by this engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum Code {
    /// A graceful shutdown.
    NoError = 0x100,
    /// A peer failed a connection requirement.
    GeneralProtocol = 0x101,
    /// A local implementation failure.
    Internal = 0x102,
    /// A forbidden stream or a second critical stream of one type.
    StreamCreation = 0x103,
    /// A critical stream ended.
    ClosedCriticalStream = 0x104,
    /// A frame appeared out of sequence or on the wrong stream.
    FrameUnexpected = 0x105,
    /// A frame had invalid or truncated contents.
    Frame = 0x106,
    /// Work or storage exceeded an admitted limit.
    ExcessiveLoad = 0x107,
    /// A push or shutdown identifier broke its contract.
    Id = 0x108,
    /// The peer sent invalid settings.
    Settings = 0x109,
    /// A different frame preceded SETTINGS.
    MissingSettings = 0x10a,
    /// The server did not process the request.
    RequestRejected = 0x10b,
    /// An endpoint cancelled the request.
    RequestCancelled = 0x10c,
    /// A request ended before its head arrived.
    RequestIncomplete = 0x10d,
    /// The message was malformed.
    Message = 0x10e,
    /// QPACK could not decompress a field section.
    Decompression = 0x200,
    /// An invalid QPACK encoder instruction.
    EncoderStream = 0x201,
    /// An invalid QPACK decoder instruction.
    DecoderStream = 0x202,
}

impl From<frame::Error> for Code {
    fn from(value: frame::Error) -> Self {
        match value {
            frame::Error::ClosedCriticalStream => Self::ClosedCriticalStream,
            frame::Error::FrameUnexpected => Self::FrameUnexpected,
            frame::Error::Frame => Self::Frame,
            frame::Error::Id => Self::Id,
            frame::Error::Settings => Self::Settings,
            frame::Error::MissingSettings => Self::MissingSettings,
        }
    }
}

/// A failed operation. A connection error closes QUIC with the named application code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The connection ended with this HTTP/3 or QPACK code.
    Connection(Code),
    /// A local argument, capacity, or transport failure.
    Host(HostError),
}
impl From<HostError> for Error {
    fn from(e: HostError) -> Self {
        Self::Host(e)
    }
}
impl From<Code> for Error {
    fn from(c: Code) -> Self {
        Self::Connection(c)
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Host(e) => e.fmt(f),
            Self::Connection(c) => write!(f, "HTTP/3 closed with {c:?} ({:#x})", *c as u64),
        }
    }
}
impl core::error::Error for Error {}

/// The error of the server and client calls: a limit of HTTP/3 or QPACK is an overload, and each
/// other code is a peer that broke the protocol.
impl From<Error> for HostError {
    fn from(error: Error) -> Self {
        match error {
            Error::Host(error) => error,
            Error::Connection(Code::ExcessiveLoad | Code::Internal) => Self::new(
                Kind::Overload,
                "the HTTP/3 connection passed a limit of its work or storage",
            ),
            Error::Connection(_) => Self::new(Kind::Malformed, "the HTTP/3 peer broke the protocol"),
        }
    }
}

/// Whether `input`, a QUIC event that waits for the engine, is about stream `id`: a stream that
/// the server or the client must not retire before the engine took the event.
pub(crate) fn waits_for(input: Option<&quic::Event>, id: StreamId) -> bool {
    matches!(
        input,
        Some(
            quic::Event::Stream { stream, .. }
                | quic::Event::Reset { stream, .. }
                | quic::Event::Stopped { stream, .. }
                | quic::Event::Sent { stream }
                | quic::Event::Acknowledged { stream, .. }
        ) if *stream == id
    )
}

/// The most turns of the engine in one call of the server or the client. The bytes of one QUIC
/// event bound the turns that take it, so a call that reaches this limit is a defect of the engine.
pub(crate) const TURNS_MAX: usize = 1 << 16;

/// Peer settings. An omitted maximum field-section size has no advertised limit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Settings {
    /// Dynamic table capacity and blocked streams at the peer's decoder.
    pub qpack: qpack::Settings,
    /// Maximum decoded field-section size, including 32 bytes per field.
    pub field_section_bytes: Option<u64>,
    /// The peer, a server, takes extended CONNECT requests (RFC 9220).
    pub enable_connect_protocol: bool,
}

/// An HTTP/3 event. A body event names the stream whose credit its bytes consume.
#[derive(Debug)]
pub enum Event {
    /// The peer's complete settings.
    Settings(Settings),
    /// The server received a checked request.
    Request(StreamId, RequestHead),
    /// The client received an informational response, including its fields.
    Informational(StreamId, ResponseHead),
    /// The client received the final response head.
    Response(StreamId, ResponseHead),
    /// Body data or its terminal outcome, including trailers.
    Body(StreamId, BodyPart),
    /// The peer stopped reading this direction with its application code. A server gives it only
    /// after the request of the stream: a stop before it rejects the request with
    /// [`Code::RequestRejected`], which ends its body as cancelled.
    Stopped(StreamId, u64),
    /// The peer began or narrowed graceful shutdown. This is the first excluded identifier.
    GoAway(u64),
    /// The underlying connection ended. QUIC retains the peer's close code.
    Closed(Result<(), HostError>),
}

/// The result of one bounded turn. Keep driving QUIC at its own deadlines in every state.
#[derive(Debug)]
pub enum Step {
    /// Deliver the event, then drive again.
    Event(Event),
    /// Drive again before waiting for another packet.
    Again,
    /// HTTP/3 waits for QUIC progress, application output, or returned capacity.
    Wait,
}

pub(super) const ROOM: HostError = HostError::new(Kind::Overload, "the HTTP/3 connection reached its storage limit");
pub(super) fn misuse(reason: &'static str) -> Error {
    HostError::new(Kind::Misuse, reason).into()
}

/// A copy of `data` in a slot of `headers`, when it fits and one is free, or in a region of its own
/// that the first of `budgets` with room pays for.
pub(super) fn copy(data: &[u8], headers: &mut Slots, budgets: [&Budget; 2]) -> Option<Lease> {
    if data.len() <= HEADER
        && let Ok(Some(slot)) = headers.acquire()
    {
        let mut out = WriteLoan::new(slot);
        out.fill_from(data);
        return Some(Lease::from(out.into_inner()));
    }
    budgets.into_iter().find_map(|budget| copied(data, budget))
}

pub(super) struct Scratch {
    pub(super) loan: WriteLoan<Vec<u8>>,
    charge: Permit,
}
impl Scratch {
    pub(super) fn new(cap: usize, budget: &Budget) -> Result<Self, HostError> {
        let (bytes, charge) = region(cap, budget).ok_or(ROOM)?;
        Ok(Self {
            loan: WriteLoan::new(bytes),
            charge,
        })
    }
    fn lease(self) -> Option<Lease> {
        charged(self.loan.into_inner(), self.charge)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Phase {
    Head,
    Body(Option<u64>),
    Trailers,
    End,
}
impl Phase {
    pub(super) fn data(self, len: u64) -> Result<Self, Code> {
        match self {
            Self::Body(Some(left)) => Ok(Self::Body(Some(left.checked_sub(len).ok_or(Code::Message)?))),
            Self::Body(None) => Ok(self),
            _ => Err(Code::FrameUnexpected),
        }
    }
    pub(super) fn finish(self) -> Result<(), Code> {
        match self {
            Self::Body(None | Some(0)) | Self::Trailers => Ok(()),
            Self::Body(Some(_)) => Err(Code::Message),
            _ => Err(Code::RequestIncomplete),
        }
    }
}

pub(super) struct Request {
    pub(super) id: StreamId,
    pub(super) method: MethodKind,
    pub(super) send: Phase,
    pub(super) recv: Phase,
    pub(super) queued: bool,
    pub(super) settled: bool,
    /// A part of the head of a request came as early data.
    early: bool,
    decoder: frame::Decoder,
    section_len: usize,
    join: Option<Scratch>,
    blocked: Option<Lease>,
    suffix: Option<Scratch>,
    growth: Option<Scratch>,
    suffix_fin: bool,
    held: u64,
    /// A PRIORITY_UPDATE or the server gave the priority of the stream, so its `priority` field
    /// does not change it.
    pub(super) prioritized: bool,
    /// The bytes of the stream that the engine queued for QUIC.
    pub(super) written: u64,
    trailers: Option<Trailers>,
}
impl Request {
    fn new(id: StreamId, side: Side) -> Self {
        Self {
            id,
            method: MethodKind::Other,
            send: Phase::Head,
            recv: Phase::Head,
            queued: false,
            settled: false,
            early: false,
            decoder: frame::Decoder::new(if side == Side::Client {
                Stream::Response
            } else {
                Stream::Request
            }),
            section_len: 0,
            join: None,
            blocked: None,
            suffix: None,
            growth: None,
            suffix_fin: false,
            held: 0,
            prioritized: false,
            written: 0,
            trailers: None,
        }
    }
}

enum Uni {
    Type(Integer),
    Control,
    Encoder,
    Decoder,
    Ignore,
}
enum Unblock {
    Idle,
    Scan,
    Decode(StreamId),
}
/// The longest priority value of a PRIORITY_UPDATE that the engine reads. A priority of RFC 9218
/// needs at most 6 bytes, `u=7, i`, so a longer value is ignored, as a value that does not parse
/// is, and the engine keeps no more of it.
const PRIORITY_VALUE_MAX: usize = 64;
/// The places for the SETTINGS identifiers above 63, which extensions and reserved settings use.
const LARGE_SETTINGS_MAX: usize = 8;

/// The PRIORITY_UPDATE that the control stream of the client carries now.
struct Update {
    /// The request of the frame, after its identifier.
    id: Option<StreamId>,
    value: [u8; PRIORITY_VALUE_MAX],
    len: usize,
    /// The value is longer than [`PRIORITY_VALUE_MAX`].
    long: bool,
}

/// The send priority of a request stream of `priority`: QUIC urgency 1 to 8, so the control and
/// QPACK streams, at urgency 0, go first.
pub(super) const fn send_priority(priority: Priority) -> quic::Priority {
    quic::Priority {
        urgency: 1 + priority.urgency.get(),
        incremental: priority.incremental,
    }
}

struct Input {
    id: StreamId,
    bytes: Lease,
    at: usize,
    fin: bool,
    /// The bytes came as early data.
    early: bool,
}

/// The HTTP state of one QUIC connection. The host owns QUIC and its datagram path.
pub struct Connection {
    pub(super) side: Side,
    pub(super) limits: Limits,
    pub(super) budget: Budget,
    pub(super) encoder: qpack::Encoder,
    decoder: qpack::Decoder,
    /// The received heads, which come back for the next section.
    pub(crate) heads: Heads,
    pub(super) out: Output,
    /// In the order of the stream identifiers.
    pub(super) requests: VecDeque<Request>,
    uni: Vec<(StreamId, Uni)>,
    /// The places of each entry of `requests`, `uni`, and `retained`.
    _places: [Permit; 3],
    peer_streams: [Option<StreamId>; 3],
    control: frame::Decoder,
    settings: Settings,
    settings_seen: u64,
    /// The first identifiers above 63 in the SETTINGS of the peer, or 0 for a free place.
    large_settings: [u64; LARGE_SETTINGS_MAX],
    pub(super) peer: Option<Settings>,
    pub(super) peer_goaway: Option<u64>,
    pub(super) local_goaway: Option<u64>,
    pub(super) highest: Option<StreamId>,
    push_credit: Option<u64>,
    /// The priorities that PRIORITY_UPDATE frames gave requests above the highest one, until they
    /// open: at most the stream limit of the client.
    retained: Vec<(StreamId, Priority)>,
    update: Option<Update>,
    unblock: Unblock,
    blocked_used: usize,
    input: Option<Input>,
    frame_turn: usize,
    visit_turn: usize,
    byte_turn: usize,
    /// The time at which the connection rests: [`REST_DELAY`](crate::hpack::REST_DELAY) after the
    /// first drive that found no open request, while it has memory to give back.
    rest: Option<Deadline>,
    pub(super) failed: Option<Error>,
    /// A client has a request for early data: the critical streams start with the early data.
    pub(super) early: bool,
    /// The code that closes the connection at its next turn: a call with no QUIC connection left
    /// the QPACK encoder out of step with the streams.
    pub(super) closing: Option<Code>,
    /// The qlog of the QUIC connection, or `None`.
    trace: Option<Trace>,
    /// The time of the last drive: the time of each qlog event of this engine.
    clock: Option<Instant>,
}
impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connection")
            .field("side", &self.side)
            .field("requests", &self.requests.len())
            .field("peer_settings", &self.peer)
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}
impl Connection {
    /// Makes the HTTP state for this transport. Offer the ALPN name `h3` in its TLS configuration.
    ///
    /// Make the state of a server that permits early data before the first datagram of its
    /// connection. The connection then keeps the SETTINGS of `limits` beside each session. A
    /// later connection with a lower limit makes a full handshake, which refuses the early data
    /// (RFC 9114, section 7.2.4.2).
    ///
    /// Refuses with [`Kind::Misuse`] after that datagram, and when `limits` cannot work, and with
    /// [`Kind::Overload`] when `budget` cannot pay.
    pub fn new(transport: &mut quic::Connection, mut limits: Limits, budget: &Budget) -> Result<Self, Error> {
        super::check_transport(transport.local_limits())?;
        if limits.requests == 0
            || limits.control_bytes < 64
            || limits.field_section_bytes < 2
            || limits.decoder.work == 0
            || [
                limits.decoder.table_bytes,
                limits.decoder.blocked_streams,
                limits.decoder.list_bytes,
                limits.field_section_bytes,
            ]
            .into_iter()
            .any(|n| n as u64 > crate::varint::MAX)
        {
            return Err(misuse(
                "invalid HTTP/3 request, field-section, or critical-stream limits",
            ));
        }
        // One lookup of the blocked sections must fit a drive turn. Advertise the effective limit.
        limits.decoder.blocked_streams = limits
            .decoder
            .blocked_streams
            .min(limits.requests)
            .min(transport.local_limits().turn.visits)
            .min(limits.blocked_bytes / 2);
        let side = transport.side();
        let retained_max = match side {
            Side::Server => limit(transport, Direction::Bidirectional),
            Side::Client => 0,
        };
        let places = [
            places::<Request>(limits.requests, budget).ok_or(ROOM)?,
            places::<(StreamId, Uni)>(limit(transport, Direction::Unidirectional), budget).ok_or(ROOM)?,
            places::<(StreamId, Priority)>(retained_max, budget).ok_or(ROOM)?,
        ];
        let settings = limits.settings().map(|(_, value)| value);
        transport.promise_http3(settings, CRITICAL_STREAMS, URGENCIES)?;
        Ok(Self {
            side,
            limits,
            budget: budget.clone(),
            encoder: qpack::Encoder::new(limits.encoder, budget)?,
            decoder: qpack::Decoder::new(limits.decoder, budget)?,
            heads: Heads::new(limits.decoder.list_bytes, budget)?,
            out: Output::new(limits, budget)?,
            requests: VecDeque::new(),
            uni: Vec::new(),
            _places: places,
            peer_streams: [None; 3],
            control: frame::Decoder::new(if side == Side::Client {
                Stream::ServerControl
            } else {
                Stream::ClientControl
            }),
            settings: Settings::default(),
            settings_seen: 0,
            large_settings: [0; LARGE_SETTINGS_MAX],
            peer: None,
            peer_goaway: None,
            local_goaway: None,
            highest: None,
            push_credit: None,
            retained: Vec::new(),
            update: None,
            unblock: Unblock::Idle,
            blocked_used: 0,
            input: None,
            frame_turn: transport.local_limits().turn.frames,
            visit_turn: transport.local_limits().turn.visits,
            rest: None,
            byte_turn: usize::try_from(transport.local_limits().turn.bytes)
                .unwrap_or(usize::MAX)
                .max(1),
            failed: None,
            early: false,
            closing: None,
            trace: transport.trace().cloned(),
            clock: None,
        })
    }

    /// Gives an event to the qlog of the connection, at the time of the last drive.
    pub(super) fn log(&self, event: impl FnOnce(&Trace, Instant)) {
        if let (Some(trace), Some(now)) = (&self.trace, self.clock) {
            event(trace, now);
        }
    }

    /// Logs the SETTINGS frame of the peer on `stream`, with each setting that this end reads, and
    /// the parameters that they set.
    fn log_settings(&self, stream: StreamId) {
        let mut payload = [0; 48];
        let mut len = 0;
        let settings = &self.settings;
        for (id, value) in [
            (1, Some(settings.qpack.table_bytes)),
            (6, settings.field_section_bytes),
            (7, Some(settings.qpack.blocked_streams)),
            (8, Some(u64::from(settings.enable_connect_protocol))),
        ] {
            if let Some(value) = value.filter(|_| self.settings_seen & (1 << id) != 0) {
                len += integer(&mut payload[len..], id);
                len += integer(&mut payload[len..], value);
            }
        }
        let settings = &payload[..len];
        self.log_frame(
            false,
            stream,
            &H3Frame {
                type_id: Frame::SETTINGS.id(),
                len: None,
                fields: H3Fields::Settings(settings),
            },
        );
        self.log(|trace, now| trace.h3_parameters(now, Initiator::Remote, settings));
    }

    /// Logs a frame of `stream` in the qlog: one that this end created, or one that it parsed.
    pub(super) fn log_frame(&self, created: bool, stream: StreamId, frame: &H3Frame<'_>) {
        self.log(|trace, now| trace.h3_frame(now, created, stream.get(), frame));
    }

    pub(super) fn at(&self, id: StreamId) -> Result<usize, usize> {
        place(&self.requests, id.get(), 4, |request| request.id.get())
    }
    pub(super) fn index(&self, id: StreamId) -> Result<usize, Error> {
        self.at(id).map_err(|_| misuse("the HTTP/3 request is not open"))
    }
    /// Takes the space for one more request and its write.
    pub(super) fn grow(&mut self) -> Result<(), Error> {
        let (count, limit) = (self.requests.len() + 1, self.limits.requests);
        if grow(&mut self.requests, count, limit) && self.out.grow(count, limit) {
            return Ok(());
        }
        Err(ROOM.into())
    }
    /// Inserts request `id` after a [`grow`](Self::grow).
    pub(super) fn insert(&mut self, id: StreamId, at: usize) {
        self.requests.insert(at, Request::new(id, self.side));
        // The rest delay starts again after the request.
        self.rest = None;
    }
    pub(super) fn live(&self) -> Result<(), Error> {
        self.failed.map_or(Ok(()), Err)
    }

    /// Drives one HTTP turn. Pass each event from QUIC receive or drive in `input`, in the order of QUIC.
    /// Keep the same input until consumed. With `None`, this also starts the critical streams and resumes queued work.
    /// An event of a stream that the engine closed before changes nothing, so a host can hold events.
    pub fn drive(
        &mut self,
        q: &mut quic::Connection,
        input: &mut Option<quic::Event>,
        now: Instant,
    ) -> Result<Step, Error> {
        self.live()?;
        self.clock = Some(now);
        self.rest(now);
        match self.turn(q, input, now) {
            Ok(step) => Ok(step),
            Err(error) => {
                let code = match error {
                    Error::Connection(code) => code,
                    Error::Host(e) if e.kind() == Kind::Overload => Code::ExcessiveLoad,
                    Error::Host(_) => Code::Internal,
                };
                self.failed = Some(error);
                q.close(code as u64, now)?;
                Err(error)
            }
        }
    }

    /// Whether the peer enabled extended CONNECT (RFC 9220, section 3), or `None` before its
    /// SETTINGS frame.
    pub(crate) fn peer_connects(&self) -> Option<bool> {
        self.peer.map(|settings| settings.enable_connect_protocol)
    }

    /// The time of the next work of the engine that no event of QUIC starts: its rest, or bytes of the QPACK
    /// decoder stream that no other frame took. Drive with no input when it is reached, also if nothing arrives.
    pub fn deadline(&self) -> Option<Deadline> {
        earliest(self.rest, self.out.feedback)
    }

    /// Gives back the memory of the requests, of the output, and of the lines that the encoder keeps
    /// while its table has no room, when no request was open for
    /// [`REST_DELAY`](crate::hpack::REST_DELAY). The delay starts at the first drive that finds no open
    /// request, and a request that opens ends it.
    fn rest(&mut self, now: Instant) {
        if !self.requests.is_empty() || !self.out.holds() && !self.heads.holds() && !self.encoder.rests() {
            self.rest = None;
            return;
        }
        if crate::hpack::rest_due(&mut self.rest, now) {
            self.out.rest();
            self.heads.rest();
            rest(&mut self.requests);
            rest(&mut self.retained);
            self.encoder.rest();
        }
    }

    /// Whether the connection gave its memory back, and took none since.
    pub(crate) fn at_rest(&self) -> bool {
        self.requests.is_empty() && !self.out.holds()
    }

    fn turn(&mut self, q: &mut quic::Connection, input: &mut Option<quic::Event>, now: Instant) -> Result<Step, Error> {
        if let Some(quic::Event::Closed(result)) = input {
            let result = *result;
            input.take();
            self.failed = Some(Error::Host(
                result
                    .err()
                    .unwrap_or(HostError::new(Kind::Cancelled, "the QUIC connection closed")),
            ));
            return Ok(Step::Event(Event::Closed(result)));
        }
        if let Some(code) = self.closing.take() {
            return Err(code.into());
        }
        if !self.out.started() {
            // QUIC gives no event before the parameters of the peer, so no input waits here.
            let early = self.early && q.streams_left(Direction::Unidirectional) >= CRITICAL_STREAMS as u64;
            if q.peer_parameters().is_none() && !early {
                return Ok(Step::Wait);
            }
            self.start(q)?;
        }
        self.flush(q, now)?;
        self.refresh_credit(q)?;
        if self.encoder.feedback_pending() {
            self.encoder
                .receive_part(&[], self.frame_turn, self.visit_turn)
                .map_err(|_| Code::DecoderStream)?;
            return Ok(Step::Again);
        }
        if let Some(mut region) = self.input.take() {
            let event = self.read(q, &mut region)?;
            if region.at < region.bytes.initialized() || region.fin {
                self.input = Some(region);
            }
            return Ok(event.map_or(Step::Again, Step::Event));
        }
        if matches!(self.unblock, Unblock::Scan) {
            self.unblock = self
                .decoder
                .unblocked()
                .and_then(StreamId::new)
                .map_or(Unblock::Idle, Unblock::Decode);
            return Ok(Step::Again);
        }
        if let Unblock::Decode(id) = self.unblock {
            self.unblock = Unblock::Scan;
            let Ok(i) = self.at(id) else {
                return Ok(Step::Again);
            };
            let Some(section) = self.requests[i].blocked.take() else {
                return Ok(Step::Again);
            };
            self.blocked_used -= section.initialized();
            let next = self.decode(q, i, section)?;
            if self.requests.get(i).is_some_and(|r| r.id == id && r.blocked.is_none()) {
                let r = &mut self.requests[i];
                if let Some(suffix) = &r.suffix {
                    self.blocked_used -= suffix.loan.capacity();
                }
                if r.suffix.is_some() || r.suffix_fin {
                    let fin = mem::take(&mut r.suffix_fin);
                    let Some(bytes) = r.suffix.take().map_or_else(|| Some(empty()), Scratch::lease) else {
                        return Ok(self.shed(q, i)?.map_or(Step::Again, Step::Event));
                    };
                    self.input = Some(Input {
                        id,
                        bytes,
                        at: 0,
                        fin,
                        early: false,
                    });
                }
            }
            return Ok(next.map_or(Step::Again, Step::Event));
        }
        let Some(event) = input.take() else {
            if self.out.more() {
                return Ok(Step::Again);
            }
            // A QUIC MAX_DATA or MAX_STREAM_DATA can grant credit without an application event.
            self.out.wake();
            return Ok(Step::Wait);
        };
        self.out.wake();
        let event = match event {
            quic::Event::Stream {
                stream,
                data,
                end,
                early,
            } => {
                self.input = Some(Input {
                    id: stream,
                    bytes: data,
                    at: 0,
                    fin: end,
                    early,
                });
                None
            }
            quic::Event::Reset { stream, code } => self.reset_in(q, stream, code)?,
            quic::Event::Stopped { stream, code } => {
                if self.out.critical(stream).is_some() {
                    return Err(Code::ClosedCriticalStream.into());
                }
                let Some(i) = self.request_slot(q, stream)? else {
                    return Ok(Step::Again);
                };
                // The peer reads no response, and no request went up: the server did no work for
                // it, so the request is rejected (RFC 9114, section 4.1.1).
                if self.side == Side::Server && self.requests[i].recv == Phase::Head {
                    self.refuse(q, i, Code::RequestRejected)?
                } else {
                    self.out.wake();
                    let r = &mut self.requests[i];
                    r.settled = true;
                    r.send = Phase::End;
                    Some(Event::Stopped(stream, code))
                }
            }
            quic::Event::Acknowledged { stream, offset, end } => {
                self.out.ack(stream, offset);
                if end && let Ok(i) = self.at(stream) {
                    self.requests[i].settled = true;
                }
                None
            }
            quic::Event::Sent { stream } => {
                self.out.sent(stream);
                None
            }
            quic::Event::Closed(_)
            | quic::Event::Openable(_)
            | quic::Event::SideProbe(_)
            | quic::Event::Unreliable(_)
            | quic::Event::SpareId
            | quic::Event::ChannelEnded { .. } => None,
        };
        Ok(event.map_or(Step::Again, Step::Event))
    }

    fn request_slot(&mut self, q: &mut quic::Connection, id: StreamId) -> Result<Option<usize>, Error> {
        if id.initiator() != Side::Client || id.direction() != Direction::Bidirectional {
            return Err(Code::StreamCreation.into());
        }
        match self.at(id) {
            Ok(i) => Ok(Some(i)),
            // A host can give an event after the engine closed its stream: the event changes
            // nothing.
            Err(_) if !q.holds(id) => Ok(None),
            Err(i)
                if self.side == Side::Server
                    && self.local_goaway.is_none()
                    && self.requests.len() < self.limits.requests =>
            {
                // A PRIORITY_UPDATE that came before the stream wins over its `priority` field.
                let mut update = None;
                self.retained.retain(|&(retained, priority)| {
                    if retained == id {
                        update = Some(priority);
                    }
                    retained > id
                });
                q.set_priority(id, send_priority(update.unwrap_or(Priority::DEFAULT)))?;
                self.grow()?;
                self.insert(id, i);
                self.requests[i].prioritized = update.is_some();
                self.highest = Some(self.highest.map_or(id, |a| a.max(id)));
                Ok(Some(i))
            }
            Err(_) if self.side == Side::Server => {
                self.cancel_section(id)?;
                q.abort_stream(id, Code::RequestRejected as u64)?;
                q.close_stream(id)?;
                Ok(None)
            }
            Err(_) => Err(Code::StreamCreation.into()),
        }
    }

    fn read(&mut self, q: &mut quic::Connection, r: &mut Input) -> Result<Option<Event>, Error> {
        if r.id.direction() == Direction::Unidirectional {
            return self.read_uni(q, r);
        }
        let Some(i) = self.request_slot(q, r.id)? else {
            r.at = r.bytes.initialized();
            r.fin = false;
            return Ok(None);
        };
        if self.requests[i].recv == Phase::End {
            self.discard_input(q, r)?;
            return Ok(None);
        }
        self.requests[i].early |= r.early;
        if self.requests[i].blocked.is_some() {
            let data = &r.bytes.bytes()[r.at..];
            let n = data.len().min(self.byte_turn);
            if n > 0 {
                match self.requests[i].append_blocked(
                    &data[..n],
                    &self.budget,
                    &mut self.blocked_used,
                    self.limits.blocked_bytes,
                    self.byte_turn,
                ) {
                    Ok(used) => r.at += used,
                    Err(_) => return self.shed(q, i),
                }
            }
            if r.at == r.bytes.initialized() {
                self.requests[i].suffix_fin |= mem::take(&mut r.fin);
            }
            return Ok(None);
        }
        if r.at == r.bytes.initialized() {
            if !mem::take(&mut r.fin) {
                return Ok(None);
            }
            self.requests[i].decoder.finish().map_err(Code::from)?;
            if let Err(c) = self.requests[i].recv.finish() {
                return self.refuse(q, i, c);
            }
            let request = &mut self.requests[i];
            request.recv = Phase::End;
            return Ok(Some(Event::Body(
                r.id,
                BodyPart::End(Outcome::Complete(request.trailers.take())),
            )));
        }
        let start = r.at;
        let max = r.bytes.initialized().min(start.saturating_add(self.byte_turn));
        let mut input = &r.bytes.bytes()[start..max];
        let part = self.requests[i].decoder.next(&mut input).map_err(Code::from)?;
        if let Some(Part::Header(h)) = part {
            self.log_frame(
                false,
                r.id,
                &H3Frame {
                    type_id: h.kind.id(),
                    len: Some(h.len),
                    fields: H3Fields::None,
                },
            );
        }
        r.at = max - input.len();
        let n = r.at - start;
        if !matches!(part, Some(Part::Bytes { kind: Frame::DATA, .. })) {
            q.release(r.id, n as u64)?;
        }
        match part {
            Some(Part::Header(h)) if h.kind == Frame::DATA => match self.requests[i].recv.data(h.len) {
                Ok(state) => self.requests[i].recv = state,
                Err(Code::FrameUnexpected) => return Err(Code::FrameUnexpected.into()),
                Err(c) => return self.refuse(q, i, c),
            },
            Some(Part::Header(h)) if h.kind == Frame::HEADERS => {
                if matches!(self.requests[i].recv, Phase::Trailers | Phase::End) {
                    return Err(Code::FrameUnexpected.into());
                }
                if h.len == 0 {
                    return Err(Code::Decompression.into());
                }
                if h.len > self.limits.field_section_bytes as u64 {
                    return self.refuse(q, i, Code::ExcessiveLoad);
                }
                self.requests[i].section_len = usize::try_from(h.len).map_err(|_| ROOM)?;
            }
            Some(Part::Bytes {
                kind: Frame::DATA,
                bytes,
                ..
            }) => {
                self.requests[i].held += bytes.len() as u64;
                let view = r
                    .bytes
                    .view(r.at - bytes.len()..r.at)
                    .expect("a DATA part lies in the input");
                return Ok(Some(Event::Body(r.id, BodyPart::Data(view))));
            }
            Some(Part::Bytes {
                kind: Frame::HEADERS,
                bytes,
                end,
            }) => {
                let state = &mut self.requests[i];
                let section = if state.join.is_none() && end {
                    r.bytes
                        .view(r.at - bytes.len()..r.at)
                        .expect("a field section lies in the input")
                } else {
                    if state.join.is_none() {
                        state.join = Scratch::new(state.section_len, &self.budget).ok();
                    }
                    let Some(join) = &mut state.join else {
                        return self.shed(q, i);
                    };
                    assert_eq!(join.loan.fill_from(bytes), bytes.len());
                    if !end {
                        return Ok(None);
                    }
                    match state.join.take().and_then(Scratch::lease) {
                        Some(section) => section,
                        None => return self.shed(q, i),
                    }
                };
                return self.decode(q, i, section);
            }
            Some(Part::Id {
                kind: Frame::PUSH_PROMISE,
                ..
            }) => return Err(Code::Id.into()),
            _ => {}
        }
        Ok(None)
    }

    fn decode(&mut self, q: &mut quic::Connection, i: usize, section: Lease) -> Result<Option<Event>, Error> {
        let r = &mut self.requests[i];
        let id = r.id;
        let kind = match (r.recv, self.side) {
            (Phase::Head, Side::Server) => Section::Request,
            (Phase::Head, Side::Client) => Section::Response,
            _ => Section::Trailers,
        };
        let mut head = self.heads.head(kind);
        let loan = self.out.loan(DECODER);
        let decoded = match head.as_mut().ok().and_then(Shared::alone) {
            Some(head) => {
                let mut sink = self.heads.sink(head);
                self.decoder
                    .decode_section(id.get(), section.bytes(), &mut sink, loan, None)
            }
            None => self
                .decoder
                .decode_section(id.get(), section.bytes(), &mut Discard, loan, None),
        };
        match decoded {
            Ok(()) => {}
            Err(qpack::DecodeError::Blocked) => {
                let size = section.initialized();
                let fits = size <= self.limits.blocked_bytes - self.blocked_used;
                let Some(blocked) = fits.then(|| copied(section.bytes(), &self.budget)).flatten() else {
                    return self.shed(q, i);
                };
                self.blocked_used += size;
                self.requests[i].blocked = Some(blocked);
                self.heads.recycle(head.ok());
                return Ok(None);
            }
            Err(qpack::DecodeError::TooLarge) => return self.refuse(q, i, Code::ExcessiveLoad),
            Err(qpack::DecodeError::Full(_)) => return Err(Code::ExcessiveLoad.into()),
            Err(qpack::DecodeError::Malformed | qpack::DecodeError::TooManyBlocked) => {
                return Err(Code::Decompression.into());
            }
        }
        if let (Section::Request, false, Ok(head)) = (kind, r.prioritized, &head) {
            q.set_priority(id, send_priority(head.priority()))?;
        }
        let result: Result<Option<Event>, Refusal> = (|| {
            let head = head?;
            if kind == Section::Trailers {
                r.recv.finish().map_err(|_| Refusal::Malformed)?;
                r.trailers = Some(Trailers {
                    lines: self.heads.trailers(head)?,
                    marks: Marks::Tab,
                });
                r.recv = Phase::Trailers;
                return Ok(None);
            }
            if self.side == Side::Server {
                self.heads.request(&head, self.limits.enable_connect_protocol)?;
                r.method = MethodKind::of(head.method());
                r.recv = Phase::Body(head.length());
                let head = RequestHead::multiplexed(head, Version::Http3, r.early);
                Ok(Some(Event::Request(id, head)))
            } else {
                self.heads.response(&head)?;
                let interim = head.interim();
                let head = ResponseHead::multiplexed(head, Version::Http3);
                if interim {
                    return Ok(Some(Event::Informational(id, head)));
                }
                let head = head.answering(r.method);
                r.recv = Phase::Body(head.length());
                Ok(Some(Event::Response(id, head)))
            }
        })();
        match result {
            Ok(e) => Ok(e),
            Err(Refusal::Malformed) => self.refuse(q, i, Code::Message),
            Err(Refusal::TooLarge) => self.refuse(q, i, Code::ExcessiveLoad),
            Err(Refusal::Capacity) => self.shed(q, i),
        }
    }

    fn discard_input(&self, q: &mut quic::Connection, r: &mut Input) -> Result<(), Error> {
        let n = r.bytes.initialized() - r.at;
        if n != 0 {
            q.release(r.id, n as u64)?;
        }
        r.at += n;
        r.fin = false;
        Ok(())
    }
    fn cancel_section(&mut self, id: StreamId) -> Result<(), Error> {
        self.decoder
            .cancel(id.get(), self.out.loan(DECODER))
            .map_err(|_| Code::ExcessiveLoad.into())
    }
    fn cancel_decode(&mut self, i: usize) -> Result<u64, Error> {
        let id = self.requests[i].id;
        if self.requests[i].recv != Phase::End {
            self.cancel_section(id)?;
        }
        let r = &mut self.requests[i];
        if let Some(section) = r.blocked.take() {
            self.blocked_used -= section.initialized();
        }
        if let Some(growth) = r.growth.take() {
            self.blocked_used -= growth.loan.capacity();
        }
        r.join = None;
        r.suffix_fin = false;
        Ok(r.suffix.take().map_or(0, |s| {
            self.blocked_used -= s.loan.capacity();
            s.loan.filled().len() as u64
        }))
    }
    /// Ends request `i`, for which this end has no room. A server that did not give the request up
    /// did no work for it, so its client can send it again (RFC 9114, section 4.1.1).
    fn shed(&mut self, q: &mut quic::Connection, i: usize) -> Result<Option<Event>, Error> {
        let fresh = self.side == Side::Server && self.requests[i].recv == Phase::Head;
        self.refuse(
            q,
            i,
            if fresh {
                Code::RequestRejected
            } else {
                Code::RequestCancelled
            },
        )
    }

    /// Ends both directions of request `i` with `c`, and gives the end of its body.
    fn refuse(&mut self, q: &mut quic::Connection, i: usize, c: Code) -> Result<Option<Event>, Error> {
        let id = self.requests[i].id;
        let held = self.cancel_decode(i)?;
        if held != 0 {
            q.release(id, held)?;
        }
        q.abort_stream(id, c as u64)?;
        self.out.wake();
        let r = &mut self.requests[i];
        r.recv = Phase::End;
        r.send = Phase::End;
        r.settled = true;
        let outcome = match c {
            Code::RequestIncomplete => Outcome::Truncated,
            Code::Message => Outcome::Malformed,
            _ => Outcome::Cancelled,
        };
        Ok(Some(Event::Body(id, BodyPart::End(outcome))))
    }

    fn reset_in(&mut self, q: &mut quic::Connection, id: StreamId, code: u64) -> Result<Option<Event>, Error> {
        if id.direction() == Direction::Unidirectional {
            if self.peer_streams.contains(&Some(id)) {
                return Err(Code::ClosedCriticalStream.into());
            }
            if let Ok(i) = self.uni.binary_search_by_key(&id, |e| e.0) {
                self.uni.remove(i);
            }
            q.close_stream(id)?;
            return Ok(None);
        }
        if id.initiator() != Side::Client {
            return Err(Code::StreamCreation.into());
        }
        let Ok(i) = self.at(id) else {
            // The peer reset a stream that the engine never read. When QUIC no longer holds the
            // stream, the engine closed it before, and a host held this event.
            if q.holds(id) {
                self.cancel_section(id)?;
                q.abort_stream(id, Code::RequestCancelled as u64)?;
                q.close_stream(id)?;
            }
            return Ok(None);
        };
        if self.requests[i].recv == Phase::End {
            return Ok(None);
        }
        if self.side == Side::Server && self.requests[i].recv == Phase::Head {
            self.refuse(q, i, Code::RequestIncomplete)?;
            return Ok(Some(Event::Body(id, BodyPart::End(Outcome::Reset(Some(code))))));
        }
        let bytes = self.cancel_decode(i)?;
        if bytes != 0 {
            q.release(id, bytes)?;
        }
        self.requests[i].recv = Phase::End;
        Ok(Some(Event::Body(id, BodyPart::End(Outcome::Reset(Some(code))))))
    }

    /// Takes one setting of the peer. The check for a repeated identifier is optional (RFC 9114,
    /// section 7.2.4), so a large one that finds no place has no check.
    fn setting(&mut self, id: u64, value: u64) -> Result<(), Error> {
        let repeated = if id < 64 {
            let seen = self.settings_seen;
            self.settings_seen |= 1 << id;
            seen == self.settings_seen
        } else {
            let mut places = self.large_settings.iter_mut();
            let place = places.find(|seen| **seen == 0 || **seen == id);
            place.is_some_and(|seen| mem::replace(seen, id) == id)
        };
        if repeated {
            return Err(Code::Settings.into());
        }
        match id {
            1 => self.settings.qpack.table_bytes = value,
            6 => self.settings.field_section_bytes = Some(value),
            7 => self.settings.qpack.blocked_streams = value,
            8 if value > 1 => return Err(Code::Settings.into()),
            8 => self.settings.enable_connect_protocol = value == 1,
            _ => {}
        }
        Ok(())
    }

    fn read_uni(&mut self, q: &mut quic::Connection, r: &mut Input) -> Result<Option<Event>, Error> {
        let i = match self.uni.binary_search_by_key(&r.id, |e| e.0) {
            Ok(i) => i,
            Err(i) => {
                let count = self.uni.len() + 1;
                if !grow(&mut self.uni, count, limit(q, Direction::Unidirectional)) {
                    return Err(Code::ExcessiveLoad.into());
                }
                self.uni.insert(i, (r.id, Uni::Type(Integer::default())));
                i
            }
        };
        if r.at == r.bytes.initialized() {
            if !mem::take(&mut r.fin) {
                return Ok(None);
            }
            if self.peer_streams[CONTROL] == Some(r.id) {
                self.control.finish().map_err(Code::from)?;
            }
            if self.peer_streams.contains(&Some(r.id)) {
                return Err(Code::ClosedCriticalStream.into());
            }
            self.uni.remove(i);
            q.close_stream(r.id)?;
            return Ok(None);
        }
        let end = r.bytes.initialized().min(r.at.saturating_add(self.byte_turn));
        let mut bytes = &r.bytes.bytes()[r.at..end];
        let (mut event, start) = (None, r.at);
        let mut reprioritized = None;
        match &mut self.uni[i].1 {
            Uni::Type(prefix) => {
                if let Some(ty) = prefix.read(&mut bytes) {
                    let id = r.id.get();
                    self.log(|trace, now| trace.h3_stream(now, Initiator::Remote, id, ty));
                    let (kind, critical) = match StreamType::new(ty) {
                        StreamType::Control => (Uni::Control, Some(CONTROL)),
                        StreamType::QpackEncoder => (Uni::Encoder, Some(ENCODER)),
                        StreamType::QpackDecoder => (Uni::Decoder, Some(DECODER)),
                        StreamType::Push if self.side == Side::Client => return Err(Code::Id.into()),
                        StreamType::Push => return Err(Code::StreamCreation.into()),
                        StreamType::Extension(_) => (Uni::Ignore, None),
                    };
                    if let Some(k) = critical
                        && self.peer_streams[k].replace(r.id).is_some()
                    {
                        return Err(Code::StreamCreation.into());
                    }
                    self.uni[i].1 = kind;
                }
            }
            Uni::Ignore => bytes = &[],
            Uni::Encoder => {
                let (n, inserted) = self
                    .decoder
                    .receive_part(bytes, self.out.loan(DECODER), self.frame_turn)
                    .map_err(|error| match error {
                        qpack::StreamError::Memory => Code::Internal,
                        qpack::StreamError::Encoder | qpack::StreamError::Decoder => Code::EncoderStream,
                    })?;
                if inserted {
                    self.unblock = Unblock::Scan;
                }
                bytes = &bytes[n..];
            }
            Uni::Decoder => {
                let n = self
                    .encoder
                    .receive_part(bytes, self.frame_turn, self.visit_turn)
                    .map_err(|_| Code::DecoderStream)?;
                bytes = &bytes[n..];
            }
            Uni::Control => {
                let part = self.control.step(&mut bytes).map_err(Code::from)?;
                if let Some(Part::Header(h)) = part {
                    if (h.kind == Frame::SETTINGS || h.id_only()) && h.len > self.limits.control_bytes as u64 {
                        return Err(Code::ExcessiveLoad.into());
                    }
                    h.check_length().map_err(Code::from)?;
                }
                // A SETTINGS frame goes to the qlog when its last setting arrives, and a frame with
                // an identifier with its identifier.
                match part {
                    Some(Part::Header(h))
                        if !matches!(
                            h.kind,
                            Frame::SETTINGS
                                | Frame::GOAWAY
                                | Frame::MAX_PUSH_ID
                                | Frame::CANCEL_PUSH
                                | Frame::PRIORITY_UPDATE
                                | Frame::PRIORITY_UPDATE_PUSH
                        ) =>
                    {
                        self.log_frame(
                            false,
                            r.id,
                            &H3Frame {
                                type_id: h.kind.id(),
                                len: Some(h.len),
                                fields: H3Fields::None,
                            },
                        );
                    }
                    // A PRIORITY_UPDATE goes to the qlog when its value parses.
                    Some(Part::Id { kind, id })
                        if !matches!(kind, Frame::PRIORITY_UPDATE | Frame::PRIORITY_UPDATE_PUSH) =>
                    {
                        self.log_frame(
                            false,
                            r.id,
                            &H3Frame {
                                type_id: kind.id(),
                                len: crate::varint::len(id).map(|n| n as u64 + self.control.left()),
                                fields: H3Fields::Id(id),
                            },
                        );
                    }
                    _ => {}
                }
                match part {
                    Some(Part::Setting { id, value }) => self.setting(id, value)?,
                    Some(Part::Id {
                        kind: Frame::MAX_PUSH_ID,
                        id,
                    }) => {
                        if self.push_credit.is_some_and(|last| id < last) {
                            return Err(Code::Id.into());
                        }
                        self.push_credit = Some(id);
                    }
                    Some(Part::Id {
                        kind: Frame::CANCEL_PUSH,
                        ..
                    }) => return Err(Code::Id.into()),
                    Some(Part::Id {
                        kind: Frame::GOAWAY,
                        id,
                    }) => {
                        if self.peer_goaway.is_some_and(|last| id > last) {
                            return Err(Code::Id.into());
                        }
                        self.peer_goaway = Some(id);
                        event = Some(Event::GoAway(id));
                    }
                    Some(Part::Header(h)) if matches!(h.kind, Frame::PRIORITY_UPDATE | Frame::PRIORITY_UPDATE_PUSH) => {
                        self.update = Some(Update {
                            id: None,
                            value: [0; PRIORITY_VALUE_MAX],
                            len: 0,
                            long: false,
                        });
                    }
                    // This endpoint promises no push, so no pushed response has a priority.
                    Some(Part::Id {
                        kind: Frame::PRIORITY_UPDATE_PUSH,
                        ..
                    }) => return Err(Code::Id.into()),
                    Some(Part::Id {
                        kind: Frame::PRIORITY_UPDATE,
                        id,
                    }) => {
                        let request = StreamId::new(id).filter(|id| {
                            id.initiator() == Side::Client
                                && id.direction() == Direction::Bidirectional
                                && q.permits(*id)
                        });
                        let update = self.update.as_mut().expect("a PRIORITY_UPDATE header came first");
                        update.id = Some(request.ok_or(Code::Id)?);
                        // An empty value gives the defaults (RFC 9218, section 4).
                        if self.control.left() == 0
                            && let Some(Update { id: Some(id), .. }) = self.update.take()
                        {
                            reprioritized = Some((id, Priority::DEFAULT));
                        }
                    }
                    Some(Part::Bytes {
                        kind: Frame::PRIORITY_UPDATE,
                        bytes,
                        end,
                    }) => {
                        let update = self.update.as_mut().expect("a PRIORITY_UPDATE header came first");
                        match update.value.get_mut(update.len..update.len + bytes.len()) {
                            Some(room) => {
                                room.copy_from_slice(bytes);
                                update.len += bytes.len();
                            }
                            None => update.long = true,
                        }
                        // A value that is long or does not parse is ignored (RFC 9218, section 7).
                        if end
                            && let Some(update) = self.update.take()
                            && let (Some(id), false) = (update.id, update.long)
                            && let Some(priority) = Priority::parse(&update.value[..update.len])
                        {
                            reprioritized = Some((id, priority));
                        }
                    }
                    _ => {}
                }
                if self.peer.is_none()
                    && self.control.left() == 0
                    && matches!(
                        part,
                        Some(
                            Part::Header(frame::Header {
                                kind: Frame::SETTINGS,
                                ..
                            }) | Part::Setting { .. }
                        )
                    )
                {
                    self.encoder.set_peer(self.settings.qpack).map_err(|_| Code::Settings)?;
                    self.peer = Some(self.settings);
                    event = Some(Event::Settings(self.settings));
                    self.log_settings(r.id);
                }
            }
        }
        r.at = end - bytes.len();
        q.release(r.id, (r.at - start) as u64)?;
        if let Some((id, priority)) = reprioritized {
            self.log_frame(
                false,
                r.id,
                &H3Frame {
                    type_id: Frame::PRIORITY_UPDATE.id(),
                    len: None,
                    fields: H3Fields::Priority(id.get(), priority.field().value),
                },
            );
            self.reprioritize(q, id, priority)?;
        }
        Ok(event)
    }

    /// Gives request `id` the priority of a PRIORITY_UPDATE: at once when it is open, and at its
    /// open for a request above the highest one. A stream below the highest one that is not open
    /// ended, so its update changes nothing. The latest signal wins.
    fn reprioritize(&mut self, q: &mut quic::Connection, id: StreamId, priority: Priority) -> Result<(), Error> {
        if let Ok(i) = self.at(id) {
            self.requests[i].prioritized = true;
            q.set_priority(id, send_priority(priority))?;
        } else if self.highest.is_none_or(|highest| id > highest) {
            match self.retained.iter_mut().find(|(retained, _)| *retained == id) {
                Some(retained) => retained.1 = priority,
                // The stream limit bounds the requests above the highest one, so each has a place.
                None => {
                    let count = self.retained.len() + 1;
                    if !grow(&mut self.retained, count, limit(q, Direction::Bidirectional)) {
                        return Err(ROOM.into());
                    }
                    self.retained.push((id, priority));
                }
            }
        }
        Ok(())
    }

    /// Releases DATA bytes after their consumer takes them. This restores QUIC flow credit.
    pub fn release(&mut self, q: &mut quic::Connection, id: StreamId, n: u64) -> Result<(), Error> {
        let i = self.index(id)?;
        let left = self.requests[i]
            .held
            .checked_sub(n)
            .ok_or_else(|| misuse("release only HTTP/3 DATA bytes that the consumer holds"))?;
        q.release(id, n)?;
        self.requests[i].held = left;
        Ok(())
    }
    /// Cancels both directions of one request and releases its QPACK references.
    pub fn cancel(&mut self, q: &mut quic::Connection, id: StreamId) -> Result<(), Error> {
        self.abort(q, id, Code::RequestCancelled)
    }
    /// Ends both directions of request `id` with `code`, as [`cancel`](Self::cancel) does.
    pub(crate) fn abort(&mut self, q: &mut quic::Connection, id: StreamId, code: Code) -> Result<(), Error> {
        self.live()?;
        let i = self.index(id)?;
        self.refuse(q, i, code).map(drop)
    }

    /// Stops the read of request `id` with `H3_NO_ERROR`, after its complete response (RFC 9114,
    /// section 4.1.2). Release each DATA byte that the consumer holds first.
    pub(crate) fn stop_reading(&mut self, q: &mut quic::Connection, id: StreamId) -> Result<(), Error> {
        self.live()?;
        let i = self.index(id)?;
        if self.requests[i].recv == Phase::End {
            return Ok(());
        }
        let held = self.cancel_decode(i)?;
        if held != 0 {
            q.release(id, held)?;
        }
        q.stop_open(id, Code::NoError as u64)?;
        self.requests[i].recv = Phase::End;
        Ok(())
    }

    /// The bytes that the engine queued on request `id`, and whether a frame of it waits for QUIC.
    pub(crate) fn sent(&self, id: StreamId) -> Option<(u64, bool)> {
        let r = &self.requests[self.at(id).ok()?];
        Some((r.written, r.queued))
    }

    /// Returns a finished request slot. Wait for the peer to acknowledge the sending direction.
    /// An unread body is released with its slot.
    pub fn retire(&mut self, q: &mut quic::Connection, id: StreamId) -> Result<bool, Error> {
        let i = self.index(id)?;
        let r = &self.requests[i];
        if self.input.as_ref().is_some_and(|input| input.id == id)
            || r.recv != Phase::End
            || r.send != Phase::End
            || !r.settled
            || r.queued
        {
            return Ok(false);
        }
        q.close_stream(id)?;
        self.requests.remove(i);
        Ok(true)
    }
}

/// The most streams of `direction` that the peer has open.
fn limit(q: &quic::Connection, direction: Direction) -> usize {
    let limits = q.local_limits();
    let streams = match direction {
        Direction::Bidirectional => limits.streams_bidi_max,
        Direction::Unidirectional => limits.streams_uni_max,
    };
    usize::try_from(streams).unwrap_or(usize::MAX)
}

pub(crate) fn empty() -> Lease {
    Lease::from(&[][..])
}

impl Request {
    /// Copies at most one byte turn. Both buffers count toward the limit during growth.
    fn append_blocked(
        &mut self,
        data: &[u8],
        budget: &Budget,
        used: &mut usize,
        limit: usize,
        turn: usize,
    ) -> Result<usize, HostError> {
        let old = self.suffix.as_ref().map_or(&[][..], |s| s.loan.filled());
        let need = old.len().checked_add(data.len()).ok_or(ROOM)?;
        if self.suffix.as_ref().is_none_or(|s| s.loan.capacity() < need) {
            if self.growth.is_none() {
                let room = limit - *used;
                if need > room {
                    return Err(ROOM);
                }
                let cap = need.max(old.len().saturating_mul(2)).min(room);
                self.growth = Some(Scratch::new(cap, budget)?);
                *used += cap;
            }
            let growth = self.growth.as_mut().expect("the larger buffer is charged");
            let at = growth.loan.filled().len();
            let n = turn.min(old.len() - at);
            assert_eq!(growth.loan.fill_from(&old[at..at + n]), n);
            if at + n == old.len() {
                if let Some(old) = self.suffix.take() {
                    *used -= old.loan.capacity();
                }
                self.suffix = self.growth.take();
            }
            if n != 0 {
                return Ok(0);
            }
        }
        assert_eq!(
            self.suffix.as_mut().expect("the suffix has room").loan.fill_from(data),
            data.len()
        );
        Ok(data.len())
    }
}
