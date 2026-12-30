//! The contracts of the HTTP/2 engine: the preface, SETTINGS and their acknowledgement, PING,
//! GOAWAY and drain, header blocks across CONTINUATION frames, each connection error with its RFC
//! 9113 code, frames that parse in place, the stream states, flow control at both levels, the
//! bounds of floods, and the priorities of RFC 9218. Each expected byte, code, and count comes from
//! RFC 9113, RFC 7541, RFC 9218, or a declared limit, as each test states, not from the code under
//! test.

use core::assert_matches;
use core::num::{NonZeroU64, NonZeroUsize};
use std::sync::Arc;

use rsnetwork::buffer::{Buffer as _, Lease};
use rsnetwork::capacity::Budget;
use rsnetwork::drive::{Blocked, Inbound, Kind, Outbound, Progress, Received, TurnLimits};
use rsnetwork::h2::frame::{ErrorCode, PREFACE};
use rsnetwork::h2::{Connection, Event, Limits, Message, Refusal, Role, Settings};
use rsnetwork::hpack::{self, FieldLine};
use rsnetwork::priority::{Priority, Urgency};
use rsnetwork::time::{Deadline, Instant};

mod counting;

use counting::allocations;

#[expect(dead_code, reason = "each test file uses some of the fixtures")]
mod fixtures;
use fixtures::{ENDPOINT, TURN, at};

/// The time of the host, which most tests keep at the start of their clock.
const NOW: Option<Instant> = Some(at(0));

/// The settings of each endpoint in the tests: a stream limit, a list limit, and the initial
/// values.
const SETTINGS: Settings = Settings {
    max_concurrent_streams: 100,
    max_header_list_size: 16 * 1024,
    enable_connect_protocol: false,
    ..Settings::INITIAL
};

/// The limits of each endpoint in the tests. The connection window is the initial window of RFC
/// 9113, so the preface has no WINDOW_UPDATE.
const LIMITS: Limits = Limits {
    settings: SETTINGS,
    work: 64 * 1024,
    encoder_table_bytes: 4096,
    connection_window: 65_535,
};

/// An empty SETTINGS frame (RFC 9113, section 6.5).
const EMPTY_SETTINGS: &[u8] = b"\x00\x00\x00\x04\x00\x00\x00\x00\x00";

/// A SETTINGS frame with the flag ACK (RFC 9113, section 6.5).
const SETTINGS_ACK: &[u8] = b"\x00\x00\x00\x04\x01\x00\x00\x00\x00";

/// The header block of RFC 7541, C.3.1: `GET http://www.example.com/`.
const C31: &[u8] = b"\x82\x86\x84\x41\x0fwww.example.com";

/// The lines of C.3.1 with its literal not indexed (RFC 7541, section 6.2.2): the decode needs no
/// room in the dynamic table.
const C31_PLAIN: &[u8] = b"\x82\x86\x84\x01\x0fwww.example.com";

/// The lines of RFC 7541, C.3.1.
const C31_LINES: [(&str, &str); 4] = [
    (":method", "GET"),
    (":scheme", "http"),
    (":path", "/"),
    (":authority", "www.example.com"),
];

/// A frame header (RFC 9113, figure 1).
fn head(length: u32, kind: u8, flags: u8, stream: u32) -> Vec<u8> {
    let mut head = length.to_be_bytes()[1..].to_vec();
    head.extend_from_slice(&[kind, flags]);
    head.extend_from_slice(&stream.to_be_bytes());
    head
}

/// A frame: its header and its payload.
fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let length = u32::try_from(payload.len()).expect("a short payload");
    [head(length, kind, flags, stream), payload.to_vec()].concat()
}

/// A GOAWAY with no debug data (RFC 9113, figure 10).
fn goaway(last_stream: u32, code: ErrorCode) -> Vec<u8> {
    frame(0x7, 0, 0, &[last_stream.to_be_bytes(), code.0.to_be_bytes()].concat())
}

/// A HEADERS frame on `stream` with END_HEADERS and the block of RFC 7541, C.3.1, and END_STREAM
/// when `end_stream` (RFC 9113, figure 7).
fn request(stream: u32, end_stream: bool) -> Vec<u8> {
    frame(0x1, 0x4 | u8::from(end_stream), stream, C31)
}

/// A HEADERS frame as [`request`] makes it, with the block of [`C31_PLAIN`].
fn plain_request(stream: u32, end_stream: bool) -> Vec<u8> {
    frame(0x1, 0x4 | u8::from(end_stream), stream, C31_PLAIN)
}

/// A DATA frame with no padding (RFC 9113, figure 3).
fn data(stream: u32, end_stream: bool, bytes: &[u8]) -> Vec<u8> {
    frame(0x0, u8::from(end_stream), stream, bytes)
}

/// A RST_STREAM (RFC 9113, figure 6).
fn rst(stream: u32, code: ErrorCode) -> Vec<u8> {
    frame(0x3, 0, stream, &code.0.to_be_bytes())
}

/// A WINDOW_UPDATE (RFC 9113, figure 12).
fn window_update(stream: u32, increment: u32) -> Vec<u8> {
    frame(0x8, 0, stream, &increment.to_be_bytes())
}

/// The frames of `bytes`, each as its type, its stream, and its payload.
fn frames(mut bytes: &[u8]) -> Vec<(u8, u32, Vec<u8>)> {
    let mut frames = Vec::new();
    while let Some((head, rest)) = bytes.split_first_chunk::<9>() {
        let length = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
        let stream = u32::from_be_bytes([head[5], head[6], head[7], head[8]]);
        frames.push((head[3], stream, rest[..length].to_vec()));
        bytes = &rest[length..];
    }
    assert!(bytes.is_empty(), "the output ends inside a frame");
    frames
}

/// The increments of the WINDOW_UPDATE frames on `stream` in `bytes`.
fn grants(bytes: &[u8], stream: u32) -> Vec<u32> {
    frames(bytes)
        .into_iter()
        .filter(|(kind, id, _)| *kind == 0x8 && *id == stream)
        .map(|(_, _, payload)| u32::from_be_bytes(payload[..4].try_into().expect("4 bytes")))
        .collect()
}

/// The payload length of each DATA frame on `stream` in `bytes`.
fn payloads(bytes: &[u8], stream: u32) -> Vec<usize> {
    frames(bytes)
        .into_iter()
        .filter(|(kind, id, _)| *kind == 0x0 && *id == stream)
        .map(|(_, _, payload)| payload.len())
        .collect()
}

/// What the layer above saw: each event, with its bytes copied.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Seen {
    Headers(u32, bool, Result<Lines, Refusal>),
    Trailers(u32, Result<Lines, Refusal>),
    Data(u32, Vec<u8>, bool),
    Reset(u32, ErrorCode),
    Sent(u32),
    Settings(Settings),
    PingAck([u8; 8]),
    GoAway(u32, ErrorCode),
    StreamError(u32, ErrorCode),
}

/// The lines of a section, each a name and a value.
type Lines = Vec<(Vec<u8>, Vec<u8>)>;

/// The lines of a checked head: its pseudo-header fields, in the order of RFC 7541, Appendix
/// C.3.1, and then its fields.
fn message(message: Message) -> Lines {
    let mut lines: Lines = Vec::new();
    let mut line = |name: &[u8], value: &[u8]| lines.push((name.to_vec(), value.to_vec()));
    let fields = match &message {
        Message::Request(head) => {
            line(b":method", head.method().as_bytes());
            if let Some(scheme) = head.scheme() {
                line(b":scheme", scheme.as_bytes());
            }
            if head.method().as_bytes() != b"CONNECT" {
                line(b":path", head.target().as_bytes());
            }
            if let Some(authority) = head.authority() {
                line(b":authority", authority.as_bytes());
            }
            head.fields()
        }
        Message::Response(head) => {
            line(b":status", head.status().code().to_string().as_bytes());
            head.fields()
        }
    };
    for field in fields {
        line(field.name(), field.value());
    }
    lines
}

fn seen(event: Event) -> Seen {
    match event {
        Event::Headers {
            stream,
            end_stream,
            message,
        } => Seen::Headers(stream, end_stream, message.map(self::message)),
        Event::Trailers { stream, trailers } => Seen::Trailers(
            stream,
            trailers.map(|trailers| {
                trailers
                    .fields()
                    .map(|field| (field.name().to_vec(), field.value().to_vec()))
                    .collect()
            }),
        ),
        Event::Data {
            stream,
            data,
            end_stream,
        } => Seen::Data(stream, data.bytes().to_vec(), end_stream),
        Event::Reset { stream, code } => Seen::Reset(stream, code),
        Event::Sent { stream } => Seen::Sent(stream),
        Event::Settings(settings) => Seen::Settings(settings),
        Event::PingAck(opaque) => Seen::PingAck(opaque),
        Event::GoAway { last_stream, code } => Seen::GoAway(last_stream, code),
        Event::StreamError { stream, code } => Seen::StreamError(stream, code),
    }
}

fn lines(lines: &[(&str, &str)]) -> Result<Lines, Refusal> {
    Ok(lines
        .iter()
        .map(|(name, value)| (name.as_bytes().to_vec(), value.as_bytes().to_vec()))
        .collect())
}

/// One endpoint, its queues, and the lines of its drives.
struct Peer {
    budget: Budget,
    connection: Connection,
    inbound: Inbound,
    outbound: Outbound,
    now: Option<Instant>,
}

impl Peer {
    fn new(role: Role, limits: Limits) -> Self {
        Self::with_queue(role, limits, 64)
    }

    /// An endpoint whose input and output queues each hold `queue` regions.
    fn with_queue(role: Role, limits: Limits, queue: usize) -> Self {
        let budget = Budget::new(NonZeroU64::new(1 << 24).expect("not zero"));
        let queue = NonZeroUsize::new(queue).expect("not zero");
        let inbound = Inbound::new(queue, &budget).expect("the budget pays for the queue");
        let mut outbound = Outbound::new(queue, &budget).expect("the budget pays for the queue");
        let connection =
            Connection::new(role, limits, TURN, &mut outbound, &budget).expect("the budget pays for the connection");
        Self {
            budget,
            connection,
            inbound,
            outbound,
            now: NOW,
        }
    }

    /// A server that read the client preface with an empty SETTINGS frame, and sent its
    /// acknowledgement.
    fn server() -> Self {
        Self::server_with(LIMITS)
    }

    fn server_with(limits: Limits) -> Self {
        let mut server = Self::new(Role::Server, limits);
        server.receive(&[PREFACE.as_slice(), EMPTY_SETTINGS].concat());
        assert_eq!(server.run(), (vec![Seen::Settings(Settings::INITIAL)], WAIT));
        assert!(server.sent().ends_with(SETTINGS_ACK), "the acknowledgement");
        server
    }

    fn receive(&mut self, bytes: &[u8]) {
        let received = Received {
            region: Lease::from(bytes.to_vec()),
            endpoint: ENDPOINT,
            capacity: 1 << 20,
        };
        assert!(self.inbound.push(received).is_ok(), "the queue has room");
    }

    /// Drives one time. The application reads the head of a message, and gives it back.
    fn drive(&mut self) -> (Option<Seen>, Progress) {
        let (event, turn) = self.connection.drive(&mut self.inbound, &mut self.outbound, self.now);
        let head = match &event {
            Some(Event::Headers { message: Ok(head), .. }) => Some(head.clone()),
            _ => None,
        };
        let seen = event.map(seen);
        if let Some(head) = head {
            self.connection.recycle(head);
        }
        (seen, turn.progress)
    }

    /// Drives one time, and gives the deadline of the turn.
    fn deadline(&mut self) -> Option<Deadline> {
        let (_, turn) = self.connection.drive(&mut self.inbound, &mut self.outbound, self.now);
        turn.deadline
    }

    /// Drives until the connection waits or ends, and gives each event and the last progress.
    fn run(&mut self) -> (Vec<Seen>, Progress) {
        let mut events = Vec::new();
        for _ in 0..10_000 {
            match self.drive() {
                (Some(event), _) => events.push(event),
                (None, Progress::Pending) => {}
                (None, progress) => return (events, progress),
            }
        }
        panic!("the connection makes no progress")
    }

    /// A server that also read the acknowledgement of its settings.
    fn acknowledged(limits: Limits) -> Self {
        let mut server = Self::server_with(limits);
        server.receive(SETTINGS_ACK);
        assert_eq!(server.run(), (vec![], WAIT));
        server
    }

    /// A client that read the empty SETTINGS frame of a server, and sent its acknowledgement.
    fn client() -> Self {
        let mut client = Self::new(Role::Client, LIMITS);
        client.receive(EMPTY_SETTINGS);
        assert_eq!(client.run(), (vec![Seen::Settings(Settings::INITIAL)], WAIT));
        client.sent();
        client
    }

    /// Opens a stream of a client with the lines of RFC 7541, C.3.1.
    fn open(&mut self, end_stream: bool) -> u32 {
        self.open_with(&[], end_stream)
    }

    /// Opens a stream of a client with the lines of RFC 7541, C.3.1, and then `extra`.
    fn open_with(&mut self, extra: &[FieldLine<'_>], end_stream: bool) -> u32 {
        let lines = C31_LINES.map(|(name, value)| FieldLine::new(name.as_bytes(), value.as_bytes()));
        let lines = lines.into_iter().chain(extra.iter().copied());
        self.connection
            .open(&mut self.outbound, lines, end_stream)
            .expect("the connection opens the stream")
    }

    /// Sends a header section with the single line `name: value` on `stream`.
    fn section(&mut self, stream: u32, name: &str, value: &str, end_stream: bool) -> Result<(), Kind> {
        let line = FieldLine::new(name.as_bytes(), value.as_bytes());
        self.connection
            .headers(&mut self.outbound, stream, [line].into_iter(), end_stream)
            .map_err(|error| error.kind())
    }

    /// Gives `bytes` to `stream` as the next chunk of its body.
    fn send(&mut self, stream: u32, bytes: &[u8], end_stream: bool) -> Result<(), Kind> {
        let lease = Lease::from(bytes.to_vec());
        self.connection
            .data(&mut self.outbound, stream, lease, end_stream)
            .map_err(|error| error.kind())
    }

    /// Releases `bytes` bytes of `stream` that the consumer held.
    fn release(&mut self, stream: u32, bytes: u32) -> Result<(), Kind> {
        self.connection
            .release(&mut self.outbound, stream, bytes)
            .map_err(|error| error.kind())
    }

    /// Drives until the connection waits or ends, and gives the number of events and the last
    /// progress. It copies no event, so the drives allocate only what the connection allocates.
    fn flood(&mut self) -> (usize, Progress) {
        let mut events = 0;
        for _ in 0..100_000 {
            let (event, turn) = self.connection.drive(&mut self.inbound, &mut self.outbound, self.now);
            match (event, turn.progress) {
                (Some(_), _) => events += 1,
                (None, Progress::Pending) => {}
                (None, progress) => return (events, progress),
            }
        }
        panic!("the connection makes no progress")
    }

    /// The received bytes that the connection did not read.
    fn unread(&self) -> usize {
        self.inbound.front().map_or(0, |front| front.region.initialized())
    }

    /// The bytes of each output, which the transport accepts in full.
    fn sent(&mut self) -> Vec<u8> {
        let mut sent = Vec::new();
        while let Some(output) = self.outbound.submit() {
            sent.extend_from_slice(output.region.bytes());
            self.outbound
                .ack(output.id, output.region.initialized())
                .expect("the output is outstanding");
        }
        sent
    }
}

const WAIT: Progress = Progress::Blocked(Blocked::Input);

/// The end of a connection after an error of `kind`.
fn ended(progress: Progress, kind: Kind) {
    match progress {
        Progress::Terminal(Err(error)) => assert_eq!(error.kind(), kind, "{error}"),
        other => panic!("the connection did not end: {other:?}"),
    }
}

/// A client preface is the 24 bytes of RFC 9113, section 3.4, and a SETTINGS frame that sets
/// `SETTINGS_ENABLE_PUSH` to 0, so a server never pushes (RFC 9113, section 8.4). A server
/// preface is one SETTINGS frame. Each lists the settings that differ from their initial values,
/// and then `SETTINGS_NO_RFC7540_PRIORITIES` 1 in the first SETTINGS frame (RFC 9218, section
/// 2.1).
#[test]
fn each_preface_has_its_settings_and_a_client_disables_push() {
    let mut client = Peer::new(Role::Client, LIMITS);
    // SETTINGS_MAX_CONCURRENT_STREAMS (0x3) 100, SETTINGS_MAX_HEADER_LIST_SIZE (0x6) 16384, then
    // SETTINGS_ENABLE_PUSH (0x2) 0, then SETTINGS_NO_RFC7540_PRIORITIES (0x9) 1.
    let settings = b"\x00\x03\x00\x00\x00\x64\x00\x06\x00\x00\x40\x00";
    let priorities = b"\x00\x09\x00\x00\x00\x01";
    assert_eq!(
        client.sent(),
        [
            &b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"[..],
            &frame(
                0x4,
                0,
                0,
                &[&settings[..], b"\x00\x02\x00\x00\x00\x00", priorities].concat()
            ),
        ]
        .concat()
    );
    // A connection window of 1 MiB follows the SETTINGS frame as a WINDOW_UPDATE on stream 0 of
    // 2^20 - 65,535 (RFC 9113, section 6.9.2).
    let mut server = Peer::new(
        Role::Server,
        Limits {
            connection_window: 1 << 20,
            ..LIMITS
        },
    );
    assert_eq!(
        server.sent(),
        [
            frame(0x4, 0, 0, &[&settings[..], priorities].concat()),
            window_update(0, (1 << 20) - 65_535)
        ]
        .concat()
    );
}

/// An invalid preface is a connection error of type PROTOCOL_ERROR (RFC 9113, section 3.4): the
/// bytes of an HTTP/1.1 request, and a first frame that is not a SETTINGS frame in each role.
#[test]
fn a_wrong_preface_ends_the_connection_with_protocol_error() {
    let ping = frame(0x6, 0, 0, &[0; 8]);
    let cases: [(Role, Vec<u8>); 4] = [
        (Role::Server, b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec()),
        (Role::Server, [PREFACE.as_slice(), ping.as_slice()].concat()),
        (Role::Server, [PREFACE.as_slice(), SETTINGS_ACK].concat()),
        (Role::Client, frame(0x1, 0x5, 1, C31)),
    ];
    for (role, input) in cases {
        let mut peer = Peer::new(role, LIMITS);
        peer.sent();
        peer.receive(&input);
        let (events, progress) = peer.run();
        assert_eq!(events, [], "{role:?} {input:02x?}");
        ended(progress, Kind::Malformed);
        assert_eq!(
            peer.sent(),
            goaway(0, ErrorCode::PROTOCOL_ERROR),
            "{role:?} {input:02x?}"
        );
    }
}

/// Each frame that breaks a rule of RFC 9113, sections 4 to 8, ends the connection with a GOAWAY
/// of the code that the rule names. Each case follows a valid client preface.
#[test]
fn each_frame_that_breaks_rfc_9113_ends_the_connection_with_its_code() {
    let protocol = ErrorCode::PROTOCOL_ERROR;
    let size = ErrorCode::FRAME_SIZE_ERROR;
    let open = frame(0x1, 0x0, 1, &C31[..3]);
    let cases: Vec<(&str, Vec<u8>, ErrorCode)> = vec![
        ("6.1 DATA on stream 0", frame(0x0, 0, 0, b"x"), protocol),
        ("4.2 PADDED DATA with no pad length", frame(0x0, 0x8, 1, b""), size),
        (
            "6.1 a pad length of the payload length",
            frame(0x0, 0x8, 1, b"\x02x"),
            protocol,
        ),
        ("6.2 HEADERS on stream 0", frame(0x1, 0x4, 0, C31), protocol),
        (
            "6.2 a pad length past the fragment",
            frame(0x1, 0xc, 1, b"\x05abc"),
            protocol,
        ),
        (
            "4.2 PRIORITY flag with 4 bytes",
            frame(0x1, 0x24, 1, b"\x00\x00\x00\x03"),
            size,
        ),
        (
            "5.3.1 of RFC 7540 HEADERS that depends on itself",
            frame(0x1, 0x24, 1, b"\x00\x00\x00\x01\x0f"),
            protocol,
        ),
        (
            "6.3 PRIORITY on stream 0",
            frame(0x2, 0, 0, b"\x00\x00\x00\x01\x0f"),
            protocol,
        ),
        ("6.3 PRIORITY of 4 bytes", frame(0x2, 0, 3, b"\x00\x00\x00\x01"), size),
        (
            "5.3.1 of RFC 7540 PRIORITY that depends on itself",
            frame(0x2, 0, 3, b"\x00\x00\x00\x03\x0f"),
            protocol,
        ),
        (
            "6.4 RST_STREAM on stream 0",
            frame(0x3, 0, 0, b"\x00\x00\x00\x08"),
            protocol,
        ),
        ("6.4 RST_STREAM of 3 bytes", frame(0x3, 0, 1, b"\x00\x00\x08"), size),
        ("6.5 SETTINGS on stream 1", frame(0x4, 0, 1, b""), protocol),
        (
            "6.5 SETTINGS of 5 bytes",
            frame(0x4, 0, 0, b"\x00\x01\x00\x00\x00"),
            size,
        ),
        (
            "6.5 SETTINGS ACK with a setting",
            frame(0x4, 0x1, 0, b"\x00\x01\x00\x00\x00\x00"),
            size,
        ),
        (
            "6.5.2 SETTINGS_ENABLE_PUSH 2",
            frame(0x4, 0, 0, b"\x00\x02\x00\x00\x00\x02"),
            protocol,
        ),
        (
            "6.5.2 SETTINGS_INITIAL_WINDOW_SIZE 2^31",
            frame(0x4, 0, 0, b"\x00\x04\x80\x00\x00\x00"),
            ErrorCode::FLOW_CONTROL_ERROR,
        ),
        (
            "6.5.2 SETTINGS_MAX_FRAME_SIZE 2^14 - 1",
            frame(0x4, 0, 0, b"\x00\x05\x00\x00\x3f\xff"),
            protocol,
        ),
        (
            "6.5.2 SETTINGS_MAX_FRAME_SIZE 2^24",
            frame(0x4, 0, 0, b"\x00\x05\x01\x00\x00\x00"),
            protocol,
        ),
        (
            "8.4 PUSH_PROMISE to a server",
            frame(0x5, 0x4, 1, b"\x00\x00\x00\x02\x82"),
            protocol,
        ),
        (
            "6.6 PUSH_PROMISE on stream 0",
            frame(0x5, 0x4, 0, b"\x00\x00\x00\x02\x82"),
            protocol,
        ),
        ("6.7 PING on stream 1", frame(0x6, 0, 1, &[0; 8]), protocol),
        ("6.7 PING of 7 bytes", frame(0x6, 0, 0, &[0; 7]), size),
        ("6.8 GOAWAY on stream 1", frame(0x7, 0, 1, &[0; 8]), protocol),
        ("6.8 GOAWAY of 7 bytes", frame(0x7, 0, 0, &[0; 7]), size),
        ("6.9 WINDOW_UPDATE of 3 bytes", frame(0x8, 0, 0, b"\x00\x00\x01"), size),
        (
            "6.9 WINDOW_UPDATE of 0 on the connection",
            frame(0x8, 0, 0, b"\x00\x00\x00\x00"),
            protocol,
        ),
        ("6.10 CONTINUATION on stream 0", frame(0x9, 0x4, 0, b"\x82"), protocol),
        (
            "6.10 CONTINUATION after no header block",
            frame(0x9, 0x4, 1, b"\x82"),
            protocol,
        ),
        (
            "6.2 PING inside a header block",
            [open.clone(), frame(0x6, 0, 0, &[0; 8])].concat(),
            protocol,
        ),
        (
            "6.2 DATA inside a header block",
            [open.clone(), frame(0x0, 0, 1, b"x")].concat(),
            protocol,
        ),
        (
            "6.10 CONTINUATION of another stream",
            [open.clone(), frame(0x9, 0x4, 3, &C31[3..])].concat(),
            protocol,
        ),
        (
            "5.5 an unknown type inside a header block",
            [open, frame(0xfa, 0, 0, b"")].concat(),
            protocol,
        ),
        (
            "4.3 a header block that breaks RFC 7541",
            frame(0x1, 0x5, 1, b"\xff"),
            ErrorCode::COMPRESSION_ERROR,
        ),
    ];
    for (rule, input, code) in cases {
        let mut server = Peer::server();
        server.receive(&input);
        let (events, progress) = server.run();
        assert_eq!(events, [], "{rule}");
        ended(progress, Kind::Malformed);
        assert_eq!(server.sent(), goaway(0, code), "{rule}");
    }
}

/// A frame larger than `SETTINGS_MAX_FRAME_SIZE` is a FRAME_SIZE_ERROR (RFC 9113, section 4.2),
/// and the connection refuses it from its 9-byte header: the drive that reads it allocates
/// nothing.
#[test]
fn a_frame_over_the_declared_size_refuses_before_any_allocation() {
    for kind in [0x0, 0x1, 0xfa] {
        let mut server = Peer::server();
        server.receive(&head(SETTINGS.max_frame_size + 1, kind, 0x4, 1));
        let ((event, turn), count) = allocations(|| {
            let (event, turn) = server.connection.drive(&mut server.inbound, &mut server.outbound, NOW);
            (event.is_some(), turn)
        });
        assert_eq!(count, 0, "type {kind}");
        assert!(!event, "type {kind}");
        ended(turn.progress, Kind::Malformed);
        assert_eq!(server.sent(), goaway(0, ErrorCode::FRAME_SIZE_ERROR), "type {kind}");
    }
}

/// A header block past its bound ends the connection with COMPRESSION_ERROR, which RFC 9113,
/// section 4.3, requires when a receiver does not decode a block. The connection refuses at the
/// header of the frame that passes the bound, before it copies a byte or allocates.
#[test]
fn a_header_block_past_its_bound_refuses_before_any_allocation() {
    let limits = Limits { work: 1024, ..LIMITS };
    // One HEADERS frame past the bound, and a block whose CONTINUATION passes it.
    let cases = [
        (Vec::new(), head(1025, 0x1, 0x4, 1)),
        (frame(0x1, 0, 1, &[0x82; 600]), head(600, 0x9, 0x4, 1)),
    ];
    for (before, header) in cases {
        let mut server = Peer::server_with(limits);
        server.receive(&before);
        assert_eq!(server.run(), (vec![], WAIT));
        server.receive(&header);
        let (turn, count) = allocations(|| {
            server
                .connection
                .drive(&mut server.inbound, &mut server.outbound, NOW)
                .1
        });
        assert_eq!(count, 0);
        ended(turn.progress, Kind::Overload);
        assert_eq!(server.sent(), goaway(0, ErrorCode::COMPRESSION_ERROR));
    }
}

/// A header block that joins is charged before its copy (RFC 9113, section 10.5.1, and the drive
/// contract of admission). When the budget cannot pay, the turn waits for capacity with no
/// allocation, and the block decodes when the budget can pay.
#[test]
fn a_joined_header_block_is_charged_before_its_copy() {
    let mut server = Peer::server();
    server.receive(&[frame(0x1, 0x1, 1, &C31[..3]), frame(0x9, 0x4, 1, &C31[3..])].concat());
    let hold = server
        .budget
        .reserve(server.budget.available())
        .expect("the rest of the budget");
    let (turn, count) = allocations(|| {
        server
            .connection
            .drive(&mut server.inbound, &mut server.outbound, NOW)
            .1
    });
    assert_eq!(count, 0);
    // A block that continues reserves the bound of a block: the work limit.
    assert_eq!(turn.progress, Progress::Blocked(Blocked::Capacity(64 * 1024)));
    drop(hold);
    assert_eq!(server.run(), (vec![Seen::Headers(1, true, lines(&C31_LINES))], WAIT));
}

/// The heads that an application holds use the bytes that the connection charged for them. The next head charges the
/// budget, and each head keeps the charge of exactly its memory until it drops. So the budget bounds the heads that
/// a peer makes an application hold, and a small head does not hold the charge of a large one.
#[test]
fn a_head_keeps_the_charge_of_its_own_bytes_until_it_drops() {
    let mut server = Peer::server();
    let idle = server.budget.available();
    // A literal field with no index, whose value of 2,000 bytes has a length of 3 bytes (RFC 7541, section 5.1).
    let block = [C31_PLAIN, b"\x00\x01a\x7f\xd1\x0e", &[b'x'; 2000]].concat();
    let mut heads = Vec::new();
    for stream in (1..100).step_by(2) {
        if server.budget.available() < idle {
            break;
        }
        server.receive(&frame(0x1, 0x5, stream, &block));
        // Owner 1 owns each allocation of the drive.
        counting::OWNER.set(1);
        let (event, _) = server.connection.drive(&mut server.inbound, &mut server.outbound, NOW);
        counting::OWNER.set(0);
        assert_matches!(event, Some(Event::Headers { message: Ok(_), .. }));
        heads.push(event);
    }
    let held = server.budget.available();
    assert!(
        held < idle,
        "a head that the connection did not charge charges the budget"
    );
    let live = || counting::LIVE.get()[1];
    let before = live();
    drop(heads.pop());
    assert_eq!(server.budget.available() - held, before - live());
    drop(heads);
    assert_eq!(server.budget.available(), idle);
}

/// A request whose head finds no memory goes up as a refusal, never as a request with a field missing. The field `a`
/// has 16,304 bytes, more than the connection charged for its heads: `0` as it is, and as a Huffman string, in which
/// it is five zero bits (RFC 7541, Appendix B).
#[test]
fn a_head_that_finds_no_memory_is_refused_and_loses_no_field() {
    let settings = Settings {
        max_header_list_size: 64 * 1024,
        ..SETTINGS
    };
    let plain = [&b"\x00\x01a\x7f\xb1\x7e"[..], &[b'0'; 16_304]].concat();
    let huffman = [&b"\x00\x01a\xff\xcf\x4e"[..], &[0; 10_190]].concat();
    for field in [plain, huffman] {
        let request = |stream| frame(0x1, 0x5, stream, &[C31_PLAIN, &field].concat());
        let mut server = Peer::server_with(Limits { settings, ..LIMITS });
        let rest = server
            .budget
            .reserve(server.budget.available())
            .expect("the rest of the budget");
        server.receive(&request(1));
        assert_eq!(server.drive().0, Some(Seen::Headers(1, true, Err(Refusal::Capacity))));
        drop(rest);
        server.receive(&request(3));
        let mut expected = lines(&C31_LINES).expect("the lines");
        expected.push((b"a".to_vec(), vec![b'0'; 16_304]));
        assert_eq!(server.drive().0, Some(Seen::Headers(3, true, Ok(expected))));
    }
}

/// A header block split over HEADERS and CONTINUATION frames decodes as one block (RFC 9113,
/// section 4.3), with the lines of RFC 7541, C.3.1. The HEADERS frame has padding and the
/// deprecated priority fields, which the connection skips. The input arrives in one region and
/// one byte at a time, and both give one event.
#[test]
fn a_header_block_over_continuation_frames_decodes_as_one_block() {
    // PADDED and PRIORITY: pad length 2, dependency 0, weight 15, 3 bytes of the block, 2 bytes
    // of padding. END_STREAM, and no END_HEADERS.
    let headers = frame(
        0x1,
        0x29,
        1,
        &[&b"\x02\x00\x00\x00\x00\x0f"[..], &C31[..3], &b"\x00\x00"[..]].concat(),
    );
    let input = [
        headers,
        frame(0x9, 0, 1, &C31[3..13]),
        frame(0x9, 0, 1, b""),
        frame(0x9, 0x4, 1, &C31[13..]),
    ]
    .concat();
    let expected = vec![Seen::Headers(1, true, lines(&C31_LINES))];
    let mut whole = Peer::server();
    whole.receive(&input);
    assert_eq!(whole.run(), (expected, WAIT));
    let mut cut = Peer::server();
    let mut events = Vec::new();
    for byte in &input {
        cut.receive(&[*byte]);
        let (seen, progress) = cut.run();
        assert_eq!(progress, WAIT);
        events.extend(seen);
    }
    assert_eq!(events, [Seen::Headers(1, true, lines(&C31_LINES))]);
}

/// Frames parse in place: a header block in one HEADERS frame decodes with no allocation, into the head that came
/// back, and a DATA payload goes up as a view of the received region, with no copy. The block inserts no entry, so
/// the dynamic table takes no room.
#[test]
fn frames_parse_in_place_with_no_copy() {
    let mut server = Peer::server();
    // The lists of the streams and the first head take their memory with the first stream.
    server.receive(&plain_request(1, true));
    drop(server.run());
    let data = frame(0x0, 0x1, 3, b"hello");
    server.receive(&[plain_request(3, false), data].concat());
    let address = server.inbound.front().expect("a region").region.as_ptr();
    let (headers, count) = allocations(|| {
        let (event, _) = server.connection.drive(&mut server.inbound, &mut server.outbound, NOW);
        matches!(
            event,
            Some(Event::Headers {
                stream: 3,
                message: Ok(_),
                ..
            })
        )
    });
    assert!(headers, "the header block");
    assert_eq!(count, 0);
    let (event, _) = server.connection.drive(&mut server.inbound, &mut server.outbound, NOW);
    let Some(Event::Data { data, .. }) = event else {
        panic!("the data")
    };
    assert_eq!(data.bytes(), b"hello");
    // The DATA frame follows the 29 bytes of the HEADERS frame, and its payload its 9-byte header.
    assert_eq!(data.as_ptr(), address.wrapping_add(29 + 9));
}

/// The bytes of a DATA frame go up in order as each region arrives, with no padding, and the
/// last event of the frame has its END_STREAM (RFC 9113, section 6.1).
#[test]
fn data_goes_up_in_pieces_and_the_last_has_the_end() {
    let mut server = Peer::server();
    server.receive(&request(1, false));
    assert_eq!(server.run(), (vec![Seen::Headers(1, false, lines(&C31_LINES))], WAIT));
    // PADDED and END_STREAM: pad length 3, "abcdef", 3 bytes of padding.
    let data = frame(0x0, 0x9, 1, b"\x03abcdef\x00\x00\x00");
    server.receive(&data[..12]);
    assert_eq!(server.run(), (vec![Seen::Data(1, b"ab".to_vec(), false)], WAIT));
    server.receive(&data[12..18]);
    assert_eq!(server.run(), (vec![Seen::Data(1, b"cdef".to_vec(), false)], WAIT));
    server.receive(&data[18..]);
    assert_eq!(server.run(), (vec![Seen::Data(1, Vec::new(), true)], WAIT));
}

/// A PING gets a PING with the flag ACK and the same data (RFC 9113, section 6.7). A PING with
/// the flag ACK gets no answer: it goes up. A frame of an unknown type is discarded with its
/// payload (RFC 9113, section 4.1), also across regions.
#[test]
fn a_ping_gets_its_answer_and_an_unknown_frame_is_discarded() {
    let mut server = Peer::server();
    let unknown = frame(0xfa, 0xff, 7, b"opaque");
    server.receive(&unknown[..12]);
    assert_eq!(server.run(), (vec![], WAIT));
    server.receive(&unknown[12..]);
    // The vectors of Go TestWritePing and TestWritePingAck.
    server.receive(b"\x00\x00\x08\x06\x00\x00\x00\x00\x00\x01\x02\x03\x04\x05\x06\x07\x08");
    server.receive(b"\x00\x00\x08\x06\x01\x00\x00\x00\x00\x08\x07\x06\x05\x04\x03\x02\x01");
    assert_eq!(server.run(), (vec![Seen::PingAck([8, 7, 6, 5, 4, 3, 2, 1])], WAIT));
    assert_eq!(
        server.sent(),
        b"\x00\x00\x08\x06\x01\x00\x00\x00\x00\x01\x02\x03\x04\x05\x06\x07\x08"
    );
}

/// The peer's SETTINGS apply in order, and an unknown setting is ignored (RFC 9113, section
/// 6.5.2). Each SETTINGS frame gets one acknowledgement (section 6.5.3), and an acknowledgement
/// with no SETTINGS frame of the endpoint is a PROTOCOL_ERROR.
#[test]
fn settings_apply_in_order_and_each_gets_one_acknowledgement() {
    let mut server = Peer::server();
    // SETTINGS_MAX_FRAME_SIZE 32768 and then 20000, an unknown setting 0x99, and
    // SETTINGS_MAX_CONCURRENT_STREAMS 7.
    let settings = b"\x00\x05\x00\x00\x80\x00\x00\x05\x00\x00\x4e\x20\x00\x99\x00\x00\x00\x01\x00\x03\x00\x00\x00\x07";
    server.receive(&[frame(0x4, 0, 0, settings), EMPTY_SETTINGS.to_vec()].concat());
    let applied = Settings {
        max_frame_size: 20_000,
        max_concurrent_streams: 7,
        ..Settings::INITIAL
    };
    assert_eq!(
        server.run(),
        (vec![Seen::Settings(applied), Seen::Settings(applied)], WAIT)
    );
    assert_eq!(server.connection.peer_settings(), applied);
    assert_eq!(server.sent(), [SETTINGS_ACK, SETTINGS_ACK].concat());
    // The client acknowledges the server's settings one time, and then once more.
    server.receive(SETTINGS_ACK);
    assert_eq!(server.run(), (vec![], WAIT));
    server.receive(SETTINGS_ACK);
    ended(server.run().1, Kind::Malformed);
    assert_eq!(server.sent(), goaway(0, ErrorCode::PROTOCOL_ERROR));
}

/// A client refuses `SETTINGS_ENABLE_PUSH` 1 from a server, and each PUSH_PROMISE, with
/// PROTOCOL_ERROR (RFC 9113, sections 6.5.2 and 6.6).
#[test]
fn a_client_refuses_push_with_protocol_error() {
    let push = frame(0x4, 0, 0, b"\x00\x02\x00\x00\x00\x01");
    // The vector of Go TestWritePushPromise.
    let promise = b"\x00\x00\x07\x05\x00\x00\x00\x00*\x00\x00\x00*abc".to_vec();
    for input in [push, [EMPTY_SETTINGS, promise.as_slice()].concat()] {
        let mut client = Peer::new(Role::Client, LIMITS);
        client.sent();
        client.receive(&input);
        let (_, progress) = client.run();
        ended(progress, Kind::Malformed);
        assert!(
            client.sent().ends_with(&goaway(0, ErrorCode::PROTOCOL_ERROR)),
            "{input:02x?}"
        );
    }
}

/// RST_STREAM and GOAWAY go up with their fields. A WINDOW_UPDATE gives no event, and the reserved
/// bit of its increment is ignored (RFC 9113, section 6.9), so 2^31 + 4096 is no
/// FLOW_CONTROL_ERROR. The debug data of a GOAWAY is
/// discarded, also across regions. A WINDOW_UPDATE of 0 on a stream is a stream error of type
/// PROTOCOL_ERROR: a RST_STREAM ends the stream, and the connection goes on (RFC 9113, section
/// 6.9). After the GOAWAY, no stream is open, so the connection sends its own GOAWAY and ends
/// (section 6.8).
#[test]
fn stream_and_control_frames_go_up_with_their_fields() {
    let mut server = Peer::server();
    server.receive(&[request(1, false), request(3, false)].concat());
    assert_eq!(server.run().0.len(), 2, "two requests");
    let away = frame(0x7, 0, 0, b"\x00\x00\x00\x05\x00\x00\x00\x0bdebug data");
    server.receive(
        &[
            rst(1, ErrorCode::CANCEL),
            frame(0x8, 0, 0, b"\x80\x00\x10\x00"),
            window_update(3, 0),
            away[..20].to_vec(),
        ]
        .concat(),
    );
    server.receive(&away[20..]);
    assert_eq!(
        server.run(),
        (
            vec![
                Seen::Reset(1, ErrorCode::CANCEL),
                Seen::StreamError(3, ErrorCode::PROTOCOL_ERROR),
                Seen::GoAway(5, ErrorCode::ENHANCE_YOUR_CALM),
            ],
            Progress::Terminal(Ok(()))
        )
    );
    assert_eq!(
        server.sent(),
        [rst(3, ErrorCode::PROTOCOL_ERROR), goaway(3, ErrorCode::NO_ERROR)].concat()
    );
}

/// The decoder table can hold 4096 bytes until the peer acknowledges a smaller
/// `SETTINGS_HEADER_TABLE_SIZE`. After the acknowledgement, the next block must start with a size
/// update to at most the new size, or the connection ends with COMPRESSION_ERROR (RFC 9113,
/// section 4.3.1).
#[test]
fn a_smaller_table_holds_after_the_acknowledgement() {
    let limits = Limits {
        settings: Settings {
            header_table_size: 256,
            ..SETTINGS
        },
        ..LIMITS
    };
    // A literal with incremental indexing (RFC 7541, section 6.2.1): the name `x-a` and a value
    // of 300 bytes. Its entry has 335 bytes, so it fits only in the initial table of 4096.
    let value = "v".repeat(300);
    let insert = [STATIC, b"\x40\x03x-a\x7f\xad\x01", value.as_bytes()].concat();
    // Index 62 is the newest entry of the dynamic table (RFC 7541, section 2.3.3).
    let reference = frame(0x1, 0x5, 3, &[STATIC, b"\xbe"].concat());
    let expected = vec![
        Seen::Headers(1, true, get(&[("x-a", &value)])),
        Seen::Headers(3, true, get(&[("x-a", &value)])),
    ];
    // A size update to 256 (RFC 7541, section 6.3), and then a request.
    let updated = frame(0x1, 0x5, 5, &[b"\x3f\xe1\x01", STATIC].concat());
    for (after, result) in [
        (updated, Ok(Seen::Headers(5, true, get(&[])))),
        (frame(0x1, 0x5, 5, b"\x82"), Err(ErrorCode::COMPRESSION_ERROR)),
    ] {
        let mut server = Peer::server_with(limits);
        server.receive(&[frame(0x1, 0x5, 1, &insert), reference.clone()].concat());
        assert_eq!(server.run(), (expected.clone(), WAIT));
        server.receive(&[SETTINGS_ACK, after.as_slice()].concat());
        let (events, progress) = server.run();
        match result {
            Ok(seen) => assert_eq!((events, progress), (vec![seen], WAIT)),
            Err(code) => {
                ended(progress, Kind::Malformed);
                assert_eq!(server.sent(), goaway(3, code));
            }
        }
    }
}

/// A peer that does not acknowledge the settings within the settings timeout ends the connection
/// with SETTINGS_TIMEOUT (RFC 9113, section 6.5.3), with no more input. A peer that acknowledges
/// them in time keeps the connection.
#[test]
fn settings_with_no_acknowledgement_end_the_connection_at_their_deadline() {
    let mut late = Peer::server();
    let mut prompt = Peer::server();
    prompt.receive(SETTINGS_ACK);
    assert_eq!(prompt.run(), (vec![], WAIT));
    let mut deadline = |now| {
        let (_, turn) = late.connection.drive(&mut late.inbound, &mut late.outbound, now);
        turn.deadline.map(Deadline::instant)
    };
    // The connection rests before that deadline.
    let rest = deadline(NOW);
    let deadline = deadline(rest).expect("a deadline");
    assert_eq!(deadline, at(10_000));
    for peer in [&mut late, &mut prompt] {
        peer.now = Some(deadline);
        peer.sent();
    }
    ended(late.run().1, Kind::Deadline);
    assert_eq!(late.sent(), goaway(0, ErrorCode::SETTINGS_TIMEOUT));
    assert_eq!(prompt.run(), (vec![], WAIT));
    let off = Peer::new(Role::Server, LIMITS);
    let mut off = Peer {
        connection: off.connection.settings_timeout(None),
        now: None,
        ..off
    };
    off.receive(&[PREFACE.as_slice(), EMPTY_SETTINGS].concat());
    assert_eq!(off.run(), (vec![Seen::Settings(Settings::INITIAL)], WAIT));
}

/// The end of the input at a frame boundary ends the connection with no error. The end inside a
/// frame or a header block, or with an open stream, ends it as partial: an open stream cannot be
/// retried (RFC 9113, section 5.4.3).
#[test]
fn the_end_of_the_input_inside_a_frame_or_a_stream_is_partial() {
    let headers = frame(0x1, 0x0, 1, &C31[..3]);
    for (input, partial) in [
        (Vec::new(), false),
        (frame(0x6, 0, 0, &[0; 8])[..12].to_vec(), true),
        (headers, true),
        (request(1, true), true),
    ] {
        let mut server = Peer::server();
        server.receive(&input);
        server.inbound.end();
        let (_, progress) = server.run();
        if partial {
            ended(progress, Kind::Partial);
        } else {
            assert_eq!(progress, Progress::Terminal(Ok(())));
        }
    }
}

/// A turn reads at most its frame limit, then gives the remaining work as pending, and the next
/// turn goes on (the drive contract of `TurnLimits`).
#[test]
fn a_turn_stops_at_its_frame_limit() {
    let budget = Budget::new(NonZeroU64::new(1 << 24).expect("not zero"));
    let queue = NonZeroUsize::new(64).expect("not zero");
    let mut inbound = Inbound::new(queue, &budget).expect("the budget pays");
    let mut outbound = Outbound::new(queue, &budget).expect("the budget pays");
    let turn = TurnLimits {
        bytes: 1 << 20,
        frames: 3,
        visits: 3,
    };
    let mut server = Connection::new(Role::Server, LIMITS, turn, &mut outbound, &budget).expect("the budget pays");
    let unknown = frame(0xfa, 0, 0, b"");
    let input = [PREFACE.as_slice(), EMPTY_SETTINGS, &unknown.repeat(10)[..]].concat();
    let received = Received {
        region: Lease::from(input),
        endpoint: ENDPOINT,
        capacity: 1 << 20,
    };
    assert!(inbound.push(received).is_ok(), "the queue has room");
    let (event, _) = server.drive(&mut inbound, &mut outbound, NOW);
    assert_matches!(event, Some(Event::Settings(_)), "the peer's settings");
    // Ten frames of 9 bytes, in turns of 3 frames: 3, 3, 3, and then the last frame and a wait.
    for left in [63, 36, 9] {
        let (event, turn) = server.drive(&mut inbound, &mut outbound, NOW);
        assert!(event.is_none());
        assert_eq!(turn.progress, Progress::Pending);
        assert_eq!(inbound.front().map(|front| front.region.initialized()), Some(left));
    }
    let (_, turn) = server.drive(&mut inbound, &mut outbound, NOW);
    assert_eq!(turn.progress, WAIT);
}

/// A header block larger than the peer's `SETTINGS_MAX_FRAME_SIZE` goes out as a HEADERS frame
/// and CONTINUATION frames of at most that size, from one region (RFC 9113, section 4.3). A peer
/// decodes them as the same lines.
#[test]
fn a_large_header_block_goes_out_as_continuation_frames() {
    let mut client = Peer::new(Role::Client, LIMITS);
    // A value of 40000 bytes that Huffman coding does not shorten, so the block has 3 frames.
    let value = vec![b'~'; 40_000];
    let sent = [
        FieldLine::new(b":method", b"GET"),
        FieldLine::new(b":scheme", b"http"),
        FieldLine::new(b":path", b"/"),
        FieldLine::new(b":authority", b"a.test"),
        FieldLine::new(b"x-large", &value),
    ];
    let stream = client
        .connection
        .open(&mut client.outbound, sent.iter().copied(), true)
        .expect("the queue has room");
    assert_eq!(stream, 1, "the first stream of a client (RFC 9113, section 5.1.1)");
    let output = client.sent();
    // After the client preface and its SETTINGS frame of 4 settings: each frame of the block.
    let mut at = PREFACE.len() + 9 + 24;
    let mut kinds = Vec::new();
    while let Some(&[l0, l1, l2, kind, flags]) = output.get(at..at + 5).and_then(|bytes| bytes.first_chunk()) {
        let length = u32::from_be_bytes([0, l0, l1, l2]);
        assert!(length <= 16_384, "a frame of {length} bytes");
        kinds.push((kind, flags));
        at += 9 + length as usize;
    }
    // HEADERS with END_STREAM, a CONTINUATION frame, and the last with END_HEADERS.
    assert_eq!(kinds, [(0x1, 0x1), (0x9, 0x0), (0x9, 0x4)]);
    let mut server = Peer::new(
        Role::Server,
        Limits {
            settings: Settings {
                max_header_list_size: 64 * 1024,
                enable_connect_protocol: false,
                ..SETTINGS
            },
            work: 256 * 1024,
            ..LIMITS
        },
    );
    server.receive(&output);
    let value = core::str::from_utf8(&value).expect("ASCII");
    assert_eq!(
        server.run(),
        (
            vec![
                Seen::Settings(SETTINGS),
                Seen::Headers(1, true, get(&[("x-large", value)])),
            ],
            WAIT
        )
    );
}

/// A long DATA frame goes out as a 9-byte header and the caller's region, with no copy (RFC 9113,
/// section 6.1).
#[test]
fn data_goes_out_with_no_copy() {
    let mut client = Peer::client();
    let stream = client.open(false);
    client.sent();
    let data = Lease::from(vec![b'x'; 2_000]);
    let sent = client.connection.data(&mut client.outbound, stream, data.clone(), true);
    assert_eq!(sent.map_err(|error| error.kind()), Ok(()));
    assert_eq!(client.run(), (vec![Seen::Sent(stream)], WAIT));
    let header = client.outbound.submit().expect("the header");
    assert_eq!(header.region.bytes(), head(2_000, 0x0, 0x1, 1));
    client.outbound.ack(header.id, 9).expect("outstanding");
    let payload = client.outbound.submit().expect("the payload");
    assert_eq!(payload.region.as_ptr(), data.as_ptr());
}

/// A batch of small responses is one region, so one record and one send carry it. The count of the
/// accepted body bytes stays exact.
#[test]
fn a_batch_of_small_responses_goes_out_as_one_region() {
    let mut server = Peer::acknowledged(LIMITS);
    let streams = [1, 3, 5, 7, 9, 11, 13, 15];
    server.receive(&streams.map(|stream| request(stream, true)).concat());
    server.run();
    for stream in streams {
        assert_eq!(server.section(stream, ":status", "200", false), Ok(()));
        assert_eq!(server.send(stream, b"hello", true), Ok(()));
    }
    server.run();
    assert_eq!(server.outbound.outstanding().regions, 1);
    // Index 8 is `:status: 200`. The drive after the calls sends the bodies.
    let heads = streams.map(|stream| frame(0x1, 0x4, stream, b"\x88")).concat();
    let bodies = streams.map(|stream| data(stream, true, b"hello")).concat();
    assert_eq!(server.sent(), [heads, bodies].concat());
    assert_eq!(server.outbound.accepted().payload, 8 * 5);
}

/// A block that adds `x-a: v` to the dynamic table: a literal with incremental indexing and a
/// new name (RFC 7541, section 6.2.1).
const INSERT: &[u8] = b"\x40\x03x-a\x01v";

/// A block that reads the newest entry of the dynamic table: index 62 (RFC 7541, section 2.3.3).
const NEWEST: &[u8] = b"\xbe";

/// A request block of `:method: GET`, `:scheme: http`, and `:path: /`, all in the static table, and
/// `:authority: a.test`, a literal that is not indexed, so it changes no dynamic table (RFC 7541,
/// Appendix A and section 6.2.2).
const STATIC: &[u8] = b"\x82\x86\x84\x01\x06a.test";

/// The lines of the request of [`STATIC`], and then `fields`.
fn get(fields: &[(&str, &str)]) -> Result<Lines, Refusal> {
    let request = [
        (":method", "GET"),
        (":scheme", "http"),
        (":path", "/"),
        (":authority", "a.test"),
    ];
    lines(&[request.as_slice(), fields].concat())
}

/// A PRIORITY frame on `stream` that depends on stream 0 (RFC 9113, figure 5).
fn priority(stream: u32) -> Vec<u8> {
    frame(0x2, 0, stream, b"\x00\x00\x00\x00\x10")
}

/// Each transition of the stream states of RFC 9113, sections 5.1 and 5.1.1, that frames of the
/// peer cause, on a server and on a client. Each case gives the events, the output, and the end
/// that the rule of its name requires.
#[test]
fn each_stream_state_transition_gives_the_rfc_result() {
    let protocol = || Err((0, ErrorCode::PROTOCOL_ERROR));
    let closed = ErrorCode::STREAM_CLOSED;
    let headers = |stream: u32, end_stream: bool| Seen::Headers(stream, end_stream, lines(&C31_LINES));
    // Each case: the rule, the role, the input, the events, and the RST_STREAM codes of the
    // output, or the last stream and the code of the GOAWAY that ends the connection.
    type Case = (
        &'static str,
        Role,
        Vec<u8>,
        Vec<Seen>,
        Result<Vec<(u32, ErrorCode)>, (u32, ErrorCode)>,
    );
    let cases: Vec<Case> = vec![
        ("5.1 idle: DATA", Role::Server, data(1, false, b"x"), vec![], protocol()),
        (
            "6.4 idle: RST_STREAM",
            Role::Server,
            rst(1, ErrorCode::CANCEL),
            vec![],
            protocol(),
        ),
        (
            "5.1 idle: WINDOW_UPDATE",
            Role::Server,
            window_update(1, 1),
            vec![],
            protocol(),
        ),
        (
            "5.1.1 a client stream is odd",
            Role::Server,
            request(2, true),
            vec![],
            protocol(),
        ),
        (
            "6.3 PRIORITY changes no state, so stream 1 can open after stream 9",
            Role::Server,
            [priority(9), request(1, true)].concat(),
            vec![headers(1, true)],
            Ok(vec![]),
        ),
        (
            "5.1 idle to open, and to half-closed (remote) at END_STREAM, where DATA is a STREAM_CLOSED stream error",
            Role::Server,
            [request(1, false), data(1, true, b"a"), data(1, false, b"b")].concat(),
            vec![
                headers(1, false),
                Seen::Data(1, b"a".to_vec(), true),
                Seen::StreamError(1, closed),
            ],
            Ok(vec![(1, closed)]),
        ),
        (
            "5.1 half-closed (remote): HEADERS is a STREAM_CLOSED stream error",
            Role::Server,
            [request(1, true), request(1, true)].concat(),
            vec![headers(1, true), Seen::StreamError(1, closed)],
            Ok(vec![(1, closed)]),
        ),
        (
            "5.1 half-closed (remote): WINDOW_UPDATE and PRIORITY are permitted",
            Role::Server,
            [request(1, true), window_update(1, 10), priority(1)].concat(),
            vec![headers(1, true)],
            Ok(vec![]),
        ),
        (
            "5.1 open to closed at RST_STREAM: later DATA is a STREAM_CLOSED stream error, and DATA after that reset, WINDOW_UPDATE, RST_STREAM, and PRIORITY change nothing",
            Role::Server,
            [
                request(1, false),
                rst(1, ErrorCode::CANCEL),
                data(1, false, b"x"),
                data(1, false, b"y"),
                window_update(1, 1),
                rst(1, ErrorCode::CANCEL),
                priority(1),
            ]
            .concat(),
            vec![headers(1, false), Seen::Reset(1, ErrorCode::CANCEL)],
            Ok(vec![(1, closed)]),
        ),
        (
            "5.1.1 a stream below the last stream of the client is an unexpected identifier: PROTOCOL_ERROR",
            Role::Server,
            [frame(0x1, 0x5, 5, STATIC), frame(0x1, 0x5, 3, INSERT)].concat(),
            vec![Seen::Headers(5, true, get(&[]))],
            Err((5, ErrorCode::PROTOCOL_ERROR)),
        ),
        (
            "5.1 a client: HEADERS on an idle stream",
            Role::Client,
            request(1, true),
            vec![],
            protocol(),
        ),
        (
            "5.1 a client: HEADERS on a stream of the server, which push makes idle",
            Role::Client,
            request(2, true),
            vec![],
            protocol(),
        ),
    ];
    for (rule, role, input, events, output) in cases {
        let mut peer = match role {
            Role::Server => Peer::server(),
            Role::Client => Peer::client(),
        };
        peer.receive(&input);
        let (seen, progress) = peer.run();
        assert_eq!(seen, events, "{rule}");
        let sent = peer.sent();
        match output {
            Ok(resets) => {
                assert_eq!(progress, WAIT, "{rule}");
                let expected: Vec<u8> = resets.iter().flat_map(|&(stream, code)| rst(stream, code)).collect();
                assert_eq!(sent, expected, "{rule}");
            }
            Err((last, code)) => {
                ended(progress, Kind::Malformed);
                assert_eq!(sent, goaway(last, code), "{rule}");
            }
        }
    }
}

/// The stream of a client goes from idle to half-closed (local) when its request has END_STREAM,
/// and to closed when the response ends (RFC 9113, sections 5.1 and 8.8.1). DATA on the closed
/// stream is then a connection error `STREAM_CLOSED`: a frame after END_STREAM (section 5.1).
#[test]
fn a_client_stream_closes_after_the_request_and_the_response_end() {
    let mut client = Peer::client();
    let stream = client.open(true);
    assert_eq!(
        client.send(stream, b"x", false),
        Err(Kind::Misuse),
        "half-closed (local)"
    );
    // `:status: 200`, index 8 of the static table.
    client.receive(&[frame(0x1, 0x4, stream, b"\x88"), data(stream, true, b"ok")].concat());
    let status = lines(&[(":status", "200")]);
    assert_eq!(
        client.run(),
        (
            vec![
                Seen::Headers(stream, false, status),
                Seen::Data(stream, b"ok".to_vec(), true),
            ],
            WAIT
        )
    );
    client.sent();
    client.receive(&data(stream, false, b"late"));
    ended(client.run().1, Kind::Malformed);
    assert_eq!(client.sent(), goaway(0, ErrorCode::STREAM_CLOSED));
}

/// HEADERS on a stream that both sides ended is a connection error `STREAM_CLOSED` (RFC 9113, section
/// 5.1), however many streams ended after it. A table that forgets how a stream ended fails here: it
/// takes the stream for one that the client skipped, a `PROTOCOL_ERROR` (section 5.1.1).
#[test]
fn a_request_on_a_stream_that_both_sides_ended_is_stream_closed() {
    let settings = Settings {
        max_concurrent_streams: 1,
        ..SETTINGS
    };
    let mut server = Peer::server_with(Limits { settings, ..LIMITS });
    for stream in [1, 3] {
        server.receive(&request(stream, true));
        assert_eq!(server.run().0.len(), 1, "a request");
        assert_eq!(server.section(stream, ":status", "200", true), Ok(()));
    }
    server.sent();
    server.receive(&request(1, true));
    ended(server.run().1, Kind::Malformed);
    assert_eq!(server.sent(), goaway(3, ErrorCode::STREAM_CLOSED));
}

/// A stream that the connection refuses still decodes its header block, so the HPACK state stays
/// in step and the next stream decodes (RFC 9113, sections 4.3 and 5.1.2). Each refused block
/// adds an entry, and a later stream reads it: a block in one frame, which decodes in place, and
/// a block over CONTINUATION frames, which joins first. An engine that skips the decode of a
/// refused block fails here: the next block reads an entry that it does not have. The GOAWAY of a
/// later error names the last stream that went up, not a refused one (section 8.7).
#[test]
fn a_refused_stream_still_updates_hpack_state_and_the_next_stream_decodes() {
    let limits = Limits {
        settings: Settings {
            max_concurrent_streams: 1,
            ..SETTINGS
        },
        ..LIMITS
    };
    let (refused, protocol) = (ErrorCode::REFUSED_STREAM, ErrorCode::PROTOCOL_ERROR);
    let mut server = Peer::server_with(limits);
    // Stream 1 fills the table. Stream 3 adds `x-a: v` in one frame, and stream 5 adds `x-b: w`
    // over a HEADERS frame and a CONTINUATION frame.
    server.receive(
        &[
            frame(0x1, 0x4, 1, STATIC),
            frame(0x1, 0x5, 3, INSERT),
            frame(0x1, 0x1, 5, b"\x40\x03x"),
            frame(0x9, 0x4, 5, b"-b\x01w"),
        ]
        .concat(),
    );
    assert_eq!(server.run(), (vec![Seen::Headers(1, false, get(&[]))], WAIT));
    // The peer cannot know the limit before it acknowledges the settings, so the code permits a
    // retry (section 8.7).
    assert_eq!(server.sent(), [rst(3, refused), rst(5, refused)].concat());
    // Indices 62 and 63 are the two newest entries (RFC 7541, section 2.3.3). Stream 7 waits for
    // the slot of stream 1 until the handler of stream 1 ends.
    let slot = Progress::Blocked(Blocked::Streams);
    server.receive(
        &[
            rst(1, ErrorCode::CANCEL),
            frame(0x1, 0x5, 7, &[STATIC, b"\xbe\xbf"].concat()),
        ]
        .concat(),
    );
    assert_eq!(server.run(), (vec![Seen::Reset(1, ErrorCode::CANCEL)], slot));
    server.connection.close(1).expect("a reset holds the slot");
    assert_eq!(
        server.run(),
        (vec![Seen::Headers(7, true, get(&[("x-b", "w"), ("x-a", "v")]))], WAIT)
    );
    // After the acknowledgement, the peer knows the limit: PROTOCOL_ERROR. Stream 9 adds
    // `x-c: u`, and stream 11 reads it.
    server.receive(
        &[
            SETTINGS_ACK,
            &frame(0x1, 0x5, 9, b"\x40\x03x-c\x01u"),
            &rst(7, ErrorCode::CANCEL),
            &frame(0x1, 0x5, 11, &[STATIC, NEWEST].concat()),
        ]
        .concat(),
    );
    assert_eq!(server.run(), (vec![Seen::Reset(7, ErrorCode::CANCEL)], slot));
    server.connection.close(7).expect("a reset holds the slot");
    assert_eq!(
        server.run(),
        (vec![Seen::Headers(11, true, get(&[("x-c", "u")]))], WAIT)
    );
    // The last stream of the GOAWAY is 11, which went up, and not the refused stream 13.
    server.receive(&[frame(0x1, 0x5, 13, STATIC), frame(0x6, 0, 1, &[0; 8])].concat());
    ended(server.run().1, Kind::Malformed);
    assert_eq!(
        server.sent(),
        [rst(9, protocol), rst(13, protocol), goaway(11, protocol)].concat()
    );
    // A refused block past the work bound cannot keep the HPACK state, so the connection ends
    // with COMPRESSION_ERROR (section 4.3).
    let mut server = Peer::server_with(Limits { work: 1024, ..limits });
    server.receive(&[frame(0x1, 0x4, 1, STATIC), head(1025, 0x1, 0x5, 3)].concat());
    let (_, progress) = server.run();
    ended(progress, Kind::Overload);
    assert_eq!(server.sent(), goaway(1, ErrorCode::COMPRESSION_ERROR));
}

/// After the endpoint resets a stream, the peer can still send frames that it sent before it read
/// the reset. The connection processes them minimally and discards them (RFC 9113, section 5.1,
/// closed): a header block decodes, so the next stream reads its entry, and DATA counts toward
/// the connection window, so its credit comes back. A server cannot refuse a stream that went up
/// (section 8.7).
#[test]
fn frames_after_a_reset_keep_hpack_and_the_connection_window_in_step() {
    let mut server = Peer::server();
    server.receive(&request(1, false));
    assert_eq!(server.run().0.len(), 1, "a request");
    assert_eq!(
        server
            .connection
            .reset(&mut server.outbound, 1, ErrorCode::REFUSED_STREAM)
            .map_err(|error| error.kind()),
        Err(Kind::Misuse)
    );
    server
        .connection
        .reset(&mut server.outbound, 1, ErrorCode::CANCEL)
        .expect("the queue has room");
    assert_eq!(server.sent(), rst(1, ErrorCode::CANCEL));
    // The whole connection window of 65,535 bytes on the reset stream, then its trailers.
    let chunk = vec![b'x'; 16_383];
    let mut input: Vec<u8> = (0..4).flat_map(|_| data(1, false, &chunk)).collect();
    input.extend(data(1, false, b"xxx"));
    input.extend(frame(0x1, 0x5, 1, INSERT));
    server.receive(&input);
    assert_eq!(server.run(), (vec![], WAIT));
    let returned: u32 = grants(&server.sent(), 0).iter().sum();
    assert!(returned > 0 && returned <= 65_535, "{returned} bytes returned");
    server.receive(&frame(0x1, 0x5, 3, &[STATIC, NEWEST].concat()));
    assert_eq!(server.run(), (vec![Seen::Headers(3, true, get(&[("x-a", "v")]))], WAIT));
}

/// A frame on a stream that the peer reset gets one RST_STREAM with STREAM_CLOSED (RFC 9113,
/// section 5.1). That reset is the last frame of the endpoint on the stream (section 5.4.2), so
/// the endpoint ignores each later frame on it. Ignored DATA still counts toward the connection
/// window (section 6.9), so its credit comes back.
#[test]
fn frames_after_the_answer_to_a_reset_of_the_peer_get_no_second_reset() {
    let mut server = Peer::server();
    let chunk = vec![b'x'; 16_383];
    let mut input = [request(1, false), rst(1, ErrorCode::CANCEL), request(1, false)].concat();
    input.extend((0..4).flat_map(|_| data(1, false, &chunk)));
    input.extend(data(1, false, b"xxx"));
    server.receive(&input);
    let headers = Seen::Headers(1, false, lines(&C31_LINES));
    assert_eq!(server.run(), (vec![headers, Seen::Reset(1, ErrorCode::CANCEL)], WAIT));
    let sent = server.sent();
    let on_stream: Vec<_> = frames(&sent)
        .into_iter()
        .filter(|&(_, stream, _)| stream == 1)
        .collect();
    let closed = ErrorCode::STREAM_CLOSED.0.to_be_bytes().to_vec();
    assert_eq!(on_stream, [(0x3, 1, closed)]);
    let returned: u32 = grants(&sent, 0).iter().sum();
    assert!(returned > 0 && returned <= 65_535, "{returned} bytes returned");
}

/// The limits of a server whose streams each admit `window` bytes.
fn windowed(window: u32) -> Limits {
    Limits {
        settings: Settings {
            initial_window_size: window,
            ..SETTINGS
        },
        ..LIMITS
    }
}

/// DATA past a window is a FLOW_CONTROL_ERROR: a stream error past the stream window, and a
/// connection error past the connection window, as the lead decided (the rule of nghttp2). The
/// whole payload counts, with the pad length and the padding (RFC 9113, section 6.1). Before the
/// peer acknowledges a smaller `SETTINGS_INITIAL_WINDOW_SIZE`, it can still use 65,535 (section
/// 6.9.3), and at the acknowledgement each window changes by the difference (section 6.9.2).
#[test]
fn data_past_a_window_is_a_flow_control_error() {
    let flow = ErrorCode::FLOW_CONTROL_ERROR;
    // 17 bytes of data, and 10 bytes of data with a pad length of 6: 17 bytes of payload.
    for past in [
        data(1, false, &[b'x'; 17]),
        frame(0x0, 0x8, 1, b"\x06xxxxxxxxxx\0\0\0\0\0\0"),
    ] {
        let mut server = Peer::acknowledged(windowed(16));
        server.receive(&[request(1, false), past].concat());
        let (events, progress) = server.run();
        assert_eq!(events[1..], [Seen::StreamError(1, flow)]);
        assert_eq!(progress, WAIT, "the connection goes on");
        assert_eq!(server.sent(), rst(1, flow));
    }
    // Four frames of 16,384 bytes are one byte past the connection window of 65,535.
    let mut server = Peer::acknowledged(windowed(1 << 20));
    let chunk = vec![b'x'; 16_384];
    let input: Vec<u8> = (0..4).flat_map(|_| data(1, false, &chunk)).collect();
    server.receive(&[request(1, false), input].concat());
    ended(server.run().1, Kind::Malformed);
    assert_eq!(server.sent(), goaway(1, flow));
    // Before the acknowledgement of a window of 16, a stream can take 1000 bytes. The
    // acknowledgement makes its window 65,535 - 1000 + 16 - 65,535 = -984, so one more byte is
    // past it.
    let mut server = Peer::server_with(windowed(16));
    server.receive(&[request(1, false), data(1, false, &[b'x'; 1000])].concat());
    assert_eq!(server.run().0.len(), 2, "the request and its data");
    server.receive(&[SETTINGS_ACK, &data(1, false, b"x")].concat());
    assert_eq!(server.run(), (vec![Seen::StreamError(1, flow)], WAIT));
}

/// A WINDOW_UPDATE goes to the peer only for bytes that the consumer released, so the peer can
/// never send more than the capacity that the consumer admitted (the design: transport windows
/// grant only capacity that the next owner can admit). A release while the peer has no credit
/// gives credit (RFC 9113, section 6.9.1), and the padding, which no consumer holds, comes back
/// too.
#[test]
fn a_window_grant_never_exceeds_the_capacity_that_the_consumer_admitted() {
    let mut server = Peer::acknowledged(windowed(1000));
    // A frame of 100 bytes in two regions: the consumer holds only the bytes that went up.
    let split = data(1, false, &[b'w'; 100]);
    server.receive(&[&request(1, false), &split[..59]].concat());
    assert_eq!(server.run().0[1..], [Seen::Data(1, vec![b'w'; 50], false)]);
    assert_eq!(server.release(1, 51), Err(Kind::Misuse), "50 bytes went up");
    server.receive(
        &[
            &split[59..],
            &data(1, false, &[b'x'; 500]),
            &data(1, false, &[b'y'; 400]),
        ]
        .concat(),
    );
    assert_eq!(server.run().0.len(), 3, "the rest of the data");
    assert_eq!(server.sent(), b"", "no credit before a release");
    // The peer has no credit, so the first release gives some, and no release gives more than its
    // bytes.
    let (mut released, mut granted) = (0, 0);
    for bytes in [50, 50, 900] {
        server.release(1, bytes).expect("the consumer holds the bytes");
        released += bytes;
        granted += grants(&server.sent(), 1).iter().sum::<u32>();
        assert!(granted > 0 && granted <= released, "{granted} for {released} bytes");
    }
    assert_eq!(server.release(1, 1), Err(Kind::Misuse), "the consumer holds no byte");
    // The peer's credit is 1000 - 1000 + the grants (RFC 9113, section 6.9.1). It can send that,
    // and no byte more.
    server.receive(&data(1, false, &vec![b'z'; granted as usize]));
    assert_eq!(server.run().1, WAIT);
    server.receive(&data(1, false, b"z"));
    assert_eq!(server.run().0, [Seen::StreamError(1, ErrorCode::FLOW_CONTROL_ERROR)]);
    // A frame of 1 byte of data and 999 bytes of padding and its pad length uses the window of a
    // new stream. The consumer holds 1 byte, so the 999 other bytes come back with no release.
    let mut server = Peer::acknowledged(windowed(1000));
    let padded = [&b"\xfex"[..], &[0; 254]].concat();
    let input = [
        request(1, false),
        frame(0x0, 0x8, 1, &padded),
        frame(0x0, 0x8, 1, &padded),
        frame(0x0, 0x8, 1, &padded),
        frame(0x0, 0x8, 1, &[&b"\xe6x"[..], &[0; 230]].concat()),
    ]
    .concat();
    server.receive(&input);
    assert_eq!(server.run().1, WAIT);
    let granted: u32 = grants(&server.sent(), 1).iter().sum();
    assert!(granted > 0 && granted <= 996, "{granted} bytes of padding");
}

/// The credit of discarded DATA returns to the connection window (RFC 9113, section 6.9), also when
/// the output queue is full at that time. The turn names the output too, so the host drives again
/// when the queue has room. Else the peer, which has no window left, and this end would each wait
/// for the other one.
#[test]
fn a_connection_credit_that_finds_a_full_output_queue_goes_out_after_it() {
    let mut server = Peer::acknowledged(LIMITS);
    server.receive(&plain_request(1, false));
    server.run();
    server
        .connection
        .reset(&mut server.outbound, 1, ErrorCode::CANCEL)
        .expect("the stream is open");
    server.sent();
    while server.connection.ping(&mut server.outbound, [0; 8]).is_ok() {}
    // The DATA of the stream that the server reset uses the complete connection window.
    for bytes in [16_384, 16_384, 16_384, 16_383] {
        server.receive(&data(1, false, &vec![0; bytes]));
    }
    assert_eq!(server.run(), (vec![], Progress::Blocked(Blocked::InputOrOutput)));
    server.sent();
    assert_eq!(server.run(), (vec![], WAIT));
    assert_eq!(grants(&server.sent(), 0), [65_535]);
}

/// A WINDOW_UPDATE that takes a window past 2^31 - 1 ends the stream with RST_STREAM
/// FLOW_CONTROL_ERROR, or the connection with GOAWAY FLOW_CONTROL_ERROR (RFC 9113, section
/// 6.9.1). A `SETTINGS_INITIAL_WINDOW_SIZE` that takes a window past it is a connection error
/// of the same code (section 6.9.2). A window of exactly 2^31 - 1 is valid.
#[test]
fn a_window_past_2_31_minus_1_gives_flow_control_error() {
    let flow = ErrorCode::FLOW_CONTROL_ERROR;
    let max = (1 << 31) - 1;
    let mut client = Peer::client();
    let stream = client.open(false);
    client.sent();
    client.receive(&[window_update(stream, max - 65_535), window_update(stream, 1)].concat());
    assert_eq!(client.run(), (vec![Seen::StreamError(stream, flow)], WAIT));
    assert_eq!(client.sent(), rst(stream, flow));
    client.receive(&window_update(0, max - 65_535 + 1));
    ended(client.run().1, Kind::Malformed);
    assert_eq!(client.sent(), goaway(0, flow));
    // A window of 65,535 + 1000, and then an initial window of 2^31 - 1.
    let mut client = Peer::client();
    let stream = client.open(false);
    client.sent();
    let settings = frame(0x4, 0, 0, &[&b"\x00\x04"[..], &max.to_be_bytes()].concat());
    client.receive(&[window_update(stream, 1000), settings].concat());
    let (events, progress) = client.run();
    assert_eq!(events, []);
    ended(progress, Kind::Malformed);
    assert_eq!(client.sent(), goaway(0, flow));
}

/// A sender sends DATA only within the stream window and the connection window, in frames of at
/// most 16,384 bytes (RFC 9113, sections 4.2 and 6.9.1). A smaller `SETTINGS_INITIAL_WINDOW_SIZE`
/// can make a window negative, and the sender then waits for a WINDOW_UPDATE that makes it
/// positive: the example of section 6.9.2. When the last byte of the chunk goes out, the drive
/// gives `Sent`. Until then, a second chunk or a trailer section refuses, so the body keeps its
/// order (section 8.1).
#[test]
fn data_waits_for_both_windows() {
    let mut client = Peer::client();
    let stream = client.open(false);
    client.sent();
    // The initial windows, 10,000 bytes, and 1 byte. Until its `Sent` event, no other chunk and
    // no trailer section can go before it.
    assert_eq!(client.send(stream, &[b'x'; 75_536], false), Ok(()));
    assert_eq!(client.send(stream, b"x", false), Err(Kind::Misuse));
    assert_eq!(client.section(stream, "x-t", "1", true), Err(Kind::Misuse));
    assert_eq!(client.run(), (vec![], WAIT));
    let lengths = payloads(&client.sent(), stream);
    assert!(lengths.iter().all(|&len| len <= 16_384), "{lengths:?}");
    assert_eq!(lengths.iter().sum::<usize>(), 65_535, "the initial windows");
    // The queue shows the progress of the chunk before its `Sent` event.
    assert_eq!(client.outbound.accepted().payload, 65_535);
    // Credit on the stream alone sends nothing: the connection window is empty.
    client.receive(&window_update(stream, 10_000));
    assert_eq!(client.run(), (vec![], WAIT));
    assert_eq!(client.sent(), b"");
    client.receive(&window_update(0, 100_000));
    assert_eq!(client.run(), (vec![], WAIT));
    assert_eq!(payloads(&client.sent(), stream), [10_000]);
    // An initial window of 16,384 makes the stream window 0 + 16,384 - 65,535 = -49,151.
    client.receive(&frame(0x4, 0, 0, b"\x00\x04\x00\x00\x40\x00"));
    assert_eq!(client.run().1, WAIT);
    assert_eq!(client.sent(), SETTINGS_ACK);
    client.receive(&window_update(stream, 49_151));
    assert_eq!(client.run(), (vec![], WAIT));
    assert_eq!(client.sent(), b"", "a window of 0");
    client.receive(&window_update(stream, 1));
    assert_eq!(client.run(), (vec![Seen::Sent(stream)], WAIT));
    assert_eq!(payloads(&client.sent(), stream), [1]);
    // An empty DATA frame with END_STREAM needs no credit (section 6.9.1).
    assert_eq!(client.send(stream, b"", true), Ok(()));
    assert_eq!(client.sent(), data(stream, true, b""));
    assert_eq!(client.outbound.accepted().payload, 75_536, "no frame header counts");
}

/// A larger `SETTINGS_INITIAL_WINDOW_SIZE` adds the difference to each stream window (RFC 9113,
/// section 6.9.2). A stream that used all of its window then sends the rest of its chunk with no
/// WINDOW_UPDATE on the stream.
#[test]
fn a_larger_initial_window_alone_lets_a_stream_with_no_window_send() {
    let mut client = Peer::client();
    let stream = client.open(false);
    client.sent();
    assert_eq!(client.send(stream, &[b'x'; 75_536], false), Ok(()));
    client.receive(&window_update(0, 100_000));
    assert_eq!(client.run(), (vec![], WAIT));
    let sent = payloads(&client.sent(), stream).iter().sum::<usize>();
    assert_eq!(sent, 65_535, "the initial stream window");
    // An initial window of 75,536 makes the stream window 0 + 75,536 - 65,535 = 10,001.
    client.receive(&frame(0x4, 0, 0, b"\x00\x04\x00\x01\x27\x10"));
    let applied = Settings {
        initial_window_size: 75_536,
        ..Settings::INITIAL
    };
    assert_eq!(client.run(), (vec![Seen::Settings(applied), Seen::Sent(stream)], WAIT));
    assert_eq!(payloads(&client.sent(), stream), [10_001]);
}

/// A message is a header section, DATA, and an optional trailer section that ends the stream. A
/// response can start with interim (1xx) responses. A trailer section with no END_STREAM, DATA
/// before the header section, and an interim response with END_STREAM are malformed: stream
/// errors of type PROTOCOL_ERROR (RFC 9113, sections 8.1 and 8.1.1). A sender cannot make these
/// messages.
#[test]
fn trailers_end_the_body_and_a_message_out_of_order_is_malformed() {
    let protocol = ErrorCode::PROTOCOL_ERROR;
    // `x-t: 1`, a literal with no indexing and a new name (RFC 7541, section 6.2.2).
    let trailer = b"\x00\x03x-t\x011";
    let mut server = Peer::server();
    server.receive(
        &[
            request(1, false),
            data(1, false, b"x"),
            frame(0x1, 0x5, 1, trailer),
            request(3, false),
            frame(0x1, 0x4, 3, trailer),
        ]
        .concat(),
    );
    assert_eq!(
        server.run(),
        (
            vec![
                Seen::Headers(1, false, lines(&C31_LINES)),
                Seen::Data(1, b"x".to_vec(), false),
                Seen::Trailers(1, lines(&[("x-t", "1")])),
                Seen::Headers(3, false, lines(&C31_LINES)),
                Seen::StreamError(3, protocol),
            ],
            WAIT
        )
    );
    assert_eq!(server.sent(), rst(3, protocol));
    // The sender: an interim response cannot end the stream, DATA waits for the final response,
    // and a trailer section must end the stream.
    assert_eq!(server.section(1, ":status", "103", true), Err(Kind::Misuse));
    assert_eq!(server.section(1, ":status", "103", false), Ok(()));
    assert_eq!(server.send(1, b"x", false), Err(Kind::Misuse));
    assert_eq!(server.section(1, ":status", "200", false), Ok(()));
    assert_eq!(server.section(1, "x-t", "1", false), Err(Kind::Misuse));
    assert_eq!(server.section(1, "x-t", "1", true), Ok(()));
    // The client: `:status: 103` is a literal with no indexing of the name of index 8, and
    // `:status: 200` is index 8 (RFC 7541, Appendix A).
    let interim = b"\x08\x03103";
    let mut client = Peer::client();
    let (one, three, five) = (client.open(true), client.open(true), client.open(true));
    client.receive(
        &[
            frame(0x1, 0x4, one, interim),
            frame(0x1, 0x4, one, b"\x88"),
            data(one, false, b"x"),
            frame(0x1, 0x5, one, trailer),
            data(three, false, b"x"),
            frame(0x1, 0x5, five, interim),
        ]
        .concat(),
    );
    assert_eq!(
        client.run(),
        (
            vec![
                Seen::Headers(one, false, lines(&[(":status", "103")])),
                Seen::Headers(one, false, lines(&[(":status", "200")])),
                Seen::Data(one, b"x".to_vec(), false),
                Seen::Trailers(one, lines(&[("x-t", "1")])),
                Seen::StreamError(three, protocol),
                Seen::StreamError(five, protocol),
            ],
            WAIT
        )
    );
}

/// A GOAWAY of the peer ends each stream of the endpoint above its last stream, and no new stream
/// opens (RFC 9113, section 6.8). The streams at or below it complete, and then the connection
/// sends its own GOAWAY and ends with no error. A later GOAWAY cannot raise the last stream: a
/// PROTOCOL_ERROR, as the lead decided (the rule of nghttp2).
#[test]
fn a_goaway_of_the_peer_drains_the_streams_at_or_below_its_last_stream() {
    let no_error = ErrorCode::NO_ERROR;
    for raise in [false, true] {
        let mut client = Peer::client();
        let streams = [client.open(false), client.open(false), client.open(false)];
        assert_eq!(streams, [1, 3, 5]);
        client.sent();
        client.receive(&goaway(3, no_error));
        assert_eq!(client.run(), (vec![Seen::GoAway(3, no_error)], WAIT));
        assert_eq!(client.send(5, b"x", true), Err(Kind::Misuse), "stream 5 ended");
        let refused = client.connection.open(&mut client.outbound, [].into_iter(), true);
        assert_eq!(refused.map_err(|error| error.kind()), Err(Kind::Overload));
        if raise {
            client.receive(&goaway(5, no_error));
            ended(client.run().1, Kind::Malformed);
            assert_eq!(client.sent(), goaway(0, ErrorCode::PROTOCOL_ERROR));
            continue;
        }
        for stream in [1, 3] {
            assert_eq!(client.send(stream, b"", true), Ok(()));
            client.receive(&frame(0x1, 0x5, stream, b"\x88"));
        }
        let (events, progress) = client.run();
        assert_eq!(events.len(), 2, "two responses");
        assert_eq!(progress, Progress::Terminal(Ok(())));
        assert!(
            client.sent().ends_with(&goaway(0, no_error)),
            "the GOAWAY of the client"
        );
    }
}

/// The shutdown of a server: a GOAWAY with the last stream 2^31 - 1 and a PING, and at the PING's
/// answer the GOAWAY with the last stream that went up (RFC 9113, section 6.8). A request in
/// flight before the answer is accepted, and a request after it is discarded with no reset. The
/// accepted streams complete, and then the connection ends with no error.
#[test]
fn a_server_shutdown_drains_accepted_streams_and_discards_later_ones() {
    let no_error = ErrorCode::NO_ERROR;
    let mut server = Peer::server();
    server.receive(&request(1, false));
    assert_eq!(server.run().0.len(), 1, "a request");
    server
        .connection
        .shutdown(&mut server.outbound)
        .expect("the queue has room");
    assert_eq!(
        server.sent(),
        [goaway((1 << 31) - 1, no_error), frame(0x6, 0, 0, b"shutdown")].concat()
    );
    server.receive(&[request(3, true), frame(0x6, 0x1, 0, b"shutdown"), request(5, true)].concat());
    assert_eq!(server.run(), (vec![Seen::Headers(3, true, lines(&C31_LINES))], WAIT));
    assert_eq!(server.sent(), goaway(3, no_error));
    assert_eq!(server.section(3, ":status", "200", true), Ok(()));
    assert_eq!(server.section(1, ":status", "200", true), Ok(()));
    server.receive(&data(1, true, b""));
    let (events, progress) = server.run();
    assert_eq!(events, [Seen::Data(1, Vec::new(), true)]);
    assert_eq!(progress, Progress::Terminal(Ok(())));
}

/// A flood of empty CONTINUATION frames ends at the block bound (RFC 9113, section 10.5). Each
/// CONTINUATION frame counts 9 bytes toward `limits.work`, so the 7,282nd empty frame takes the
/// block past 65,536 bytes (65,536 / 9 = 7,281.8), and the connection ends with
/// COMPRESSION_ERROR, the error of a block that it does not decode (section 4.3). The flood
/// allocates nothing and keeps no charge.
#[test]
fn a_continuation_flood_ends_at_the_block_bound() {
    let mut server = Peer::server();
    let available = server.budget.available();
    // A HEADERS frame with an empty fragment and no END_HEADERS, and empty CONTINUATION frames.
    let empty = frame(0x9, 0, 1, b"");
    server.receive(&[frame(0x1, 0, 1, b""), empty.repeat(100_000)].concat());
    let ((events, progress), count) = allocations(|| server.flood());
    assert_eq!(count, 0);
    assert_eq!(events, 0);
    ended(progress, Kind::Overload);
    assert_eq!(server.budget.available(), available);
    assert_eq!(server.unread(), (100_000 - 7_282) * 9);
    assert_eq!(server.sent(), goaway(0, ErrorCode::COMPRESSION_ERROR));
}

/// A peer that sends PING and SETTINGS frames at line rate and reads nothing (the PING flood and
/// the SETTINGS flood of CVE-2019-9512 and CVE-2019-9515) gets the answers that the frame slot holds,
/// 16 KiB, and one more, which waits in the connection. Then the connection reads no frame. `new`
/// charged the slot and the output queue and took their memory, so the flood charges and allocates
/// nothing. When the peer reads, each frame gets its answer in its order (RFC 9113, sections 6.5.3 and
/// 6.7).
#[test]
fn an_answer_flood_from_a_peer_that_does_not_read_stops_at_the_frame_slot() {
    let mut server = Peer::acknowledged(LIMITS);
    let available = server.budget.available();
    let ping = frame(0x6, 0, 0, b"12345678");
    // SETTINGS_INITIAL_WINDOW_SIZE of 65,535, its initial value.
    let settings = frame(0x4, 0, 0, b"\x00\x04\x00\x00\xff\xff");
    server.receive(&[ping, settings].concat().repeat(10_000));
    let ((events, progress), count) = allocations(|| server.flood());
    assert_eq!(count, 0, "allocations");
    assert_eq!(progress, Progress::Blocked(Blocked::Output));
    // A PING frame of 17 bytes and a SETTINGS frame of 15 bytes get 26 bytes of answers.
    let held = server.outbound.outstanding().bytes;
    assert!((16_000..=16_384).contains(&held), "{held} bytes of answers");
    assert!(events <= 16_384 / 26 + 1, "{events} SETTINGS frames");
    assert!(server.unread() >= (10_000 - 16_384 / 26 - 1) * 32);
    assert_eq!(server.budget.available(), available);
    let pong = frame(0x6, 0x1, 0, b"12345678");
    let mut sent = Vec::new();
    loop {
        sent.extend(server.sent());
        if server.flood().1 == WAIT {
            break;
        }
    }
    sent.extend(server.sent());
    assert_eq!(sent, [pong, SETTINGS_ACK.to_vec()].concat().repeat(10_000));
}

/// Each control flood at line rate, from a peer that reads each answer (RFC 9113, section 10.5):
/// 10,000 frames of one kind. The empty frames are the flood of CVE-2019-9518. A PRIORITY_UPDATE
/// of an idle stream takes the place of the update before it (RFC 9218, section 7). Each frame counts
/// toward the frame limit of the turn, 1024. An event ends the turn, and an answer that finds no room
/// in the frame slot of 16 KiB ends it too. The flood keeps its state at the charges of `new`: it charges
/// nothing, and allocates only the list of the priorities of idle streams. Each PING and SETTINGS frame
/// gets its answer, and no other frame gets one.
#[test]
fn each_control_flood_keeps_the_charges_of_new_and_the_frame_limit_of_each_turn() {
    let ping = frame(0x6, 0, 0, b"12345678");
    // SETTINGS_INITIAL_WINDOW_SIZE of 65,535, its initial value.
    let settings = frame(0x4, 0, 0, b"\x00\x04\x00\x00\xff\xff");
    let pong = frame(0x6, 0x1, 0, b"12345678");
    // Each flood: its frame, the most frames of one turn, and the answer to each frame.
    let floods: [(&str, Vec<u8>, usize, &[u8]); 10] = [
        ("PING", ping, 16_384 / 17 + 1, &pong),
        ("SETTINGS", settings, 1, SETTINGS_ACK),
        ("WINDOW_UPDATE on the connection", window_update(0, 1), 1024, b""),
        ("WINDOW_UPDATE on a closed stream", window_update(1, 1), 1024, b""),
        ("PRIORITY on an idle stream", priority(5), 1024, b""),
        ("empty DATA on an open stream", data(3, false, b""), 1024, b""),
        ("a frame of an unknown type", frame(0xfa, 0, 0, b""), 1024, b""),
        (
            "PRIORITY_UPDATE of an open stream",
            priority_update(3, b"u=1, i"),
            1024,
            b"",
        ),
        (
            "PRIORITY_UPDATE of an idle stream",
            priority_update(5, b"u=1"),
            1024,
            b"",
        ),
        (
            "PRIORITY_UPDATE that does not parse",
            priority_update(3, b"u=1,"),
            1024,
            b"",
        ),
    ];
    for (flood, bytes, most, answer) in floods {
        let mut server = Peer::acknowledged(LIMITS);
        // Stream 3 opens, so stream 1 is closed (RFC 9113, section 5.1.1).
        server.receive(&request(3, false));
        assert_eq!(server.run().0.len(), 1, "{flood}: a request");
        let available = server.budget.available();
        server.receive(&bytes.repeat(10_000));
        let (mut sent, mut allocated) = (Vec::new(), 0);
        while server.unread() > 0 {
            let before = server.unread();
            let (progress, count) = allocations(|| {
                server
                    .connection
                    .drive(&mut server.inbound, &mut server.outbound, NOW)
                    .1
                    .progress
            });
            allocated += count;
            assert!(
                progress != WAIT || server.unread() == 0,
                "{flood}: the connection waits with unread frames"
            );
            let read = (before - server.unread()) / bytes.len();
            assert!(read <= most, "{flood}: {read} frames in one turn");
            sent.extend(server.sent());
        }
        assert!(allocated <= 1, "{flood}: {allocated} allocations");
        assert_eq!(server.drive(), (None, WAIT), "{flood}");
        sent.extend(server.sent());
        assert_eq!(sent, answer.repeat(10_000), "{flood}");
        assert_eq!(server.budget.available(), available, "{flood}");
    }
}

/// A connection that waits for a free slot reads nothing behind the HEADERS frame of the new
/// stream: a PING after it waits too. When the handler of the reset stream ends, the connection
/// takes the new stream, and then answers the PING (RFC 9113, section 6.7).
#[test]
fn a_connection_that_waits_for_a_slot_goes_on_after_a_close() {
    let limits = Limits {
        settings: Settings {
            max_concurrent_streams: 1,
            ..SETTINGS
        },
        ..LIMITS
    };
    let mut server = Peer::acknowledged(limits);
    let ping = frame(0x6, 0, 0, b"12345678");
    server.receive(&[request(1, false), rst(1, ErrorCode::CANCEL), request(3, true), ping].concat());
    let (events, progress) = server.run();
    assert_eq!(events.len(), 2, "the request and its reset");
    assert_eq!(events[1], Seen::Reset(1, ErrorCode::CANCEL));
    assert_eq!(progress, Progress::Blocked(Blocked::Streams));
    assert_eq!(server.sent(), b"", "the PING waits");
    server.connection.close(1).expect("a reset holds the slot");
    assert_eq!(server.run(), (vec![Seen::Headers(3, true, lines(&C31_LINES))], WAIT));
    assert_eq!(server.sent(), frame(0x6, 0x1, 0, b"12345678"));
}

/// A stream that the application ends frees its slot at once, with no `close`: a stream whose two
/// sides sent END_STREAM, and a stream that the application resets. `close` refuses each of them,
/// because no reset holds their slots.
#[test]
fn a_stream_that_the_application_ends_frees_its_slot_at_once() {
    let limits = Limits {
        settings: Settings {
            max_concurrent_streams: 1,
            ..SETTINGS
        },
        ..LIMITS
    };
    let mut server = Peer::acknowledged(limits);
    server.receive(&request(1, true));
    assert_eq!(server.run().0.len(), 1, "a request");
    assert_eq!(server.section(1, ":status", "200", true), Ok(()));
    server.receive(&request(3, false));
    assert_eq!(server.run(), (vec![Seen::Headers(3, false, lines(&C31_LINES))], WAIT));
    server
        .connection
        .reset(&mut server.outbound, 3, ErrorCode::CANCEL)
        .expect("the queue has room");
    server.receive(&request(5, true));
    assert_eq!(server.run(), (vec![Seen::Headers(5, true, lines(&C31_LINES))], WAIT));
    for stream in [1, 3] {
        let closed = server.connection.close(stream).map_err(|error| error.kind());
        assert_eq!(closed, Err(Kind::Misuse), "stream {stream}");
    }
}

/// Drives `server` until it waits or ends, and gives the last progress. It adds the stream of
/// each `Headers` event (each handler start) to `started`, and of each reset to `reset`.
fn starts(server: &mut Peer, started: &mut Vec<u32>, reset: &mut Vec<u32>) -> Progress {
    for _ in 0..100_000 {
        let (event, turn) = server.connection.drive(&mut server.inbound, &mut server.outbound, NOW);
        match (event, turn.progress) {
            (Some(Event::Headers { stream, message, .. }), _) => {
                started.push(stream);
                server.connection.recycle(message.unwrap());
            }
            (Some(Event::Reset { stream, .. } | Event::StreamError { stream, .. }), _) => reset.push(stream),
            (Some(_), _) | (None, Progress::Pending) => {}
            (None, progress) => return progress,
        }
    }
    panic!("the connection makes no progress")
}

/// Rapid reset (CVE-2023-44487): a client opens streams and resets them at line rate. A stream
/// that a reset ended keeps its slot until the application closes it, when its handler ends, so
/// the handlers in flight never pass `max_concurrent_streams`, 100: the rule of Go. The client can
/// also make the server reset its streams with a stream error (MadeYouReset, CVE-2025-8671). In
/// each flood, the client resets streams 1, 5, 9, and so on with RST_STREAM. It makes the server
/// reset streams 3, 7, 11, and so on with one form of the attack, which has its RFC 9113 code:
///
/// - A WINDOW_UPDATE of 0: PROTOCOL_ERROR (section 6.9).
/// - DATA after END_STREAM, on a half-closed (remote) stream: STREAM_CLOSED (section 5.1).
/// - HEADERS after END_STREAM, on a half-closed (remote) stream: STREAM_CLOSED (section 5.1).
/// - A WINDOW_UPDATE that takes the stream window past 2^31 - 1: FLOW_CONTROL_ERROR (section
///   6.9.1).
///
/// The client is within its limit, so the server refuses no stream: its input waits for a free
/// slot. A stream of the flood allocates nothing of its own: its record has its place in the lists, which `new`
/// charged, and its head takes the memory of the head before it. Its header blocks insert no entry, so the dynamic
/// table takes no room: the growth of the table has tests of its own.
#[test]
fn a_rapid_reset_flood_starts_no_more_handlers_than_the_stream_limit() {
    /// The request on a stream, and the frame after it.
    type Frames = fn(u32) -> Vec<u8>;
    // Each form: its name, its frames, and the code of the stream error.
    let forms: [(&str, Frames, ErrorCode); 4] = [
        (
            "WINDOW_UPDATE of 0",
            |stream| [plain_request(stream, false), window_update(stream, 0)].concat(),
            ErrorCode::PROTOCOL_ERROR,
        ),
        (
            "DATA after END_STREAM",
            |stream| [plain_request(stream, true), data(stream, false, b"x")].concat(),
            ErrorCode::STREAM_CLOSED,
        ),
        (
            "HEADERS after END_STREAM",
            |stream| [plain_request(stream, true), plain_request(stream, true)].concat(),
            ErrorCode::STREAM_CLOSED,
        ),
        (
            "a stream window past 2^31 - 1",
            |stream| [plain_request(stream, false), window_update(stream, (1 << 31) - 1)].concat(),
            ErrorCode::FLOW_CONTROL_ERROR,
        ),
    ];
    for (form, error, code) in forms {
        let mut server = Peer::acknowledged(LIMITS);
        let available = server.budget.available();
        let flood: Vec<u8> = (0..10_000)
            .flat_map(|n: u32| {
                let stream = 2 * n + 1;
                if n.is_multiple_of(2) {
                    [plain_request(stream, false), rst(stream, ErrorCode::CANCEL)].concat()
                } else {
                    error(stream)
                }
            })
            .collect();
        server.receive(&flood);
        let (mut started, mut reset) = (Vec::with_capacity(10_000), Vec::with_capacity(10_000));
        let (progress, count) = allocations(|| starts(&mut server, &mut started, &mut reset));
        let first: Vec<u32> = (0..100).map(|n| 2 * n + 1).collect();
        assert_eq!(started, first, "{form}: the handler starts");
        assert_eq!(reset, first, "{form}");
        assert_eq!(progress, Progress::Blocked(Blocked::Streams), "{form}");
        // The lists double their space from 2 places to 100, in 7 steps.
        assert!(count < first.len() as u64, "{form}: {count} allocations");
        assert_eq!(server.budget.available(), available, "{form}");
        // The server reset each second stream with the code of the form.
        let errors: Vec<u8> = (0..50).flat_map(|n| rst(4 * n + 3, code)).collect();
        assert_eq!(server.sent(), errors, "{form}");
        // The handler of stream 1 ends, so exactly one more handler starts, and its stream resets.
        assert_eq!(server.connection.close(1).map_err(|error| error.kind()), Ok(()));
        assert_eq!(
            server.connection.close(1).map_err(|error| error.kind()),
            Err(Kind::Misuse)
        );
        let mut held = reset.split_off(1);
        reset.clear();
        started.clear();
        let progress = starts(&mut server, &mut started, &mut reset);
        assert_eq!(
            (&started[..], &reset[..], progress),
            (&[201][..], &[201][..], Progress::Blocked(Blocked::Streams)),
            "{form}"
        );
        // Each handler ends when its stream resets: the flood goes on, at most 100 handlers at a
        // time, and each stream gets its handler.
        held.append(&mut reset);
        let mut handled = 101;
        loop {
            for stream in held.drain(..) {
                server.connection.close(stream).expect("a reset holds the slot");
            }
            server.sent();
            started.clear();
            let progress = starts(&mut server, &mut started, &mut held);
            assert!(started.len() <= 100, "{form}: {} handlers in flight", started.len());
            assert_eq!(started, held, "{form}");
            handled += started.len();
            if progress == WAIT {
                break;
            }
        }
        assert_eq!(handled, 10_000, "{form}");
    }
}

/// DATA frames leave half of the output queue free, and 1 KiB of the frame slot. So the
/// calls of the application between two drives find room while bodies wait (the design: reserved
/// progress for essential control). Four responses of 1 MiB, or 97 responses of 1 KiB, wait for a
/// transport that takes 4 regions before each drive. After each drive, a `release` that gives back a
/// stream window with two WINDOW_UPDATE frames, a response header section, and a reset each succeed.
#[test]
fn calls_between_drives_find_room_while_bodies_wait() {
    for (bodies, len) in [(4, 1 << 20), (97, 1024)] {
        let mut server = Peer::acknowledged(LIMITS);
        // The client raises its windows: an initial window of 2^20, and 2^24 on the connection.
        let mut input = [frame(0x4, 0, 0, b"\x00\x04\x00\x10\x00\x00"), window_update(0, 1 << 24)].concat();
        let mut ids = (1..).step_by(2);
        let streams: Vec<u32> = ids.by_ref().take(bodies).collect();
        for &stream in &streams {
            input.extend(request(stream, true));
        }
        let [upload, open, left] = [(); 3].map(|()| ids.next().expect("a stream"));
        // `upload` fills its receive window of 65,535 bytes, and the connection window.
        input.extend(request(upload, false));
        for len in [16_384, 16_384, 16_384, 16_383] {
            input.extend(data(upload, false, &vec![b'x'; len]));
        }
        input.extend([request(open, true), request(left, true)].concat());
        server.receive(&input);
        assert_eq!(server.run().1, WAIT);
        server.sent();
        for stream in streams {
            assert_eq!(server.section(stream, ":status", "200", false), Ok(()));
            assert_eq!(server.send(stream, &vec![b'y'; len], true), Ok(()));
        }
        for call in ["release", "headers", "reset"] {
            for _ in 0..4 {
                let Some(output) = server.outbound.submit() else {
                    break;
                };
                server
                    .outbound
                    .ack(output.id, output.region.initialized())
                    .expect("the output is outstanding");
            }
            let (_, progress) = server.run();
            assert_eq!(progress, Progress::Blocked(Blocked::InputOrOutput), "the bodies wait");
            let result = match call {
                "release" => server.release(upload, 65_535),
                "headers" => server.section(open, ":status", "200", true),
                _ => server
                    .connection
                    .reset(&mut server.outbound, left, ErrorCode::CANCEL)
                    .map_err(|error| error.kind()),
            };
            assert_eq!(result, Ok(()), "{call}");
        }
    }
}

/// The bytes that the link of the multiplexing tests carries in each direction in each round.
const LINK: usize = 16 * 1024;

/// The streams of the multiplexing tests, and the bytes of the body of each.
const STREAMS: usize = 100;
const BODY: usize = 128 * 1024;

/// The endpoint that sends the bodies of a multiplexing test.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Bodies {
    /// The server sends 100 responses.
    Responses,
    /// The client sends 100 requests with bodies.
    Requests,
}

/// A client and a server on a link that carries `LINK` bytes in each direction in each round,
/// with `STREAMS` streams of a body of `BODY` bytes. The consumer of each body releases each byte
/// at once, except the consumer of stream 1, which releases nothing.
struct Multiplex {
    client: Peer,
    server: Peer,
    bodies: Bodies,
    /// The body of stream 1. Only this owner and the views of the engine keep it.
    stalled: Arc<[u8]>,
    /// The bodies of the other streams: views of one region.
    body: Lease,
    /// The bytes that the consumer of each stream received, at index (stream - 1) / 2.
    received: Vec<usize>,
    /// The round in which each body ended.
    ended: Vec<Option<usize>>,
    /// The bytes that the link carried from the sender of the bodies, and in the last round to it.
    wire: Vec<u8>,
    back: Vec<u8>,
    round: usize,
}

impl Multiplex {
    /// The consumer of the bodies has a connection window of `connection_window`, and each stream
    /// a window of 65,535, the initial value of RFC 9113.
    fn new(bodies: Bodies, connection_window: u32) -> Self {
        Self::with_priorities(bodies, connection_window, |_| None)
    }

    /// As [`new`](Self::new), with the `priority` field of `priority(stream)` in each request
    /// that has one.
    fn with_priorities(bodies: Bodies, connection_window: u32, priority: impl Fn(u32) -> Option<Priority>) -> Self {
        let receiver = Limits {
            connection_window,
            ..LIMITS
        };
        let (client_limits, server_limits) = match bodies {
            Bodies::Responses => (receiver, LIMITS),
            Bodies::Requests => (LIMITS, receiver),
        };
        // Room for the HEADERS frame of each stream at once.
        let mut multiplex = Self {
            client: Peer::with_queue(Role::Client, client_limits, 256),
            server: Peer::with_queue(Role::Server, server_limits, 256),
            bodies,
            stalled: Arc::from(vec![b'1'; BODY]),
            body: Lease::from(vec![b'x'; BODY]),
            received: vec![0; STREAMS],
            ended: vec![None; STREAMS],
            wire: Vec::new(),
            back: Vec::new(),
            round: 0,
        };
        for n in 0..STREAMS {
            let id = u32::try_from(2 * n + 1).expect("a stream");
            let stream = match priority(id) {
                Some(priority) => {
                    let field = priority.field();
                    let line = FieldLine::new(field.name(), field.value());
                    multiplex.client.open_with(&[line], bodies == Bodies::Responses)
                }
                None => multiplex.client.open(bodies == Bodies::Responses),
            };
            assert_eq!(stream as usize, 2 * n + 1);
            if bodies == Bodies::Requests {
                let chunk = multiplex.chunk(stream);
                let client = &mut multiplex.client;
                let given = client.connection.data(&mut client.outbound, stream, chunk, true);
                assert_eq!(given.map_err(|error| error.kind()), Ok(()));
            }
        }
        multiplex
    }

    /// The body of `stream`.
    fn chunk(&self, stream: u32) -> Lease {
        if stream == 1 {
            Lease::from_owner(Arc::clone(&self.stalled), BODY).unwrap()
        } else {
            self.body.clone()
        }
    }

    /// One round: the link carries the bytes of the sender of the bodies, the other endpoint
    /// reads them and answers, and the link carries its answers back. Gives whether the link
    /// carried a byte.
    fn round(&mut self) -> bool {
        self.round += 1;
        let forward = match self.bodies {
            Bodies::Responses => carry(&mut self.server, &mut self.client),
            Bodies::Requests => carry(&mut self.client, &mut self.server),
        };
        let receiver = self.receiver();
        self.serve(receiver);
        self.back = match self.bodies {
            Bodies::Responses => carry(&mut self.client, &mut self.server),
            Bodies::Requests => carry(&mut self.server, &mut self.client),
        };
        self.serve(match receiver {
            Role::Client => Role::Server,
            Role::Server => Role::Client,
        });
        let moved = !forward.is_empty() || !self.back.is_empty();
        self.wire.extend(forward);
        moved
    }

    /// The endpoint that receives the bodies.
    const fn receiver(&self) -> Role {
        match self.bodies {
            Bodies::Responses => Role::Client,
            Bodies::Requests => Role::Server,
        }
    }

    /// Drives the endpoint of `role` until it waits, and acts on its events: the consumer counts
    /// and releases DATA, and a server answers each request of `Bodies::Responses` with its body.
    /// At the reset of a stream, its handler ends at once, and its consumer releases what it
    /// holds.
    fn serve(&mut self, role: Role) {
        let consumer = role == self.receiver();
        let peer = match role {
            Role::Client => &mut self.client,
            Role::Server => &mut self.server,
        };
        let (events, progress) = peer.run();
        assert_matches!(progress, Progress::Blocked(_), "{role:?}");
        let mut requests = Vec::new();
        for event in events {
            match event {
                Seen::Data(stream, data, end_stream) => {
                    let index = (stream as usize - 1) / 2;
                    self.received[index] += data.len();
                    if stream != 1 {
                        let bytes = u32::try_from(data.len()).expect("a frame");
                        assert_eq!(peer.release(stream, bytes), Ok(()));
                    }
                    if end_stream {
                        self.ended[index] = Some(self.round);
                    }
                }
                Seen::Headers(stream, true, _) if role == Role::Server => requests.push(stream),
                Seen::Reset(stream, ErrorCode::CANCEL) => {
                    let held = if consumer && stream == 1 { self.received[0] } else { 0 };
                    if held > 0 {
                        let held = u32::try_from(held).expect("a window");
                        assert_eq!(peer.release(stream, held), Ok(()));
                    }
                    assert_eq!(peer.connection.close(stream).map_err(|error| error.kind()), Ok(()));
                }
                Seen::Settings(_) | Seen::Headers(..) | Seen::Sent(_) => {}
                other => panic!("{role:?}: {other:?}"),
            }
        }
        // A server answers the requests of one drive together, so that each body is in the ring
        // before the first visit.
        for stream in requests {
            assert_eq!(self.server.section(stream, ":status", "200", false), Ok(()));
            let chunk = self.chunk(stream);
            let server = &mut self.server;
            let given = server.connection.data(&mut server.outbound, stream, chunk, true);
            assert_eq!(given.map_err(|error| error.kind()), Ok(()));
        }
    }
}

/// Carries at most `LINK` bytes of the output of `from` to the input of `to`, as one region, and
/// gives them.
fn carry(from: &mut Peer, to: &mut Peer) -> Vec<u8> {
    let mut bytes = Vec::new();
    while bytes.len() < LINK
        && let Some(output) = from.outbound.submit()
    {
        let len = output.region.initialized().min(LINK - bytes.len());
        bytes.extend_from_slice(&output.region.bytes()[..len]);
        from.outbound.ack(output.id, len).expect("the output is outstanding");
    }
    if !bytes.is_empty() {
        to.receive(&bytes);
    }
    bytes
}

/// A slow consumer holds back only its own stream (the design: slow body isolation), for each
/// sender of bodies. 100 streams carry a body of 128 KiB each, and the consumer of stream 1
/// releases nothing. The consumer has a connection window of 2 x 65,535: the rule of the
/// multiplexing page for one stalled consumer, (1 + 1) x the stream window.
///
/// - Stream 1 holds back only itself: its consumer gets 65,535 bytes, its initial window (RFC
///   9113, section 6.9.2), and no more.
/// - Each other stream ends at the rate of the link within 2%: by the round in which the link has
///   carried the DATA frames of all streams, each payload with its 9-byte header in frames of at
///   most 16,384 bytes.
/// - Between two DATA frames of a stream, no other stream sends two: a client sends its request
///   bodies in turn, one DATA frame for each visit, and a server sends the responses of requests
///   with no priority one at a time, in the order of their streams (RFC 9218, section 10).
///
/// A scheduler with one shared queue of chunks waits behind the chunk of stream 1, and the other
/// streams never end.
#[test]
fn a_stalled_consumer_holds_back_only_its_own_stream() {
    let frames_per_body = BODY.div_ceil(16_384);
    let wire = (STREAMS - 1) * (BODY + 9 * frames_per_body) + 65_535 + 9 * 65_535_usize.div_ceil(16_384);
    let rounds = wire.div_ceil(LINK) * 102 / 100;
    for bodies in [Bodies::Responses, Bodies::Requests] {
        let mut multiplex = Multiplex::new(bodies, 2 * 65_535);
        while multiplex.round < rounds && multiplex.ended[1..].contains(&None) {
            multiplex.round();
        }
        assert_eq!(multiplex.received[0], 65_535, "{bodies:?}: the window of stream 1");
        assert_eq!(multiplex.ended[0], None, "{bodies:?}");
        for (index, ended) in multiplex.ended.iter().enumerate().skip(1) {
            assert!(
                ended.is_some_and(|round| round <= rounds),
                "{bodies:?}: stream {} ended at {ended:?}, after round {rounds}",
                2 * index + 1
            );
        }
        // Between two DATA frames of a stream, each other stream sends at most one. A client
        // sends the preface first.
        let wire = multiplex
            .wire
            .strip_prefix(PREFACE.as_slice())
            .unwrap_or(&multiplex.wire);
        let order: Vec<u32> = frames(wire)
            .into_iter()
            .filter(|(kind, ..)| *kind == 0x0)
            .map(|(_, stream, _)| stream)
            .collect();
        let mut last = vec![None; STREAMS];
        for (at, &stream) in order.iter().enumerate() {
            let index = (stream as usize - 1) / 2;
            if let Some(before) = last[index] {
                let mut between = [false; STREAMS];
                for &other in &order[before + 1..at] {
                    let other = (other as usize - 1) / 2;
                    assert!(!between[other], "{bodies:?}: two frames of stream {}", 2 * other + 1);
                    between[other] = true;
                }
            }
            last[index] = Some(at);
        }
    }
}

/// The limit of the multiplexing page: with a connection window of one stream window, 65,535,
/// the stalled consumer holds the whole connection window, so the other streams stop and the
/// link carries nothing. The cancel of the stalled stream frees its charge, and the connection
/// goes on (the design: H2 cancellation ends the affected stream), when either endpoint cancels.
/// The server drops the rest of the body of stream 1, and the consumer releases its 65,535 bytes,
/// so they come back in one WINDOW_UPDATE on the connection. Then each other stream ends.
#[test]
fn a_stalled_consumer_that_holds_the_connection_window_stops_the_others_until_its_cancel() {
    for canceller in [Role::Client, Role::Server] {
        let mut multiplex = Multiplex::new(Bodies::Responses, 65_535);
        for _ in 0..10_000 {
            if !multiplex.round() {
                break;
            }
        }
        assert!(!multiplex.round(), "the link carries nothing");
        assert_eq!(multiplex.received[0], 65_535, "the window of stream 1");
        assert_eq!(multiplex.ended, vec![None; STREAMS], "no body ends");
        match canceller {
            Role::Client => {
                let client = &mut multiplex.client;
                let reset = client.connection.reset(&mut client.outbound, 1, ErrorCode::CANCEL);
                assert_eq!(reset.map_err(|error| error.kind()), Ok(()));
                assert_eq!(client.release(1, 65_535), Ok(()));
            }
            Role::Server => {
                let server = &mut multiplex.server;
                let reset = server.connection.reset(&mut server.outbound, 1, ErrorCode::CANCEL);
                assert_eq!(reset.map_err(|error| error.kind()), Ok(()));
                assert_eq!(Arc::strong_count(&multiplex.stalled), 1, "the server dropped the body");
            }
        }
        assert!(multiplex.round());
        assert_eq!(grants(&multiplex.back, 0), [65_535], "{canceller:?}");
        assert_eq!(Arc::strong_count(&multiplex.stalled), 1, "the server dropped the body");
        for _ in 0..10_000 {
            if !multiplex.ended[1..].contains(&None) {
                break;
            }
            assert!(multiplex.round(), "{canceller:?}: the connection goes on");
        }
        assert!(
            !multiplex.ended[1..].contains(&None),
            "{canceller:?}: each other body ends"
        );
    }
}

/// A PRIORITY_UPDATE (RFC 9218, figure 1): on stream 0, the prioritized stream, and the value.
fn priority_update(prioritized: u32, value: &[u8]) -> Vec<u8> {
    frame(0x10, 0, 0, &[&prioritized.to_be_bytes()[..], value].concat())
}

/// A request on `stream` with the block of RFC 7541, C.3.1, and a `priority` field line for each
/// of `values`, as literals with no indexing and a new name (RFC 7541, section 6.2.2).
fn prioritized(stream: u32, values: &[&[u8]]) -> Vec<u8> {
    let mut block = C31.to_vec();
    for value in values {
        block.extend_from_slice(b"\x00\x08priority");
        block.push(u8::try_from(value.len()).expect("a short value"));
        block.extend_from_slice(value);
    }
    frame(0x1, 0x5, stream, &block)
}

/// The body of each response of the priority tests: 3 DATA frames of 16,384 bytes.
const FRAMES: usize = 3;

/// The streams of the DATA frames of a server, in their order. It reads `input`: a connection
/// window of 1 MiB, and then requests and frames. It answers each request with a body of
/// [`FRAMES`] frames, and then reads `later` before its next drive sends the bodies.
fn order(input: &[Vec<u8>], later: &[u8]) -> Vec<u32> {
    let mut server = Peer::server();
    server.receive(&[window_update(0, (1 << 20) - 65_535), input.concat()].concat());
    let (events, progress) = server.run();
    assert_eq!(progress, WAIT);
    let streams: Vec<u32> = events
        .iter()
        .filter_map(|event| match *event {
            Seen::Headers(stream, ..) => Some(stream),
            _ => None,
        })
        .collect();
    server.sent();
    for &stream in &streams {
        assert_eq!(server.section(stream, ":status", "200", false), Ok(()));
        assert_eq!(server.send(stream, &[b'x'; FRAMES * 16_384], true), Ok(()));
    }
    if !later.is_empty() {
        server.receive(later);
    }
    assert_eq!(server.run().1, WAIT);
    frames(&server.sent())
        .into_iter()
        .filter(|(kind, ..)| *kind == 0x0)
        .map(|(_, stream, payload)| {
            assert_eq!(payload.len(), 16_384, "stream {stream}");
            stream
        })
        .collect()
}

/// Each of `streams`, [`FRAMES`] times: one stream after the other.
fn one_by_one(streams: &[u32]) -> Vec<u32> {
    streams.iter().flat_map(|&stream| [stream; FRAMES]).collect()
}

/// A server sends the responses of a higher urgency first, the incremental responses of one
/// urgency in turn, one frame each, and the others one at a time, in the order of their streams
/// (RFC 9218, section 10). The responses that are not incremental share one turn with each
/// incremental response of their urgency, so neither starves (the decision of N212). A request
/// with no signal has urgency 3 and is not incremental (section 4). A value that does not parse,
/// and a parameter out of its range, keep the defaults, and the lines of one field are one value
/// (RFC 9651, section 4.2). Each response is ready before the first frame goes, so only the
/// scheduler decides the order.
#[test]
fn responses_go_by_urgency_and_share_the_connection_only_when_incremental() {
    let cases = [
        (
            "a higher urgency first",
            vec![prioritized(1, &[b"u=5"]), prioritized(3, &[b"u=1"])],
            one_by_one(&[3, 1]),
        ),
        (
            "two incremental responses in turn",
            vec![prioritized(1, &[b"u=3, i"]), prioritized(3, &[b"i"])],
            [1, 3].repeat(FRAMES),
        ),
        (
            "two responses of requests with no signal in order",
            vec![request(1, true), request(3, true)],
            one_by_one(&[1, 3]),
        ),
        (
            "the others of an urgency share one turn",
            vec![request(1, true), prioritized(3, &[b"i"]), request(5, true)],
            [[1, 3].repeat(FRAMES), vec![5; FRAMES]].concat(),
        ),
        (
            "a value that does not parse",
            vec![request(1, true), prioritized(3, &[b"u=0,"])],
            one_by_one(&[1, 3]),
        ),
        (
            "an urgency out of its range",
            vec![request(1, true), prioritized(3, &[b"u=8"])],
            one_by_one(&[1, 3]),
        ),
        (
            "two lines of one field",
            vec![prioritized(1, &[b"i"]), prioritized(3, &[b"u=1", b"i"])],
            one_by_one(&[3, 1]),
        ),
        (
            "two lines of one field that do not join",
            vec![request(1, true), prioritized(3, &[b"u=1", b""])],
            one_by_one(&[1, 3]),
        ),
    ];
    for (case, input, expected) in cases {
        assert_eq!(order(&input, b""), expected, "{case}");
    }
}

/// A PRIORITY_UPDATE changes the order of a stream whose response waits, and the update of an
/// idle stream applies when the stream opens, also over its `priority` field (RFC 9218, section
/// 7). The update before the request of stream 5 and the update of stream 3 each come before the
/// first frame of the bodies.
#[test]
fn a_priority_update_changes_the_order_of_a_waiting_response() {
    let both = [request(1, true), request(3, true)];
    assert_eq!(order(&both, &priority_update(3, b"u=0")), one_by_one(&[3, 1]));
    // The latest signal wins: the update moves stream 3 back after the urgency of its field.
    let input = [request(1, true), prioritized(3, &[b"u=0"])];
    assert_eq!(order(&input, &priority_update(3, b"u=6")), one_by_one(&[1, 3]));
    let early = [
        priority_update(5, b"u=0"),
        request(1, true),
        request(3, true),
        prioritized(5, &[b"u=7"]),
    ];
    assert_eq!(order(&early, b""), one_by_one(&[5, 1, 3]));
    // An update that does not parse changes nothing.
    assert_eq!(order(&both, &priority_update(3, b"u=0;")), one_by_one(&[1, 3]));
}

/// The application of a server chooses the priority of a response, and the scheduler orders the
/// stream by it from the next frame (RFC 9218, section 8). A client asks for a priority with
/// PRIORITY_UPDATE instead, and a server sends none.
#[test]
fn the_application_of_a_server_chooses_a_priority() {
    let mut server = Peer::server();
    server.receive(&[request(1, true), request(3, true)].concat());
    assert_eq!(server.run().0.len(), 2, "two requests");
    server.sent();
    let urgent = Priority {
        urgency: Urgency::HIGHEST,
        incremental: false,
    };
    for stream in [1, 3] {
        assert_eq!(server.section(stream, ":status", "200", false), Ok(()));
        assert_eq!(server.send(stream, &[b'x'; 16_384], true), Ok(()));
    }
    assert_eq!(
        server.connection.prioritize(3, urgent).map_err(|error| error.kind()),
        Ok(())
    );
    assert_eq!(server.run().1, WAIT);
    let sent = server.sent();
    let order: Vec<u32> = frames(&sent)
        .iter()
        .filter(|frame| frame.0 == 0x0)
        .map(|frame| frame.1)
        .collect();
    assert_eq!(order, [3, 1]);
    let refused = server.connection.prioritize(5, urgent).map_err(|error| error.kind());
    assert_eq!(refused, Err(Kind::Misuse), "a stream that is not open");
    let refused = server.connection.priority_update(&mut server.outbound, 1, urgent);
    assert_eq!(refused.map_err(|error| error.kind()), Err(Kind::Misuse), "a server");
    let mut client = Peer::client();
    let stream = client.open(true);
    let refused = client
        .connection
        .prioritize(stream, urgent)
        .map_err(|error| error.kind());
    assert_eq!(refused, Err(Kind::Misuse), "a client");
}

/// A client sends PRIORITY_UPDATE (RFC 9218, figure 1) for an open stream before the SETTINGS of
/// the server, and after a SETTINGS frame with `SETTINGS_NO_RFC7540_PRIORITIES` 1. After SETTINGS
/// with no such setting, it sends none, because the server ignores it (section 2.1.1).
#[test]
fn a_client_sends_priority_update_only_to_a_server_that_uses_it() {
    let incremental = Priority {
        urgency: Urgency::new(5).unwrap(),
        incremental: true,
    };
    let update = priority_update(1, b"u=5, i");
    let uses = frame(0x4, 0, 0, b"\x00\x09\x00\x00\x00\x01");
    let cases = [
        ("before the SETTINGS of the server", None, update.clone()),
        ("after SETTINGS_NO_RFC7540_PRIORITIES 1", Some(uses), update),
        (
            "after SETTINGS with no such setting",
            Some(EMPTY_SETTINGS.to_vec()),
            Vec::new(),
        ),
    ];
    for (case, settings, expected) in cases {
        let mut client = Peer::new(Role::Client, LIMITS);
        if let Some(settings) = settings {
            client.receive(&settings);
            assert_eq!(client.run().1, WAIT, "{case}");
        }
        let stream = client.open(false);
        client.sent();
        let sent = client
            .connection
            .priority_update(&mut client.outbound, stream, incremental);
        assert_eq!(sent.map_err(|error| error.kind()), Ok(()), "{case}");
        assert_eq!(client.sent(), expected, "{case}");
    }
    let mut client = Peer::client();
    let refused = client.connection.priority_update(&mut client.outbound, 1, incremental);
    assert_eq!(
        refused.map_err(|error| error.kind()),
        Err(Kind::Misuse),
        "a stream that is not open"
    );
}

/// Each PRIORITY_UPDATE or SETTINGS frame that breaks a rule of RFC 9218 ends the connection with
/// a GOAWAY of the code that the rule names, or of FRAME_SIZE_ERROR for a frame too short for its
/// fields (RFC 9113, section 4.2). Push is off, so an even stream is a push stream in the idle
/// state. A change of `SETTINGS_NO_RFC7540_PRIORITIES` is an error, as nghttp2 makes it (the
/// decision of N212). Each case follows a valid client preface.
#[test]
fn each_frame_that_breaks_rfc_9218_ends_the_connection_with_its_code() {
    let protocol = ErrorCode::PROTOCOL_ERROR;
    let uses = |value: u8| frame(0x4, 0, 0, &[0, 0x9, 0, 0, 0, value]);
    let cases: [(&str, Vec<u8>, ErrorCode); 6] = [
        (
            "7.1 PRIORITY_UPDATE on stream 1",
            frame(0x10, 0, 1, b"\x00\x00\x00\x01u=1"),
            protocol,
        ),
        (
            "7.1 PRIORITY_UPDATE of 3 bytes",
            frame(0x10, 0, 0, b"\x00\x00\x01"),
            ErrorCode::FRAME_SIZE_ERROR,
        ),
        ("7.1 PRIORITY_UPDATE of stream 0", priority_update(0, b"u=1"), protocol),
        (
            "7.1 PRIORITY_UPDATE of an idle push stream",
            priority_update(2, b"u=1"),
            protocol,
        ),
        ("2.1 SETTINGS_NO_RFC7540_PRIORITIES 2", uses(2), protocol),
        (
            "2.1 a change of SETTINGS_NO_RFC7540_PRIORITIES",
            [uses(1), uses(0)].concat(),
            protocol,
        ),
    ];
    for (rule, input, code) in cases {
        let mut server = Peer::server();
        server.receive(&input);
        let (events, progress) = server.run();
        ended(progress, Kind::Malformed);
        assert!(
            events.iter().all(|event| matches!(event, Seen::Settings(_))),
            "{rule}: {events:?}"
        );
        let sent = server.sent();
        assert!(sent.ends_with(&goaway(0, code)), "{rule}: {sent:02x?}");
    }
    let mut client = Peer::client();
    client.receive(&priority_update(1, b"u=1"));
    ended(client.run().1, Kind::Malformed);
    assert_eq!(client.sent(), goaway(0, protocol), "7.1 a PRIORITY_UPDATE to a client");
}

/// The updates of idle streams with a priority, and the open streams, stay within the endpoint's
/// `SETTINGS_MAX_CONCURRENT_STREAMS` of 100, and one update past it is a connection error
/// PROTOCOL_ERROR (RFC 9218, section 7.1). An update of the same idle stream takes the place of
/// the one before it. A value past 64 bytes is ignored, so the connection keeps no more of it
/// (the declared bound of N212).
#[test]
fn the_updates_of_idle_streams_stay_within_the_stream_limit() {
    let mut server = Peer::server();
    // Stream 1 is open, so 99 idle streams can have a priority.
    server.receive(&request(1, false));
    assert_eq!(server.run().0.len(), 1, "a request");
    let updates: Vec<u8> = (0..99).flat_map(|n| priority_update(3 + 2 * n, b"u=2")).collect();
    let again: Vec<u8> = (0..99).flat_map(|n| priority_update(3 + 2 * n, b"u=4, i")).collect();
    // A valid dictionary of 67 bytes: read, it would give stream 201 the 100th priority.
    let long = priority_update(201, &[&b"u=1, x="[..], &[b'a'; 60]].concat());
    server.receive(&[updates, again, long].concat());
    assert_eq!(
        server.run(),
        (vec![], WAIT),
        "99 updates, each two times, and a long value"
    );
    server.receive(&priority_update(201, b"u=2"));
    ended(server.run().1, Kind::Malformed);
    assert_eq!(server.sent(), goaway(1, ErrorCode::PROTOCOL_ERROR));
}

/// A slow consumer holds back only its own stream with priorities set too. Stream 1, whose
/// consumer releases nothing, has the highest urgency, so the scheduler visits it first. When its
/// window of 65,535 is spent, it leaves, and each other stream, of each urgency and both kinds,
/// ends by the bound of `a_stalled_consumer_holds_back_only_its_own_stream`.
#[test]
fn a_stalled_consumer_holds_back_only_its_own_stream_with_priorities_set() {
    let frames_per_body = BODY.div_ceil(16_384);
    let wire = (STREAMS - 1) * (BODY + 9 * frames_per_body) + 65_535 + 9 * 65_535_usize.div_ceil(16_384);
    let rounds = wire.div_ceil(LINK) * 102 / 100;
    let priority = |stream: u32| {
        Some(if stream == 1 {
            Priority {
                urgency: Urgency::HIGHEST,
                incremental: false,
            }
        } else {
            Priority {
                urgency: Urgency::new(u8::try_from(stream % 8).unwrap()).unwrap(),
                incremental: stream % 3 == 0,
            }
        })
    };
    let mut multiplex = Multiplex::with_priorities(Bodies::Responses, 2 * 65_535, priority);
    while multiplex.round < rounds && multiplex.ended[1..].contains(&None) {
        multiplex.round();
    }
    assert_eq!(multiplex.received[0], 65_535, "the window of stream 1");
    assert_eq!(multiplex.ended[0], None);
    for (index, ended) in multiplex.ended.iter().enumerate().skip(1) {
        assert!(
            ended.is_some_and(|round| round <= rounds),
            "stream {} ended at {ended:?}, after round {rounds}",
            2 * index + 1
        );
    }
}

/// A peer with a table size of 0 gives the encoder no room, so the encoder keeps the lines of its
/// blocks. The engine frees them when no stream was open for the rest delay, and not before: a
/// second request within the delay starts the delay again at its end. The engine gives the rest
/// as the deadline of its turn.
#[test]
fn the_encoder_rests_at_the_rest_delay_after_the_last_stream_and_not_before() {
    let mut client = Peer::new(Role::Client, LIMITS);
    // `SETTINGS_HEADER_TABLE_SIZE` (0x1) of 0, and the acknowledgement of the settings of the client.
    client.receive(&[frame(0x4, 0, 0, &[0, 1, 0, 0, 0, 0]).as_slice(), SETTINGS_ACK].concat());
    client.run();
    client.sent();
    // The heap of the encoder: the allocations of each call that opens a stream.
    let heap = || counting::LIVE.get()[1];
    // One exchange at `ms`: a request whose `:authority` line is a literal, and a response with no
    // body, `:status: 200`, which closes the stream. Gives the deadline of the turn after it.
    let exchange = |client: &mut Peer, ms: u64| {
        client.now = Some(at(ms));
        counting::OWNER.set(1);
        let stream = client.open(true);
        counting::OWNER.set(0);
        client.sent();
        client.receive(&frame(0x1, 0x5, stream, b"\x88"));
        client.run();
        client.deadline()
    };
    let rest = |ms: u64| at(ms).checked_add(hpack::REST_DELAY).ok().map(Deadline::at);
    assert_eq!(exchange(&mut client, 0), rest(0));
    let held = heap();
    assert!(held > 0, "the encoder keeps the lines of the request");
    assert_eq!(exchange(&mut client, 600), rest(600), "the delay starts again");
    assert_eq!(heap(), held, "the second request found the kept lines");
    // After the delay of the first request, and before that of the second one.
    client.now = Some(at(1_100));
    assert_eq!(client.deadline(), rest(600));
    assert_eq!(heap(), held, "the lines stay until the delay after the last stream");
    client.now = rest(600).map(|deadline| deadline.instant());
    assert_eq!(client.deadline(), None, "the encoder rested");
    assert_eq!(heap(), 0, "the lines went at the delay");
}
