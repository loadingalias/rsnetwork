//! gRPC calls on the HTTP/2 client of the core, against the HTTP/2 server of the core, in the
//! caller-driven host (N619). The test moves the bytes of the transport and makes the calls of
//! each end. Each expected byte and outcome comes from the gRPC protocol over HTTP/2.
#![cfg(feature = "grpc")]

use core::net::{IpAddr, Ipv4Addr, SocketAddr};
use core::num::NonZeroUsize;
use core::time::Duration;
use std::assert_matches;

use rsnetwork::body::{Collect, Outcome};
use rsnetwork::buffer::{Buffer as _, Lease, WriteLoan};
use rsnetwork::client;
use rsnetwork::drive::{Ecn, Endpoint, Error, Kind, Received, TurnLimits};
use rsnetwork::grpc::{self, Call, Code, Piece, Reply, Request, Status};
use rsnetwork::h1::{self, BodyLimits};
use rsnetwork::h2::{self, frame::ErrorCode};
use rsnetwork::host::{Io, Wait};
use rsnetwork::message::Stream;
use rsnetwork::server::{Cleartext, Http, Limits, Linger, Response};
use rsnetwork::time::{Deadline, Instant};
use rsnetwork::value::{self, Authority, Field, Target};

#[cfg_attr(
    feature = "os-entropy",
    expect(dead_code, reason = "each test file uses some of the fixtures")
)]
mod fixtures;
use fixtures::{at, budget, clock, own_regions};

const HEAD: h1::Limits = h1::Limits {
    head_bytes: 1024,
    fields: 16,
    name_bytes: 64,
    value_bytes: 256,
};

const BODY: BodyLimits = BodyLimits {
    body_bytes: 1 << 20,
    drain_bytes: 64,
    extension_bytes: 64,
    trailer_bytes: 256,
    trailer_fields: 4,
};

const TURN: TurnLimits = TurnLimits {
    bytes: 1 << 20,
    frames: 1 << 10,
    visits: 1 << 12,
};

const H2: h2::Limits = h2::Limits {
    settings: h2::Settings {
        max_concurrent_streams: 8,
        max_header_list_size: 4096,
        enable_connect_protocol: false,
        ..h2::Settings::INITIAL
    },
    work: 64 * 1024,
    encoder_table_bytes: 4096,
    connection_window: 1 << 20,
};

const QUEUE: NonZeroUsize = NonZeroUsize::new(16).unwrap();

const CLIENT: client::Limits = client::Limits {
    head: HEAD,
    h2: H2,
    body: BODY,
    turn: TURN,
    queue: QUEUE,
};

const ENDPOINT: Endpoint = Endpoint {
    peer: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 50_000),
    local: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)), 443),
    ecn: Ecn::NotEct,
    segment: None,
};

/// The stream window that the client gives each response: the initial window of RFC 9113.
const WINDOW: usize = 65_535;

/// The first stream of a client.
const FIRST: u32 = 1;

fn later() -> Deadline {
    Deadline::at(at(60_000))
}

fn field(name: &'static [u8], value: &'static [u8]) -> Field<'static> {
    Field::new(name, value).unwrap()
}

/// A call of `/pkg.Service/Method` with `metadata`, which takes messages of `message_bytes`.
fn request<'a>(metadata: &'a [Field<'a>], message_bytes: u32) -> Request<'a> {
    Request {
        authority: Authority::new(b"server.test").unwrap(),
        method: Target::new(b"/pkg.Service/Method").unwrap(),
        metadata,
        message_bytes,
    }
}

/// A response head of status 200 with `fields`, whose body stays open for trailers.
fn head<'a>(fields: &'a [Field<'a>]) -> Response<'a> {
    Response {
        status: value::Status::new(200).unwrap(),
        fields,
        length: None,
    }
}

fn grpc() -> Field<'static> {
    field(b"content-type", b"application/grpc")
}

/// A message with its prefix: no compression, and the length in four bytes.
fn framed(message: &[u8]) -> Vec<u8> {
    let length = u32::try_from(message.len()).unwrap().to_be_bytes();
    [&[0][..], &length, message].concat()
}

/// The DATA frames of stream `id` in `bytes`, the frames of one end after the client preface:
/// the payload of each, and whether it ends the stream. A frame that has not arrived whole stops
/// the walk.
fn data_frames(bytes: &[u8], id: u32) -> Vec<(Vec<u8>, bool)> {
    let mut bytes = bytes.strip_prefix(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").unwrap_or(bytes);
    let mut frames = Vec::new();
    while let Some((&[high, middle, low, kind, flags, a, b, c, d], rest)) = bytes.split_first_chunk::<9>()
        && let Some((payload, rest)) =
            rest.split_at_checked(usize::from(high) << 16 | usize::from(middle) << 8 | usize::from(low))
    {
        if kind == 0 && u32::from_be_bytes([a, b, c, d]) == id {
            frames.push((payload.to_vec(), flags & 1 != 0));
        }
        bytes = rest;
    }
    frames
}

/// The client and the server of the core, the transport between them, and its bytes.
struct Pair {
    client: client::Http2,
    server: Http,
    /// The bytes that went from the client to the server.
    sent: Vec<u8>,
    /// The bytes that went from the server to the client.
    received: Vec<u8>,
}

impl Pair {
    /// A pair whose server gives each request stream the window `window`.
    fn new(window: u32) -> Self {
        let mut server = Limits {
            head: HEAD,
            h2: H2,
            body: BODY,
            turn: TURN,
            queue: QUEUE,
            head_timeout: Some(Duration::from_secs(5)),
            linger: Linger {
                time: Duration::from_secs(1),
                bytes: 1000,
            },
            cleartext: Cleartext::Http2,
        };
        server.h2.settings.initial_window_size = window;
        Self {
            client: client::Http2::plain(CLIENT, clock(), &budget()).unwrap(),
            server: Http::plain(server, clock(), &budget()).unwrap(),
            sent: Vec::new(),
            received: Vec::new(),
        }
    }

    /// Both ends drive at `now`, as their bindings do, and the output of each moves to the
    /// other one time.
    fn transport(&mut self, now: Instant) {
        self.client.drive(now).unwrap();
        let bytes = take(&mut self.client);
        self.sent.extend_from_slice(&bytes);
        give(&mut self.server, bytes);
        for _ in 0..64 {
            self.server.advance(now).unwrap();
            if self.server.wait() != Wait::Now {
                break;
            }
        }
        let bytes = take(&mut self.server);
        self.received.extend_from_slice(&bytes);
        give(&mut self.client, bytes);
    }

    /// Starts `request`, with the transport between the tries.
    fn start(&mut self, request: &Request<'_>, deadline: Deadline, now: Instant) -> Call {
        for _ in 0..16 {
            if let Some(call) = Call::start(&mut self.client, request, deadline, now).unwrap() {
                return call;
            }
            self.transport(now);
        }
        panic!("the client did not take the call after 16 tries");
    }

    /// The next request at the server, with the transport between the tries.
    fn request(&mut self, now: Instant) -> (Stream, rsnetwork::message::RequestHead) {
        for _ in 0..16 {
            self.transport(now);
            if let Some(request) = self.server.request(now).unwrap() {
                return request;
            }
        }
        panic!("no request at the server after 16 calls");
    }

    /// The request body of `stream` at the server, as far as it came, and how it ended.
    fn request_body(&mut self, stream: Stream, now: Instant) -> (Vec<u8>, Collect) {
        let mut region = WriteLoan::new(Vec::with_capacity(1024));
        for _ in 0..64 {
            match self.server.collect(stream, now, &mut region).unwrap() {
                Collect::More => self.transport(now),
                collect => return (region.filled().to_vec(), collect),
            }
        }
        panic!("the request body did not end after 64 calls");
    }

    /// Queues `bytes` as the next bytes of the response body of `stream`, with the transport
    /// while the bytes before wait.
    fn write(&mut self, stream: Stream, bytes: &[u8], now: Instant) {
        for _ in 0..16 {
            match self.server.write(stream, &Lease::from(bytes.to_vec()), now) {
                Ok(()) => return,
                Err(error) if error.kind() == Kind::Overload => self.transport(now),
                Err(error) => panic!("the write failed: {error}"),
            }
        }
        panic!("the server did not take the bytes after 16 tries");
    }

    /// Ends the response of `stream` with `trailers`, with the transport between the tries.
    fn trailers(&mut self, stream: Stream, trailers: &[Field<'_>], now: Instant) {
        for _ in 0..16 {
            if self.server.finish_with_trailers(stream, trailers, now).unwrap() {
                return;
            }
            self.transport(now);
        }
        panic!("the server did not take the trailers after 16 tries");
    }

    /// Reads `call` to its end: each whole message, and the end.
    fn read(&mut self, call: &mut Call, now: Instant) -> (Vec<Vec<u8>>, Result<Status, Error>) {
        let (mut messages, mut message) = (Vec::new(), Vec::new());
        for _ in 0..256 {
            match call.next(&mut self.client, now) {
                Ok(None) => self.transport(now),
                Ok(Some(Piece::Message { bytes, rest })) => {
                    message.extend_from_slice(bytes.bytes());
                    if rest == 0 {
                        messages.push(core::mem::take(&mut message));
                    }
                }
                Ok(Some(Piece::End(status))) => return (messages, Ok(status)),
                Err(error) => return (messages, Err(error)),
            }
        }
        panic!("the call did not end after 256 reads");
    }
}

/// Gives `bytes` to `connection` as one received region.
fn give(connection: &mut impl Io, bytes: Vec<u8>) {
    if bytes.is_empty() {
        return;
    }
    let received = Received {
        region: Lease::from(bytes),
        endpoint: ENDPOINT,
        capacity: 1 << 20,
    };
    assert!(connection.receive(received).is_ok(), "the connection takes the bytes");
}

/// The transport accepts each output of `connection`: gives its bytes.
fn take(connection: &mut impl Io) -> Vec<u8> {
    let mut bytes = Vec::new();
    while let Some(output) = connection.output(&mut own_regions()) {
        bytes.extend_from_slice(output.region.bytes());
        connection.ack(output.id, output.region.initialized()).unwrap();
    }
    bytes
}

#[test]
fn the_request_head_carries_the_grpc_fields_and_a_message_goes_with_its_prefix_in_one_data_frame() {
    let mut pair = Pair::new(h2::Settings::INITIAL.initial_window_size);
    let metadata = [field(b"x-trace", b"7")];
    let mut call = pair.start(&request(&metadata, 64), Deadline::at(at(1500)), at(0));
    call.send_last(&mut pair.client, &Lease::from(&b"hello"[..]), at(0))
        .unwrap();
    let (stream, head) = pair.request(at(0));
    assert_eq!(head.method().as_bytes(), b"POST");
    assert_eq!(head.target().as_bytes(), b"/pkg.Service/Method");
    let fields: Vec<_> = head.fields().map(|field| (field.name(), field.value())).collect();
    // 1.5 seconds: the microsecond is the finest unit whose value has at most eight digits.
    let expected: [(&[u8], &[u8]); 4] = [
        (b"te", b"trailers"),
        (b"grpc-timeout", b"1500000u"),
        (b"content-type", b"application/grpc"),
        (b"x-trace", b"7"),
    ];
    assert_eq!(fields, expected);
    let (body, end) = pair.request_body(stream, at(0));
    assert_eq!(body, framed(b"hello"));
    assert_matches!(end, Collect::Complete(None));
    // One DATA frame holds the prefix and the message, and ends the stream.
    assert_eq!(data_frames(&pair.sent, FIRST), [(framed(b"hello"), true)]);
}

#[test]
fn an_empty_message_goes_as_its_prefix_alone_in_one_data_frame() {
    let mut pair = Pair::new(h2::Settings::INITIAL.initial_window_size);
    let mut call = pair.start(&request(&[], 64), later(), at(0));
    call.send_last(&mut pair.client, &Lease::from(&b""[..]), at(0)).unwrap();
    let (stream, _) = pair.request(at(0));
    let (body, end) = pair.request_body(stream, at(0));
    assert_eq!(body, framed(b""));
    assert_matches!(end, Collect::Complete(None));
    assert_eq!(data_frames(&pair.sent, FIRST), [(framed(b""), true)]);
}

#[test]
fn a_stream_window_smaller_than_the_prefix_splits_the_prefix_and_keeps_each_byte() {
    let mut pair = Pair::new(3);
    let mut call = pair.start(&request(&[], 64), later(), at(0));
    // The client sends the message after the SETTINGS of the server came with the head.
    let (stream, _) = pair.request(at(0));
    call.send_last(&mut pair.client, &Lease::from(&b"hello"[..]), at(0))
        .unwrap();
    let (body, end) = pair.request_body(stream, at(0));
    assert_eq!(body, framed(b"hello"));
    assert_matches!(end, Collect::Complete(None));
    let frames = data_frames(&pair.sent, FIRST);
    assert_eq!(
        frames.first().map(|(payload, _)| payload.as_slice()),
        Some(&b"\0\0\0"[..])
    );
}

#[test]
fn a_response_with_only_trailers_gives_its_status_and_its_decoded_message() {
    let mut pair = Pair::new(h2::Settings::INITIAL.initial_window_size);
    let mut call = pair.start(&request(&[], 64), later(), at(0));
    call.send_last(&mut pair.client, &Lease::from(&b"x"[..]), at(0))
        .unwrap();
    let (stream, _) = pair.request(at(0));
    // A `%` that two hexadecimal digits do not follow stays as it is.
    let fields = [
        grpc(),
        field(b"grpc-status", b"5"),
        field(b"grpc-message", b"no%20such%20blob%"),
    ];
    let only = Response {
        length: Some(0),
        ..head(&fields)
    };
    assert!(pair.server.respond(stream, &only, at(0)).unwrap());
    let (messages, end) = pair.read(&mut call, at(0));
    assert!(messages.is_empty());
    let status = end.unwrap();
    assert_eq!(status.code(), Code::NOT_FOUND);
    assert_eq!(status.message().collect::<Vec<_>>(), b"no such blob%");
}

#[test]
fn a_response_that_ends_with_no_grpc_status_is_never_ok() {
    for trailers in [None, Some([field(b"x-other", b"1")])] {
        let mut pair = Pair::new(h2::Settings::INITIAL.initial_window_size);
        let mut call = pair.start(&request(&[], 64), later(), at(0));
        call.send_last(&mut pair.client, &Lease::from(&b"x"[..]), at(0))
            .unwrap();
        let (stream, _) = pair.request(at(0));
        assert!(pair.server.respond_streaming(stream, &head(&[grpc()]), at(0)).unwrap());
        pair.write(stream, &framed(b"ok"), at(0));
        match &trailers {
            None => pair.server.finish(stream, at(0)).unwrap(),
            Some(trailers) => pair.trailers(stream, trailers, at(0)),
        }
        let (messages, end) = pair.read(&mut call, at(0));
        assert_eq!(messages, [b"ok"]);
        assert_eq!(end.unwrap_err(), grpc::NO_STATUS);
    }
}

#[test]
fn a_response_that_ends_inside_a_message_gives_the_truncation_outcome_and_not_its_status() {
    let mut pair = Pair::new(h2::Settings::INITIAL.initial_window_size);
    let mut call = pair.start(&request(&[], 64), later(), at(0));
    call.send_last(&mut pair.client, &Lease::from(&b"x"[..]), at(0))
        .unwrap();
    let (stream, _) = pair.request(at(0));
    assert!(pair.server.respond_streaming(stream, &head(&[grpc()]), at(0)).unwrap());
    // The prefix declares 10 bytes, and 3 come.
    pair.write(stream, b"\0\0\0\0\x0aabc", at(0));
    pair.trailers(stream, &[field(b"grpc-status", b"0")], at(0));
    let (messages, end) = pair.read(&mut call, at(0));
    assert!(messages.is_empty());
    assert_eq!(end.unwrap_err(), grpc::TRUNCATED);
}

#[test]
fn each_refused_response_ends_the_call_with_its_outcome_and_resets_the_stream_with_cancel() {
    let typed = [grpc()];
    let encoded = [grpc(), field(b"grpc-encoding", b"gzip")];
    let html = [field(b"content-type", b"text/html")];
    let cases: [(&[Field<'_>], &[u8], u32, Error); 4] = [
        // The flag of a compressed message.
        (&typed, b"\x01\0\0\0\x01z", 64, grpc::COMPRESSED),
        (&encoded, b"", 64, grpc::COMPRESSED),
        (&html, b"", 64, grpc::NOT_GRPC),
        // A message of 5 bytes, past a limit of 4.
        (&typed, b"\0\0\0\0\x05hello", 4, grpc::TOO_LARGE),
    ];
    for (fields, body, message_bytes, refusal) in cases {
        let mut pair = Pair::new(h2::Settings::INITIAL.initial_window_size);
        let mut call = pair.start(&request(&[], message_bytes), later(), at(0));
        // The request stays open, so the server reads the reset in its body.
        call.send(&mut pair.client, &Lease::from(&b"x"[..]), at(0)).unwrap();
        let (stream, _) = pair.request(at(0));
        assert!(pair.server.respond_streaming(stream, &head(fields), at(0)).unwrap());
        if !body.is_empty() {
            pair.write(stream, body, at(0));
        }
        let (messages, end) = pair.read(&mut call, at(0));
        assert!(messages.is_empty());
        assert_eq!(end.unwrap_err(), refusal);
        let (_, request) = pair.request_body(stream, at(0));
        assert_matches!(
            request,
            Collect::Interrupted(Outcome::Reset(Some(code))) if code == u64::from(ErrorCode::CANCEL.0),
            "{refusal}"
        );
    }
}

#[test]
fn messages_split_at_each_byte_arrive_whole_and_in_order_before_the_status() {
    let mut pair = Pair::new(h2::Settings::INITIAL.initial_window_size);
    let mut call = pair.start(&request(&[], 64), later(), at(0));
    call.send_last(&mut pair.client, &Lease::from(&b"x"[..]), at(0))
        .unwrap();
    let (stream, _) = pair.request(at(0));
    assert!(pair.server.respond_streaming(stream, &head(&[grpc()]), at(0)).unwrap());
    // Three messages, the second empty, in DATA frames of three bytes: each prefix splits.
    let bytes = [framed(b"alpha"), framed(b""), framed(b"end")].concat();
    for chunk in bytes.chunks(3) {
        pair.write(stream, chunk, at(0));
    }
    pair.trailers(stream, &[field(b"grpc-status", b"0")], at(0));
    let mut replies = Vec::new();
    // A collect that waits keeps its bytes in the region: the next collect goes on in it.
    let mut region = WriteLoan::new(Vec::with_capacity(8));
    for _ in 0..256 {
        match call.collect(&mut pair.client, at(0), &mut region).unwrap() {
            None => pair.transport(at(0)),
            Some(Reply::Message) => {
                replies.push(region.filled().to_vec());
                region = WriteLoan::new(Vec::with_capacity(8));
            }
            Some(Reply::End(status)) => {
                assert_eq!(status.code(), Code::OK);
                break;
            }
        }
    }
    assert_eq!(replies, [&b"alpha"[..], b"", b"end"]);
}

#[test]
fn during_messages_ten_windows_long_the_stream_window_bounds_the_bytes_that_wait() {
    let mut pair = Pair::new(h2::Settings::INITIAL.initial_window_size);
    // Messages of 10,000 bytes, so DATA frames of 16,384 bytes cross the end of a message.
    let (size, count) = (10_000, 66);
    let mut call = pair.start(&request(&[], 10_000), later(), at(0));
    call.send_last(&mut pair.client, &Lease::from(&b"x"[..]), at(0))
        .unwrap();
    let (stream, _) = pair.request(at(0));
    assert!(pair.server.respond_streaming(stream, &head(&[grpc()]), at(0)).unwrap());
    let message = |index: usize| -> Vec<u8> { (0..size).map(|at| u8::try_from((index + at) % 251).unwrap()).collect() };
    let bytes: Vec<u8> = (0..count).flat_map(|index| framed(&message(index))).collect();
    pair.write(stream, &bytes, at(0));
    let (mut read, mut started, mut messages) = (0, 0, vec![Vec::new()]);
    for _ in 0..4096 {
        // The caller reads one piece in each turn of the transport.
        pair.transport(at(0));
        let sent: usize = data_frames(&pair.received, FIRST)
            .iter()
            .map(|(payload, _)| payload.len())
            .sum();
        // The call took the prefix of each message that started. A prefix that did not complete
        // holds at most 4 bytes.
        let waiting = sent - read - 5 * started;
        assert!(waiting <= WINDOW + 4, "{waiting} bytes wait for the caller");
        match call.next(&mut pair.client, at(0)).unwrap() {
            None => {}
            Some(Piece::Message { bytes, rest }) => {
                let last = messages.last_mut().unwrap();
                started += usize::from(last.is_empty());
                last.extend_from_slice(bytes.bytes());
                read += bytes.initialized();
                if rest == 0 {
                    if messages.len() == count {
                        break;
                    }
                    messages.push(Vec::new());
                }
            }
            Some(Piece::End(status)) => panic!("the call ended with {status:?} before its messages"),
        }
    }
    assert_eq!(messages.len(), count);
    assert!(
        (0..count).all(|index| messages[index] == message(index)),
        "each message arrived whole and in order"
    );
}
