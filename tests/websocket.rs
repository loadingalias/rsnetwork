//! WebSockets with no I/O (N610): the opening, the frames, and the closing of RFC 6455 on an HTTP/1.1
//! connection. One end is under test. The test is the other end, so it gives and checks raw bytes.
#![cfg(feature = "websocket")]

use core::net::{Ipv4Addr, SocketAddr};
use core::time::Duration;
use std::assert_matches;

use rsnetwork::body::{Outcome, Part};
use rsnetwork::buffer::{Buffer as _, Lease};
use rsnetwork::capacity::Budget;
use rsnetwork::client;
use rsnetwork::drive::{Blocked, Ecn, Endpoint, Error, Kind, Received as Region};
use rsnetwork::h1::BodyLimits;
use rsnetwork::host::{Io, Wait};
use rsnetwork::message::Stream;
use rsnetwork::server::{Http, Limits as ServerLimits};
use rsnetwork::time::{Deadline, Instant};
use rsnetwork::value::{Authority, Target};
use rsnetwork::websocket::{Accept, ChaCha20Rng, Code, Limits, Message, Opening, Received, Request, Socket};

#[cfg_attr(
    feature = "os-entropy",
    expect(dead_code, reason = "each test file uses some of the fixtures")
)]
mod fixtures;
use fixtures::{at, budget, clock, own_regions};

/// The opening of RFC 6455, section 1.2.
const OPENING: &str = "GET /chat HTTP/1.1\r\n\
    Host: server.example.com\r\n\
    Upgrade: websocket\r\n\
    Connection: Upgrade\r\n\
    Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
    Origin: http://example.com\r\n\
    Sec-WebSocket-Protocol: chat, superchat\r\n\
    Sec-WebSocket-Version: 13\r\n\r\n";
/// Its answer.
const SWITCH: &str = "HTTP/1.1 101 \r\n\
    upgrade: websocket\r\n\
    connection: upgrade\r\n\
    sec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\
    sec-websocket-protocol: chat\r\n\r\n";
/// The text `Hello` in the masked frame of RFC 6455, section 5.7.
const HELLO: &[u8] = b"\x81\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58";

const ACCEPT: Accept<'static> = Accept {
    limits: Limits::DEFAULT,
    protocols: &["chat"],
    origins: &["http://example.com"],
};

/// The answer to the opening of [`Client`]. Python's `hashlib` gave its accept value.
const ANSWER: &str = "HTTP/1.1 101 Switching Protocols\r\n\
    Upgrade: websocket\r\n\
    Connection: Upgrade\r\n\
    Sec-WebSocket-Accept: VLQgK+byWu7VfasPbP402ykbrz0=\r\n\
    Sec-WebSocket-Protocol: superchat\r\n\r\n";

/// A frame of a client with the key 0, which changes no byte of `payload`.
fn masked(first: u8, payload: &[u8]) -> Vec<u8> {
    let length = u8::try_from(payload.len()).unwrap();
    [&[first, 0x80 | length, 0, 0, 0, 0], payload].concat()
}

fn give(http: &mut impl Io, bytes: &[u8]) {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 80));
    let region = Region {
        region: Lease::from(bytes.to_vec()),
        endpoint: Endpoint {
            peer: address,
            local: address,
            ecn: Ecn::NotEct,
            segment: None,
        },
        capacity: bytes.len() as u64,
    };
    assert!(http.receive(region).is_ok(), "the connection takes the bytes");
}

fn take(http: &mut impl Io) -> Vec<u8> {
    let mut bytes = Vec::new();
    while let Some(output) = http.output(&mut own_regions()) {
        bytes.extend_from_slice(output.region.bytes());
        http.ack(output.id, output.region.initialized()).unwrap();
    }
    bytes
}

/// What a socket gave and sent: each message, with whether it is a text, and the end.
#[derive(Debug, Default, PartialEq)]
struct Run {
    messages: Vec<(bool, Vec<u8>)>,
    sent: Vec<u8>,
    end: Option<Result<(), Kind>>,
}

/// One end under test.
struct End<C> {
    http: C,
    stream: Option<Stream>,
    socket: Socket,
}

type Server = End<Http>;
type Client = End<client::Http1>;

/// A client that sent its request.
fn opening() -> (client::Http1, Opening<'static>) {
    let mut http = client::Http1::plain(client::Limits::DEFAULT, clock(), &budget()).unwrap();
    let request = Request {
        authority: Authority::new(b"server.example.com").unwrap(),
        target: Target::new(b"/chat").unwrap(),
        fields: &[],
        protocols: &["chat", "superchat"],
        limits: Limits::DEFAULT,
        entropy: ChaCha20Rng::from_seed([7; 32]),
    };
    let opening = Opening::new(request).unwrap();
    assert!(opening.send_http1(&mut http, Deadline::at(at(1000)), at(0)).unwrap());
    take(&mut http);
    (http, opening)
}

/// The calls of a socket on each kind of connection.
trait Calls: Io + Sized {
    fn next(end: &mut End<Self>, now: Instant) -> Result<Option<Received>, Error>;
    fn send(end: &mut End<Self>, message: &Message) -> Result<(), Error>;
}

impl Calls for Http {
    fn next(end: &mut End<Self>, now: Instant) -> Result<Option<Received>, Error> {
        end.socket.next(&mut (&mut end.http, end.stream.unwrap()), now)
    }

    fn send(end: &mut End<Self>, message: &Message) -> Result<(), Error> {
        end.socket
            .send(&mut (&mut end.http, end.stream.unwrap()), message, at(0))
    }
}

impl Calls for client::Http1 {
    fn next(end: &mut End<Self>, now: Instant) -> Result<Option<Received>, Error> {
        end.socket.next(&mut end.http, now)
    }

    fn send(end: &mut End<Self>, message: &Message) -> Result<(), Error> {
        end.socket.send(&mut end.http, message, at(0))
    }
}

impl Server {
    fn open(limits: Limits, budget: &Budget) -> Self {
        // A switched connection has no limit of a request body, and no deadline of a head.
        let connection = ServerLimits {
            body: BodyLimits {
                body_bytes: 1,
                ..BodyLimits::DEFAULT
            },
            ..ServerLimits::DEFAULT
        };
        let mut http = Http::plain(connection, clock(), budget).unwrap();
        give(&mut http, OPENING.as_bytes());
        let (stream, head) = http.request(at(0)).unwrap().unwrap();
        let answer = Accept { limits, ..ACCEPT }.answer(&head);
        assert!(http.respond(stream, &answer.response(&answer.fields()), at(0)).unwrap());
        assert_eq!(String::from_utf8(take(&mut http)).unwrap(), SWITCH);
        let socket = answer.socket(at(0)).unwrap();
        assert_eq!(socket.protocol(), Some("chat"));
        Self {
            http,
            stream: Some(stream),
            socket,
        }
    }
}

impl Client {
    /// A client whose server sent `frames` with its answer.
    fn open(frames: &[u8]) -> Self {
        let (mut http, opening) = opening();
        give(&mut http, &[ANSWER.as_bytes(), frames].concat());
        let head = http.response(at(0)).unwrap().unwrap();
        let socket = opening.socket(&head, at(0)).unwrap().unwrap();
        assert_eq!(socket.protocol(), Some("superchat"));
        Self {
            http,
            stream: None,
            socket,
        }
    }
}

impl<C: Calls> End<C> {
    /// Gives `bytes` in regions of at most `step` bytes, until the socket ends.
    fn run(&mut self, bytes: &[u8], step: usize) -> Run {
        let mut run = Run::default();
        for part in bytes.chunks(step) {
            give(&mut self.http, part);
            self.drain(&mut run, at(0));
            if run.end.is_some() {
                break;
            }
        }
        run
    }

    /// Takes what the socket has at `now`, as a host does: it moves the output after each call, and
    /// calls again while the connection has work.
    fn drain(&mut self, run: &mut Run, now: Instant) {
        while run.end.is_none() {
            let next = C::next(self, now);
            run.sent.extend(take(&mut self.http));
            match next {
                Ok(Some(Received::Message(message))) => {
                    run.messages
                        .push((message.as_text().is_some(), message.bytes().to_vec()));
                }
                Ok(Some(Received::Closed)) => run.end = Some(Ok(())),
                Err(error) => run.end = Some(Err(error.kind())),
                Ok(None) if self.http.wait() == Wait::Now => {}
                Ok(None) => return,
            }
        }
    }
}

/// The wrong implementation that this test catches: one that copies a message to send it back.
#[test]
fn the_example_of_rfc_6455_opens_a_socket_and_a_server_sends_a_message_back_as_it_is() {
    let mut server = Server::open(Limits::DEFAULT, &budget());
    assert_matches!(server.http.wait(), Wait::Now | Wait::Until { deadline: None, .. });
    give(&mut server.http, HELLO);
    let Ok(Some(Received::Message(message))) = Calls::next(&mut server, at(0)) else {
        panic!("the server gives the message");
    };
    assert_eq!(message.as_text(), Some("Hello"));
    Calls::send(&mut server, &message).unwrap();
    let output = server.http.output(&mut own_regions()).unwrap();
    assert_eq!(output.region.bytes(), b"\x81\x05Hello");
    assert_eq!(output.region.bytes()[2..].as_ptr(), message.bytes().as_ptr());
    server.http.ack(output.id, output.region.initialized()).unwrap();

    // The lengths of RFC 6455, section 5.2: in 7 bits, in 2 bytes, and in 8 bytes.
    for (length, header) in [
        (125, &b"\x82\x7d"[..]),
        (126, b"\x82\x7e\x00\x7e"),
        (65_535, b"\x82\x7e\xff\xff"),
        (65_536, b"\x82\x7f\0\0\0\0\0\x01\0\0"),
    ] {
        Calls::send(&mut server, &Message::binary(vec![b'x'; length])).unwrap();
        assert_eq!(take(&mut server.http), [header, &vec![b'x'; length]].concat());
    }
}

#[test]
fn a_socket_gives_each_message_whole_however_its_bytes_arrive() {
    let key = [0x37, 0xfa, 0x21, 0x3d];
    let bytes: Vec<u8> = (0..65_536_u32).map(|index| (index % 251) as u8).collect();
    let long: Vec<u8> = bytes
        .iter()
        .zip(key.iter().cycle())
        .map(|(byte, key)| byte ^ key)
        .collect();
    // The name, the received frames, the messages, and the sent frames.
    type Case<'a> = (&'a str, Vec<u8>, &'a [(bool, &'a [u8])], &'a [u8]);
    let cases: [Case<'_>; 7] = [
        ("the text of RFC 6455", HELLO.to_vec(), &[(true, b"Hello")], b""),
        (
            "64 KiB with a key",
            [&b"\x82\xff\0\0\0\0\0\x01\0\0"[..], &key, &long].concat(),
            &[(false, &bytes)],
            b"",
        ),
        (
            "a ping between two fragments",
            [masked(0x01, b"Hel"), masked(0x89, b"live"), masked(0x80, b"lo")].concat(),
            &[(true, b"Hello")],
            b"\x8a\x04live",
        ),
        (
            "a character in two fragments",
            [masked(0x01, b"\xc3"), masked(0x80, b"\xa9")].concat(),
            &[(true, "é".as_bytes())],
            b"",
        ),
        (
            "an empty text, and empty fragments",
            [
                masked(0x81, b""),
                masked(0x02, b""),
                masked(0x00, b""),
                masked(0x80, b"a"),
            ]
            .concat(),
            &[(true, b""), (false, b"a")],
            b"",
        ),
        ("a pong that no ping asked for", masked(0x8a, b"x"), &[], b""),
        (
            "two pings, each with its answer",
            [masked(0x89, b"1"), masked(0x89, b"2")].concat(),
            &[],
            b"\x8a\x011\x8a\x012",
        ),
    ];
    for (name, bytes, messages, sent) in cases {
        for step in [usize::MAX, 7, 1] {
            let run = Server::open(Limits::DEFAULT, &budget()).run(&bytes, step);
            let messages = messages.iter().map(|&(text, bytes)| (text, bytes.to_vec()));
            let expected = Run {
                messages: messages.collect(),
                sent: sent.to_vec(),
                end: None,
            };
            assert!(run == expected, "{name}, in steps of {step}");
        }
    }
}

/// The wrong implementation that this test catches: a server that bounds each frame, and not the
/// message in fragments.
#[test]
fn a_breach_closes_with_its_code_however_its_bytes_arrive() {
    let limits = Limits {
        message_bytes: 8,
        ..Limits::DEFAULT
    };
    for (name, bytes, code) in [
        ("a frame with no mask", b"\x81\x01a".to_vec(), 1002),
        ("a reserved bit", masked(0xc1, b"a"), 1002),
        ("a reserved opcode of data", masked(0x83, b""), 1002),
        ("a reserved opcode of control", masked(0x8b, b""), 1002),
        ("a ping in fragments", masked(0x09, b""), 1002),
        ("a ping of 126 bytes", b"\x89\xfe\x00\x7e\0\0\0\0".to_vec(), 1002),
        ("a fragment of no message", masked(0x80, b"a"), 1002),
        (
            "a message inside a message",
            [masked(0x01, b"a"), masked(0x81, b"b")].concat(),
            1002,
        ),
        (
            "a length of 7 bits in 2 bytes",
            b"\x82\xfe\x00\x7d\0\0\0\0".to_vec(),
            1002,
        ),
        (
            "a length of 2 bytes in 8 bytes",
            b"\x82\xff\0\0\0\0\0\0\xff\xff\0\0\0\0".to_vec(),
            1002,
        ),
        ("a close of one byte", masked(0x88, b"\x03"), 1002),
        ("a close with the code 1005", masked(0x88, b"\x03\xed"), 1002),
        ("a close whose reason is not UTF-8", masked(0x88, b"\x03\xe8\xff"), 1007),
        (
            "the first byte that is not UTF-8",
            b"\x81\x85\0\0\0\0a\xff".to_vec(),
            1007,
        ),
        ("a text that ends inside a character", masked(0x81, b"\xc3"), 1007),
        (
            "a frame above the limit, with no payload yet",
            b"\x82\x89\0\0\0\0".to_vec(),
            1009,
        ),
        (
            "fragments above the limit",
            [masked(0x02, b"12345"), masked(0x00, b"678"), masked(0x80, b"9")].concat(),
            1009,
        ),
    ] {
        for step in [usize::MAX, 1] {
            let run = Server::open(limits, &budget()).run(&bytes, step);
            let expected = Run {
                messages: Vec::new(),
                sent: [b"\x88\x02", &u16::to_be_bytes(code)[..]].concat(),
                end: Some(Err(if code == 1009 { Kind::Overload } else { Kind::Malformed })),
            };
            assert_eq!(run, expected, "{name}, in steps of {step}");
        }
    }
    // Only a client masks its frames.
    let mut client = Client::open(HELLO);
    let mut run = Run::default();
    client.drain(&mut run, at(0));
    assert_eq!(run.end, None, "the client waits for the end of the server");
    client.http.end_input();
    client.drain(&mut run, at(0));
    assert_eq!((run.end, run.messages), (Some(Err(Kind::Malformed)), Vec::new()));
}

/// The wrong implementation that this test catches: a server that reserves the length that the peer
/// declares, so each connection costs a whole message for a header of 14 bytes.
#[test]
fn a_message_costs_the_bytes_that_arrived_and_an_idle_socket_holds_none() {
    let budget = budget();
    let mut server = Server::open(Limits::DEFAULT, &budget);
    let idle = budget.available();
    assert_eq!(
        server.run(b"\x82\xff\0\0\0\0\0\x10\0\0\0\0\0\0a", usize::MAX),
        Run::default()
    );
    assert!(
        idle - budget.available() < 512,
        "{} bytes for one byte of 1 MiB",
        idle - budget.available()
    );
    let run = server.run(&vec![b'a'; (1 << 20) - 1], 16 << 10);
    assert_eq!(run.messages, [(false, vec![b'a'; 1 << 20])]);
    assert_eq!(budget.available(), idle);
}

/// The wrong implementation that this test catches: a server that ends the TCP connection only after
/// its handler, while a browser waits for that end.
#[test]
fn each_end_completes_the_closing_handshake_that_either_end_starts() {
    // The peer starts. The answer has its code, and the rest of its input counts no more.
    for (payload, reply, code, reason) in [
        (&b"\x0f\xa0done"[..], &b"\x88\x02\x0f\xa0"[..], Code(4000), "done"),
        (b"", b"\x88\x00", Code::NO_STATUS, ""),
    ] {
        let mut server = Server::open(Limits::DEFAULT, &budget());
        let run = server.run(&[masked(0x88, payload), HELLO.to_vec()].concat(), usize::MAX);
        assert_eq!(
            (run.messages, &run.sent[..], run.end),
            (Vec::new(), reply, Some(Ok(())))
        );
        let close = server.socket.closed().unwrap();
        assert_eq!((close.code, &*close.reason), (code, reason));
        let late = Calls::send(&mut server, &Message::text("late"));
        assert_eq!(late.unwrap_err().kind(), Kind::Cancelled);
        assert_matches!(server.http.wait(), Wait::Linger { .. });
    }

    // The server starts. A message of the peer still arrives before its Close.
    let mut server = Server::open(Limits::DEFAULT, &budget());
    server.socket.close(Code::GOING_AWAY, "bye").unwrap();
    let run = server.run(HELLO, usize::MAX);
    assert_eq!(run.messages, [(true, b"Hello".to_vec())]);
    assert_eq!((&run.sent[..], run.end), (&b"\x88\x05\x03\xe9bye"[..], None));
    let run = server.run(&masked(0x88, b"\x03\xe9"), usize::MAX);
    assert_eq!((&run.sent[..], run.end), (&b""[..], Some(Ok(()))));

    // A client ends after the server ended the connection, so its last frame cannot be lost. It does
    // not wait long for a server that never ends it.
    for ends in [true, false] {
        let mut client = Client::open(b"\x88\x02\x03\xe8");
        let mut run = Run::default();
        client.drain(&mut run, at(0));
        assert_eq!((run.sent.len(), run.end), (2 + 4 + 2, None));
        assert_eq!(client.socket.deadline(), Some(Deadline::at(at(2000))));
        if ends {
            client.http.end_input();
        } else {
            client.socket.expire(&mut client.http, at(2000));
        }
        client.drain(&mut run, at(2000));
        assert_eq!(run.end, Some(Ok(())));
    }

    // The end of the stream alone is no end of the socket.
    let mut server = Server::open(Limits::DEFAULT, &budget());
    server.http.end_input();
    let mut run = Run::default();
    server.drain(&mut run, at(0));
    assert_eq!(run.end, Some(Err(Kind::Partial)));

    let code = server.socket.close(Code::NO_STATUS, "").unwrap_err();
    let reason = server.socket.close(Code::NORMAL, &"x".repeat(124)).unwrap_err();
    assert_eq!((code.kind(), reason.kind()), (Kind::Misuse, Kind::Misuse));
}

/// The time that a socket waits for a peer that is there: half of its idle time and a ping, and then
/// the other half.
#[test]
fn a_silent_peer_gets_one_ping_and_then_the_socket_ends_and_cancels_its_stream() {
    let expire = |server: &mut Server, now| {
        server
            .socket
            .expire(&mut (&mut server.http, server.stream.unwrap()), now);
    };
    let mut server = Server::open(Limits::DEFAULT, &budget());
    let mut run = Run::default();
    for (now, sent) in [(29_999, &b""[..]), (30_000, b"\x89\x00"), (59_999, b"\x89\x00")] {
        expire(&mut server, at(now));
        server.drain(&mut run, at(now));
        assert_eq!((&run.sent[..], run.end), (sent, None), "{now} ms");
    }
    // Each byte of the peer starts the time again.
    give(&mut server.http, &masked(0x8a, b""));
    server.drain(&mut run, at(59_999));
    assert_eq!(server.socket.deadline(), Some(Deadline::at(at(89_999))));
    for now in [89_999, 119_999] {
        expire(&mut server, at(now));
        server.drain(&mut run, at(now));
    }
    assert_eq!(run.end, Some(Err(Kind::Deadline)));
    assert!(server.http.request(at(119_999)).unwrap().is_none());
    assert_matches!(server.http.wait(), Wait::Linger { .. });

    let forever = Limits {
        idle: Duration::MAX,
        ..Limits::DEFAULT
    };
    assert_eq!(Server::open(forever, &budget()).socket.deadline(), None);
}

#[test]
fn a_request_that_opens_no_socket_gets_its_refusal_and_the_connection_goes_on() {
    let version = "sec-websocket-version: 13\r\n";
    let upgrade = "upgrade: websocket\r\nconnection: upgrade\r\nsec-websocket-version: 13\r\n";
    for (from, to, status, fields) in [
        ("Upgrade: websocket\r\nConnection: Upgrade\r\n", "", 426, upgrade),
        ("Upgrade: websocket", "Upgrade: other", 426, upgrade),
        ("Version: 13", "Version: 8", 400, version),
        ("Sec-WebSocket-Version: 13\r\n", "", 400, version),
        ("dGhlIHNhbXBsZSBub25jZQ==", "dGhlIHNhbXBsZSBub25j", 400, version),
        ("Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n", "", 400, version),
        ("Origin: http://example.com", "Origin: http://example.org", 403, version),
        ("Origin: http://example.com", "Origin: null", 403, version),
    ] {
        assert!(OPENING.contains(from), "{from}");
        let mut http = Http::plain(ServerLimits::DEFAULT, clock(), &budget()).unwrap();
        give(&mut http, OPENING.replace(from, to).as_bytes());
        // Its origin is the authority of the request.
        let same = OPENING.replace("Origin: http://example.com", "Origin: http://server.example.com");
        give(&mut http, same.as_bytes());
        for refused in [true, false] {
            let (stream, head) = http.request(at(0)).unwrap().unwrap();
            let answer = ACCEPT.answer(&head);
            assert!(http.respond(stream, &answer.response(&answer.fields()), at(0)).unwrap());
            assert_eq!(answer.socket(at(0)).is_none(), refused, "{to}");
            let response = format!("HTTP/1.1 {status} \r\n{fields}content-length: 0\r\n\r\n");
            let sent = String::from_utf8(take(&mut http)).unwrap();
            assert_eq!(sent, if refused { &response } else { SWITCH });
            http.close(stream);
        }
    }
}

#[test]
fn a_client_takes_only_the_answer_to_its_own_request_and_a_refusal_leaves_the_connection() {
    for (from, to) in [
        ("VLQgK+byWu7VfasPbP402ykbrz0=", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
        ("Sec-WebSocket-Accept: VLQgK+byWu7VfasPbP402ykbrz0=\r\n", ""),
        ("Upgrade: websocket", "Upgrade: other"),
        ("Protocol: superchat", "Protocol: other"),
        (
            "Sec-WebSocket-Protocol",
            "Sec-WebSocket-Extensions: permessage-deflate\r\nSec-WebSocket-Protocol",
        ),
    ] {
        assert!(ANSWER.contains(from), "{from}");
        let (mut http, opening) = opening();
        give(&mut http, ANSWER.replace(from, to).as_bytes());
        let head = http.response(at(0)).unwrap().unwrap();
        let refused = opening.socket(&head, at(0)).map(|_| ()).unwrap_err();
        assert_eq!(refused.kind(), Kind::Malformed, "{to}");
    }

    let (mut http, opening) = opening();
    give(&mut http, b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 2\r\n\r\nno");
    let head = http.response(at(0)).unwrap().unwrap();
    assert!(opening.socket(&head, at(0)).unwrap().is_none());
    assert_matches!(http.next(at(0)).unwrap(), Some(Part::Data(data)) if data.bytes() == b"no");
    assert_matches!(http.next(at(0)).unwrap(), Some(Part::End(Outcome::Complete(None))));
    assert_matches!(
        http.wait(),
        Wait::Now
            | Wait::Until {
                blocked: Blocked::Input,
                ..
            }
    );
}

/// A client masks each frame with a key that a server of the pages cannot tell before (RFC 6455,
/// section 10.3).
#[test]
fn a_client_masks_each_frame_with_a_key_of_its_own() {
    let mut client = Client::open(b"");
    for _ in 0..2 {
        Calls::send(&mut client, &Message::text("Hello")).unwrap();
    }
    let sent = take(&mut client.http);
    let mut keys = Vec::new();
    for frame in sent.chunks(11) {
        let [0x81, 0x85, a, b, c, d, payload @ ..] = frame else {
            panic!("a masked text of 5 bytes: {frame:x?}");
        };
        let key = [*a, *b, *c, *d];
        let text: Vec<u8> = payload
            .iter()
            .zip(key.iter().cycle())
            .map(|(byte, key)| byte ^ key)
            .collect();
        assert_eq!(text, b"Hello");
        keys.push(key);
    }
    assert!(keys.len() == 2 && keys[0] != keys[1] && !keys.contains(&[0; 4]));
}
