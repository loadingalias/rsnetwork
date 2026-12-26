//! The contracts of the H1 server engine: reuse, pipelining, the drain of an unread body, HTTP/1.0
//! clients, refusals, `100 Continue`, cancellation, and a chunked body with no allocation. Each
//! expected byte comes from RFC 9112 and RFC 9110, not from the code under test.

use core::assert_matches;
use core::net::{IpAddr, Ipv4Addr, SocketAddr};
use core::num::{NonZeroU64, NonZeroUsize};
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use std::sync::Arc;
use std::task::Wake;

use rsnetwork::body::Outcome;
use rsnetwork::buffer::{Backing, Buffer as _, Lease};
use rsnetwork::drive::{Blocked, Ecn, Endpoint, Error, Inbound, Kind, Outbound, Progress, Received, TurnLimits};
use rsnetwork::h1::{BodyLimits, Framing, HEAD_TIMEOUT, Limits, RequestParser, Server, ServerEvent};
use rsnetwork::time::{ClockDomain, Instant, Suspend};
use rsnetwork::value::{Field, Status};
use rstypes::capacity::{Budget, Permit};

mod counting;

use counting::allocations;

const LIMITS: Limits = Limits {
    head_bytes: 1024,
    fields: 16,
    name_bytes: 64,
    value_bytes: 256,
};

const BODY: BodyLimits = BodyLimits {
    body_bytes: 1 << 20,
    drain_bytes: 16,
    extension_bytes: 64,
    trailer_bytes: 256,
    trailer_fields: 4,
};

const TURN: TurnLimits = TurnLimits {
    bytes: 1 << 20,
    frames: 1 << 10,
    visits: 1 << 12,
};

/// The time of the host, which the tests keep at the start of their clock.
const NOW: Option<Instant> = Some(Instant::new(ClockDomain::new(1, Suspend::Pauses), 0));

const ENDPOINT: Endpoint = Endpoint {
    peer: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)), 50_000),
    local: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 8080),
    ecn: Ecn::NotEct,
    segment: None,
};

/// What the application saw: a request with its method and target, body bytes, or the end with
/// its trailer lines.
#[derive(Debug, PartialEq, Eq)]
enum Seen {
    Request(Vec<u8>, Vec<u8>),
    Data(Vec<u8>),
    End(Vec<u8>),
    Truncated,
    Cancelled,
    Malformed,
}

/// What the application saw of the outcome of a body: a complete body with its trailer lines, or
/// the outcome that is not complete.
fn outcome(outcome: Outcome) -> Seen {
    match outcome {
        Outcome::Complete(trailers) => Seen::End(
            trailers
                .map(|trailers| {
                    trailers
                        .fields()
                        .flat_map(|field| [field.name(), b": ", field.value(), b"\r\n"].concat())
                        .collect()
                })
                .unwrap_or_default(),
        ),
        Outcome::Truncated => Seen::Truncated,
        Outcome::Cancelled => Seen::Cancelled,
        Outcome::Malformed => Seen::Malformed,
        other => panic!("{other:?}"),
    }
}

/// The host of one connection: the queues, and the engine.
struct Host {
    inbound: Inbound,
    outbound: Outbound,
    server: Server,
}

impl Host {
    fn new(body: BodyLimits) -> Self {
        Self::with(body, &Budget::new(NonZeroU64::new(1 << 20).unwrap()))
    }

    /// A host whose engine charges `budget`. The queues have a budget of their own, so a test of
    /// `budget` sees only the charges of the engine.
    fn with(body: BodyLimits, budget: &Budget) -> Self {
        Self::turns(body, TURN, budget)
    }

    fn turns(body: BodyLimits, turn: TurnLimits, budget: &Budget) -> Self {
        let queues = Budget::new(NonZeroU64::new(1 << 20).unwrap());
        let limit = NonZeroUsize::new(8).unwrap();
        let outbound = Outbound::new(limit, &queues).unwrap();
        Self {
            inbound: Inbound::new(limit, &queues).unwrap(),
            server: Server::new(LIMITS, body, turn, &outbound, budget).unwrap(),
            outbound,
        }
    }

    /// Queues bytes that the transport received.
    fn receive(&mut self, bytes: &[u8]) {
        let received = Received {
            region: Lease::from(bytes.to_vec()),
            endpoint: ENDPOINT,
            capacity: 1 << 16,
        };
        self.inbound.push(received).unwrap();
    }

    /// Drives the engine until it gives no event, and gives the events and the last progress.
    fn drive(&mut self) -> (Vec<Seen>, Progress) {
        let mut seen = Vec::new();
        loop {
            let (event, turn) = self.server.drive(&mut self.inbound, &mut self.outbound, NOW);
            match event {
                Some(ServerEvent::Request(head)) => {
                    let head = head.head();
                    seen.push(Seen::Request(
                        head.method().as_bytes().to_vec(),
                        head.target().as_bytes().to_vec(),
                    ));
                }
                Some(ServerEvent::Data(data)) => seen.push(Seen::Data(data.bytes().to_vec())),
                Some(ServerEvent::End(end)) => seen.push(outcome(end)),
                None => return (seen, turn.progress),
            }
        }
    }

    /// Sends the response head of `status` and `fields`, with the framing `framing`.
    fn head(&mut self, status: u16, fields: &[Field<'_>], framing: Framing) -> Result<(), Error> {
        let head = Backing::from(Vec::with_capacity(256));
        let status = Status::new(status).unwrap();
        self.server.respond(&mut self.outbound, status, fields, framing, head)
    }

    /// Answers with `status`, `fields`, and `body` in one piece, with the framing `framing`.
    fn respond(&mut self, status: u16, fields: &[Field<'_>], framing: Framing, body: &[u8]) {
        self.head(status, fields, framing).unwrap();
        if !body.is_empty() {
            self.server
                .send(&mut self.outbound, &Lease::from(body.to_vec()))
                .unwrap();
        }
        self.server.finish(&mut self.outbound).unwrap();
    }

    /// Sends each output, with an acknowledgement of all of its bytes, and gives the bytes.
    fn sent(&mut self) -> Vec<u8> {
        let mut sent = Vec::new();
        while let Some(output) = self.outbound.submit() {
            sent.extend_from_slice(output.region.bytes());
            self.outbound.ack(output.id, output.region.initialized()).unwrap();
        }
        sent
    }
}

fn request(method: &[u8], target: &[u8]) -> Seen {
    Seen::Request(method.to_vec(), target.to_vec())
}

const WAIT: Progress = Progress::Blocked(Blocked::Input);

/// Two pipelined requests in one region get their responses in their order on one connection.
/// The second request waits until the response to the first is complete (RFC 9112, section
/// 9.3.2), and the connection then waits for the next request.
#[test]
fn pipelined_requests_get_their_responses_in_order_on_one_connection() {
    let mut host = Host::new(BODY);
    host.receive(b"GET /a HTTP/1.1\r\nHost: a\r\n\r\nPOST /b HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nhi");
    assert_eq!(
        host.drive(),
        (vec![request(b"GET", b"/a"), Seen::End(Vec::new())], WAIT)
    );
    host.respond(200, &[], Framing::Length(1), b"a");
    assert_eq!(
        host.drive(),
        (
            vec![
                request(b"POST", b"/b"),
                Seen::Data(b"hi".to_vec()),
                Seen::End(Vec::new())
            ],
            WAIT
        )
    );
    host.respond(201, &[], Framing::Chunked, b"b");
    assert_eq!(
        host.sent(),
        b"HTTP/1.1 200 \r\ncontent-length: 1\r\n\r\na\
          HTTP/1.1 201 \r\ntransfer-encoding: chunked\r\n\r\n1\r\nb\r\n0\r\n\r\n"
    );
    assert_eq!(host.drive(), (Vec::new(), WAIT));
}

/// A response before the end of the request body leaves unread bytes. The engine reads and
/// discards them, up to the drain limit, before the next request on the connection. Above the
/// limit, it closes the connection: a Content-Length body that the response can see as too long
/// gets `connection: close`, and a chunked body closes when the drain passes the limit. A
/// connection that reads the next request from inside an unread body reads the body as a request.
#[test]
fn reuse_after_an_unread_body_drains_it_or_closes() {
    // A chunked body within the drain limit, and the next request after it.
    let mut host = Host::new(BODY);
    host.receive(b"POST /up HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n");
    assert_eq!(
        host.drive(),
        (vec![request(b"POST", b"/up"), Seen::Data(b"abc".to_vec())], WAIT)
    );
    host.respond(413, &[], Framing::Length(0), b"");
    host.receive(b"5\r\nhello\r\n0\r\n\r\nGET /next HTTP/1.1\r\nHost: a\r\n\r\n");
    assert_eq!(
        host.drive(),
        (vec![request(b"GET", b"/next"), Seen::End(Vec::new())], WAIT)
    );
    assert_eq!(host.sent(), b"HTTP/1.1 413 \r\ncontent-length: 0\r\n\r\n");

    // A chunked body that passes the drain limit closes the connection.
    let mut host = Host::new(BODY);
    host.receive(b"POST /up HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n");
    host.drive();
    host.respond(413, &[], Framing::Length(0), b"");
    host.receive(b"20\r\n0123456789abcdef0123456789abcdef\r\n0\r\n\r\nGET /next HTTP/1.1\r\nHost: a\r\n\r\n");
    assert_eq!(host.drive(), (Vec::new(), Progress::Terminal(Ok(()))));

    // A Content-Length body above the drain limit gets `connection: close`.
    let mut host = Host::new(BODY);
    host.receive(b"PUT /up HTTP/1.1\r\nHost: a\r\nContent-Length: 17\r\n\r\n");
    host.drive();
    host.respond(413, &[], Framing::Length(0), b"");
    assert_eq!(host.drive(), (Vec::new(), Progress::Terminal(Ok(()))));
    assert_eq!(
        host.sent(),
        b"HTTP/1.1 413 \r\nconnection: close\r\ncontent-length: 0\r\n\r\n"
    );
}

/// An HTTP/1.0 request with no Host is served with an HTTP/1.1 status line. Its response has
/// Content-Length or close framing and never chunks, and the connection closes unless the
/// request has `Connection: keep-alive`, which the response then names. A Transfer-Encoding in
/// an HTTP/1.0 request makes its framing faulty, and the connection closes after the error
/// response (RFC 9112, section 6.1, and appendix C.2).
#[test]
fn an_http_1_0_client_gets_no_chunks_and_a_close_unless_keep_alive() {
    let mut host = Host::new(BODY);
    host.receive(b"GET /old HTTP/1.0\r\n\r\n");
    assert_eq!(
        host.drive(),
        (vec![request(b"GET", b"/old"), Seen::End(Vec::new())], WAIT)
    );
    host.respond(200, &[], Framing::Chunked, b"hello");
    assert_eq!(host.drive(), (Vec::new(), Progress::Terminal(Ok(()))));
    assert_eq!(host.sent(), b"HTTP/1.1 200 \r\nconnection: close\r\n\r\nhello");

    let mut host = Host::new(BODY);
    host.receive(b"GET /a HTTP/1.0\r\nConnection: keep-alive\r\n\r\nGET /b HTTP/1.0\r\n\r\n");
    host.drive();
    host.respond(200, &[], Framing::Length(1), b"a");
    assert_eq!(
        host.drive(),
        (vec![request(b"GET", b"/b"), Seen::End(Vec::new())], WAIT)
    );
    host.respond(200, &[], Framing::Length(1), b"b");
    assert_eq!(host.drive(), (Vec::new(), Progress::Terminal(Ok(()))));
    assert_eq!(
        host.sent(),
        b"HTTP/1.1 200 \r\nconnection: keep-alive\r\ncontent-length: 1\r\n\r\na\
          HTTP/1.1 200 \r\nconnection: close\r\ncontent-length: 1\r\n\r\nb"
    );

    let mut host = Host::new(BODY);
    host.receive(b"POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n");
    let (seen, progress) = host.drive();
    assert_eq!(seen, Vec::new());
    assert_matches!(progress, Progress::Terminal(Err(error)) if error.kind() == Kind::Malformed);
    assert_eq!(
        host.sent(),
        b"HTTP/1.1 400 \r\nconnection: close\r\ncontent-length: 0\r\n\r\n"
    );
}

/// A server ignores `Expect: 100-continue` and Upgrade in an HTTP/1.0 request (RFC 9110, sections
/// 10.1.1 and 7.8). Thus its head neither waits for 100 nor asks to change the protocol. The server
/// reads the body at once, with no `100 Continue`, and the request gets its normal response, after
/// which the connection closes. A head that asks to upgrade leads an application to answer 101,
/// which the engine refuses, and the request then never gets a response.
#[test]
fn an_http_1_0_request_never_waits_for_100_or_asks_to_upgrade() {
    let bytes = b"POST /chat HTTP/1.0\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\
                  Expect: 100-continue\r\nContent-Length: 2\r\n\r\nhi";
    let head = RequestParser::new(LIMITS).parse(bytes).unwrap().unwrap();
    assert_eq!((head.expects_continue(), head.upgrade()), (false, false));

    let mut host = Host::new(BODY);
    host.receive(bytes);
    assert_eq!(
        host.drive(),
        (
            vec![
                request(b"POST", b"/chat"),
                Seen::Data(b"hi".to_vec()),
                Seen::End(Vec::new())
            ],
            WAIT
        )
    );
    host.respond(200, &[], Framing::Length(2), b"ok");
    assert_eq!(host.drive(), (Vec::new(), Progress::Terminal(Ok(()))));
    assert_eq!(
        host.sent(),
        b"HTTP/1.1 200 \r\nconnection: close\r\ncontent-length: 2\r\n\r\nok"
    );
}

/// A refused request gets the error response that its refusal names, with `connection: close`,
/// and the connection ends with the error of the refusal.
#[test]
fn a_refused_request_gets_its_error_response_and_the_connection_ends() {
    for (input, response, kind) in [
        (&b"GET /a HTTP/1.1\r\n\r\n"[..], &b"400"[..], Kind::Malformed),
        (b"GET /a HTTP/2.0\r\nHost: a\r\n\r\n", b"505", Kind::Unsupported),
        (
            b"POST /a HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
            b"501",
            Kind::Unsupported,
        ),
        (
            b"POST /a HTTP/1.1\r\nHost: a\r\nContent-Length: 1048577\r\n\r\n",
            b"413",
            Kind::Overload,
        ),
    ] {
        let mut host = Host::new(BODY);
        host.receive(input);
        let (seen, progress) = host.drive();
        assert_eq!(seen, Vec::new());
        assert_matches!(progress, Progress::Terminal(Err(error)) if error.kind() == kind);
        let expected = [
            b"HTTP/1.1 ",
            response,
            b" \r\nconnection: close\r\ncontent-length: 0\r\n\r\n",
        ]
        .concat();
        assert_eq!(host.sent(), expected);
    }
}

/// A reset of the transport ends a connection whose error response waits for room in the output
/// queue: the response can never go.
#[test]
fn a_reset_ends_a_connection_whose_error_response_waits_for_room() {
    let mut host = Host::new(BODY);
    host.receive(
        &[
            b"GET /a HTTP/1.1\r\nHost: a\r\n\r\n".repeat(4),
            b"GET /a HTTP/1.1\r\n\r\n".to_vec(),
        ]
        .concat(),
    );
    for _ in 0..4 {
        host.drive();
        host.respond(200, &[], Framing::Length(1), b"a");
    }
    assert_eq!(host.drive(), (Vec::new(), Progress::Blocked(Blocked::Output)));
    host.inbound.reset();
    assert_matches!(host.drive(), (_, Progress::Terminal(Err(error))) if error.kind() == Kind::Malformed);
}

/// After a refusal, the error response is the last output: a response of the application then
/// refuses as misuse and queues nothing. A response head after the 400 would reach a pipelined
/// client as the response to its next request.
#[test]
fn after_a_refusal_the_error_response_is_the_last_output() {
    let mut host = Host::new(BODY);
    host.receive(b"POST /a HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n");
    let (seen, progress) = host.drive();
    assert_eq!(seen, [request(b"POST", b"/a"), Seen::Malformed]);
    assert_matches!(progress, Progress::Terminal(Err(error)) if error.kind() == Kind::Malformed);
    let head = Backing::from(Vec::with_capacity(256));
    let response = host.server.respond(
        &mut host.outbound,
        Status::new(200).unwrap(),
        &[],
        Framing::Length(0),
        head,
    );
    assert_eq!(response.map_err(|error| error.kind()), Err(Kind::Misuse));
    assert_eq!(
        host.sent(),
        b"HTTP/1.1 400 \r\nconnection: close\r\ncontent-length: 0\r\n\r\n"
    );
}

/// A request with `Expect: 100-continue` waits for `100 Continue` before it sends its body. The
/// engine reads no body byte until the application accepts the body, which sends the 100. A
/// final response before the 100 refuses the body: the body ends `Cancelled`, so its reader does
/// not wait for bytes that the client does not send, and the connection closes, because the
/// client may send its body or not (RFC 9110, section 10.1.1).
#[test]
fn a_body_that_expects_100_waits_for_the_application() {
    let expecting = b"PUT /up HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\n";
    let mut host = Host::new(BODY);
    host.receive(&[&expecting[..], b"ok"].concat());
    assert_eq!(host.drive(), (vec![request(b"PUT", b"/up")], WAIT));
    host.server.accept_body(&mut host.outbound).unwrap();
    assert_eq!(
        host.drive(),
        (vec![Seen::Data(b"ok".to_vec()), Seen::End(Vec::new())], WAIT)
    );
    assert_eq!(host.sent(), b"HTTP/1.1 100 Continue\r\n\r\n");

    let mut host = Host::new(BODY);
    host.receive(expecting);
    host.drive();
    host.respond(417, &[], Framing::Length(0), b"");
    assert_eq!(host.drive(), (vec![Seen::Cancelled], Progress::Terminal(Ok(()))));
    assert_eq!(
        host.sent(),
        b"HTTP/1.1 417 \r\nconnection: close\r\ncontent-length: 0\r\n\r\n"
    );

    // A streamed response, for example an echo that responds before it reads: the body ends at
    // the next drive, and the engine reads none of the bytes that the client still sends.
    let mut host = Host::new(BODY);
    host.receive(expecting);
    host.drive();
    let head = Backing::from(Vec::with_capacity(256));
    host.server
        .respond(
            &mut host.outbound,
            Status::new(200).unwrap(),
            &[],
            Framing::Chunked,
            head,
        )
        .unwrap();
    assert_eq!(host.drive(), (vec![Seen::Cancelled], WAIT));
    host.receive(b"ok");
    assert_eq!(host.drive(), (Vec::new(), WAIT));
    host.server.finish(&mut host.outbound).unwrap();
    assert_eq!(host.drive(), (Vec::new(), Progress::Terminal(Ok(()))));
    assert_eq!(
        host.sent(),
        b"HTTP/1.1 200 \r\nconnection: close\r\ntransfer-encoding: chunked\r\n\r\n0\r\n\r\n"
    );
}

/// A 103 goes out before the final response, with no framing field (RFC 9110, section 8.6). An
/// HTTP/1.0 client gets none (section 15.2): it would take the 103 as the final response.
#[test]
fn an_informational_response_goes_before_the_final_one_and_never_to_an_http_1_0_client() {
    let link = [Field::new(b"link", b"</a.css>").unwrap()];
    for (request, sent) in [
        (
            &b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"[..],
            &b"HTTP/1.1 103 \r\nlink: </a.css>\r\n\r\nHTTP/1.1 204 \r\n\r\n"[..],
        ),
        (b"GET / HTTP/1.0\r\n\r\n", b"HTTP/1.1 204 \r\nconnection: close\r\n\r\n"),
    ] {
        let mut host = Host::new(BODY);
        host.receive(request);
        host.drive();
        let head = Backing::from(Vec::with_capacity(256));
        host.server
            .inform(&mut host.outbound, Status::new(103).unwrap(), &link, head)
            .unwrap();
        host.respond(204, &[], Framing::Length(0), b"");
        assert_eq!(host.sent(), sent);
    }
}

/// A cancelled response stops with no end of its body: no last chunk, and fewer bytes than its
/// Content-Length. The client then sees an incomplete response, never a complete one, and the
/// connection ends (RFC 9112, section 9).
#[test]
fn a_cancelled_response_ends_with_no_end_of_its_body() {
    for (framing, expected) in [
        (
            Framing::Chunked,
            &b"HTTP/1.1 200 \r\ntransfer-encoding: chunked\r\n\r\n3\r\nabc\r\n"[..],
        ),
        (Framing::Length(10), b"HTTP/1.1 200 \r\ncontent-length: 10\r\n\r\nabc"),
    ] {
        let mut host = Host::new(BODY);
        host.receive(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
        host.drive();
        let head = Backing::from(Vec::with_capacity(256));
        host.server
            .respond(&mut host.outbound, Status::new(200).unwrap(), &[], framing, head)
            .unwrap();
        host.server
            .send(&mut host.outbound, &Lease::from(b"abc".to_vec()))
            .unwrap();
        host.server.cancel();
        let (seen, progress) = host.drive();
        assert_eq!(seen, Vec::new());
        assert_matches!(progress, Progress::Terminal(Err(error)) if error.kind() == Kind::Cancelled);
        assert_eq!(host.sent(), expected);
    }
}

/// A cancel inside the request body ends that body `Cancelled` once, before the terminal turn, so
/// the reader of the body sees its end.
#[test]
fn a_cancel_inside_the_request_body_ends_it_cancelled() {
    let mut host = Host::new(BODY);
    host.receive(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\nabc");
    assert_eq!(
        host.drive(),
        (vec![request(b"POST", b"/"), Seen::Data(b"abc".to_vec())], WAIT)
    );
    host.server.cancel();
    host.server.cancel();
    let (seen, progress) = host.drive();
    assert_eq!(seen, vec![Seen::Cancelled]);
    assert_matches!(progress, Progress::Terminal(Err(error)) if error.kind() == Kind::Cancelled);
}

/// After construction, the engine sends a long chunked body with no allocation: each size line
/// comes from its pool, and the CR LF after each chunk and the last chunk are static. A slot
/// returns to the pool when the queue drops its line after the acknowledgement. The head region
/// is the caller's, so its freeze is outside the count.
#[test]
fn a_long_chunked_body_sends_with_no_allocation_after_construction() {
    let mut host = Host::new(BODY);
    host.receive(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    host.drive();
    let head = Backing::from(Vec::with_capacity(256));
    host.server
        .respond(
            &mut host.outbound,
            Status::new(200).unwrap(),
            &[],
            Framing::Chunked,
            head,
        )
        .unwrap();
    let chunk = Lease::from(b"0123456789".to_vec());
    let mut sent = Vec::with_capacity(64 * 1024);
    let ((), count) = allocations(|| {
        for _ in 0..1000 {
            while host.server.send(&mut host.outbound, &chunk).is_err() {
                let output = host.outbound.submit().unwrap();
                sent.extend_from_slice(output.region.bytes());
                host.outbound.ack(output.id, output.region.initialized()).unwrap();
            }
        }
        while host.server.finish(&mut host.outbound).is_err() {
            let output = host.outbound.submit().unwrap();
            sent.extend_from_slice(output.region.bytes());
            host.outbound.ack(output.id, output.region.initialized()).unwrap();
        }
        while let Some(output) = host.outbound.submit() {
            sent.extend_from_slice(output.region.bytes());
            host.outbound.ack(output.id, output.region.initialized()).unwrap();
        }
    });
    assert_eq!(count, 0);
    let mut expected = b"HTTP/1.1 200 \r\ntransfer-encoding: chunked\r\n\r\n".to_vec();
    for _ in 0..1000 {
        expected.extend_from_slice(b"a\r\n0123456789\r\n");
    }
    expected.extend_from_slice(b"0\r\n\r\n");
    assert_eq!(sent, expected);
}

/// A client that closes between requests ends the connection with no error. A close inside a
/// request body ends it as a partial delivery, and the engine gives no end of the body.
#[test]
fn the_close_of_the_client_ends_the_connection() {
    let mut host = Host::new(BODY);
    host.receive(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    host.drive();
    host.respond(204, &[], Framing::Length(0), b"");
    host.inbound.end();
    assert_eq!(host.drive(), (Vec::new(), Progress::Terminal(Ok(()))));

    let mut host = Host::new(BODY);
    host.receive(b"PUT / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nab");
    host.inbound.end();
    let (seen, progress) = host.drive();
    assert_eq!(
        seen,
        vec![request(b"PUT", b"/"), Seen::Data(b"ab".to_vec()), Seen::Truncated]
    );
    assert_matches!(progress, Progress::Terminal(Err(error)) if error.kind() == Kind::Partial);
}

/// A 101 response to a request that asks to upgrade, and a 2xx response to CONNECT, change the
/// protocol after the request (RFC 9110, sections 7.8 and 9.3.6). Then no body has a framing: the
/// bytes after the request come as a view at their address, `send` adds nothing to its bytes, and
/// the connection ends with the response. The CONNECT response has no framing field.
#[test]
fn an_upgrade_or_a_tunnel_carries_the_bytes_after_the_request_with_no_framing() {
    let upgrade: &[u8] = b"GET /chat HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
    let connect: &[u8] = b"CONNECT b.example:443 HTTP/1.1\r\nHost: b.example:443\r\n\r\n";
    let switch = [
        Field::new(b"Upgrade", b"websocket").unwrap(),
        Field::new(b"Connection", b"Upgrade").unwrap(),
    ];
    for (head, status, fields, response) in [
        (
            upgrade,
            101,
            &switch[..],
            &b"HTTP/1.1 101 \r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nraw"[..],
        ),
        (connect, 200, &[], b"HTTP/1.1 200 \r\n\r\nraw"),
    ] {
        let mut host = Host::new(BODY);
        let region = Lease::from([head, b"\x16\x03\x01new protocol"].concat());
        let after = region.as_ptr().wrapping_add(head.len());
        host.inbound
            .push(Received {
                region,
                endpoint: ENDPOINT,
                capacity: 1 << 16,
            })
            .unwrap();
        let (seen, _) = host.drive();
        assert_eq!(seen.len(), 2, "{seen:?}");
        host.head(status, fields, Framing::Length(0)).unwrap();
        let (event, _) = host.server.drive(&mut host.inbound, &mut host.outbound, NOW);
        assert_matches!(event, Some(ServerEvent::Data(data))
            if (data.as_ptr(), data.bytes()) == (after, &b"\x16\x03\x01new protocol"[..]));
        host.server
            .send(&mut host.outbound, &Lease::from(b"raw".to_vec()))
            .unwrap();
        // The client ended its side, and the server can still send.
        host.inbound.end();
        assert_eq!(host.drive(), (vec![Seen::End(Vec::new())], WAIT));
        host.server.finish(&mut host.outbound).unwrap();
        assert_eq!(host.drive(), (Vec::new(), Progress::Terminal(Ok(()))));
        assert_eq!(host.sent(), response);
    }
}

/// A 101 to a request that did not ask for it refuses. The bytes of a new protocol start after
/// the request, so a change before the end of the request body refuses too.
#[test]
fn a_change_of_the_protocol_needs_its_request_and_the_end_of_its_body() {
    let refused = |host: &mut Host| host.head(101, &[], Framing::Length(0)).map_err(|error| error.kind());
    let mut host = Host::new(BODY);
    host.receive(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    host.drive();
    assert_eq!(refused(&mut host), Err(Kind::Misuse));

    let mut host = Host::new(BODY);
    host.receive(b"POST / HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: x\r\nContent-Length: 2\r\n\r\n");
    host.drive();
    assert_eq!(refused(&mut host), Err(Kind::Misuse));
    host.receive(b"hi");
    host.drive();
    assert_eq!(refused(&mut host), Ok(()));
}

/// A request head that continues across received regions, cut at each position, gives the same
/// request. Its body keeps its address in the last region, because the join copies only the bytes
/// of the head. The join is charged to the budget while a view of the head lives, and the charge
/// returns after the last view. A head of one byte in each region costs one join buffer, which a
/// copy for each region or a buffer that grows would pass, and one charge. No release can pay for
/// a join that is larger than the budget, so that connection ends.
#[test]
fn a_head_across_regions_joins_with_a_charge_and_no_copy_of_its_body() {
    const REQUEST: &[u8] = b"POST /notes HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nhello";
    let head = REQUEST.len() - 5;
    for cut in 1..head {
        let budget = Budget::new(NonZeroU64::new(1 << 20).unwrap());
        let mut host = Host::with(BODY, &budget);
        let idle = budget.available();
        host.receive(&REQUEST[..cut]);
        let last = Lease::from(REQUEST[cut..].to_vec());
        let body = last.as_ptr().wrapping_add(head - cut);
        host.inbound
            .push(Received {
                region: last,
                endpoint: ENDPOINT,
                capacity: 1 << 16,
            })
            .unwrap();
        // Owner 1 owns each allocation of the engine: the join, with the lease that owns it.
        let live = || counting::LIVE.get()[1];
        let before = live();
        let mut events = Vec::new();
        loop {
            counting::OWNER.set(1);
            let (event, _) = host.server.drive(&mut host.inbound, &mut host.outbound, NOW);
            counting::OWNER.set(0);
            let Some(event) = event else { break };
            events.push(event);
        }
        let [
            ServerEvent::Request(request),
            ServerEvent::Data(data),
            ServerEvent::End(Outcome::Complete(None)),
        ] = &events[..]
        else {
            panic!("cut at {cut}: {events:?}");
        };
        assert_eq!(request.head().target().as_bytes(), b"/notes", "cut at {cut}");
        assert_eq!((data.as_ptr(), data.bytes()), (body, &b"hello"[..]), "cut at {cut}");
        // The charge is the memory that the join holds, and at least the head limit.
        let held = live() - before;
        assert_eq!(idle - budget.available(), held, "cut at {cut}");
        assert!(held > LIMITS.head_bytes as u64, "cut at {cut}");
        drop(events);
        assert_eq!((budget.available(), live()), (idle, before), "cut at {cut}");
    }

    // One byte in each region: one join buffer that never grows again, with the lease that owns
    // it, and one charge of the memory that they hold, which returns when the last view of the
    // head drops.
    let budget = Budget::new(NonZeroU64::new(1 << 20).unwrap());
    let mut host = Host::with(BODY, &budget);
    let idle = budget.available();
    let regions: Vec<Received> = REQUEST[..head]
        .iter()
        .map(|&byte| Received {
            region: Lease::from(vec![byte]),
            endpoint: ENDPOINT,
            capacity: 1 << 16,
        })
        .collect();
    let mut events = Vec::with_capacity(4);
    let live = || counting::LIVE.get()[1];
    let before = live();
    let ((), count) = allocations(|| {
        for received in regions {
            host.inbound.push(received).unwrap();
            loop {
                counting::OWNER.set(1);
                let (event, _) = host.server.drive(&mut host.inbound, &mut host.outbound, NOW);
                counting::OWNER.set(0);
                let Some(event) = event else { break };
                events.push(event);
            }
        }
    });
    assert_eq!(count, 2);
    let [ServerEvent::Request(request)] = &events[..] else {
        panic!("{events:?}");
    };
    assert_eq!(request.head().target().as_bytes(), b"/notes");
    let held = live() - before;
    assert_eq!(idle - budget.available(), held);
    assert!(held > LIMITS.head_bytes as u64);
    drop(events);
    assert_eq!((budget.available(), live()), (idle, before));

    // The budget pays for the engine, but it is smaller than the join of a 1024-byte head.
    let mut host = Host::with(BODY, &Budget::new(NonZeroU64::new(LIMITS.head_bytes as u64).unwrap()));
    host.receive(&REQUEST[..10]);
    let (events, progress) = host.drive();
    assert!(events.is_empty());
    assert_matches!(progress, Progress::Terminal(Err(error)) if error.kind() == Kind::Overload);
}

/// Counts the wakes of the task of one connection.
#[derive(Default)]
struct Wakes(AtomicUsize);

impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

/// Two connections that wait for one budget, in their order. Each has a waker of its own.
struct Queue {
    hosts: [Host; 2],
    wakes: [Arc<Wakes>; 2],
    /// The units that each connection waits for.
    needs: [u64; 2],
    /// All other units of the budget.
    held: Permit,
}

impl Queue {
    /// Each of `starts` ends inside a head or a trailer section.
    fn new(starts: [&[u8]; 2]) -> Self {
        let budget = Budget::new(NonZeroU64::new(1 << 20).unwrap());
        let hosts = [(); 2].map(|()| Host::with(BODY, &budget));
        let mut queue = Self {
            hosts,
            wakes: Default::default(),
            needs: [0; 2],
            held: budget.reserve(budget.available()).unwrap(),
        };
        for (index, start) in starts.into_iter().enumerate() {
            queue.hosts[index].receive(start);
            let (_, Progress::Blocked(Blocked::Capacity(units))) = queue.hosts[index].drive() else {
                panic!("connection {index} does not wait for capacity");
            };
            queue.needs[index] = units;
            assert!(queue.poll(index).is_pending());
        }
        queue
    }

    fn poll(&mut self, index: usize) -> Poll<()> {
        let waker = Waker::from(Arc::clone(&self.wakes[index]));
        let wait = self.hosts[index].server.capacity_wait().expect("the connection waits");
        wait.poll(&mut Context::from_waker(&waker))
    }

    /// Releases `units`, and gives the wakes of each connection until now.
    fn release(&mut self, units: u64) -> [usize; 2] {
        drop(self.held.split(units).unwrap());
        self.woken()
    }

    fn woken(&self) -> [usize; 2] {
        self.wakes.each_ref().map(|wakes| wakes.0.load(Ordering::Relaxed))
    }
}

/// The first connection waits for the join of a head, and the second one for the smaller join of a
/// trailer section. A release that is enough only for the second one wakes nobody, and a turn of
/// the second one does not take the units. Then each release wakes only the next connection.
#[test]
fn connections_that_wait_for_one_budget_go_on_in_the_order_of_their_waits() {
    let mut queue = Queue::new([
        b"GET / HTTP/1.1\r\nHost",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Sum",
    ]);
    let [head, trailers] = queue.needs;
    assert!(trailers < head, "{trailers} {head}");
    assert_eq!(queue.release(trailers), [0, 0]);
    assert_eq!(
        queue.hosts[1].drive(),
        (Vec::new(), Progress::Blocked(Blocked::Capacity(trailers)))
    );
    assert!(queue.poll(1).is_pending());

    assert_eq!(queue.release(head - trailers), [1, 0]);
    assert!(queue.poll(0).is_ready());
    queue.hosts[0].receive(b": a\r\n\r\n");
    // The host drops the head, whose join gives its units back.
    assert_eq!(queue.hosts[0].drive().0, [request(b"GET", b"/"), Seen::End(Vec::new())]);
    assert_eq!(queue.woken(), [1, 1]);
    assert!(queue.poll(1).is_ready());
    queue.hosts[1].receive(b": 1\r\n\r\n");
    assert_eq!(queue.hosts[1].drive().0, [Seen::End(b"X-Sum: 1\r\n".to_vec())]);
}

/// A connection that ends while it waits, here at its head timeout, can stay for its linger. It
/// gives up its place, so the units of the next release go to the connection behind it.
#[test]
fn a_connection_that_ends_while_it_waits_for_capacity_holds_back_no_other_one() {
    let mut queue = Queue::new([b"GET / HTTP/1.1\r\n"; 2]);
    let first = &mut queue.hosts[0];
    let late = NOW.unwrap().checked_add(HEAD_TIMEOUT).unwrap();
    let (_, turn) = first.server.drive(&mut first.inbound, &mut first.outbound, Some(late));
    assert_matches!(turn.progress, Progress::Terminal(Err(_)));
    assert!(first.sent().starts_with(b"HTTP/1.1 408 "));
    assert_eq!(queue.release(queue.needs[1]), [0, 1]);
    assert!(queue.poll(1).is_ready());
}

/// A request head across regions whose lease the allocator refuses ends the connection with
/// `Kind::Overload` and gives no request, because the bytes of the head are gone. The join and its
/// charge go with the refusal, one time.
#[test]
fn a_head_whose_join_lease_the_allocator_refuses_ends_the_connection_with_overload() {
    const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
    let budget = Budget::new(NonZeroU64::new(1 << 20).unwrap());
    let mut host = Host::with(BODY, &budget);
    let idle = budget.available();
    host.receive(&REQUEST[..5]);
    host.inbound
        .push(Received {
            region: Lease::from(REQUEST[5..].to_vec()),
            endpoint: ENDPOINT,
            capacity: 1 << 16,
        })
        .unwrap();
    // The one allocation of a lease of a charged buffer.
    let lease = Lease::owner_layout::<(Vec<u8>, Permit)>();
    counting::REFUSE.set(Some(lease));
    let end = (0..8).find_map(
        |_| match host.server.drive(&mut host.inbound, &mut host.outbound, NOW) {
            (Some(event), _) => panic!("an event after the refusal: {event:?}"),
            (None, turn) => match turn.progress {
                Progress::Terminal(end) => Some(end),
                _ => None,
            },
        },
    );
    counting::REFUSE.set(None);
    assert_matches!(end, Some(Err(error)) if error.kind() == Kind::Overload);
    assert_eq!(budget.available(), idle);
}

/// A split final CR LF needs no join buffer. The next request keeps its first byte.
#[test]
fn an_empty_trailer_section_needs_no_allocation_at_a_split() {
    let mut host = Host::new(BODY);
    host.receive(b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r");
    host.receive(b"\nGET /next HTTP/1.1\r\nHost: a\r\n\r\n");
    assert_matches!(
        host.server.drive(&mut host.inbound, &mut host.outbound, NOW).0,
        Some(ServerEvent::Request(_))
    );
    let (event, count) = allocations(|| host.server.drive(&mut host.inbound, &mut host.outbound, NOW).0);
    assert_matches!(event, Some(ServerEvent::End(Outcome::Complete(None))));
    assert_eq!(count, 0);
    host.respond(200, &[], Framing::Length(0), &[]);
    assert_eq!(host.drive().0, [request(b"GET", b"/next"), Seen::End(Vec::new())]);
}

/// A trailer section that continues across received regions, cut at each position, gives the
/// same trailers.
#[test]
fn a_trailer_section_across_regions_gives_the_same_trailers() {
    const REQUEST: &[u8] =
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\nX-Sum: 1\r\n\r\n";
    let trailers = REQUEST.len() - b"X-Sum: 1\r\n\r\n".len();
    for cut in trailers..REQUEST.len() {
        let mut host = Host::new(BODY);
        host.receive(&REQUEST[..cut]);
        host.receive(&REQUEST[cut..]);
        assert_eq!(
            host.drive(),
            (
                vec![
                    request(b"POST", b"/"),
                    Seen::Data(b"a".to_vec()),
                    Seen::End(b"X-Sum: 1\r\n".to_vec())
                ],
                WAIT
            ),
            "cut at {cut}"
        );
    }
}
