//! The client and the server on HTTP/3, in the caller-driven host: the test moves the datagrams of
//! two QUIC connections in memory, and it makes the calls of the exchange. The rules of N103 and
//! N104 hold on each stream: one deadline for each exchange, a delivery apart from the finish, a
//! body complete only with its outcome, and a reset that ends a body as reset. A GOAWAY drains the
//! accepted streams and refuses new ones, and the cancel of one stream ends only that stream.
#![cfg(feature = "os-entropy")]

#[path = "http3/early.rs"]
mod early;
#[cfg(feature = "hook")]
mod events;
#[expect(dead_code, reason = "the QUIC suites share the path and its impairment profiles")]
mod quic_path;

/// The datagrams of each pair move in memory.
type Net = quic_path::Memory;

use core::num::NonZeroUsize;
use core::time::Duration;
use std::assert_matches;
use std::sync::Arc;

use quic_path::{Pair, Setup, budget, driven_at, give_at, ms, sent_at, squeeze};
use rsnetwork::body::{Collect, Outcome, Part, Read};
use rsnetwork::buffer::{Backing, Buffer as _, Lease, WriteLoan};
use rsnetwork::capacity::Budget;
use rsnetwork::client::{self, Request};
use rsnetwork::drive::{Kind, queued};
use rsnetwork::h3::{self, Code};
use rsnetwork::message::{RequestHead, ResponseHead, Stream, Version};
use rsnetwork::qpack::FieldLine;
use rsnetwork::quic::{self, frame::Direction};
use rsnetwork::server::{Closed, Delivery, Http3, Response};
use rsnetwork::time::{Deadline, Instant};
use rsnetwork::value::{Field, Method, Status};

#[expect(dead_code, reason = "each test file uses some of the fixtures")]
mod fixtures;
use fixtures::{get, later, ok};

const BODY_BYTES: u64 = 1 << 20;
/// A response that one congestion window does not hold.
const LARGE: usize = 256 << 10;
/// A response that needs the credit of [`Duo::narrow`] 16 times.
const LONG: usize = 1 << 20;
/// A response that goes as a copy after its head.
const SMALL: usize = 1000;
/// The receive window of a stream, and the send limit of a connection, of [`Duo::narrow`].
const WINDOW: usize = 64 << 10;

/// An HTTP/3 client and server of the core, and their QUIC connections.
struct Duo {
    client: client::Http3,
    server: Http3,
    cq: quic::Connection,
    sq: quic::Connection,
}

impl Duo {
    fn new() -> Self {
        Self::of(h3::Limits::default())
    }

    /// A pair whose client has the limits `limits`.
    fn of(limits: h3::Limits) -> Self {
        let (mut duo, _) = Self::unstarted(limits, quic::Limits::DEFAULT);
        duo.transport(ms(0));
        duo
    }

    /// A pair whose QUIC connections hold at most [`WINDOW`] bytes of a stream to receive, and of
    /// all streams to send.
    fn narrow() -> Self {
        let transport = quic::Limits {
            stream_bytes_max: WINDOW as u64,
            send_bytes_max: WINDOW as u64,
            ..quic::Limits::DEFAULT
        };
        let (mut duo, _) = Self::unstarted(h3::Limits::default(), transport);
        duo.transport(ms(0));
        duo
    }

    /// A pair before its first frame, and the budgets of the client and of the server.
    fn unstarted(limits: h3::Limits, transport: quic::Limits) -> (Self, [Budget; 2]) {
        let setup = Setup {
            client: transport,
            server: transport,
            ..Setup::default()
        };
        let mut pair = Pair::build(setup, usize::MAX, b"h3");
        let clock = ms(0).domain();
        let budgets = [pair.client_budget, pair.server_budget];
        let [ours, theirs] = &budgets;
        let duo = Self {
            client: client::Http3::new(&mut pair.client, limits, BODY_BYTES, clock, ours).unwrap(),
            server: Http3::new(&mut pair.server, h3::Limits::default(), BODY_BYTES, clock, theirs).unwrap(),
            cq: pair.client,
            sq: pair.server,
        };
        (duo, budgets)
    }

    /// Each end drives at `now`, as its host does, and the datagrams move until both are quiet.
    fn transport(&mut self, now: Instant) {
        let (client, server) = (&mut self.client, &mut self.server);
        carry(
            (&mut self.cq, &mut self.sq),
            now,
            |q, event| match event {
                Some(event) => client.event(q, event, now).unwrap(),
                None => client.drive(q, now).unwrap(),
            },
            |q, event| match event {
                Some(event) => server.event(q, event, now).unwrap(),
                None => server.drive(q, now).unwrap(),
            },
        );
    }

    /// One flight at `now`: the datagrams that the congestion window of the server lets go reach
    /// the client. Gives their number.
    fn flight(&mut self, now: Instant) -> usize {
        for event in driven_at(&mut self.sq, now) {
            self.server.event(&mut self.sq, event, now).unwrap();
        }
        self.server.drive(&mut self.sq, now).unwrap();
        let datagrams = sent_at(&mut self.sq, now);
        for datagram in &datagrams {
            for event in give_at(&mut self.cq, datagram, now) {
                self.client.event(&mut self.cq, event, now).unwrap();
            }
        }
        self.client.drive(&mut self.cq, now).unwrap();
        datagrams.len()
    }

    /// The datagrams of the client at `now` reach the server, with no drive. Gives their number.
    fn request_flight(&mut self, now: Instant) -> usize {
        let datagrams = sent_at(&mut self.cq, now);
        for datagram in &datagrams {
            for event in give_at(&mut self.sq, datagram, now) {
                self.server.event(&mut self.sq, event, now).unwrap();
            }
        }
        datagrams.len()
    }

    /// Queues a response of 256 KiB to each request, in the order of `streams`, with no packet
    /// sent.
    fn queue(&mut self, streams: &[Stream], now: Instant) {
        for &stream in streams {
            assert!(
                self.server
                    .respond(&mut self.sq, stream, &ok(Some(LARGE as u64)), now)
                    .unwrap()
            );
            self.server
                .write(&mut self.sq, stream, &Lease::from(vec![b'x'; LARGE]), now)
                .unwrap();
            self.server.finish(&mut self.sq, stream, now).unwrap();
        }
    }

    /// Whether the response head of each stream arrived at the client.
    fn heads(&mut self, streams: &[Stream], now: Instant) -> Vec<bool> {
        streams
            .iter()
            .map(|&stream| self.client.response(&mut self.cq, stream, now).unwrap().is_some())
            .collect()
    }

    /// Sends `request` at `now`, with the transport between the tries.
    fn send(&mut self, request: &Request<'_>, deadline: Deadline, now: Instant) -> Stream {
        for _ in 0..16 {
            if let Some(stream) = self.client.send(&mut self.cq, request, deadline, now).unwrap() {
                return stream;
            }
            self.transport(now);
        }
        panic!("the client did not take the request after 16 tries");
    }

    /// The next request at the server, with the transport between the tries.
    fn request(&mut self, now: Instant) -> (Stream, RequestHead) {
        for _ in 0..16 {
            if let Some(request) = self.server.request(&mut self.sq, now).unwrap() {
                return request;
            }
            self.transport(now);
        }
        panic!("no request at the server after 16 calls");
    }

    /// The response head of `stream`, with the transport between the tries.
    fn response(&mut self, stream: Stream, now: Instant) -> Result<ResponseHead, rsnetwork::drive::Error> {
        for _ in 0..16 {
            if let Some(head) = self.client.response(&mut self.cq, stream, now)? {
                return Ok(head);
            }
            self.transport(now);
        }
        panic!("no response head after 16 calls");
    }

    /// The response body of `stream`, collected, with the transport between the tries.
    fn collect(&mut self, stream: Stream, now: Instant) -> (Vec<u8>, Collect) {
        let mut region = WriteLoan::new(Vec::with_capacity(1 << 20));
        for _ in 0..64 {
            match self.client.collect(&mut self.cq, stream, now, &mut region).unwrap() {
                Collect::More => self.transport(now),
                collect => return (region.filled().to_vec(), collect),
            }
        }
        panic!("the body did not end after 64 calls");
    }

    /// Takes a request for each of `sent`, and answers it with a whole response of `len` bytes. The heads go first,
    /// because one body can take all the credit of the client. Gives each stream, and the owner of its bytes.
    fn answer_all(&mut self, sent: &[Stream], len: usize) -> Vec<(Stream, Arc<[u8]>)> {
        let streams: Vec<_> = sent.iter().map(|_| self.request(ms(0)).0).collect();
        for &stream in &streams {
            let head = ok(Some(len as u64));
            assert!(self.server.respond(&mut self.sq, stream, &head, ms(0)).unwrap());
        }
        for &stream in sent {
            self.response(stream, ms(0)).unwrap();
        }
        let bodies = streams.into_iter().map(|stream| {
            let owner: Arc<[u8]> = vec![b'x'; len].into();
            let body = Lease::from_owner(Arc::clone(&owner), len).unwrap();
            self.server.write(&mut self.sq, stream, &body, ms(0)).unwrap();
            self.server.finish(&mut self.sq, stream, ms(0)).unwrap();
            (stream, owner)
        });
        bodies.collect()
    }

    /// The client reads a body of `len` bytes from each of `streams`: two times in each second, it takes what
    /// arrived. Gives the milliseconds until the last end. At each of these times, `check` examines the server.
    fn read_slowly(&mut self, streams: &[Stream], len: usize, check: impl Fn(&Http3, u64)) -> u64 {
        let mut bodies: Vec<_> = streams
            .iter()
            .map(|&stream| (stream, WriteLoan::new(Vec::with_capacity(len))))
            .collect();
        for at in (0..64 * 500).step_by(500) {
            bodies.retain_mut(|(stream, body)| {
                match self.client.collect(&mut self.cq, *stream, ms(at), body).unwrap() {
                    Collect::More => return true,
                    Collect::Complete(None) => assert_eq!(body.filled().len(), len),
                    end => panic!("{stream:?} ended with {end:?} after {} bytes", body.filled().len()),
                }
                false
            });
            if bodies.is_empty() {
                return at;
            }
            self.transport(ms(at));
            check(&self.server, at);
        }
        panic!("{} bodies did not end", bodies.len());
    }

    /// The parts of the body of `stream` at the server until its end.
    fn read(&mut self, stream: Stream, now: Instant) -> (Vec<u8>, Outcome) {
        let mut bytes = Vec::new();
        for _ in 0..64 {
            match self.server.next(&mut self.sq, stream, now).unwrap() {
                Some(Part::Data(data)) => bytes.extend_from_slice(data.bytes()),
                Some(Part::End(outcome)) => return (bytes, outcome),
                None => self.transport(now),
            }
        }
        panic!("the request body did not end after 64 calls");
    }

    /// One whole exchange: a GET of `target`, whose response the client reads to its end.
    fn exchange(&mut self, target: &'static [u8], now: Instant) {
        let sent = self.send(&get(target), later(), now);
        let (stream, head) = self.request(now);
        assert_eq!(head.target().as_bytes(), target);
        self.answer(stream, b"done", now);
        self.response(sent, now).unwrap();
        assert_matches!(self.collect(sent, now), (body, Collect::Complete(None)) if body == b"done");
    }

    /// Answers the requests of `due` and each new one in the milliseconds `during`, each second one in one
    /// call. It tries a response, a head, or a body that waits again only when its stream changed, as a host
    /// does.
    fn serve(&mut self, due: Vec<Stream>, during: core::ops::Range<u64>) {
        // One head takes nearly the whole reserve of a connection on a full budget.
        let large = [b'x'; 3900];
        let fields = [Field::new(b"x-large", &large).unwrap()];
        let response = Response {
            fields: &fields,
            ..ok(Some(SMALL as u64))
        };
        let body = Lease::from(vec![b'x'; SMALL]);
        // Each stream, and whether its head went.
        let mut due: Vec<_> = due.into_iter().map(|stream| (stream, false)).collect();
        let mut waiting = Vec::new();
        for at in during.step_by(20).map(ms) {
            while let Some((stream, _)) = self.server.request(&mut self.sq, at).unwrap() {
                due.push((stream, false));
            }
            for (stream, mut head) in due.drain(..) {
                let (server, q) = (&mut self.server, &mut self.sq);
                if stream.id() % 8 == 0 {
                    if !server.respond_with(q, stream, Status::OK, &fields, &body, at).unwrap() {
                        waiting.push((stream, false));
                    }
                    continue;
                }
                head = head || server.respond(q, stream, &response, at).unwrap();
                let written = head.then(|| queued(server.write(q, stream, &body, at)));
                match written.unwrap_or(Ok(None)) {
                    Ok(Some(())) => server.finish(q, stream, at).unwrap(),
                    Ok(None) => waiting.push((stream, head)),
                    // The client had no room for the response, and stopped it.
                    Err(error) => assert_eq!(error.kind(), Kind::Partial),
                }
            }
            self.transport(at);
            self.server
                .changed(|stream| due.extend(waiting.extract_if(.., |waits| waits.0 == stream)));
        }
        assert!(due.is_empty() && waiting.is_empty(), "{waiting:?} wait for a change");
    }

    /// Sends a whole response of `body` to `stream`.
    fn answer(&mut self, stream: Stream, body: &[u8], now: Instant) {
        assert!(
            self.server
                .respond(&mut self.sq, stream, &ok(Some(body.len() as u64)), now)
                .unwrap()
        );
        if !body.is_empty() {
            self.server
                .write(&mut self.sq, stream, &Lease::from(body.to_vec()), now)
                .unwrap();
            self.server.finish(&mut self.sq, stream, now).unwrap();
        }
    }
}

/// Moves the datagrams of the client `cq` and the server `sq` at `now` until both are quiet. Each
/// end gives each QUIC event to `at_client` or `at_server`, and then calls it with no event, as its
/// host does after each turn of QUIC.
fn carry(
    (cq, sq): (&mut quic::Connection, &mut quic::Connection),
    now: Instant,
    mut at_client: impl FnMut(&mut quic::Connection, Option<quic::Event>),
    mut at_server: impl FnMut(&mut quic::Connection, Option<quic::Event>),
) {
    for _ in 0..256 {
        for event in driven_at(cq, now).into_iter().map(Some).chain([None]) {
            at_client(cq, event);
        }
        for event in driven_at(sq, now).into_iter().map(Some).chain([None]) {
            at_server(sq, event);
        }
        let up = sent_at(cq, now);
        let down = sent_at(sq, now);
        if up.is_empty() && down.is_empty() {
            return;
        }
        for datagram in up {
            for event in give_at(sq, &datagram, now) {
                at_server(sq, Some(event));
            }
        }
        for datagram in down {
            for event in give_at(cq, &datagram, now) {
                at_client(cq, Some(event));
            }
        }
    }
    panic!("the exchange did not reach a wait");
}

/// NET Instrumentation Hook: each event of HTTP/3 comes once, at its code point: the end of the
/// QUIC handshake establishes each connection, and the close of the client ends both.
#[cfg(feature = "hook")]
#[test]
fn each_hook_event_of_http3_comes_once_at_its_code_point() {
    use rsnetwork::hook::{Direction, End, Event, Head};
    events::record();
    let mut duo = Duo::new();
    let a = duo.send(&get(b"/a"), later(), ms(0));
    let (stream, _) = duo.request(ms(0));
    duo.answer(stream, b"one", ms(0));
    duo.response(a, ms(0)).unwrap();
    // The client reads the last byte, and does not ask for the end.
    assert_matches!(duo.client.next(&mut duo.cq, a, ms(0)), Ok(Some(Part::Data(data))) if data.bytes() == b"one");
    // Each end cancels `b` with a byte that it did not read.
    let post = Request {
        method: Method::POST,
        length: None,
        ..get(b"/b")
    };
    let b = duo.send(&post, later(), ms(0));
    let byte = Lease::from(&b"!"[..]);
    duo.client.write(&mut duo.cq, b, &byte, ms(0)).unwrap();
    let (second, _) = duo.request(ms(0));
    assert!(duo.server.respond(&mut duo.sq, second, &ok(None), ms(0)).unwrap());
    duo.server.write(&mut duo.sq, second, &byte, ms(0)).unwrap();
    duo.response(b, ms(0)).unwrap();
    // The second cancel of each end changes nothing.
    duo.client.cancel(b);
    duo.client.cancel(b);
    duo.server.cancel(second);
    duo.server.close(second);
    // Each end leaves `c` with a whole body that it did not read.
    let c = duo.send(&post, later(), ms(0));
    duo.client.write(&mut duo.cq, c, &byte, ms(0)).unwrap();
    duo.client.finish(&mut duo.cq, c, ms(0)).unwrap();
    let (third, _) = duo.request(ms(0));
    duo.answer(third, b"!", ms(0));
    duo.server.close(third);
    duo.response(c, ms(0)).unwrap();
    duo.client.cancel(c);
    duo.transport(ms(0));
    duo.client.close(&mut duo.cq, ms(0)).unwrap();
    duo.transport(ms(0));
    // The server acknowledged the GOAWAY, and the client closed QUIC.
    duo.transport(ms(20));

    let all = events::all();
    let first = |wanted| {
        all.iter()
            .find_map(|event| match *event {
                Event::Head {
                    connection,
                    head: Head::Request { direction, .. },
                    ..
                } if direction == wanted => Some(connection),
                _ => None,
            })
            .unwrap()
    };
    let (client, server) = (first(Direction::Sent), first(Direction::Received));
    let head = |connection, stream, head| Event::Head {
        connection,
        stream,
        head,
    };
    let request = |direction, method| Head::Request {
        direction,
        method: Some(method),
        fields: 0,
    };
    let response = |direction, fields| Head::Response {
        direction,
        status: Status::OK,
        fields,
    };
    let ready = |connection| {
        [
            Event::Established { connection },
            Event::Selected {
                connection,
                version: Version::Http3,
            },
        ]
    };
    let opened = |connection, stream| Event::Opened { connection, stream };
    let ended = |connection, stream, end| Event::Ended {
        connection,
        stream,
        end,
    };
    // The client receives the `content-length` field, which the length of the server gives.
    let mut expected = ready(client).to_vec();
    expected.extend([
        opened(client, a),
        head(client, a, request(Direction::Sent, Method::GET)),
        head(client, a, response(Direction::Received, 1)),
        ended(client, a, End::Complete),
        opened(client, b),
        head(client, b, request(Direction::Sent, Method::POST)),
        head(client, b, response(Direction::Received, 0)),
        Event::Reset {
            connection: client,
            stream: b,
        },
        ended(client, b, End::Cancelled),
        opened(client, c),
        head(client, c, request(Direction::Sent, Method::POST)),
        head(client, c, response(Direction::Received, 1)),
        ended(client, c, End::Complete),
        Event::Closed { connection: client },
    ]);
    assert_eq!(events::of(client), expected);
    let mut expected = ready(server).to_vec();
    expected.extend([
        opened(server, stream),
        head(server, stream, request(Direction::Received, Method::GET)),
        ended(server, stream, End::Complete),
        head(server, stream, response(Direction::Sent, 0)),
        opened(server, second),
        head(server, second, request(Direction::Received, Method::POST)),
        head(server, second, response(Direction::Sent, 0)),
        Event::Reset {
            connection: server,
            stream: second,
        },
        ended(server, second, End::Cancelled),
        opened(server, third),
        head(server, third, request(Direction::Received, Method::POST)),
        head(server, third, response(Direction::Sent, 0)),
        ended(server, third, End::Complete),
        Event::Closed { connection: server },
    ]);
    assert_eq!(events::of(server), expected);
}

/// The wrong implementation that this test catches: a client that sends `:protocol` to a server that
/// does not take it (RFC 9220, section 3).
#[cfg(feature = "websocket")]
#[test]
fn a_client_opens_no_socket_when_the_settings_of_the_server_do_not_allow_it() {
    use rsnetwork::value::{Authority, Target};
    use rsnetwork::websocket::{self, ChaCha20Rng, Opening};

    let opening = Opening::new(websocket::Request {
        authority: Authority::new(b"server.test").unwrap(),
        target: Target::new(b"/chat").unwrap(),
        fields: &[],
        protocols: &[],
        limits: websocket::Limits::DEFAULT,
        entropy: ChaCha20Rng::from_seed([7; 32]),
    });
    let mut duo = Duo::new();
    let refused = opening
        .unwrap()
        .send_http3(&mut duo.client, &mut duo.cq, later(), ms(0));
    assert_eq!(refused.unwrap_err().kind(), Kind::Unsupported);
    duo.exchange(b"/next", ms(0));
}

/// The wrong implementation that this test catches: a server that reports a complete delivery
/// when the handler finished, before the peer acknowledged the bytes.
#[test]
fn a_complete_delivery_needs_the_acknowledgement_of_each_byte_and_a_stop_after_the_finish_makes_it_partial() {
    let mut duo = Duo::new();
    let a = duo.send(&get(b"/a"), later(), ms(0));
    let (stream, head) = duo.request(ms(0));
    assert_eq!(head.version(), Version::Http3);
    assert_eq!(head.target().as_bytes(), b"/a");
    duo.answer(stream, b"hello", ms(0));
    // The handler finished, and no byte went yet.
    assert_eq!(
        duo.server.delivery(stream),
        Some(Delivery::Sending {
            finished: true,
            accepted: 0
        })
    );
    duo.transport(ms(0));
    assert_eq!(duo.response(a, ms(0)).unwrap().status(), Status::OK);
    assert_matches!(duo.collect(a, ms(0)), (body, Collect::Complete(None)) if body == b"hello");
    // The client has the whole response, and its acknowledgement waits.
    assert_matches!(
        duo.server.delivery(stream),
        Some(Delivery::Sending { finished: true, .. })
    );
    duo.transport(ms(20));
    assert_eq!(duo.server.delivery(stream), Some(Delivery::Complete { accepted: 5 }));
    duo.server.close(stream);

    // The handler finishes a large body, and the client cancels after its first part.
    let b = duo.send(&get(b"/b"), later(), ms(30));
    let (stream, _) = duo.request(ms(30));
    let part = Lease::from(vec![b'x'; 1 << 14]);
    assert!(
        duo.server
            .respond(&mut duo.sq, stream, &ok(Some(3 << 14)), ms(30))
            .unwrap()
    );
    duo.server.write(&mut duo.sq, stream, &part, ms(30)).unwrap();
    duo.transport(ms(30));
    duo.response(b, ms(30)).unwrap();
    duo.client.cancel(b);
    duo.transport(ms(40));
    for _ in 0..2 {
        assert_matches!(
            duo.server.write(&mut duo.sq, stream, &part, ms(40)),
            Err(error) if error.kind() == Kind::Partial
        );
    }
    // The handler is done, and the delivery is partial: the client stopped the response.
    assert_matches!(
        duo.server.delivery(stream),
        Some(Delivery::Partial { finished: false, accepted, error })
            if accepted <= 1 << 14 && error.kind() == Kind::Partial
    );
}

/// The wrong implementations that this test catches: a server that resets its accepted streams at
/// the GOAWAY, so the response in flight never completes, and a client that refuses the head of a
/// response that arrived whole before the connection ended.
#[test]
fn a_goaway_drains_the_accepted_streams_and_refuses_new_ones() {
    let mut duo = Duo::new();
    let a = duo.send(&get(b"/a"), later(), ms(0));
    let b = duo.send(&get(b"/b"), later(), ms(0));
    duo.transport(ms(0));
    // The server takes the first request. The second one arrived, and the application does not
    // see it.
    let (stream, head) = duo.request(ms(0));
    assert_eq!(head.target().as_bytes(), b"/a");
    duo.server
        .shutdown(&mut duo.sq, Deadline::at(ms(5_000)), ms(0))
        .unwrap();
    duo.transport(ms(0));
    assert!(
        duo.server.request(&mut duo.sq, ms(0)).unwrap().is_none(),
        "no request after the shutdown"
    );
    // The client learns that the server did not process the second request.
    assert_eq!(duo.response(b, ms(0)).err(), Some(client::UNPROCESSED));
    assert_matches!(
        duo.client.send(&mut duo.cq, &get(b"/c"), later(), ms(0)),
        Err(error) if error.kind() == Kind::Misuse
    );
    // The first request drains: its response completes after the GOAWAY.
    duo.answer(stream, b"drained", ms(0));
    duo.transport(ms(0));
    assert_eq!(duo.server.delivery(stream), Some(Delivery::Complete { accepted: 7 }));
    duo.server.close(stream);
    // With no stream left, the server closes QUIC, and the connection ends after its closing
    // period.
    duo.transport(ms(10));
    duo.transport(ms(10_000));
    assert_eq!(
        duo.server.release(),
        Some(Closed {
            result: Ok(()),
            cleanup: None
        })
    );
    assert_eq!(duo.client.release(), Some(Ok(())));
    assert_eq!(duo.response(a, ms(10_000)).unwrap().status(), Status::OK);
    assert_matches!(duo.collect(a, ms(10_000)), (body, Collect::Complete(None)) if body == b"drained");
}

#[test]
fn a_drain_past_its_deadline_reports_the_deadline_apart_from_the_result() {
    let mut duo = Duo::new();
    duo.send(&get(b"/slow"), later(), ms(0));
    let (stream, _) = duo.request(ms(0));
    duo.server.shutdown(&mut duo.sq, Deadline::at(ms(100)), ms(0)).unwrap();
    duo.transport(ms(50));
    assert!(duo.server.release().is_none());
    // The handler never responds: the deadline ends the drain.
    duo.transport(ms(100));
    duo.transport(ms(10_000));
    let closed = duo.server.release().expect("the deadline ends the connection");
    assert_eq!(closed.result, Ok(()));
    assert_matches!(closed.cleanup, Some(error) if error.kind() == Kind::Deadline);
    assert_matches!(
        duo.server.respond(&mut duo.sq, stream, &ok(Some(0)), ms(10_000)),
        Err(error) if error.kind() == Kind::Misuse
    );
}

/// The server may have processed a request whose connection ended before the response head (N536).
#[test]
fn each_call_of_a_request_whose_connection_ends_before_its_head_gives_uncertain() {
    // The server closes at the deadline of its drain, or the connection meets its idle timeout.
    for drain in [true, false] {
        let mut duo = Duo::new();
        let post = Request {
            method: Method::POST,
            length: Some(10),
            ..get(b"/order")
        };
        let stream = duo.send(&post, later(), ms(0));
        duo.request(ms(0));
        let end = ms(if drain { 100 } else { 30_000 });
        if drain {
            duo.server.shutdown(&mut duo.sq, Deadline::at(end), ms(0)).unwrap();
            duo.transport(end);
        }
        let (client, q) = (&mut duo.client, &mut duo.cq);
        for event in driven_at(q, end) {
            client.event(q, event, end).unwrap();
        }
        let failures = [
            client.write(q, stream, &Lease::from(&b"order"[..]), end).unwrap_err(),
            client.finish(q, stream, end).unwrap_err(),
            client.response(q, stream, end).unwrap_err(),
        ];
        assert_eq!(
            failures.map(|error| error.kind()),
            [Kind::Uncertain; 3],
            "drain: {drain}"
        );
    }
}

/// The wrong implementation that this test catches: a client that stops the deadline at the
/// response head, so a slow body never ends.
#[test]
fn a_slow_body_meets_its_deadline_on_its_stream_and_the_connection_goes_on() {
    let mut duo = Duo::new();
    let slow = duo.send(&get(b"/slow"), Deadline::at(ms(1_000)), ms(0));
    let quick = duo.send(&get(b"/quick"), later(), ms(0));
    let (first, _) = duo.request(ms(0));
    let (second, _) = duo.request(ms(0));
    assert!(duo.server.respond(&mut duo.sq, first, &ok(Some(10)), ms(0)).unwrap());
    duo.server
        .write(&mut duo.sq, first, &Lease::from(&b"four"[..]), ms(0))
        .unwrap();
    duo.transport(ms(0));
    duo.response(slow, ms(0)).unwrap();
    let mut region = WriteLoan::new(Backing::from(Vec::with_capacity(64)));
    assert_matches!(
        duo.client.read_into(&mut duo.cq, slow, ms(999), &mut region).unwrap(),
        Read::Bytes(4)
    );
    duo.transport(ms(999));
    // The deadline covers each byte of the body: the stream ends, with its partial progress.
    assert_matches!(
        duo.client.read_into(&mut duo.cq, slow, ms(1_000), &mut region),
        Err(error) if error.kind() == Kind::Deadline
    );
    assert_eq!(duo.client.delivered(slow), 4);
    // The server learns the end of the stream, and the other stream completes.
    duo.answer(second, b"ok", ms(1_000));
    duo.transport(ms(1_000));
    assert_matches!(
        duo.server.write(&mut duo.sq, first, &Lease::from(&b"rest"[..]), ms(1_000)),
        Err(error) if error.kind() == Kind::Partial
    );
    duo.response(quick, ms(1_000)).unwrap();
    assert_matches!(duo.collect(quick, ms(1_000)), (body, Collect::Complete(None)) if body == b"ok");
}

#[test]
fn the_cancel_of_one_stream_resets_it_and_the_connection_carries_the_others() {
    let mut duo = Duo::new();
    let post = Request {
        method: Method::POST,
        length: None,
        ..get(b"/upload")
    };
    let a = duo.send(&post, later(), ms(0));
    let b = duo.send(&get(b"/b"), later(), ms(0));
    let (upload, _) = duo.request(ms(0));
    let (stream, _) = duo.request(ms(0));
    // The client cancels its upload: the server reads the reset of the stream.
    duo.client.cancel(a);
    duo.transport(ms(0));
    assert_matches!(
        duo.read(upload, ms(0)),
        (_, Outcome::Reset(Some(code))) if code == Code::RequestCancelled as u64
    );
    duo.server.close(upload);
    // The server cancels its response after a part of its body: the client reads a reset body.
    assert!(duo.server.respond(&mut duo.sq, stream, &ok(None), ms(0)).unwrap());
    duo.server
        .write(&mut duo.sq, stream, &Lease::from(&b"part"[..]), ms(0))
        .unwrap();
    duo.transport(ms(0));
    duo.server.cancel(stream);
    duo.server.close(stream);
    duo.response(b, ms(0)).unwrap();
    let mut parts = Vec::new();
    let outcome = loop {
        match duo.client.next(&mut duo.cq, b, ms(0)).unwrap() {
            Some(Part::Data(data)) => parts.extend_from_slice(data.bytes()),
            Some(Part::End(outcome)) => break outcome,
            None => duo.transport(ms(0)),
        }
    };
    assert_eq!(parts, b"part");
    assert_matches!(outcome, Outcome::Reset(Some(code)) if code == Code::RequestCancelled as u64);
    // The connection carries the next exchange.
    let c = duo.send(&get(b"/c"), later(), ms(0));
    let (stream, _) = duo.request(ms(0));
    duo.answer(stream, b"three", ms(0));
    duo.response(c, ms(0)).unwrap();
    assert_matches!(duo.collect(c, ms(0)), (body, Collect::Complete(None)) if body == b"three");
}

/// The client has one place for a request. An exchange that ended keeps its place until its caller
/// reads the end. Thus a new request never removes a response, the end of a body, or an error that
/// nobody read, and it never ends an upload that goes on after its response.
#[test]
fn a_new_request_takes_the_place_of_an_exchange_only_after_its_caller_read_the_end() {
    let mut duo = Duo::of(h3::Limits {
        requests: 1,
        ..h3::Limits::default()
    });
    let full = |duo: &mut Duo, now| {
        let sent = duo.client.send(&mut duo.cq, &get(b"/"), later(), now);
        sent.unwrap().is_none()
    };
    // A response with no body, before the end of the upload.
    let post = Request {
        method: Method::POST,
        length: None,
        ..get(b"/")
    };
    let upload = duo.send(&post, later(), ms(0));
    let (stream, _) = duo.request(ms(0));
    duo.answer(stream, b"", ms(0));
    duo.transport(ms(0));
    assert!(full(&mut duo, ms(0)), "the response waits for its caller");
    assert_eq!(duo.response(upload, ms(0)).unwrap().status().code(), 200);
    assert_matches!(duo.collect(upload, ms(0)), (_, Collect::Complete(None)));
    assert!(full(&mut duo, ms(0)), "the upload goes on");
    duo.client.finish(&mut duo.cq, upload, ms(0)).unwrap();
    duo.transport(ms(0));
    // The acknowledgement of the upload, the last bytes of a body, and then its end.
    let now = ms(20);
    let body = duo.send(&get(b"/"), later(), now);
    let (stream, _) = duo.request(now);
    duo.answer(stream, b"body", now);
    duo.transport(now);
    duo.response(body, now).unwrap();
    assert_matches!(duo.client.next(&mut duo.cq, body, now), Ok(Some(Part::Data(data))) if data.bytes() == b"body");
    assert!(full(&mut duo, now), "the end waits for its caller");
    assert_matches!(
        duo.client.next(&mut duo.cq, body, now),
        Ok(Some(Part::End(Outcome::Complete(None))))
    );
    // The server ends the stream with no response.
    let reset = duo.send(&get(b"/"), later(), now);
    let (stream, _) = duo.request(now);
    duo.server.cancel(stream);
    duo.server.close(stream);
    duo.transport(now);
    assert!(full(&mut duo, now), "the error waits for its caller");
    assert_eq!(duo.response(reset, now).unwrap_err().kind(), Kind::Uncertain);
    assert!(!full(&mut duo, now), "each caller read its end");
}

/// RFC 9114, section 5.2: a server does not process the requests from the identifier in its GOAWAY, and it can
/// leave their streams open. The client resets them, so its close does not wait for that server.
#[test]
fn a_close_after_a_goaway_does_not_wait_for_the_requests_that_the_server_left_open() {
    let mut pair = Pair::build(Setup::default(), usize::MAX, b"h3");
    let limits = h3::Limits::default();
    let mut client = client::Http3::new(&mut pair.client, limits, BODY_BYTES, ms(0).domain(), &budget()).unwrap();
    let (mut cq, mut sq) = (pair.client, pair.server);
    let transport = |cq: &mut quic::Connection, sq: &mut quic::Connection, client: &mut client::Http3, now| {
        let at_client = |q: &mut quic::Connection, event| match event {
            Some(event) => client.event(q, event, now).unwrap(),
            None => client.drive(q, now).unwrap(),
        };
        carry((cq, sq), now, at_client, |_, _| {});
    };
    transport(&mut cq, &mut sq, &mut client, ms(0));
    let stream = client.send(&mut cq, &get(b"/"), later(), ms(0)).unwrap().unwrap();
    // Empty SETTINGS, and a GOAWAY with the first stream of the client.
    let control = sq.open(Direction::Unidirectional).unwrap().unwrap();
    sq.send(control, Lease::from(&b"\0\x04\0\x07\x01\0"[..]), false)
        .unwrap();
    client.changed(drop);
    transport(&mut cq, &mut sq, &mut client, ms(0));
    let mut changed = Vec::new();
    client.changed(|stream| changed.push(stream));
    assert_eq!(changed, [stream], "the caller waits for the response");
    let refused = client.response(&mut cq, stream, ms(0)).unwrap_err();
    assert_eq!(refused, client::UNPROCESSED_AFTER_GOAWAY);
    client.close(&mut cq, ms(0)).unwrap();
    for now in [0, 20, 40].map(ms) {
        transport(&mut cq, &mut sq, &mut client, now);
    }
    assert_eq!(client.release(), Some(Ok(())));
}

/// An upload can end after its response. The wrong implementation that this test catches: a client that misses the
/// acknowledgement of that end, so its close waits for the idle timeout.
#[test]
fn a_close_waits_only_for_the_acknowledgement_of_the_last_request() {
    let mut duo = Duo::new();
    let post = Request {
        method: Method::POST,
        length: None,
        ..get(b"/")
    };
    let upload = duo.send(&post, later(), ms(0));
    let (stream, _) = duo.request(ms(0));
    duo.answer(stream, b"", ms(0));
    duo.response(upload, ms(0)).unwrap();
    duo.client.finish(&mut duo.cq, upload, ms(0)).unwrap();
    duo.client.close(&mut duo.cq, ms(0)).unwrap();
    for at in [0, 20, 40].map(ms) {
        duo.transport(at);
    }
    assert_eq!(duo.client.release(), Some(Ok(())));
}

/// A host calls only the streams that `changed` gives. The wrong implementation that this test catches: an end that
/// does not give one kind of change, so its caller waits with no end.
#[test]
fn a_host_that_calls_only_the_changed_streams_of_http3_misses_no_change() {
    let changed = |duo: &mut Duo, now| {
        duo.transport(now);
        let mut streams = Vec::new();
        duo.client.changed(|stream| streams.push(stream));
        streams
    };
    let post = Request {
        method: Method::POST,
        length: None,
        ..get(b"/")
    };
    let mut duo = Duo::narrow();
    let answered = duo.send(&post, later(), ms(0));
    let late = duo.send(&get(b"/"), Deadline::at(ms(1_000)), ms(0));
    let [reset, waiting] = [(); 2].map(|()| duo.send(&get(b"/"), later(), ms(0)));
    let op = client::Operation::new(later(), NonZeroUsize::MIN);
    let op = op.with_body_idle(Duration::from_millis(500)).unwrap();
    let idle = duo.client.send(&mut duo.cq, &get(b"/"), &op, ms(0)).unwrap().unwrap();
    let [first, _, third, _, fifth] = [(); 5].map(|()| duo.request(ms(0)).0);
    changed(&mut duo, ms(0));
    assert_eq!(duo.client.deadline(), Some(Deadline::at(ms(1_000))));
    // The chunk passes the window of its stream, so QUIC takes its end after the server read.
    let chunk = Lease::from(vec![0; WINDOW + 1]);
    duo.client.write(&mut duo.cq, answered, &chunk, ms(0)).unwrap();
    assert_eq!(changed(&mut duo, ms(0)), []);
    while let Some(Part::Data(_)) = duo.server.next(&mut duo.sq, first, ms(0)).unwrap() {}
    assert_eq!(changed(&mut duo, ms(0)), [answered]);
    assert!(duo.server.respond(&mut duo.sq, first, &ok(None), ms(0)).unwrap());
    assert_eq!(changed(&mut duo, ms(0)), [answered]);
    let part = Lease::from(&b"part"[..]);
    duo.server.write(&mut duo.sq, first, &part, ms(0)).unwrap();
    assert_eq!(changed(&mut duo, ms(0)), [answered]);
    duo.server.finish(&mut duo.sq, first, ms(0)).unwrap();
    assert_eq!(changed(&mut duo, ms(0)), [answered]);
    duo.server.cancel(third);
    assert_eq!(changed(&mut duo, ms(0)), [reset]);
    assert!(duo.server.respond(&mut duo.sq, fifth, &ok(None), ms(0)).unwrap());
    assert_eq!(changed(&mut duo, ms(0)), [idle]);
    for (stream, now) in [(idle, 500), (late, 1_000)] {
        // The QPACK feedback goes 20 ms after the turn before, and then only the deadlines are left.
        assert_eq!(changed(&mut duo, ms(now - 480)), []);
        assert_eq!(duo.client.deadline(), Some(Deadline::at(ms(now))));
        assert_eq!(changed(&mut duo, ms(now)), [stream]);
    }
    let deadline = Deadline::at(ms(1_100));
    duo.server.shutdown(&mut duo.sq, deadline, ms(1_000)).unwrap();
    changed(&mut duo, ms(1_000));
    assert!(changed(&mut duo, ms(1_100)).contains(&waiting));

    // On a full budget, one long head takes nearly the whole reserve, so long trailers wait for its acknowledgement.
    let (mut duo, [budget, _]) = Duo::unstarted(h3::Limits::default(), quic::Limits::DEFAULT);
    let upload = duo.send(&post, later(), ms(0));
    changed(&mut duo, ms(0));
    let _full = squeeze(&budget, 0);
    let long = [Field::new(b"x-long", &[b'x'; 3900]).unwrap()];
    let head = Request {
        fields: &long,
        ..get(b"/")
    };
    duo.client.send(&mut duo.cq, &head, later(), ms(0)).unwrap().unwrap();
    let ended = duo.client.finish_with_trailers(&mut duo.cq, upload, &long, ms(0));
    assert_eq!(ended, Ok(false));
    changed(&mut duo, ms(20));
    assert!(changed(&mut duo, ms(40)).contains(&upload));

    // The client closes QUIC while the server has a request.
    let (stream, _) = duo.request(ms(40));
    duo.server.changed(drop);
    duo.cq.close(Code::NoError as u64, ms(40)).unwrap();
    duo.transport(ms(40));
    let mut ended = Vec::new();
    duo.server.changed(|stream| ended.push(stream));
    assert!(ended.contains(&stream));
}

/// RFC 9114, section 4.1.1: a client can reset a request at any time. The server here holds the
/// events of a datagram, the reset and the stop of a stream whose request it never read, and gives
/// them one after the other. The connection carries the next request.
#[test]
fn a_request_that_the_client_cancels_before_the_server_reads_it_leaves_the_connection_open() {
    let mut duo = Duo::new();
    let a = duo.send(&get(b"/a"), later(), ms(0));
    duo.client.cancel(a);
    duo.transport(ms(0));
    assert_matches!(duo.server.request(&mut duo.sq, ms(0)), Ok(None));
    duo.exchange(b"/b", ms(0));
}

/// A host can hold the events of a datagram. The application leaves a request while the host
/// holds the response of that request: the held event changes nothing, and the client goes on.
#[test]
fn a_held_event_of_a_request_that_the_client_left_changes_nothing() {
    let mut duo = Duo::new();
    let a = duo.send(&get(b"/a"), later(), ms(0));
    let b = duo.send(&get(b"/b"), later(), ms(0));
    let first = duo.request(ms(0)).0;
    let second = duo.request(ms(0)).0;
    duo.answer(first, b"one", ms(0));
    duo.answer(second, b"two", ms(0));
    let mut held = Vec::new();
    for datagram in sent_at(&mut duo.sq, ms(0)) {
        held.extend(give_at(&mut duo.cq, &datagram, ms(0)));
    }
    let response = held
        .iter()
        .position(|event| matches!(event, quic::Event::Stream { stream, .. } if stream.get() == b.id()))
        .expect("the datagram carries the response of /b");
    let late = held.split_off(response);
    for event in held {
        duo.client.event(&mut duo.cq, event, ms(0)).unwrap();
    }
    duo.client.cancel(b);
    duo.client.drive(&mut duo.cq, ms(0)).unwrap();
    for event in late {
        duo.client.event(&mut duo.cq, event, ms(0)).unwrap();
    }
    duo.response(a, ms(0)).unwrap();
    assert_matches!(duo.collect(a, ms(0)), (body, Collect::Complete(None)) if body == b"one");
    duo.exchange(b"/c", ms(0));
}

/// The client stops the response of `stream`, as a peer that sends STOP_SENDING with no
/// RESET_STREAM does.
fn stop(duo: &mut Duo, stream: Stream) {
    let id = quic::StreamId::new(stream.id()).unwrap();
    duo.cq.stop(id, Code::RequestCancelled as u64).unwrap();
}

/// RFC 9114, section 4.1.1: the server did no work for a request that the application did not
/// take, so a stop of its response rejects the request. The application does not see it, and the
/// connection carries the next request.
#[test]
fn a_stop_of_the_response_before_the_application_takes_the_request_rejects_the_request() {
    let mut duo = Duo::new();
    // The stop arrives before the first byte of the request: a wire peer sends it in a datagram
    // of its own, and its request after it.
    let raw = duo.cq.open(Direction::Bidirectional).unwrap().unwrap();
    duo.cq.stop(raw, Code::RequestCancelled as u64).unwrap();
    for datagram in sent_at(&mut duo.cq, ms(0)) {
        for event in give_at(&mut duo.sq, &datagram, ms(0)) {
            duo.server.event(&mut duo.sq, event, ms(0)).unwrap();
        }
    }
    duo.cq
        .send(raw, Lease::from(&b"\x01\x0a\x00\x00\xd1\xd7\xc1\x50\x03foo"[..]), true)
        .unwrap();
    duo.cq.close_stream(raw).unwrap();
    duo.transport(ms(0));
    assert_matches!(duo.server.request(&mut duo.sq, ms(0)), Ok(None));
    // The stop arrives after the head, which waits for the application.
    let b = duo.send(&get(b"/b"), later(), ms(0));
    duo.transport(ms(0));
    stop(&mut duo, b);
    duo.transport(ms(0));
    assert_matches!(duo.server.request(&mut duo.sq, ms(0)), Ok(None));
    duo.exchange(b"/c", ms(0));
}

/// After the application took the request, a stop of its response is the act of the client: each
/// call of the response refuses with `Kind::Partial`, the `100` that the request waits for does
/// not go out, and the connection carries the next request.
#[test]
fn a_stop_of_the_response_after_the_application_took_the_request_refuses_the_response_as_partial() {
    let mut duo = Duo::new();
    let fields = [Field::new(b"expect", b"100-continue").unwrap()];
    let post = Request {
        method: Method::POST,
        fields: &fields,
        length: None,
        ..get(b"/upload")
    };
    let a = duo.send(&post, later(), ms(0));
    let (stream, _) = duo.request(ms(0));
    stop(&mut duo, a);
    duo.transport(ms(0));
    duo.server.accept(&mut duo.sq, stream, ms(0)).unwrap();
    assert_matches!(
        duo.server.respond(&mut duo.sq, stream, &ok(Some(0)), ms(0)),
        Err(error) if error.kind() == Kind::Partial
    );
    duo.server.close(stream);
    duo.exchange(b"/b", ms(0));
}

#[test]
fn an_upload_and_a_streamed_response_end_with_their_trailers_and_each_trailer_keeps_its_mark() {
    let mut duo = Duo::new();
    let fields = [Field::new(b"expect", b"100-continue").unwrap()];
    let post = Request {
        method: Method::POST,
        fields: &fields,
        length: None,
        ..get(b"/echo")
    };
    let a = duo.send(&post, later(), ms(0));
    let (stream, _) = duo.request(ms(0));
    duo.client
        .write(&mut duo.cq, a, &Lease::from(&b"ping"[..]), ms(0))
        .unwrap();
    let trailer = [Field::new(b"checksum", b"1").unwrap().never_indexed()];
    for _ in 0..8 {
        if duo
            .client
            .finish_with_trailers(&mut duo.cq, a, &trailer, ms(0))
            .unwrap()
        {
            break;
        }
        duo.transport(ms(0));
    }
    let (body, outcome) = duo.read(stream, ms(0));
    assert_eq!(body, b"ping");
    assert_matches!(outcome, Outcome::Complete(Some(trailers)) if trailers.fields().next().is_some_and(|f| f.value() == b"1" && f.is_never_indexed()));
    assert!(
        duo.server
            .respond_streaming(&mut duo.sq, stream, &ok(None), ms(0))
            .unwrap()
    );
    duo.server
        .write(&mut duo.sq, stream, &Lease::from(&b"pong"[..]), ms(0))
        .unwrap();
    for _ in 0..8 {
        if duo
            .server
            .finish_with_trailers(&mut duo.sq, stream, &trailer, ms(0))
            .unwrap()
        {
            break;
        }
        duo.transport(ms(0));
    }
    duo.response(a, ms(0)).unwrap();
    assert_matches!(
        duo.collect(a, ms(0)),
        (body, Collect::Complete(Some(trailers))) if body == b"pong" && trailers.fields().next().is_some_and(|f| f.name() == b"checksum" && f.is_never_indexed())
    );
    assert_matches!(duo.server.delivery(stream), Some(Delivery::Complete { accepted: 4 }));
}

/// The wrong implementation that this test catches: a client that keeps only the last
/// informational head.
#[test]
fn each_early_hint_comes_in_order_before_the_final_head() {
    let mut pair = Pair::build(Setup::default(), usize::MAX, b"h3");
    let limits = h3::Limits::default();
    let mut client = client::Http3::new(&mut pair.client, limits, BODY_BYTES, ms(0).domain(), &budget()).unwrap();
    let mut server = h3::Connection::new(&mut pair.server, limits, &budget()).unwrap();
    let (mut cq, mut sq) = (pair.client, pair.server);
    let mut requests = Vec::new();
    let transport = |(cq, sq): (&mut quic::Connection, &mut quic::Connection),
                     client: &mut client::Http3,
                     server: &mut h3::Connection,
                     requests: &mut Vec<quic::StreamId>| {
        carry(
            (cq, sq),
            ms(0),
            |q, event| match event {
                Some(event) => client.event(q, event, ms(0)).unwrap(),
                None => client.drive(q, ms(0)).unwrap(),
            },
            |q, mut event| {
                for _ in 0..1024 {
                    match server.drive(q, &mut event, ms(0)).unwrap() {
                        h3::Step::Wait => return,
                        h3::Step::Again => {}
                        h3::Step::Event(h3::Event::Request(id, _)) => requests.push(id),
                        h3::Step::Event(_) => {}
                    }
                }
                panic!("the engine did not reach a wait");
            },
        );
    };
    transport((&mut cq, &mut sq), &mut client, &mut server, &mut requests);
    let stream = loop {
        if let Some(stream) = client.send(&mut cq, &get(b"/"), later(), ms(0)).unwrap() {
            break stream;
        }
        transport((&mut cq, &mut sq), &mut client, &mut server, &mut requests);
    };
    transport((&mut cq, &mut sq), &mut client, &mut server, &mut requests);
    let id = requests[0];
    for (status, link, end) in [
        (&b"103"[..], &b"</a.css>"[..], false),
        (b"103", b"</b.js>", false),
        (b"200", b"</c>", true),
    ] {
        server
            .headers(
                id,
                &[FieldLine::new(b":status", status), FieldLine::new(b"link", link)],
                end,
            )
            .unwrap();
        client.changed(drop);
        transport((&mut cq, &mut sq), &mut client, &mut server, &mut requests);
        let mut changed = Vec::new();
        client.changed(|stream| changed.push(stream));
        assert_eq!(changed, [stream], "the caller waits for this head");
    }
    for link in [&b"</a.css>"[..], b"</b.js>"] {
        assert_matches!(
            client.informational(&mut cq, stream, ms(0)).unwrap(),
            Some(client::Informational::Head(head))
                if head.status().code() == 103 && head.fields().next().is_some_and(|field| field.value() == link)
        );
    }
    assert_matches!(client.informational(&mut cq, stream, ms(0)).unwrap(), None);
    assert_eq!(
        client
            .response(&mut cq, stream, ms(0))
            .unwrap()
            .unwrap()
            .status()
            .code(),
        200
    );
}

/// A request for `target` with the `priority` field `value`.
fn prioritized(target: &'static [u8], fields: &'static [Field<'static>]) -> Request<'static> {
    Request { fields, ..get(target) }
}

/// The wrong implementation that this test catches: an engine that gives each request one QUIC
/// stream priority, so the responses go in the order of their streams.
#[test]
fn responses_go_by_urgency_and_share_the_connection_only_when_incremental() {
    let low: &'static [Field<'static>] = vec![Field::new(b"priority", b"u=7").unwrap()].leak();
    let high: &'static [Field<'static>] = vec![Field::new(b"priority", b"u=0").unwrap()].leak();
    let shared: &'static [Field<'static>] = vec![Field::new(b"priority", b"u=3, i").unwrap()].leak();
    for (fields, expected) in [
        // A higher urgency goes first, also when its request came second.
        ([low, high], [false, true]),
        // Of one urgency, the responses that are not incremental go in the order of their streams.
        ([&[][..], &[][..]], [true, false]),
        // Incremental responses of one urgency share the connection.
        ([shared, shared], [true, true]),
    ] {
        let mut duo = Duo::new();
        let streams = [
            duo.send(&prioritized(b"/first", fields[0]), later(), ms(0)),
            duo.send(&prioritized(b"/second", fields[1]), later(), ms(0)),
        ];
        let requests = [duo.request(ms(0)).0, duo.request(ms(0)).0];
        duo.queue(&requests, ms(0));
        duo.flight(ms(0));
        assert_eq!(duo.heads(&streams, ms(0)), expected, "{fields:?}");
    }
}

/// A client that does not read one of its responses gives that stream no credit. The stream ends, and its body comes
/// back. The connection goes on, and a slow client gets its whole response after eight times the output timeout.
#[test]
fn a_stream_with_no_credit_for_the_output_timeout_resets_and_the_others_go_on() {
    let mut duo = Duo::narrow();
    duo.server.output_timeout(Some(Duration::from_secs(1)));
    let [unread, read] = [&b"/unread"[..], b"/read"].map(|target| duo.send(&get(target), later(), ms(0)));
    let (stalled, body) = duo.answer_all(&[unread, read], LONG).swap_remove(0);
    duo.read_slowly(&[read], LONG, |server, at| match (at, server.delivery(stalled)) {
        (..1_000, delivery) => assert_matches!(delivery, Some(Delivery::Sending { .. })),
        (2_000.., delivery) => {
            assert_matches!(
                delivery,
                Some(Delivery::Partial { finished: true, error, .. }) if error.kind() == Kind::Deadline
            );
            assert_eq!(Arc::strong_count(&body), 1, "the server holds the body");
        }
        _ => {}
    });
    assert_matches!(
        duo.collect(unread, ms(20_000)).1,
        Collect::Interrupted(Outcome::Reset(Some(code))) if code == Code::RequestCancelled as u64
    );
}

/// The wrong implementation that this test catches: a limit on the time in which a stream sends no byte. A response
/// that waits for the others then ends, although the client takes each byte that it gets.
#[test]
fn a_stream_that_waits_for_its_turn_does_not_end_at_the_output_timeout() {
    // Each response can use all the credit that the responses share.
    let transport = quic::Limits {
        data_bytes_max: WINDOW as u64,
        ..quic::Limits::DEFAULT
    };
    let (mut duo, _) = Duo::unstarted(h3::Limits::default(), transport);
    duo.server.output_timeout(Some(Duration::from_secs(1)));
    duo.transport(ms(0));
    let streams: Vec<_> = (0..8).map(|_| duo.send(&get(b"/"), later(), ms(0))).collect();
    duo.answer_all(&streams, LARGE);
    duo.read_slowly(&streams, LARGE, |_, _| {});
}

#[test]
fn a_priority_update_changes_the_order_of_a_waiting_response_also_before_its_stream() {
    let urgent = rsnetwork::priority::Priority {
        urgency: rsnetwork::priority::Urgency::HIGHEST,
        incremental: false,
    };
    let low: &'static [Field<'static>] = vec![Field::new(b"priority", b"u=7").unwrap()].leak();
    // The update reaches the server with its request, after the request before it: the update
    // comes first in the packet, on the control stream, and wins over the field.
    let mut duo = Duo::new();
    let first = duo.send(&get(b"/first"), later(), ms(0));
    let second = duo.send(&prioritized(b"/second", low), later(), ms(0));
    assert!(duo.client.prioritize(&mut duo.cq, second, urgent, ms(0)).unwrap());
    let requests = [duo.request(ms(0)).0, duo.request(ms(0)).0];
    duo.queue(&requests, ms(0));
    duo.flight(ms(0));
    assert_eq!(duo.heads(&[first, second], ms(0)), [false, true]);
    // The update of a request that the server has.
    let mut duo = Duo::new();
    let first = duo.send(&get(b"/first"), later(), ms(0));
    let second = duo.send(&get(b"/second"), later(), ms(0));
    let requests = [duo.request(ms(0)).0, duo.request(ms(0)).0];
    assert!(duo.client.prioritize(&mut duo.cq, second, urgent, ms(0)).unwrap());
    duo.transport(ms(0));
    duo.queue(&requests, ms(0));
    duo.flight(ms(0));
    assert_eq!(duo.heads(&[first, second], ms(0)), [false, true]);
}

#[test]
fn a_reset_of_one_stream_leaves_the_order_of_the_others() {
    let fields: [&'static [Field<'static>]; 3] =
        ["u=0", "u=3", "u=7"].map(|value| &*vec![Field::new(b"priority", value.as_bytes()).unwrap()].leak());
    let mut duo = Duo::new();
    let streams = fields.map(|fields| duo.send(&prioritized(b"/", fields), later(), ms(0)));
    let requests = [duo.request(ms(0)).0, duo.request(ms(0)).0, duo.request(ms(0)).0];
    duo.queue(&requests, ms(0));
    // The server cancels the most urgent response before it goes.
    duo.server.cancel(requests[0]);
    duo.server.close(requests[0]);
    duo.flight(ms(0));
    assert_eq!(duo.heads(&streams[1..], ms(0)), [true, false]);
}

/// Another owner takes the budget of both ends, and leaves less than 8 KiB, before the first frame
/// of HTTP/3. A request can wait, and it can meet a refusal, after which its client can send it
/// again. The owner comes back when the application of the server has eight requests. Each response
/// arrives whole.
#[test]
fn a_full_budget_ends_no_connection_and_loses_no_response_of_the_server() {
    let priorities: [&'static [Field<'static>]; 8] = ["u=0", "u=1", "u=2", "u=3", "u=4", "u=5", "u=6", "u=7"]
        .map(|value| &*vec![Field::new(b"priority", value.as_bytes()).unwrap()].leak());
    for free in (0..8192).step_by(128) {
        let (mut duo, budgets) = Duo::unstarted(h3::Limits::default(), quic::Limits::DEFAULT);
        let full = budgets.each_ref().map(|budget| squeeze(budget, free));
        duo.transport(ms(0));
        let mut sent = Vec::new();
        for fields in priorities {
            let stream = duo.client.send(&mut duo.cq, &prioritized(b"/", fields), later(), ms(0));
            sent.extend(queued(stream).unwrap().flatten());
        }
        duo.serve(Vec::new(), 0..500);
        drop(full);
        duo.serve(Vec::new(), 500..2000);
        for stream in sent {
            if let Some(head) = queued(duo.client.response(&mut duo.cq, stream, ms(2000))).unwrap() {
                let head = head.unwrap_or_else(|| panic!("{stream:?} waits with {free} units"));
                assert_eq!(head.fields().count(), 2, "the length and the field of the handler");
                assert_matches!(duo.collect(stream, ms(2000)), (body, Collect::Complete(None)) if body.len() == SMALL);
            }
        }
        let sent = priorities.map(|fields| duo.send(&prioritized(b"/", fields), later(), ms(2000)));
        let requests = sent.map(|_| duo.request(ms(2000)).0);
        let _full = squeeze(&budgets[1], free);
        duo.serve(requests.to_vec(), 2000..2500);
        for stream in sent {
            duo.response(stream, ms(2500)).unwrap();
            assert_matches!(duo.collect(stream, ms(2500)), (body, Collect::Complete(None)) if body.len() == SMALL);
        }
    }
}

/// The handler of a request can end before the client acknowledged the response. The place of the
/// stream then comes back with that acknowledgement, so a connection has no last request.
#[test]
fn a_stream_that_its_handler_closed_leaves_with_the_acknowledgement_of_its_end() {
    let mut duo = Duo::new();
    duo.send(&get(b"/"), later(), ms(0));
    let (stream, _) = duo.request(ms(0));
    duo.answer(stream, b"done", ms(0));
    duo.server.close(stream);
    assert_matches!(duo.server.delivery(stream), Some(Delivery::Sending { .. }));
    for at in [0, 100].map(ms) {
        duo.transport(at);
    }
    assert_matches!(duo.server.delivery(stream), None);
}

/// A handler can work on one part of a body for a long time. Its client goes on: the credit of that part
/// goes back with the next drive, not with the next read.
#[test]
fn the_credit_of_a_part_goes_back_before_the_next_read() {
    let mut duo = Duo::narrow();
    let post = Request {
        method: Method::POST,
        length: Some(LARGE as u64),
        ..get(b"/")
    };
    let sent = duo.send(&post, later(), ms(0));
    let (stream, _) = duo.request(ms(0));
    let body = Lease::from(vec![b'x'; LARGE]);
    duo.client.write(&mut duo.cq, sent, &body, ms(0)).unwrap();
    duo.transport(ms(0));
    assert_matches!(duo.server.next(&mut duo.sq, stream, ms(0)), Ok(Some(Part::Data(_))));
    duo.server.changed(|_| {});
    duo.transport(ms(0));
    let mut more = false;
    duo.server.changed(|other| more |= other == stream);
    assert!(more, "the client waits for the next read of the server");
}

/// One response fills the send limit of QUIC, so the head of the next one waits, and its body is refused.
/// When QUIC takes that head, the host learns in the same turn that the body has room, not after the
/// round trip of the head.
#[test]
fn a_frame_that_quic_took_changes_its_stream_before_the_client_has_it() {
    let mut duo = Duo::narrow();
    let sent = [b"/a", b"/b"].map(|target| duo.send(&get(target), later(), ms(0)));
    let [first, second] = sent.map(|_| duo.request(ms(0)).0);
    duo.queue(&[first], ms(0));
    let body = Lease::from(&b"done"[..]);
    let respond = duo.server.respond(&mut duo.sq, second, &ok(Some(4)), ms(0));
    assert_matches!(respond, Ok(true));
    assert_matches!(queued(duo.server.write(&mut duo.sq, second, &body, ms(0))), Ok(None));
    duo.server.changed(|_| {});
    let mut room = false;
    while !room {
        duo.flight(ms(0));
        assert_eq!(duo.heads(&sent[1..], ms(0)), [false]);
        duo.request_flight(ms(0));
        duo.server.changed(|stream| room |= stream == second);
    }
    duo.server.write(&mut duo.sq, second, &body, ms(0)).unwrap();
}

/// An exchange with [`Http3::respond_with`] takes one datagram in each direction. The acknowledgement of the
/// request, the head, the body, and the end go together, and the QPACK feedback of each end goes with its next
/// message. The wrong implementations that this test catches: an acknowledgement or feedback that goes at once.
#[test]
fn a_response_of_one_call_shares_one_datagram_with_the_acknowledgement_of_its_request() {
    let mut duo = Duo::new();
    // The first exchanges bring the settings and the lines of the dynamic tables. After each, the feedback
    // waits for 20 ms, and so does the acknowledgement of its packet.
    for at in [0, 40] {
        duo.exchange(b"/", ms(at));
        duo.transport(ms(at + 20));
        duo.transport(ms(at + 40));
    }
    // No body, one that goes as a copy beside its head, and one that goes as a view of its region.
    for (at, len) in [(80, 0), (85, 10), (90, 1100)] {
        let (at, body) = (ms(at), vec![b'x'; len]);
        let sent = duo.send(&get(b"/"), later(), at);
        assert_eq!(duo.request_flight(at), 1);
        let (stream, _) = duo.server.request(&mut duo.sq, at).unwrap().unwrap();
        assert!(
            sent_at(&mut duo.sq, at).is_empty(),
            "nothing goes for the request alone"
        );
        let whole = Lease::from(body.clone());
        assert!(
            duo.server
                .respond_with(&mut duo.sq, stream, Status::OK, &[], &whole, at)
                .unwrap()
        );
        assert_eq!(duo.flight(at), 1);
        assert_eq!(duo.cq.recovery().bytes_in_flight, 0, "the request is acknowledged");
        assert_eq!(
            duo.client.response(&mut duo.cq, sent, at).unwrap().unwrap().status(),
            Status::OK
        );
        assert_matches!(duo.collect(sent, at), (got, Collect::Complete(None)) if got == body);
        assert!(
            sent_at(&mut duo.cq, at).is_empty(),
            "the next request takes the feedback"
        );
    }
}

/// The wrong implementation that this test catches: one call that waits until QUIC has room for the whole body.
#[test]
fn a_response_of_one_call_with_no_room_for_its_body_sends_its_head_and_goes_on() {
    let mut duo = Duo::narrow();
    let sent = duo.send(&get(b"/"), later(), ms(0));
    let (stream, _) = duo.request(ms(0));
    let body = Lease::from(vec![b'x'; LARGE]);
    assert!(
        duo.server
            .respond_with(&mut duo.sq, stream, Status::OK, &[], &body, ms(0))
            .unwrap()
    );
    duo.flight(ms(0));
    assert_eq!(duo.heads(&[sent], ms(0)), [true]);
    assert_matches!(duo.collect(sent, ms(0)), (got, Collect::Complete(None)) if got.len() == LARGE);
}

/// The next exchange that `mount` gives, with the transport between the tries.
#[cfg(feature = "tower")]
fn mounted<T>(duo: &mut Duo, mut mount: impl FnMut(&mut Http3, &mut quic::Connection) -> Option<T>) -> T {
    for _ in 0..16 {
        if let Some(exchange) = mount(&mut duo.server, &mut duo.sq) {
            return exchange;
        }
        duo.transport(ms(0));
    }
    panic!("no request at the server after 16 calls");
}

/// Drives `exchange` as a host loop does, with the transport after each drive, until its end.
#[cfg(feature = "tower")]
fn drive<F: Future<Output = Result<(), rsnetwork::drive::Error>>>(
    duo: &mut Duo,
    mut exchange: core::pin::Pin<&mut rsnetwork::http::Driven<Http3, F>>,
) -> Result<(), rsnetwork::drive::Error> {
    let cx = &mut core::task::Context::from_waker(core::task::Waker::noop());
    for _ in 0..64 {
        let poll = exchange.as_mut().drive(&mut duo.server, &mut duo.sq, ms(0), cx);
        duo.transport(ms(0));
        if let core::task::Poll::Ready(result) = poll {
            return result;
        }
    }
    panic!("the exchange did not end after 64 drives");
}

/// A response body of a mounted handler: one region, a wait, and then a reset of its source. The
/// wait lets the head and the region go out before the reset.
#[cfg(feature = "tower")]
struct Cut(u8);

#[cfg(feature = "tower")]
impl rsnetwork::http::Body for Cut {
    async fn next(&mut self) -> Result<Part, rsnetwork::drive::Error> {
        core::future::poll_fn(|_| {
            self.0 += 1;
            match self.0 {
                1 => core::task::Poll::Ready(Ok(Part::Data(Lease::from(&b"ping"[..])))),
                2 => core::task::Poll::Pending,
                _ => core::task::Poll::Ready(Ok(Part::End(Outcome::Reset(Some(8))))),
            }
        })
        .await
    }
}

/// The wrong implementation that this test catches: a response loop that ends a body whose source
/// was reset as complete, or that drops its trailers.
#[cfg(feature = "tower")]
#[test]
fn a_mounted_handler_and_a_tower_service_echo_trailers_and_a_reset_body_never_ends_complete() {
    use core::pin::pin;
    use rsnetwork::http::{self, Adapter, Incoming};

    let adapter = Adapter::new(
        rsnetwork::h1::Limits {
            head_bytes: 4096,
            fields: 32,
            name_bytes: 64,
            value_bytes: 512,
        },
        &budget(),
    );
    let echo =
        |request: http::Request<Incoming<Http3>>| core::future::ready(Ok(http::Response::new(request.into_body())));
    let router = axum::Router::new().route("/echo", axum::routing::post(|body: axum::body::Body| async { body }));
    let trailer = [Field::new(b"checksum", b"1").unwrap()];
    for tower in [false, true] {
        let mut duo = Duo::new();
        let post = Request {
            method: Method::POST,
            length: None,
            ..get(b"/echo")
        };
        let a = duo.send(&post, later(), ms(0));
        duo.client
            .write(&mut duo.cq, a, &Lease::from(&b"ping"[..]), ms(0))
            .unwrap();
        while !duo
            .client
            .finish_with_trailers(&mut duo.cq, a, &trailer, ms(0))
            .unwrap()
        {
            duo.transport(ms(0));
        }
        if tower {
            let exchange = mounted(&mut duo, |s, q| s.mount_tower(q, &adapter, &router, ms(0)).unwrap());
            drive(&mut duo, pin!(exchange)).unwrap();
        } else {
            let exchange = mounted(&mut duo, |s, q| s.mount(q, &adapter, &echo, ms(0)).unwrap());
            drive(&mut duo, pin!(exchange)).unwrap();
        }
        assert_eq!(duo.response(a, ms(0)).unwrap().status().code(), 200);
        assert_matches!(
            duo.collect(a, ms(0)),
            (body, Collect::Complete(Some(trailers))) if body == b"ping" && trailers.fields().eq(trailer),
            "tower: {tower}"
        );
    }
    let mut duo = Duo::new();
    let a = duo.send(&get(b"/cut"), later(), ms(0));
    let cut = |_: http::Request<Incoming<Http3>>| core::future::ready(Ok(http::Response::new(Cut(0))));
    let exchange = mounted(&mut duo, |s, q| s.mount(q, &adapter, &cut, ms(0)).unwrap());
    assert_eq!(drive(&mut duo, pin!(exchange)).unwrap_err().kind(), Kind::Partial);
    duo.response(a, ms(0)).unwrap();
    assert_matches!(duo.collect(a, ms(0)), (body, Collect::Interrupted(Outcome::Reset(_))) if body == b"ping");
}
