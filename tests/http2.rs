//! The client and the server on HTTP/2, in the caller-driven host: the test moves the bytes of
//! the transport, and it makes the calls of the exchange. The rules of N103 and N104 hold on
//! each stream: one deadline for each exchange, a delivery apart from the finish, a body complete
//! only with its outcome, and a reset that ends a body as reset. HTTP/2 adds its own: a GOAWAY
//! drains the accepted streams and refuses new ones, the cancel of one stream ends only that
//! stream, and a message that breaks RFC 9113, section 8, resets only its stream.

use core::num::NonZeroUsize;
use core::time::Duration;
use std::assert_matches;
use std::sync::Arc;

use rsnetwork::body::{Collect, Outcome, Part, Read};
use rsnetwork::buffer::{Backing, Buffer as _, Lease, WriteLoan};
use rsnetwork::client::{self, Request};
use rsnetwork::drive::{Blocked, Inbound, Kind, Outbound, Received, TurnLimits};
use rsnetwork::h1::BodyLimits;
use rsnetwork::h2::frame::ErrorCode;
use rsnetwork::h2::{self, Connection, Event, Message, Role};
use rsnetwork::host::{Io, Wait};
use rsnetwork::hpack::FieldLine;
use rsnetwork::message::{Stream, Version};
use rsnetwork::server::{Advertisement, AltSvc, Cleartext, Closed, Delivery, Http, Limits, Response};
use rsnetwork::time::{Deadline, Instant};
use rsnetwork::value::{Field, Method, Status};
// The TLS cases draw from the generator of the operating system: the `os-entropy` feature.
#[cfg(feature = "os-entropy")]
use {
    rsnetwork::tls::{Stream as TlsStream, StreamLimits},
    rsnetwork::value::{Scheme, Target},
};

#[cfg(feature = "hook")]
mod counting;
#[cfg(feature = "hook")]
mod events;
#[expect(dead_code, reason = "each test file uses some of the fixtures")]
mod fixtures;
#[cfg(feature = "os-entropy")]
use fixtures::tls::{TLS, client_config, server_config};
use fixtures::{
    BODY, CLIENT_LIMITS, ENDPOINT, H2, QUEUE, TURN, at, budget, clock, end_of, get, give, later, ok, own_regions, take,
};

/// A server of HTTP/2 with prior knowledge.
const SERVER_LIMITS: Limits = Limits {
    cleartext: Cleartext::Http2,
    ..fixtures::SERVER_LIMITS
};

/// The size of a DATA frame of the send scheduler: 16,384 bytes.
const FRAME: usize = 1 << 14;
/// A response that needs the credit of the client 16 times.
const LARGE: usize = 1 << 20;

/// An HTTP/2 client and server of the core, and the transport between them.
struct Pair {
    client: client::Http2,
    server: Http,
}

impl Pair {
    fn plain() -> Self {
        Self {
            client: client::Http2::plain(CLIENT_LIMITS, clock(), &budget()).unwrap(),
            server: Http::plain(SERVER_LIMITS, clock(), &budget()).unwrap(),
        }
    }

    /// Over TLS: the server offers `h2` and `http/1.1`, and the client `h2`.
    #[cfg(feature = "os-entropy")]
    fn tls() -> Self {
        let config = client_config(&[b"h2"]);
        let client = client::Http2::tls(&config, "server.test", (CLIENT_LIMITS, TLS), clock(), &budget()).unwrap();
        let config = server_config(&[b"h2", b"http/1.1"]);
        Self {
            client,
            server: Http::tls(&config, (SERVER_LIMITS, TLS), clock(), &budget()).unwrap(),
        }
    }

    /// The client drives at `now`, as its binding does while it waits, and then the output of
    /// each end moves to the other one time.
    fn transport(&mut self, now: Instant) {
        self.client.drive(now).unwrap();
        let bytes = take(&mut self.client);
        give(&mut self.server, bytes);
        let bytes = take(&mut self.server);
        give(&mut self.client, bytes);
    }

    /// A pair over TCP, and one over TLS.
    fn each() -> Vec<Self> {
        vec![
            Self::plain(),
            #[cfg(feature = "os-entropy")]
            Self::tls(),
        ]
    }

    /// The bytes of the client reach the server, and the answer of the server reaches the client.
    fn turn(&mut self, now: Instant) {
        self.transport(now);
        assert!(self.server.request(now).unwrap().is_none());
        self.transport(now);
    }

    /// Sends `request` at `now`, with the transport between the tries.
    fn send(&mut self, request: &Request<'_>, deadline: Deadline, now: Instant) -> Stream {
        for _ in 0..16 {
            if let Some(stream) = self.client.send(request, deadline, now).unwrap() {
                return stream;
            }
            self.transport(now);
        }
        panic!("the client did not take the request after 16 tries");
    }

    /// The next request at the server, with the transport between the tries.
    fn request(&mut self, now: Instant) -> (Stream, rsnetwork::message::RequestHead) {
        for _ in 0..16 {
            if let Some(request) = self.server.request(now).unwrap() {
                return request;
            }
            self.transport(now);
        }
        panic!("no request at the server after 16 calls");
    }

    /// The response head of `stream`, with the transport between the tries.
    fn response(
        &mut self,
        stream: Stream,
        now: Instant,
    ) -> Result<rsnetwork::message::ResponseHead, rsnetwork::drive::Error> {
        for _ in 0..16 {
            if let Some(head) = self.client.response(stream, now)? {
                return Ok(head);
            }
            // The server drives at each call, as its binding does.
            assert!(self.server.request(now).unwrap().is_none());
            self.transport(now);
        }
        panic!("no response head after 16 calls");
    }

    /// The response body of `stream`, collected, with the transport between the tries.
    fn collect(&mut self, stream: Stream, now: Instant) -> (Vec<u8>, Collect) {
        let mut region = WriteLoan::new(Vec::with_capacity(1 << 20));
        for _ in 0..64 {
            match self.client.collect(stream, now, &mut region).unwrap() {
                Collect::More => {
                    assert!(self.server.request(now).unwrap().is_none());
                    self.transport(now);
                }
                collect => return (region.filled().to_vec(), collect),
            }
        }
        panic!("the body did not end after 64 calls");
    }

    /// The client reads the body of `stream` from the time `ms`: one time in each 30 seconds, it takes what arrived.
    /// Gives the time of the end. At each of these times, `check` examines the server.
    fn read_slowly(&mut self, stream: Stream, mut ms: u64, check: impl Fn(&Http, u64)) -> u64 {
        let mut region = WriteLoan::new(Vec::with_capacity(LARGE));
        for _ in 0..64 {
            let collected = self.client.collect(stream, at(ms), &mut region).unwrap();
            if !matches!(collected, Collect::More) {
                assert_matches!(
                    collected,
                    Collect::Complete(None),
                    "after {} bytes",
                    region.filled().len()
                );
                assert_eq!(region.filled().len(), LARGE);
                return ms;
            }
            // The credit of the client goes to the server, and then the bytes that it permits come.
            self.turn(at(ms));
            check(&self.server, ms);
            ms += 30_000;
        }
        panic!("the body did not end after 64 parts");
    }

    /// Sends a whole response of `body` to `stream`. Gives the owner of its bytes.
    fn answer(&mut self, stream: Stream, body: &[u8], now: Instant) -> Arc<[u8]> {
        let owner: Arc<[u8]> = body.into();
        assert!(self.server.respond(stream, &ok(Some(body.len() as u64)), now).unwrap());
        if !body.is_empty() {
            let body = Lease::from_owner(Arc::clone(&owner), body.len()).unwrap();
            self.server.write(stream, &body, now).unwrap();
            self.server.finish(stream, now).unwrap();
        }
        owner
    }
}

#[cfg(feature = "tower")]
#[test]
fn tower_serves_a_caller_driven_http2_upload_without_a_runtime() {
    use core::pin::pin;
    use core::task::{Context, Waker};
    use rsnetwork::http::Adapter;
    use rsnetwork::tower::Bytes;

    let now = at(0);
    let mut pair = Pair::plain();
    let upload = pair.send(
        &Request {
            method: Method::POST,
            length: Some(5),
            ..get(b"/echo")
        },
        later(),
        now,
    );
    pair.client
        .write(upload, &Lease::from(b"bytes".as_slice()), now)
        .unwrap();
    pair.client.finish(upload, now).unwrap();
    let adapter = Adapter::new(fixtures::HEAD, &budget());
    let app = axum::Router::new().route("/echo", axum::routing::post(|data: Bytes| async move { data }));
    let mut exchange = pin!(
        (0..16)
            .find_map(|_| {
                pair.transport(now);
                pair.server.mount_tower(&adapter, &app, now).unwrap()
            })
            .expect("the upload reaches the server")
    );
    let cx = &mut Context::from_waker(Waker::noop());
    (0..16)
        .find_map(|_| {
            let poll = exchange.as_mut().drive(&mut pair.server, now, cx);
            pair.transport(now);
            poll.is_ready().then_some(())
        })
        .expect("the router answers");
    assert_eq!(pair.response(upload, now).unwrap().status().code(), 200);
    assert_matches!(pair.collect(upload, now), (bytes, Collect::Complete(None)) if bytes == b"bytes");
}

#[cfg(feature = "http")]
#[test]
fn http_conversion_mounts_a_caller_driven_http2_handler_over_cleartext_and_tls() {
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};
    use rsnetwork::http::{Adapter, Request, Response};

    let adapter = Adapter::new(fixtures::HEAD, &budget());
    for (mut pair, scheme) in [
        (Pair::plain(), "http"),
        #[cfg(feature = "os-entropy")]
        (Pair::tls(), "https"),
    ] {
        let now = at(0);
        let client = pair.send(&get(b"/a%2Fb?x=1"), later(), now);
        let handler = |request: Request<_>| {
            assert_eq!(request.uri().scheme_str(), Some(scheme));
            assert_eq!(request.uri().authority().unwrap().as_str(), "server.test");
            assert_eq!(request.uri().path_and_query().unwrap().as_str(), "/a%2Fb?x=1");
            core::future::ready(Ok(Response::builder().status(202).body(()).unwrap()))
        };
        let mut exchange = pin!(
            (0..16)
                .find_map(|_| {
                    pair.transport(now);
                    pair.server.mount(&adapter, &handler, now).unwrap()
                })
                .expect("the handler receives the HTTP/2 request")
        );
        let cx = &mut Context::from_waker(Waker::noop());
        assert_matches!(exchange.as_mut().drive(&mut pair.server, now, cx), Poll::Ready(Ok(())));
        assert_eq!(pair.response(client, now).unwrap().status().code(), 202);
        assert_matches!(pair.collect(client, now), (bytes, Collect::Complete(None)) if bytes.is_empty());
    }
}

#[test]
fn one_server_turn_wakes_each_stream_of_the_receive_and_keeps_the_requests_in_order() {
    for mut pair in Pair::each() {
        for _ in 0..8 {
            pair.transport(at(0));
            assert!(pair.server.request(at(0)).unwrap().is_none());
        }
        let first = pair.send(&get(b"/first"), later(), at(0));
        let second = pair.send(&get(b"/second"), later(), at(0));
        pair.transport(at(0));
        pair.server.advance(at(0)).unwrap();
        let mut changed = Vec::new();
        pair.server.changed(|stream| changed.push(stream));
        assert_eq!(changed, [first, second]);
        for (stream, path) in [(first, &b"/first"[..]), (second, b"/second")] {
            assert_eq!(pair.server.wait(), Wait::Now);
            let (served, head) = pair.server.request(at(0)).unwrap().expect("the queued request");
            assert_eq!((served, head.target().as_bytes()), (stream, path));
        }
    }
}

#[test]
fn a_response_of_unknown_length_ends_in_the_output_of_its_finish_with_no_drive_of_the_server() {
    let mut pair = Pair::plain();
    let stream = pair.send(&get(b"/stream"), later(), at(0));
    let (served, _) = pair.request(at(0));
    assert!(pair.server.respond(served, &ok(None), at(0)).unwrap());
    pair.server.write(served, &Lease::from(&b"part"[..]), at(0)).unwrap();
    pair.server.finish(served, at(0)).unwrap();
    // A host writes the output after the calls, and waits for input: the server is not driven
    // again, so the output must end the stream.
    let bytes = take(&mut pair.server);
    give(&mut pair.client, bytes);
    pair.client.drive(at(0)).unwrap();
    pair.client.response(stream, at(0)).unwrap().expect("the head arrived");
    let mut region = WriteLoan::new(Vec::with_capacity(64));
    let collected = pair.client.collect(stream, at(0), &mut region).unwrap();
    assert_matches!(collected, Collect::Complete(None));
    assert_eq!(region.filled(), b"part");
}

#[test]
fn a_body_of_declared_length_ends_at_its_last_byte_and_a_later_finish_completes_it() {
    let mut pair = Pair::plain();
    let a = pair.send(&get(b"/a"), later(), at(0));
    let (stream, _) = pair.request(at(0));
    assert!(pair.server.respond(stream, &ok(Some(5)), at(0)).unwrap());
    pair.server
        .write(stream, &Lease::from(b"hello".to_vec()), at(0))
        .unwrap();
    // The client gets the whole response before the finish, and the server drives in between.
    pair.response(a, at(0)).unwrap();
    assert_matches!(pair.collect(a, at(0)), (body, Collect::Complete(None)) if body == b"hello");
    pair.server.finish(stream, at(0)).unwrap();
    assert_eq!(pair.server.delivery(stream), Some(Delivery::Complete { accepted: 5 }));
}

/// The server writes the status and the length with no search: seven statuses are an entry of the static table
/// (RFC 7541, Appendix A), and the others are literals.
#[test]
fn the_client_gets_each_status_and_each_length_that_the_server_gave() {
    let mut pair = Pair::plain();
    let request = Request {
        method: Method::HEAD,
        ..get(b"/")
    };
    for code in 200..600 {
        let stream = pair.send(&request, later(), at(0));
        let (served, _) = pair.request(at(0));
        let length = u64::MAX >> (code % 64);
        let response = Response {
            status: Status::new(code).unwrap(),
            ..ok(Some(length))
        };
        assert!(pair.server.respond(served, &response, at(0)).unwrap());
        pair.server.close(served);
        let head = pair.response(stream, at(0)).unwrap();
        // A 204 and a 304 send no length.
        let sent = (!matches!(code, 204 | 304)).then(|| length.to_string());
        let received = head.fields().get(b"content-length").map(|field| field.value().to_vec());
        assert_eq!((head.status().code(), received), (code, sent.map(String::into_bytes)));
        assert_matches!(pair.collect(stream, at(0)), (body, Collect::Complete(None)) if body.is_empty());
    }
}

/// The wrong implementation that this test catches: a connection that keeps the first `alt-svc` value that it
/// wrote, after the server moved its HTTP/3 endpoint.
#[test]
fn each_change_of_the_http3_endpoint_reaches_the_next_response_of_an_open_connection() {
    let mut pair = Pair::plain();
    let advertisement = Arc::<Advertisement>::default();
    pair.server.advertise(Arc::clone(&advertisement));
    let endpoint = |port, max_age| Some(AltSvc { port, max_age });
    for (alt_svc, value) in [
        (None, None),
        (endpoint(443, Duration::from_secs(60)), Some("h3=\":443\"; ma=60")),
        // The longest value: an age has 48 bits.
        (
            endpoint(65535, Duration::MAX),
            Some("h3=\":65535\"; ma=281474976710655"),
        ),
        (None, None),
        (endpoint(8443, Duration::ZERO), Some("h3=\":8443\"; ma=0")),
    ] {
        advertisement.set(alt_svc);
        let stream = pair.send(&get(b"/"), later(), at(0));
        let (served, _) = pair.request(at(0));
        pair.answer(served, b"", at(0));
        pair.server.close(served);
        let head = pair.response(stream, at(0)).unwrap();
        let received = head.fields().get(b"alt-svc").map(|field| field.value().to_vec());
        assert_eq!(received.as_deref(), value.map(str::as_bytes));
        assert_matches!(pair.collect(stream, at(0)), (body, Collect::Complete(None)) if body.is_empty());
    }
}

#[test]
fn a_complete_delivery_needs_each_byte_and_a_reset_after_the_finish_makes_it_partial() {
    // Over TCP, the count is exact: each DATA payload byte that the transport accepted.
    let mut pair = Pair::plain();
    let a = pair.send(&get(b"/a"), later(), at(0));
    let (stream, head) = pair.request(at(0));
    assert_eq!(head.version(), Version::Http2);
    assert_eq!(head.target().as_bytes(), b"/a");
    pair.answer(stream, b"hello", at(0));
    pair.transport(at(0));
    assert_eq!(pair.server.delivery(stream), Some(Delivery::Complete { accepted: 5 }));
    assert_eq!(pair.response(a, at(0)).unwrap().status(), Status::OK);
    assert_matches!(pair.collect(a, at(0)), (body, Collect::Complete(None)) if body == b"hello");
    pair.server.close(stream);

    // Three frames of 16,384 bytes. The transport accepts the head and 20,000 bytes of the body.
    pair.send(&get(b"/b"), later(), at(0));
    let (stream, _) = pair.request(at(0));
    let length = 3 * FRAME as u64;
    assert!(pair.server.respond(stream, &ok(Some(length)), at(0)).unwrap());
    for _ in 0..3 {
        let part = Lease::from(vec![b'x'; FRAME]);
        while pair.server.write(stream, &part, at(0)).is_err() {
            assert!(pair.server.request(at(0)).unwrap().is_none());
        }
    }
    pair.server.finish(stream, at(0)).unwrap();
    assert_eq!(
        pair.server.delivery(stream),
        Some(Delivery::Sending {
            finished: true,
            accepted: 0
        })
    );
    let mut payload = 20_000;
    let prefix = loop {
        let output = pair
            .server
            .output(&mut own_regions())
            .expect("the server has three DATA frames");
        let len = output.region.initialized();
        let end = pair.server.admit(output.id).unwrap();
        // A frame header has 9 bytes, and each DATA payload of the body has 16,384.
        if len == FRAME {
            if payload < len {
                break end - (len - payload) as u64;
            }
            payload -= len;
        }
    };
    assert_matches!(
        pair.server.delivery(stream),
        Some(Delivery::Sending { accepted: 0, .. })
    );
    pair.server.accept_through(prefix).unwrap();
    assert_eq!(
        pair.server.delivery(stream),
        Some(Delivery::Sending {
            finished: true,
            accepted: 20_000
        })
    );
    pair.server.reset();
    assert_matches!(
        pair.server.delivery(stream),
        Some(Delivery::Partial { finished: true, accepted: 20_000, error }) if error.kind() == Kind::Partial
    );
}

/// The wrong implementation that this test catches: a server that resets its accepted streams at
/// the GOAWAY, so the response in flight never completes.
#[test]
fn a_goaway_drains_the_accepted_streams_and_refuses_new_ones() {
    for mut pair in Pair::each() {
        let a = pair.send(&get(b"/a"), later(), at(0));
        let b = pair.send(&get(b"/b"), later(), at(0));
        // The server takes the first request. The second one arrives, and the application does
        // not see it.
        let (stream, head) = pair.request(at(0));
        assert_eq!(head.target().as_bytes(), b"/a");
        pair.server.shutdown(Deadline::at(at(1_000)), at(0)).unwrap();
        for _ in 0..4 {
            assert!(
                pair.server.request(at(0)).unwrap().is_none(),
                "no request after the shutdown"
            );
            pair.transport(at(0));
            let _ = pair.client.response(a, at(0)).unwrap();
        }
        // The client learns at once that the server did not process the second request: the
        // server refused its stream.
        assert_eq!(pair.client.response(b, at(0)).err(), Some(client::UNPROCESSED));
        assert_matches!(pair.client.send(&get(b"/c"), later(), at(0)), Err(error) if error.kind() == Kind::Misuse);
        // The first request drains: its response completes after the GOAWAY.
        pair.answer(stream, b"drained", at(0));
        assert_eq!(pair.response(a, at(0)).unwrap().status(), Status::OK);
        assert_matches!(pair.collect(a, at(0)), (body, Collect::Complete(None)) if body == b"drained");
        assert_eq!(pair.server.delivery(stream), Some(Delivery::Complete { accepted: 7 }));
        pair.server.close(stream);
        // With no stream left, the server ends, and then it lingers until the end of input.
        for _ in 0..4 {
            assert!(pair.server.request(at(0)).unwrap().is_none());
            pair.transport(at(0));
        }
        assert_matches!(pair.server.wait(), Wait::Linger { .. });
        pair.server.end_input();
        assert_eq!(
            pair.server.release(),
            Some(Closed {
                result: Ok(()),
                cleanup: None
            })
        );
    }
}

#[test]
fn the_cancel_of_one_stream_resets_it_and_the_connection_carries_the_others() {
    let mut pair = Pair::plain();
    let post = Request {
        method: Method::POST,
        length: None,
        ..get(b"/upload")
    };
    let a = pair.send(&post, later(), at(0));
    let b = pair.send(&get(b"/b"), later(), at(0));
    let (upload, _) = pair.request(at(0));
    let (stream, _) = pair.request(at(0));
    // The client cancels its upload: the server reads the reset of the stream.
    pair.client.cancel(a);
    pair.transport(at(0));
    let mut region = WriteLoan::new(Backing::from(Vec::with_capacity(64)));
    assert_matches!(
        pair.server.read_into(upload, at(0), &mut region).unwrap(),
        Read::Done(Outcome::Reset(Some(code))) if code == u64::from(ErrorCode::CANCEL.0)
    );
    assert_matches!(pair.server.respond(upload, &ok(Some(0)), at(0)), Err(error) if error.kind() == Kind::Partial);
    pair.server.close(upload);
    // The server cancels its response after a part of its body: the client reads a reset body.
    assert!(pair.server.respond(stream, &ok(None), at(0)).unwrap());
    pair.server.write(stream, &Lease::from(&b"part"[..]), at(0)).unwrap();
    pair.transport(at(0));
    pair.server.cancel(stream);
    pair.server.close(stream);
    pair.response(b, at(0)).unwrap();
    let mut parts = Vec::new();
    let outcome = loop {
        match pair.client.next(b, at(0)).unwrap() {
            Some(Part::Data(data)) => parts.extend_from_slice(data.bytes()),
            Some(Part::End(outcome)) => break outcome,
            None => {
                assert!(pair.server.request(at(0)).unwrap().is_none());
                pair.transport(at(0));
            }
        }
    };
    assert_eq!(parts, b"part");
    assert_matches!(outcome, Outcome::Reset(Some(code)) if code == u64::from(ErrorCode::CANCEL.0));
    // The connection carries the next exchange.
    let c = pair.send(&get(b"/c"), later(), at(0));
    let (stream, _) = pair.request(at(0));
    pair.answer(stream, b"three", at(0));
    pair.response(c, at(0)).unwrap();
    assert_matches!(pair.collect(c, at(0)), (body, Collect::Complete(None)) if body == b"three");
}

#[test]
fn a_read_goes_on_when_its_drive_removes_a_stream_that_the_application_left() {
    let mut pair = Pair::plain();
    let a = pair.send(&get(b"/a"), later(), at(0));
    let b = pair.send(&get(b"/b"), later(), at(0));
    pair.request(at(0));
    let (second, _) = pair.request(at(0));
    // The second stream has its response head, and waits for its body.
    assert!(pair.server.respond(second, &ok(Some(5)), at(0)).unwrap());
    pair.response(b, at(0)).unwrap();
    // The application leaves the first stream: the next drive of the client removes it. The
    // body of the second stream arrives for that same drive.
    pair.client.cancel(a);
    pair.server.write(second, &Lease::from(&b"three"[..]), at(0)).unwrap();
    pair.server.finish(second, at(0)).unwrap();
    let bytes = take(&mut pair.server);
    give(&mut pair.client, bytes);
    assert_matches!(pair.collect(b, at(0)), (body, Collect::Complete(None)) if body == b"three");
}

#[test]
fn a_left_stream_whose_credit_finds_a_full_output_waits_and_its_credit_goes_back_later() {
    // The least connection window, so the credit of an unread body of 40,000 bytes is due at its
    // removal.
    let limits = client::Limits {
        h2: h2::Limits {
            connection_window: 65_535,
            ..H2
        },
        ..CLIENT_LIMITS
    };
    let mut pair = Pair {
        client: client::Http2::plain(limits, clock(), &budget()).unwrap(),
        server: Http::plain(SERVER_LIMITS, clock(), &budget()).unwrap(),
    };
    let a = pair.send(&get(b"/a"), later(), at(0));
    let (stream, _) = pair.request(at(0));
    pair.answer(stream, &[7; 40_000], at(0));
    pair.response(a, at(0)).unwrap();
    pair.server.close(stream);
    let b = pair.send(&get(b"/b"), later(), at(0));
    give(&mut pair.client, pings(FULL));
    pair.client.drive(at(0)).unwrap();
    // The application leaves the first stream with its body unread. The drive cannot send the
    // credit of that body, so it keeps the stream and returns.
    pair.client.cancel(a);
    pair.client.drive(at(0)).unwrap();
    // The output drains, and the next drive sends the credit. The server sends a body as large as
    // the connection window, and the client takes each byte of it before it reads one.
    pair.transport(at(0));
    let (stream, _) = pair.request(at(0));
    pair.answer(stream, &[9; 65_535], at(0));
    pair.response(b, at(0)).unwrap();
    // Only the output of the server moves, so no read of the client gives credit.
    for _ in 0..4 {
        assert!(pair.server.request(at(0)).unwrap().is_none());
        let bytes = take(&mut pair.server);
        give(&mut pair.client, bytes);
    }
    let mut region = WriteLoan::new(Vec::with_capacity(1 << 16));
    assert_matches!(
        pair.client.collect(b, at(0), &mut region).unwrap(),
        Collect::Complete(None)
    );
    assert_eq!(region.filled().len(), 65_535);
}

#[test]
fn the_unread_body_of_an_ended_request_gives_its_window_back_at_the_close() {
    let limits = Limits {
        h2: h2::Limits {
            connection_window: 65_535,
            ..H2
        },
        ..SERVER_LIMITS
    };
    let mut pair = Pair {
        client: client::Http2::plain(CLIENT_LIMITS, clock(), &budget()).unwrap(),
        server: Http::plain(limits, clock(), &budget()).unwrap(),
    };
    let post = Request {
        method: Method::POST,
        length: Some(65_535),
        ..get(b"/upload")
    };
    // Each body takes the complete connection window, and arrives before the server reads a byte of it.
    let upload = |pair: &mut Pair| {
        let sent = pair.send(&post, later(), at(0));
        pair.client.write(sent, &Lease::from(vec![7; 65_535]), at(0)).unwrap();
        pair.client.finish(sent, at(0)).unwrap();
        let (stream, _) = pair.request(at(0));
        for _ in 0..8 {
            pair.transport(at(0));
            assert!(pair.server.request(at(0)).unwrap().is_none());
        }
        stream
    };
    let unread = upload(&mut pair);
    pair.answer(unread, b"", at(0));
    pair.server.close(unread);
    let read = upload(&mut pair);
    let mut region = WriteLoan::new(Vec::with_capacity(1 << 16));
    assert_matches!(
        pair.server.collect(read, at(0), &mut region).unwrap(),
        Collect::Complete(None)
    );
    assert_eq!(region.filled().len(), 65_535);
}

#[test]
fn a_write_goes_on_when_its_wait_for_the_chunk_before_removes_a_stream_that_the_server_closed() {
    let mut pair = Pair::plain();
    let a = pair.send(&get(b"/a"), later(), at(0));
    let b = pair.send(&get(b"/b"), later(), at(0));
    let (first, _) = pair.request(at(0));
    let (second, _) = pair.request(at(0));
    // The first chunk of the second stream is one byte larger than the window of the stream.
    let chunk = vec![7; 4 * FRAME];
    assert!(
        pair.server
            .respond(second, &ok(Some(chunk.len() as u64 + 1)), at(0))
            .unwrap()
    );
    pair.server.write(second, &Lease::from(chunk.clone()), at(0)).unwrap();
    // The client reads the whole answer of the first stream, and then the server leaves it.
    pair.answer(first, b"one", at(0));
    pair.response(a, at(0)).unwrap();
    assert_matches!(pair.collect(a, at(0)), (body, Collect::Complete(None)) if body == b"one");
    pair.server.close(first);
    // The wait for the chunk before drives, and that drive removes the first stream.
    let last = Lease::from(&b"!"[..]);
    assert_matches!(pair.server.write(second, &last, at(0)), Err(error) if error.kind() == Kind::Overload);
    pair.response(b, at(0)).unwrap();
    let mut region = WriteLoan::new(Vec::with_capacity(chunk.len() + 1));
    for _ in 0..16 {
        match pair.client.collect(b, at(0), &mut region).unwrap() {
            Collect::More => {}
            other => panic!("the body ends after its last byte: {other:?}"),
        }
        if pair.server.write(second, &last, at(0)).is_ok() {
            break;
        }
        pair.transport(at(0));
    }
    pair.server.finish(second, at(0)).unwrap();
    pair.transport(at(0));
    assert_matches!(
        pair.client.collect(b, at(0), &mut region).unwrap(),
        Collect::Complete(None)
    );
    assert_eq!(region.filled(), [chunk.as_slice(), b"!"].concat());
}

#[test]
fn an_early_http2_response_leaves_only_the_lifetime_on_the_unfinished_upload() {
    let mut pair = Pair::plain();
    let op = client::Operation::new(Deadline::at(at(100)), NonZeroUsize::MIN)
        .with_body_idle(Duration::from_millis(20))
        .unwrap();
    let request = Request {
        method: Method::POST,
        length: Some(2),
        ..get(b"/upload")
    };
    let stream = pair.client.send(&request, &op, at(0)).unwrap().unwrap();
    let (server, _) = pair.request(at(10));
    pair.answer(server, b"", at(10));
    pair.response(stream, at(10)).unwrap();
    assert_matches!(pair.collect(stream, at(10)).1, Collect::Complete(None));
    let byte = Lease::from(&b"x"[..]);
    pair.client.write(stream, &byte, at(40)).unwrap();
    let error = pair.client.write(stream, &byte, at(100)).unwrap_err();
    assert_eq!(
        (error.kind(), error.reason()),
        (Kind::Deadline, "the deadline came before the end of the request")
    );
}

#[test]
fn a_slow_body_meets_its_deadline_on_its_stream_and_the_connection_goes_on() {
    let mut pair = Pair::plain();
    let slow = pair.send(&get(b"/slow"), Deadline::at(at(1_000)), at(0));
    let quick = pair.send(&get(b"/quick"), later(), at(0));
    let (first, _) = pair.request(at(0));
    let (second, _) = pair.request(at(0));
    assert!(pair.server.respond(first, &ok(Some(10)), at(0)).unwrap());
    pair.server.write(first, &Lease::from(&b"four"[..]), at(0)).unwrap();
    pair.transport(at(0));
    pair.response(slow, at(0)).unwrap();
    let mut region = WriteLoan::new(Backing::from(Vec::with_capacity(64)));
    assert_matches!(
        pair.client.read_into(slow, at(999), &mut region).unwrap(),
        Read::Bytes(4)
    );
    pair.transport(at(999));
    // The deadline covers each byte of the body: the stream ends, with its partial progress.
    assert_matches!(pair.client.read_into(slow, at(1_000), &mut region), Err(error) if error.kind() == Kind::Deadline);
    assert_eq!(pair.client.delivered(slow), 4);
    // The server learns the end of the stream, and the other stream completes.
    pair.answer(second, b"ok", at(1_000));
    pair.transport(at(1_000));
    assert!(pair.server.request(at(1_000)).unwrap().is_none());
    assert_matches!(
        pair.server.write(first, &Lease::from(&b"rest"[..]), at(1_000)),
        Err(error) if error.kind() == Kind::Partial
    );
    pair.response(quick, at(1_000)).unwrap();
    assert_matches!(pair.collect(quick, at(1_000)), (body, Collect::Complete(None)) if body == b"ok");
}

#[test]
fn a_deadline_resets_its_stream_at_the_next_drive_also_with_no_call_of_its_own() {
    let mut pair = Pair::plain();
    let slow = pair.send(&get(b"/slow"), Deadline::at(at(1_000)), at(0));
    let quick = pair.send(&get(b"/quick"), Deadline::at(at(5_000)), at(0));
    let (first, _) = pair.request(at(0));
    pair.request(at(0));
    pair.client.changed(drop);
    // The host drives the idle client at the deadline, and calls no exchange.
    pair.client.drive(at(1_000)).unwrap();
    let mut changed = Vec::new();
    pair.client.changed(|stream| changed.push(stream));
    assert_eq!(changed, [slow]);
    // The next wait is the deadline of the other stream, so a host that waits as it says does
    // not wake again at once.
    assert_matches!(
        pair.client.wait(),
        Wait::Until { deadline: Some(deadline), .. } if deadline == Deadline::at(at(5_000))
    );
    assert_matches!(pair.client.response(slow, at(1_000)), Err(error) if error.kind() == Kind::Deadline);
    // The reset reached the server, and the other stream goes on.
    pair.transport(at(1_000));
    assert!(pair.server.request(at(1_000)).unwrap().is_none());
    assert_matches!(
        pair.server.respond(first, &ok(Some(2)), at(1_000)),
        Err(error) if error.kind() == Kind::Partial
    );
    assert!(pair.client.response(quick, at(1_000)).unwrap().is_none());
}

/// A client that does not read one of its responses gives that stream no credit. The stream ends, and its body comes
/// back. The connection goes on, and a slow client gets its whole response after eight times the output timeout.
#[test]
fn a_stream_with_no_credit_for_the_output_timeout_resets_and_the_others_go_on() {
    let mut pair = Pair::plain();
    let deadline = Deadline::at(at(3_600_000));
    let [unread, read] = [&b"/unread"[..], b"/read"].map(|target| pair.send(&get(target), deadline, at(0)));
    let [stalled, slow] = [pair.request(at(0)).0, pair.request(at(0)).0];
    let [body, _] = [stalled, slow].map(|stream| pair.answer(stream, &[b'x'; LARGE], at(0)));
    pair.response(read, at(0)).unwrap();
    pair.response(unread, at(0)).unwrap();
    pair.read_slowly(read, 0, |server, ms| match (ms, server.delivery(stalled)) {
        (..60_000, delivery) => assert_matches!(delivery, Some(Delivery::Sending { .. })),
        (120_000.., delivery) => {
            assert_matches!(
                delivery,
                Some(Delivery::Partial { finished: true, error, .. }) if error.kind() == Kind::Deadline
            );
            assert_eq!(Arc::strong_count(&body), 1, "the server holds the body");
        }
        _ => {}
    });
    let cancel = u64::from(ErrorCode::CANCEL.0);
    assert_matches!(
        pair.collect(unread, at(3_000_000)).1,
        Collect::Interrupted(Outcome::Reset(Some(code))) if code == cancel
    );
}

/// The wrong implementation that this test catches: a limit on the time without credit. A response that waits behind
/// a more urgent one (RFC 9218) then ends, although the client takes each byte that it gets.
#[test]
fn a_stream_that_waits_for_its_turn_does_not_end_at_the_output_timeout() {
    // The streams of this client share less credit than one of them can use.
    let h2 = h2::Limits {
        settings: h2::Settings {
            initial_window_size: 1 << 20,
            ..H2.settings
        },
        connection_window: 65_535,
        ..H2
    };
    let limits = client::Limits { h2, ..CLIENT_LIMITS };
    let mut pair = Pair {
        client: client::Http2::plain(limits, clock(), &budget()).unwrap(),
        ..Pair::plain()
    };
    let deadline = Deadline::at(at(3_600_000));
    let [urgent, late] = [&b"u=0"[..], b"u=7"].map(|value| {
        let fields = [Field::new(b"priority", value).unwrap()];
        pair.send(
            &Request {
                fields: &fields,
                ..get(b"/")
            },
            deadline,
            at(0),
        )
    });
    for stream in [pair.request(at(0)).0, pair.request(at(0)).0] {
        pair.answer(stream, &[b'x'; LARGE], at(0));
    }
    pair.response(urgent, at(0)).unwrap();
    pair.response(late, at(0)).unwrap();
    let ms = pair.read_slowly(urgent, 0, |_, _| {});
    assert!(ms > 2 * 60_000);
    pair.read_slowly(late, ms, |_, _| {});
}

/// A handler can answer long after the last drive of its connection, and its calls give the time of that drive. The
/// output timeout starts at the next drive, and not at that time. The connection ends after one to two times the
/// timeout.
#[test]
fn a_client_that_takes_no_byte_of_http2_for_the_output_timeout_loses_its_connection() {
    for mut pair in Pair::each() {
        pair.send(&get(b"/"), later(), at(0));
        let (stream, _) = pair.request(at(0));
        // Over TLS, the client acknowledges the SETTINGS in the second turn.
        pair.turn(at(0));
        pair.turn(at(0));
        pair.answer(stream, &[b'x'; LARGE], at(0));
        assert!(pair.server.request(at(100_000)).unwrap().is_none());
        assert_matches!(pair.server.delivery(stream), Some(Delivery::Sending { .. }));
        let end = end_of(&mut pair.server, at(100_000)).as_nanos() / 1_000_000;
        assert!((160_000..=220_000).contains(&end), "{end} ms");
        assert_matches!(pair.server.release(), Some(Closed { result: Err(error), .. }) if error.kind() == Kind::Deadline);
        assert_matches!(
            pair.server.delivery(stream),
            Some(Delivery::Partial { finished: true, error, .. }) if error.kind() == Kind::Deadline
        );
    }
}

/// Over TLS, the connection ends only when its `close_notify` goes. Until then, each call gives the cause of
/// the failure, and not a misuse of its caller.
#[test]
fn each_call_after_a_failure_gives_its_cause_also_before_the_last_output_goes() {
    for mut pair in Pair::each() {
        let upload = Request {
            method: Method::POST,
            length: None,
            ..get(b"/")
        };
        let sent = pair.send(&upload, later(), at(0));
        pair.send(&upload, later(), at(0));
        let [(answered, _), (open, _)] = [(); 2].map(|()| pair.request(at(0)));
        assert!(pair.server.respond(answered, &ok(None), at(0)).unwrap());
        // No byte moves from here, so no end gets the acknowledgement of its SETTINGS within 10 seconds.
        let (data, now) = (Lease::from(&b"data"[..]), at(10_001));
        assert!(pair.server.request(now).unwrap().is_none());
        pair.client.drive(now).unwrap();
        let calls = [
            pair.server.write(answered, &data, now),
            pair.server.respond(open, &ok(None), now).map(drop),
            pair.server
                .request(now)
                .map(drop)
                .and_then(|()| pair.client.write(sent, &data, now)),
        ];
        // The server may have processed the request.
        let kinds = [Kind::Deadline, Kind::Deadline, Kind::Uncertain];
        assert_eq!(calls.map(|call| call.unwrap_err().kind()), kinds);
    }
}

#[cfg(feature = "os-entropy")]
#[test]
fn over_tls_the_deadline_covers_the_handshake() {
    let config = client_config(&[b"h2"]);
    let mut client = client::Http2::tls(&config, "server.test", (CLIENT_LIMITS, TLS), clock(), &budget()).unwrap();
    let stream = client.send(&get(b"/"), Deadline::at(at(100)), at(0)).unwrap().unwrap();
    assert!(client.response(stream, at(99)).unwrap().is_none());
    assert_matches!(client.response(stream, at(100)), Err(error) if error.kind() == Kind::Deadline);
}

#[cfg(feature = "os-entropy")]
#[test]
fn over_tls_a_server_that_selects_http_1_1_ends_an_http2_client() {
    let config = client_config(&[b"h2", b"http/1.1"]);
    let mut client = client::Http2::tls(&config, "server.test", (CLIENT_LIMITS, TLS), clock(), &budget()).unwrap();
    let config = server_config(&[b"http/1.1"]);
    let mut server = Http::tls(&config, (SERVER_LIMITS, TLS), clock(), &budget()).unwrap();
    let stream = client.send(&get(b"/"), later(), at(0)).unwrap().unwrap();
    let mut end = None;
    for _ in 0..8 {
        let bytes = take(&mut client);
        give(&mut server, bytes);
        // The server ends at the first byte of the client after the handshake.
        if server.request(at(0)).is_err() {
            break;
        }
        let bytes = take(&mut server);
        give(&mut client, bytes);
        if let Err(error) = client.response(stream, at(0)) {
            end = Some(error);
            break;
        }
    }
    assert_matches!(end, Some(error) if error.kind() == Kind::Unsupported);
    take(&mut client);
    assert_matches!(client.release(), Some(Err(error)) if error.kind() == Kind::Unsupported);
}

#[cfg(feature = "os-entropy")]
#[test]
fn a_close_resets_the_request_in_flight_sends_goaway_and_releases_both_ends() {
    let mut pair = Pair::tls();
    let a = pair.send(&get(b"/"), later(), at(0));
    let (stream, _) = pair.request(at(0));
    pair.answer(stream, b"done", at(0));
    pair.response(a, at(0)).unwrap();
    assert_matches!(pair.collect(a, at(0)), (body, Collect::Complete(None)) if body == b"done");
    pair.server.close(stream);
    pair.send(&get(b"/slow"), later(), at(0));
    let (slow, _) = pair.request(at(0));
    pair.client.close(at(0)).unwrap();
    for _ in 0..4 {
        assert!(pair.server.request(at(0)).unwrap().is_none());
        pair.transport(at(0));
    }
    assert_eq!(pair.client.release(), Some(Ok(())));
    assert_matches!(pair.server.respond(slow, &ok(Some(0)), at(0)), Err(error) if error.kind() == Kind::Partial);
    pair.server.close(slow);
    // The GOAWAY of the client ends the server with no error, and the server lingers.
    assert!(pair.server.request(at(0)).unwrap().is_none());
    assert_matches!(pair.server.wait(), Wait::Linger { .. });
    pair.server.end_input();
    assert_eq!(pair.server.release().map(|closed| closed.result), Some(Ok(())));
}

/// The server may have processed a request whose connection ended before the response head (N536).
#[test]
fn each_call_of_a_request_whose_connection_ends_before_its_head_gives_uncertain() {
    for reset in [false, true] {
        for mut pair in Pair::each() {
            let post = Request {
                method: Method::POST,
                length: Some(10),
                ..get(b"/order")
            };
            let stream = pair.send(&post, later(), at(0));
            pair.request(at(0));
            if reset {
                pair.client.reset();
            } else {
                pair.client.end_input();
                pair.client.drive(at(0)).unwrap();
            }
            let failures = [
                pair.client
                    .write(stream, &Lease::from(&b"order"[..]), at(0))
                    .unwrap_err(),
                pair.client.finish(stream, at(0)).unwrap_err(),
                pair.client.response(stream, at(0)).unwrap_err(),
            ];
            assert_eq!(
                failures.map(|error| error.kind()),
                [Kind::Uncertain; 3],
                "reset: {reset}"
            );
        }
    }
}

#[test]
fn a_reset_of_the_transport_ends_each_body_in_flight_as_reset_not_complete() {
    let mut pair = Pair::plain();
    let post = Request {
        method: Method::POST,
        length: Some(10),
        ..get(b"/upload")
    };
    let a = pair.send(&post, later(), at(0));
    pair.client.write(a, &Lease::from(&b"four"[..]), at(0)).unwrap();
    let (stream, _) = pair.request(at(0));
    assert!(pair.server.respond(stream, &ok(Some(10)), at(0)).unwrap());
    pair.server.write(stream, &Lease::from(&b"half"[..]), at(0)).unwrap();
    pair.transport(at(0));
    let mut region = WriteLoan::new(Backing::from(Vec::with_capacity(64)));
    assert_matches!(
        pair.server.read_into(stream, at(0), &mut region).unwrap(),
        Read::Bytes(4)
    );
    pair.response(a, at(0)).unwrap();
    assert_matches!(pair.client.next(a, at(0)).unwrap(), Some(Part::Data(data)) if data.bytes() == b"half");
    // Each end sees its transport fail.
    pair.server.reset();
    pair.client.reset();
    assert_matches!(
        pair.server.read_into(stream, at(0), &mut region).unwrap(),
        Read::Done(Outcome::Reset(None))
    );
    assert_matches!(
        pair.client.next(a, at(0)).unwrap(),
        Some(Part::End(Outcome::Reset(None)))
    );
    assert_matches!(pair.server.release(), Some(Closed { result: Err(error), .. }) if error.kind() == Kind::Partial);
}

#[cfg(feature = "os-entropy")]
#[test]
fn a_response_before_the_end_of_the_request_body_leaves_the_client_working() {
    let mut pair = Pair::tls();
    let post = Request {
        method: Method::POST,
        length: Some(9),
        ..get(b"/upload")
    };
    let a = pair.send(&post, later(), at(0));
    let (stream, _) = pair.request(at(0));
    // The server answers at the request head, before the body.
    pair.answer(stream, b"onetwosix", at(0));
    for part in [b"abc", b"def", b"ghi"] {
        pair.transport(at(0));
        while pair.client.write(a, &Lease::from(&part[..]), at(0)).is_err() {
            pair.transport(at(0));
        }
    }
    pair.client.finish(a, at(0)).unwrap();
    pair.response(a, at(0)).unwrap();
    assert_matches!(pair.collect(a, at(0)), (body, Collect::Complete(None)) if body == b"onetwosix");
    // The request body reached the server too.
    let mut region = WriteLoan::new(Backing::from(Vec::with_capacity(64)));
    loop {
        match pair.server.collect(stream, at(0), &mut region).unwrap() {
            Collect::More => pair.transport(at(0)),
            collect => {
                assert_matches!(collect, Collect::Complete(None));
                break;
            }
        }
    }
    assert_eq!(region.filled(), b"abcdefghi");
}

#[test]
fn a_connection_with_no_stream_for_the_head_timeout_closes_with_goaway() {
    let mut pair = Pair::plain();
    let a = pair.send(&get(b"/"), later(), at(0));
    let (stream, _) = pair.request(at(0));
    pair.answer(stream, b"ok", at(0));
    pair.server.close(stream);
    pair.transport(at(0));
    pair.response(a, at(0)).unwrap();
    pair.collect(a, at(0));
    // The idle time starts when the last stream ends.
    assert!(pair.server.request(at(1_000)).unwrap().is_none());
    assert!(pair.server.request(at(5_999)).unwrap().is_none());
    // The earlier timer of the header encoder ran. The idle timeout still starts at the last close.
    assert_matches!(pair.server.wait(), Wait::Until { deadline: Some(deadline), .. } if deadline.instant() == at(6_000));
    pair.transport(at(5_999));
    assert!(
        pair.client.send(&get(b"/"), later(), at(5_999)).unwrap().is_some(),
        "the connection is open"
    );
    let mut pair = Pair::plain();
    assert!(pair.server.request(at(0)).unwrap().is_none());
    assert!(pair.server.request(at(5_000)).unwrap().is_none());
    pair.transport(at(5_000));
    // The client learns of the GOAWAY, and takes no more requests.
    assert_matches!(pair.client.send(&get(b"/"), later(), at(5_000)), Err(error) if error.kind() == Kind::Misuse);
}

/// The client has one place for a stream. An exchange that ended keeps its place until its caller
/// reads the end. Thus a new request never removes a response, the end of a body, or an error that
/// nobody read, and it never ends an upload that goes on after its response.
#[test]
fn a_new_request_takes_the_place_of_an_exchange_only_after_its_caller_read_the_end() {
    let mut limits = CLIENT_LIMITS;
    limits.h2.settings.max_concurrent_streams = 1;
    let mut pair = Pair {
        client: client::Http2::plain(limits, clock(), &budget()).unwrap(),
        ..Pair::plain()
    };
    let full = |pair: &mut Pair| pair.client.send(&get(b"/"), later(), at(0)).unwrap().is_none();
    // A response with no body, before the end of the upload.
    let post = Request {
        method: Method::POST,
        length: None,
        ..get(b"/")
    };
    for trailers in [false, true] {
        let upload = pair.send(&post, later(), at(0));
        let (stream, _) = pair.request(at(0));
        pair.answer(stream, b"", at(0));
        pair.transport(at(0));
        assert!(full(&mut pair), "the response waits for its caller");
        assert_eq!(pair.response(upload, at(0)).unwrap().status().code(), 200);
        assert_matches!(pair.collect(upload, at(0)), (_, Collect::Complete(None)));
        assert!(full(&mut pair), "the upload goes on");
        if trailers {
            let trailers = [Field::new(b"x-end", b"1").unwrap()];
            assert!(pair.client.finish_with_trailers(upload, &trailers, at(0)).unwrap());
        } else {
            pair.client.finish(upload, at(0)).unwrap();
        }
    }
    // The last bytes of a body, and then its end.
    let body = pair.send(&get(b"/"), later(), at(0));
    let (stream, _) = pair.request(at(0));
    pair.answer(stream, b"body", at(0));
    pair.transport(at(0));
    pair.response(body, at(0)).unwrap();
    assert_matches!(pair.client.next(body, at(0)), Ok(Some(Part::Data(data))) if data.bytes() == b"body");
    assert!(full(&mut pair), "the end waits for its caller");
    assert_matches!(
        pair.client.next(body, at(0)),
        Ok(Some(Part::End(Outcome::Complete(None))))
    );
    // The server ends the stream with no response.
    let reset = pair.send(&get(b"/"), later(), at(0));
    let (stream, _) = pair.request(at(0));
    pair.server.close(stream);
    assert!(pair.server.request(at(0)).unwrap().is_none());
    pair.transport(at(0));
    assert!(full(&mut pair), "the error waits for its caller");
    assert_eq!(pair.response(reset, at(0)).unwrap_err().kind(), Kind::Uncertain);
    assert!(!full(&mut pair), "each caller read its end");
}

/// RFC 7541, section 6.2.3: a field that the caller marks goes as a literal that no table keeps,
/// also when its value comes again on the connection. A received field keeps the mark of its
/// line, so a server that sends the field on keeps the mark.
#[test]
fn a_marked_field_goes_never_indexed_each_time_and_a_server_sends_the_received_mark_on() {
    let mut pair = Pair::plain();
    // Without a mark, the rule indexes a cookie of 20 bytes or more. This one has 30.
    let fields = [
        Field::new(b"cookie", b"session=0123456789abcdefghijkl")
            .unwrap()
            .never_indexed(),
        Field::new(b"x-api-key", b"k-7f3a").unwrap().never_indexed(),
        Field::new(b"x-trace", b"t-1").unwrap(),
    ];
    let request = Request {
        fields: &fields,
        ..get(b"/")
    };
    let marks = |fields: rsnetwork::message::Fields<'_>| {
        fields
            .map(|field| (field.name().to_vec(), field.is_never_indexed()))
            .collect::<Vec<_>>()
    };
    let expected = [
        (b"cookie".to_vec(), true),
        (b"x-api-key".to_vec(), true),
        (b"x-trace".to_vec(), false),
    ];
    for _ in 0..2 {
        let sent = pair.send(&request, later(), at(0));
        let (stream, head) = pair.request(at(0));
        assert_eq!(marks(head.fields()), expected);
        let received: Vec<Field<'_>> = head.fields().collect();
        let response = Response {
            status: Status::new(204).unwrap(),
            fields: &received,
            length: None,
        };
        assert!(pair.server.respond(stream, &response, at(0)).unwrap());
        assert_eq!(marks(pair.response(sent, at(0)).unwrap().fields()), expected);
    }
}

/// NET Instrumentation Hook: each event of HTTP/2 comes once, at its code point, with the stream
/// of its exchange. No event shows a field value, a target, or the text of an extension method.
#[cfg(feature = "hook")]
#[test]
fn each_hook_event_of_http2_comes_once_at_its_code_point_and_shows_no_field_value() {
    use rsnetwork::hook::{Direction, End, Event, Head};
    events::record();
    let mut pair = Pair::plain();
    let secret = [Field::new(b"x-secret", b"s3cr3t-v4lue").unwrap()];
    let purge = Request {
        method: Method::new(b"PURGE").unwrap(),
        fields: &secret,
        ..get(b"/private-target")
    };
    let a = pair.send(&purge, later(), at(0));
    let (first, _) = pair.request(at(0));
    pair.answer(first, b"one", at(0));
    pair.response(a, at(0)).unwrap();
    // The body of `a` arrived before `b` starts, and its end comes after the read.
    let b = pair.send(&get(b"/b"), later(), at(0));
    assert_matches!(pair.collect(a, at(0)), (_, Collect::Complete(None)));
    // The first chunk of the response of `b` is one byte larger than the window of its stream,
    // so the next write waits until the client reads.
    let (second, _) = pair.request(at(0));
    let chunk = vec![7; 4 * FRAME];
    assert!(
        pair.server
            .respond(second, &ok(Some(chunk.len() as u64 + 1)), at(0))
            .unwrap()
    );
    pair.server.write(second, &Lease::from(chunk.clone()), at(0)).unwrap();
    let last = Lease::from(&b"!"[..]);
    assert_matches!(pair.server.write(second, &last, at(0)), Err(error) if error.kind() == Kind::Overload);
    pair.response(b, at(0)).unwrap();
    let mut region = WriteLoan::new(Vec::with_capacity(chunk.len() + 1));
    for _ in 0..16 {
        pair.client.collect(b, at(0), &mut region).unwrap();
        if pair.server.write(second, &last, at(0)).is_ok() {
            break;
        }
        pair.transport(at(0));
    }
    pair.server.finish(second, at(0)).unwrap();
    pair.transport(at(0));
    assert_matches!(
        pair.client.collect(b, at(0), &mut region).unwrap(),
        Collect::Complete(None)
    );
    // Each end cancels `c` with a byte that it did not read, and the client closes.
    let post = Request {
        method: Method::POST,
        length: None,
        ..get(b"/c")
    };
    let c = pair.send(&post, later(), at(0));
    pair.client.write(c, &last, at(0)).unwrap();
    let (third, _) = pair.request(at(0));
    assert!(pair.server.respond(third, &ok(None), at(0)).unwrap());
    pair.server.write(third, &last, at(0)).unwrap();
    pair.response(c, at(0)).unwrap();
    pair.transport(at(0));
    pair.client.cancel(c);
    pair.server.cancel(third);
    pair.server.close(third);
    pair.transport(at(0));
    pair.client.close(at(0)).unwrap();

    let all = events::all();
    let side = |sent| {
        all.iter()
            .find_map(|event| match *event {
                Event::Head {
                    connection,
                    head: Head::Request { direction, .. },
                    ..
                } if direction == sent => Some(connection),
                _ => None,
            })
            .unwrap()
    };
    let (client, server) = (side(Direction::Sent), side(Direction::Received));
    let request = |direction, method, fields| Head::Request {
        direction,
        method,
        fields,
    };
    let response = |direction, fields| Head::Response {
        direction,
        status: Status::OK,
        fields,
    };
    let head = |connection, stream, head| Event::Head {
        connection,
        stream,
        head,
    };
    let opened = |connection, stream| Event::Opened { connection, stream };
    let ended = |connection, stream, end| Event::Ended {
        connection,
        stream,
        end,
    };
    let get = Some(Method::GET);
    // A received head counts its `content-length` field, which the length of the sender gives.
    assert_eq!(
        events::of(client),
        [
            Event::Established { connection: client },
            Event::Selected {
                connection: client,
                version: Version::Http2,
            },
            opened(client, a),
            head(client, a, request(Direction::Sent, None, 1)),
            head(client, a, response(Direction::Received, 1)),
            opened(client, b),
            head(client, b, request(Direction::Sent, get, 0)),
            ended(client, a, End::Complete),
            head(client, b, response(Direction::Received, 1)),
            ended(client, b, End::Complete),
            opened(client, c),
            head(client, c, request(Direction::Sent, Some(Method::POST), 0)),
            head(client, c, response(Direction::Received, 0)),
            Event::Reset {
                connection: client,
                stream: c,
            },
            ended(client, c, End::Cancelled),
            Event::Closed { connection: client },
        ]
    );
    assert_eq!(
        events::of(server),
        [
            Event::Established { connection: server },
            Event::Selected {
                connection: server,
                version: Version::Http2,
            },
            opened(server, first),
            head(server, first, request(Direction::Received, None, 1)),
            ended(server, first, End::Complete),
            head(server, first, response(Direction::Sent, 0)),
            opened(server, second),
            head(server, second, request(Direction::Received, get, 0)),
            ended(server, second, End::Complete),
            head(server, second, response(Direction::Sent, 0)),
            Event::Blocked {
                connection: server,
                stream: second,
            },
            Event::Unblocked {
                connection: server,
                stream: second,
            },
            opened(server, third),
            head(server, third, request(Direction::Received, Some(Method::POST), 0)),
            head(server, third, response(Direction::Sent, 0)),
            Event::Reset {
                connection: server,
                stream: third,
            },
            ended(server, third, End::Cancelled),
        ]
    );
    for event in all {
        let text = format!("{event:?}");
        assert!(
            !["s3cr3t", "private-target", "PURGE"]
                .iter()
                .any(|secret| text.contains(secret)),
            "{text}"
        );
    }
}

/// NET Instrumentation Hook: a selected hook adds no allocation to an exchange.
#[cfg(feature = "hook")]
#[test]
fn a_selected_hook_adds_no_allocation_to_an_exchange() {
    let exchange = || {
        let mut pair = Pair::plain();
        let a = pair.send(&get(b"/"), later(), at(0));
        let (stream, _) = pair.request(at(0));
        pair.answer(stream, b"one", at(0));
        pair.response(a, at(0)).unwrap();
        pair.collect(a, at(0));
    };
    // The first exchange makes each allocation that a process makes one time.
    exchange();
    let ((), before) = counting::allocations(exchange);
    events::record();
    let ((), after) = counting::allocations(exchange);
    assert_eq!(after, before);
}

/// A raw HTTP/2 client: the engine of the core, which sends any field lines.
struct Raw {
    connection: Connection,
    inbound: Inbound,
    outbound: Outbound,
}

/// What a raw client saw on a stream.
#[derive(Debug, PartialEq, Eq)]
enum Seen {
    Status(u32, u16),
    Reset(u32, ErrorCode),
}

impl Raw {
    fn new(role: Role) -> Self {
        let budget = budget();
        let inbound = Inbound::new(QUEUE, &budget).unwrap();
        let mut outbound = Outbound::new(QUEUE, &budget).unwrap();
        let connection = Connection::new(role, H2, TURN, &mut outbound, &budget).unwrap();
        Self {
            connection,
            inbound,
            outbound,
        }
    }

    /// Opens a stream with `lines`, and gives it.
    fn open(&mut self, lines: &[(&[u8], &[u8])], end_stream: bool) -> u32 {
        let lines = lines.iter().map(|&(name, value)| FieldLine::new(name, value));
        self.connection.open(&mut self.outbound, lines, end_stream).unwrap()
    }

    fn output(&mut self) -> Vec<u8> {
        let mut bytes = Vec::new();
        while let Some(output) = self.outbound.submit() {
            bytes.extend_from_slice(output.region.bytes());
            self.outbound.ack(output.id, output.region.initialized()).unwrap();
        }
        bytes
    }

    /// Takes `bytes`, and drives until no event comes. Gives the status of each response and each
    /// reset.
    fn input(&mut self, bytes: Vec<u8>) -> Vec<Seen> {
        if !bytes.is_empty() {
            let received = Received {
                region: Lease::from(bytes),
                endpoint: ENDPOINT,
                capacity: 1 << 20,
            };
            self.inbound.push(received).unwrap();
        }
        let mut seen = Vec::new();
        while let (Some(event), _) = self
            .connection
            .drive(&mut self.inbound, &mut self.outbound, Some(at(0)))
        {
            match event {
                Event::Headers {
                    stream,
                    message: Ok(Message::Response(head)),
                    ..
                } => seen.push(Seen::Status(stream, head.status().code())),
                Event::Reset { stream, code } => {
                    seen.push(Seen::Reset(stream, code));
                    self.connection.close(stream).unwrap();
                }
                _ => {}
            }
        }
        seen
    }
}

/// The field lines of a section, each a name and a value.
type Section = Vec<(&'static [u8], &'static [u8])>;

/// A request section of each field line of RFC 9113, section 8.3.1, and then `fields`.
fn request(fields: &[(&'static [u8], &'static [u8])]) -> Vec<(&'static [u8], &'static [u8])> {
    let mut lines: Vec<(&[u8], &[u8])> = vec![
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"server.test"),
        (b":path", b"/"),
    ];
    lines.extend_from_slice(fields);
    lines
}

/// Whether `connection` asks for a call when output goes, and reads on.
fn names_output(connection: &impl Io) -> bool {
    matches!(
        connection.wait(),
        Wait::Until {
            blocked: Blocked::InputOrOutput,
            ..
        }
    )
}

/// A header section that is longer than the frame slot takes a region of the budget. When the
/// budget cannot pay, the call refuses at once, because no output that goes frees that region. The
/// refusal changes nothing, so the same call succeeds later.
#[test]
fn a_long_header_section_refuses_at_once_when_the_budget_cannot_pay() {
    let budget = budget();
    let mut client = client::Http2::plain(CLIENT_LIMITS, clock(), &budget).unwrap();
    let mut server = Http::plain(SERVER_LIMITS, clock(), &budget).unwrap();
    let mut raw = Raw::new(Role::Client);
    raw.open(&request(&[]), true);
    give(&mut server, raw.output());
    let (stream, _) = server.request(at(0)).unwrap().unwrap();
    let value = [b'~'; 17_000];
    let fields = [Field::new(b"x-long", &value).unwrap()];
    let get = Request {
        fields: &fields,
        ..get(b"/")
    };
    let ok = Response {
        fields: &fields,
        ..ok(None)
    };
    let rest = budget.reserve(budget.available() - 1_000).unwrap();
    assert_eq!(client.send(&get, later(), at(0)).unwrap_err().kind(), Kind::Overload);
    assert_eq!(server.respond(stream, &ok, at(0)).unwrap_err().kind(), Kind::Overload);
    drop(rest);
    assert!(client.send(&get, later(), at(0)).unwrap().is_some());
    assert!(server.respond(stream, &ok, at(0)).unwrap());
    let rest = budget.reserve(budget.available() - 1_000).unwrap();
    let refused = server.finish_with_trailers(stream, &fields, at(0)).unwrap_err();
    assert_eq!(refused.kind(), Kind::Overload);
    drop(rest);
    assert!(server.finish_with_trailers(stream, &fields, at(0)).unwrap());
}

/// Over TLS, a seal takes the frames out of a region in place. Then the connection gives back the rest of the
/// frame slot that a body split, so the next head finds the whole slot. It also gives back the region of a
/// header section that can be longer than the slot, so the budget has its bytes again.
///
/// The wrong implementation that this test catches: a connection that writes its next frames into that
/// rest, or into that region.
#[cfg(feature = "os-entropy")]
#[test]
fn over_tls_a_connection_keeps_no_part_of_a_region_after_its_frames_went() {
    let budget = budget();
    let mut limits = CLIENT_LIMITS;
    limits.h2.settings.max_header_list_size = 32 * 1024;
    limits.h2.work = 64 * 1024;
    let config = client_config(&[b"h2"]);
    let mut pair = Pair {
        client: client::Http2::tls(&config, "server.test", (limits, TLS), clock(), &fixtures::budget()).unwrap(),
        server: Http::tls(&server_config(&[b"h2"]), (SERVER_LIMITS, TLS), clock(), &budget).unwrap(),
    };
    let sent = [(); 4].map(|()| pair.send(&get(b"/"), later(), at(0)));
    let served = [(); 4].map(|()| pair.request(at(0)).0);
    let available = budget.available();
    // The first body splits the slot, and the second head goes into the rest. One record takes them.
    for (n, (field, body)) in [(8_000, 2_000), (0, 0), (15_000, 0), (17_000, 0)]
        .into_iter()
        .enumerate()
    {
        let fields = [Field::new(b"x-long", &[b'a'; 17_000][..field]).unwrap()];
        let body = Lease::from(vec![b'b'; body]);
        let went = pair.server.respond_with(served[n], Status::OK, &fields, &body, at(0));
        assert!(went.unwrap(), "response {n}");
        if n > 0 {
            let head = pair.response(sent[n], at(0)).unwrap();
            assert_eq!(
                head.fields().get(b"x-long").map(|field| field.value().len()),
                Some(field)
            );
        }
    }
    assert_eq!(budget.available(), available);
}

/// The PING frames whose answers fill the output of an HTTP/2 end: 959 answers of 17 bytes leave
/// less than 96 bytes, the room of a small frame, in its slot of 16 KiB.
const FULL: usize = 959;

fn pings(count: usize) -> Vec<u8> {
    [0, 0, 8, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8].repeat(count)
}

#[test]
fn a_batch_of_error_responses_resumes_when_the_transport_takes_a_full_output() {
    let mut raw = Raw::new(Role::Client);
    let mut server = Http::plain(SERVER_LIMITS, clock(), &budget()).unwrap();
    give(&mut server, raw.output());
    assert!(server.request(at(0)).unwrap().is_none());
    raw.input(take(&mut server));
    let large = request(&[(b"content-length", b"2000000")]);
    let expected = [(); 8].map(|()| Seen::Status(raw.open(&large, true), 413));
    give(&mut server, [pings(FULL), raw.output()].concat());
    assert!(server.request(at(0)).unwrap().is_none());
    assert!(names_output(&server), "answers wait for room");
    let mut seen = raw.input(take(&mut server));
    assert_eq!(server.wait(), Wait::Now);
    assert!(server.request(at(0)).unwrap().is_none());
    assert!(!names_output(&server));
    seen.extend(raw.input(take(&mut server)));
    assert_eq!(seen, expected);
}

/// A client leaves eight requests at once while its output is full. A host that takes the output
/// and waits as the client says sends each reset, with no byte of the server.
#[test]
fn a_batch_of_resets_resumes_when_the_transport_takes_a_full_output() {
    let mut client = client::Http2::plain(CLIENT_LIMITS, clock(), &budget()).unwrap();
    let mut raw = Raw::new(Role::Server);
    let streams = [(); 8].map(|()| client.send(&get(b"/"), later(), at(0)).unwrap().expect("a free place"));
    raw.input(take(&mut client));
    give(&mut client, raw.output());
    client.drive(at(0)).unwrap();
    raw.input(take(&mut client));
    give(&mut client, pings(FULL));
    client.drive(at(0)).unwrap();
    for stream in streams {
        client.cancel(stream);
    }
    client.drive(at(0)).unwrap();
    assert!(names_output(&client), "the resets wait for room");
    assert_eq!(raw.input(take(&mut client)), []);
    assert_eq!(client.wait(), Wait::Now);
    client.drive(at(0)).unwrap();
    assert!(!names_output(&client));
    let expected = streams.map(|stream| Seen::Reset(u32::try_from(stream.id()).unwrap(), ErrorCode::CANCEL));
    assert_eq!(raw.input(take(&mut client)), expected);
}

#[test]
fn goaway_with_the_last_refused_request_needs_no_more_input_to_close() {
    let mut raw = Raw::new(Role::Client);
    let stream = raw.open(&request(&[(b"content-length", b"2000000")]), true);
    raw.connection.shutdown(&mut raw.outbound).unwrap();
    let mut server = Http::plain(SERVER_LIMITS, clock(), &budget()).unwrap();
    give(&mut server, raw.output());
    assert!(server.request(at(0)).unwrap().is_none());
    assert_eq!(raw.input(take(&mut server)), [Seen::Status(stream, 413)]);
    assert_eq!(server.wait(), Wait::Now);
    assert!(server.request(at(0)).unwrap().is_none());
    assert_matches!(server.wait(), Wait::Linger { .. });
}

/// The client resets a request that the server answers itself with 413, and a request that the
/// application did not take. Neither goes up, and each one frees the only slot.
#[test]
fn a_reset_before_a_request_goes_up_frees_the_only_slot_for_the_next_request() {
    let mut limits = SERVER_LIMITS;
    limits.h2.settings.max_concurrent_streams = 1;
    for length in [&b"2000000"[..], b"5"] {
        let mut server = Http::plain(limits, clock(), &budget()).unwrap();
        let mut raw = Raw::new(Role::Client);
        let first = raw.open(&request(&[(b"content-length", length)]), false);
        raw.connection
            .reset(&mut raw.outbound, first, ErrorCode::CANCEL)
            .unwrap();
        let next = raw.open(&request(&[]), true);
        give(&mut server, raw.output());
        let (stream, _) = server
            .request(at(0))
            .unwrap()
            .expect("the next request needs no more input");
        assert_eq!(stream.id(), u64::from(next));
        assert!(raw.input(take(&mut server)).is_empty());
    }
}

#[test]
fn a_batch_of_requests_shares_the_frame_limit_of_one_server_turn() {
    let limits = Limits {
        turn: TurnLimits { frames: 2, ..TURN },
        ..SERVER_LIMITS
    };
    let mut server = Http::plain(limits, clock(), &budget()).unwrap();
    let mut raw = Raw::new(Role::Client);
    give(&mut server, raw.output());
    assert!(server.request(at(0)).unwrap().is_none());
    raw.input(take(&mut server));
    give(&mut server, raw.output());
    assert!(server.request(at(0)).unwrap().is_none());
    for _ in 0..3 {
        raw.open(&request(&[]), true);
    }
    give(&mut server, raw.output());
    server.advance(at(0)).unwrap();
    let mut changed = Vec::new();
    server.changed(|stream| changed.push(stream.id()));
    assert!((1..=2).contains(&changed.len()));
    assert_eq!(server.wait(), Wait::Now);
    for _ in 0..2 {
        server.advance(at(0)).unwrap();
        server.changed(|stream| changed.push(stream.id()));
    }
    assert_eq!(changed, [1, 3, 5]);
}

#[test]
fn a_request_that_waits_for_100_continue_gets_it_at_its_accept_or_first_read_and_never_after_its_head() {
    // RFC 9110, section 10.1.1: a client that sends `expect: 100-continue` waits for the 100
    // before it sends its body. With no 100, it waits for its own timeout before each body.
    let mut raw = Raw::new(Role::Client);
    let mut server = Http::plain(SERVER_LIMITS, clock(), &budget()).unwrap();
    give(&mut server, raw.output());
    assert!(server.request(at(0)).unwrap().is_none());
    raw.input(take(&mut server));
    let upload = vec![
        (&b":method"[..], &b"PUT"[..]),
        (b":scheme", b"https"),
        (b":authority", b"server.test"),
        (b":path", b"/"),
        (b"expect", b"100-continue"),
    ];
    for case in ["accept", "first read"] {
        let id = raw.open(&upload, false);
        give(&mut server, raw.output());
        let (stream, _) = server.request(at(0)).unwrap().expect("a request");
        if case == "accept" {
            assert!(server.accept(stream, at(0)).unwrap());
        } else {
            assert!(server.next(stream, at(0)).unwrap().is_none());
        }
        assert!(server.respond(stream, &ok(Some(0)), at(0)).unwrap());
        assert_eq!(
            raw.input(take(&mut server)),
            [Seen::Status(id, 100), Seen::Status(id, 200)],
            "{case}"
        );
    }
    // A head before the accept: the body was not asked for, and no 100 follows a final head.
    let id = raw.open(&upload, false);
    give(&mut server, raw.output());
    let (stream, _) = server.request(at(0)).unwrap().expect("a request");
    assert!(server.respond(stream, &ok(Some(0)), at(0)).unwrap());
    assert!(server.accept(stream, at(0)).unwrap());
    assert_eq!(raw.input(take(&mut server)), [Seen::Status(id, 200)]);
}

/// The check of each rule of RFC 9113, section 8, is in the unit tests of `h2::message`. This
/// test shows what the connection does with a request that breaks one: it resets or answers only
/// its stream, and the application never sees it.
#[test]
fn a_request_that_breaks_rfc_9113_section_8_resets_only_its_stream() {
    let protocol = ErrorCode::PROTOCOL_ERROR;
    let long = vec![b'v'; 4096].leak();
    let cases: Vec<(&str, Section, Seen)> = vec![
        (
            "a connection field",
            request(&[(b"connection", b"keep-alive")]),
            Seen::Reset(0, protocol),
        ),
        (
            "a pseudo-header after a field",
            vec![
                (b":method", b"GET"),
                (b"accept", b"x"),
                (b":scheme", b"https"),
                (b":path", b"/"),
                (b":authority", b"a"),
            ],
            Seen::Reset(0, protocol),
        ),
        (
            "a header list past its limit",
            request(&[(b"x-long", long)]),
            Seen::Status(0, 431),
        ),
        (
            "a content-length past the body limit",
            request(&[(b"content-length", b"2000000")]),
            Seen::Status(0, 413),
        ),
    ];
    let mut raw = Raw::new(Role::Client);
    let mut server = Http::plain(SERVER_LIMITS, clock(), &budget()).unwrap();
    give(&mut server, raw.output());
    assert!(server.request(at(0)).unwrap().is_none());
    raw.input(take(&mut server));
    for (case, lines, expected) in cases {
        let stream = raw.open(&lines, true);
        give(&mut server, raw.output());
        assert!(
            server.request(at(0)).unwrap().is_none(),
            "{case}: the application never sees it"
        );
        let mut seen = raw.input(take(&mut server));
        assert!(server.request(at(0)).unwrap().is_none(), "{case}");
        seen.extend(raw.input(take(&mut server)));
        let expected = match expected {
            Seen::Reset(_, code) => Seen::Reset(stream, code),
            Seen::Status(_, status) => Seen::Status(stream, status),
        };
        assert!(seen.contains(&expected), "{case}: {seen:?}");
    }
    // A valid head goes up, and a body past its `content-length` is malformed: only its stream
    // resets.
    let stream = raw.open(&request(&[(b"content-length", b"2")]), false);
    raw.connection
        .data(&mut raw.outbound, stream, Lease::from(&b"three"[..]), true)
        .unwrap();
    raw.input(Vec::new());
    give(&mut server, raw.output());
    let (upload, _) = server.request(at(0)).unwrap().expect("a valid head");
    let mut region = WriteLoan::new(Backing::from(Vec::with_capacity(64)));
    assert_matches!(
        server.read_into(upload, at(0), &mut region).unwrap(),
        Read::Done(Outcome::Malformed)
    );
    assert!(server.request(at(0)).unwrap().is_none());
    assert!(raw.input(take(&mut server)).contains(&Seen::Reset(stream, protocol)));
    server.close(upload);
    // The connection goes on: a request that RFC 9113 permits goes up.
    raw.open(&request(&[(b"accept", b"text/plain"), (b"te", b"trailers")]), true);
    give(&mut server, raw.output());
    let (_, head) = server.request(at(0)).unwrap().expect("the connection goes on");
    let fields: Vec<_> = head
        .fields()
        .map(|field| (field.name().to_vec(), field.value().to_vec()))
        .collect();
    assert_eq!(
        fields,
        [
            (b"accept".to_vec(), b"text/plain".to_vec()),
            (b"te".to_vec(), b"trailers".to_vec())
        ]
    );
}

/// A server that enabled extended CONNECT, the raw client of its connection, and the section of a
/// request for `protocol` (RFC 8441, section 4).
#[cfg(any(feature = "http", feature = "websocket"))]
fn extended() -> (Http, Raw, impl Fn(&'static [u8]) -> Section) {
    let settings = h2::Settings {
        enable_connect_protocol: true,
        ..H2.settings
    };
    let limits = Limits {
        h2: h2::Limits { settings, ..H2 },
        ..SERVER_LIMITS
    };
    let mut raw = Raw::new(Role::Client);
    let mut server = Http::plain(limits, clock(), &budget()).unwrap();
    give(&mut server, raw.output());
    assert!(server.request(at(0)).unwrap().is_none());
    assert!(raw.input(take(&mut server)).is_empty());
    let connect = |protocol| {
        vec![
            (&b":method"[..], &b"CONNECT"[..]),
            (b":scheme", b"https"),
            (b":authority", b"server.test"),
            (b":path", b"/chat?x=1"),
            (b":protocol", protocol),
            (b"sec-websocket-version", b"13"),
        ]
    };
    (server, raw, connect)
}

#[cfg(feature = "websocket")]
#[test]
fn a_request_that_opens_no_socket_gets_its_refusal_and_the_connection_carries_a_socket() {
    let (mut server, mut raw, connect) = extended();
    for (lines, status) in [
        (request(&[]), 400),
        (connect(b"connect-udp"), 501),
        (connect(b"websocket"), 200),
    ] {
        let sent = raw.open(&lines, false);
        give(&mut server, raw.output());
        let (stream, head) = server.request(at(0)).unwrap().unwrap();
        let answer = rsnetwork::websocket::Accept::DEFAULT.answer(&head);
        let fields = answer.fields();
        assert!(server.respond(stream, &answer.response(&fields), at(0)).unwrap());
        assert_eq!(answer.socket(at(0)).is_some(), status == 200);
        assert_eq!(raw.input(take(&mut server)), [Seen::Status(sent, status)]);
    }
}

/// The wrong implementation that this test catches: a client that sends `:protocol` to a server that
/// does not take it.
#[cfg(feature = "websocket")]
#[test]
fn a_client_asks_for_a_socket_only_after_the_settings_of_the_server_allow_it() {
    use rsnetwork::value::{Authority, Target};
    use rsnetwork::websocket::{self, ChaCha20Rng, Opening};

    let now = at(0);
    let opening = Opening::new(websocket::Request {
        authority: Authority::new(b"server.test").unwrap(),
        target: Target::new(b"/chat").unwrap(),
        fields: &[],
        protocols: &[],
        limits: websocket::Limits::DEFAULT,
        entropy: ChaCha20Rng::from_seed([7; 32]),
    });
    let opening = opening.unwrap();
    let mut pair = Pair::plain();
    assert!(opening.send_http2(&mut pair.client, later(), now).unwrap().is_none());
    pair.transport(now);
    assert!(pair.server.request(now).unwrap().is_none());
    pair.transport(now);
    pair.transport(now);
    let refused = opening.send_http2(&mut pair.client, later(), now).unwrap_err();
    assert_eq!(refused.kind(), Kind::Unsupported);
    // The connection carries the next request.
    let sent = pair.send(&get(b"/"), later(), now);
    let (stream, head) = pair.request(now);
    assert_eq!(head.method(), Method::GET);
    pair.answer(stream, b"", now);
    assert_eq!(pair.response(sent, now).unwrap().status().code(), 200);
}

/// The wrong implementation that this test catches: a conversion that takes an extended CONNECT
/// request for a tunnel, whose URI is only its authority.
#[cfg(feature = "http")]
#[test]
fn an_extended_connect_request_keeps_its_uri_and_its_protocol_in_the_http_types() {
    use rsnetwork::http::{Adapter, Protocol};

    let (mut server, mut raw, connect) = extended();
    raw.open(&connect(b"websocket"), false);
    give(&mut server, raw.output());
    let (_, head) = server.request(at(0)).unwrap().unwrap();
    let request = Adapter::new(fixtures::HEAD, &budget()).request(&head, ()).unwrap();
    assert_eq!(request.method(), "CONNECT");
    assert_eq!(request.uri(), "https://server.test/chat?x=1");
    assert_eq!(request.extensions().get::<Protocol>().unwrap().as_bytes(), b"websocket");
}

#[test]
fn the_client_learns_which_requests_the_server_did_not_process_and_refuses_a_malformed_response() {
    let mut raw = Raw::new(Role::Server);
    let mut client = client::Http2::plain(CLIENT_LIMITS, clock(), &budget()).unwrap();
    let mut streams = Vec::new();
    for target in [&b"/0"[..], b"/1", b"/2", b"/3"] {
        streams.push(client.send(&get(target), later(), at(0)).unwrap().unwrap());
        raw.input(take(&mut client));
    }
    let id = |stream: Stream| u32::try_from(stream.id()).unwrap();
    let respond = |raw: &mut Raw, stream: u32, lines: &[(&[u8], &[u8])], end_stream: bool| {
        let lines = lines.iter().map(|&(name, value)| FieldLine::new(name, value));
        raw.connection
            .headers(&mut raw.outbound, stream, lines, end_stream)
            .unwrap();
    };
    // A connection-specific field, and a body past its `content-length`.
    respond(
        &mut raw,
        id(streams[0]),
        &[(b":status", b"200"), (b"connection", b"close")],
        true,
    );
    respond(
        &mut raw,
        id(streams[1]),
        &[(b":status", b"200"), (b"content-length", b"2")],
        false,
    );
    raw.connection
        .data(&mut raw.outbound, id(streams[1]), Lease::from(&b"three"[..]), true)
        .unwrap();
    raw.input(Vec::new());
    // A stream that the server refuses, and a GOAWAY whose last stream is below the last one.
    // The engine of a server refuses no stream that went up to it, so the frame is written here.
    let mut bytes = raw.output();
    bytes.extend_from_slice(&[0, 0, 4, 0x3, 0]);
    bytes.extend_from_slice(&id(streams[2]).to_be_bytes());
    bytes.extend_from_slice(&ErrorCode::REFUSED_STREAM.0.to_be_bytes());
    bytes.extend_from_slice(&[0, 0, 8, 0x7, 0, 0, 0, 0, 0]);
    bytes.extend_from_slice(&id(streams[2]).to_be_bytes());
    bytes.extend_from_slice(&ErrorCode::NO_ERROR.0.to_be_bytes());
    give(&mut client, bytes);
    assert_matches!(client.response(streams[0], at(0)), Err(error) if error.kind() == Kind::Malformed);
    client
        .response(streams[1], at(0))
        .unwrap()
        .expect("the head of the second response");
    let mut region = WriteLoan::new(Vec::with_capacity(64));
    assert_matches!(
        client.collect(streams[1], at(0), &mut region).unwrap(),
        Collect::Interrupted(Outcome::Malformed)
    );
    // REFUSED_STREAM, and a GOAWAY below the stream: the server did not process either one.
    assert_eq!(client.response(streams[2], at(0)).err(), Some(client::UNPROCESSED));
    assert_eq!(
        client.response(streams[3], at(0)).err(),
        Some(client::UNPROCESSED_AFTER_GOAWAY)
    );
    assert_matches!(client.send(&get(b"/4"), later(), at(0)), Err(error) if error.kind() == Kind::Misuse);
    let field = Field::new(b"connection", b"close").unwrap();
    let fields = [field];
    let request = Request {
        fields: &fields,
        ..get(b"/5")
    };
    assert_matches!(client.send(&request, later(), at(0)), Err(error) if error.kind() == Kind::Misuse);
}

/// The HTTP/2 client keeps the body limit of its `Limits`, as the HTTP/1.1 client does: a
/// declared length past it refuses the response, and a body that grows past it ends malformed. A
/// body of the limit completes.
#[test]
fn the_http2_client_refuses_a_response_body_past_its_body_limit() {
    let limits = client::Limits {
        body: BodyLimits { body_bytes: 4, ..BODY },
        ..CLIENT_LIMITS
    };
    let mut raw = Raw::new(Role::Server);
    let mut client = client::Http2::plain(limits, clock(), &budget()).unwrap();
    let mut streams = Vec::new();
    for target in [&b"/0"[..], b"/1", b"/2"] {
        streams.push(client.send(&get(target), later(), at(0)).unwrap().unwrap());
        raw.input(take(&mut client));
    }
    let id = |stream: Stream| u32::try_from(stream.id()).unwrap();
    let respond = |raw: &mut Raw, stream: Stream, lines: &[(&[u8], &[u8])], body: &'static [u8]| {
        let lines = lines.iter().map(|&(name, value)| FieldLine::new(name, value));
        raw.connection
            .headers(&mut raw.outbound, id(stream), lines, false)
            .unwrap();
        raw.connection
            .data(&mut raw.outbound, id(stream), Lease::from(body), true)
            .unwrap();
        raw.input(Vec::new());
        raw.output()
    };
    let mut bytes = respond(
        &mut raw,
        streams[0],
        &[(b":status", b"200"), (b"content-length", b"5")],
        b"three",
    );
    bytes.extend(respond(&mut raw, streams[1], &[(b":status", b"200")], b"three"));
    bytes.extend(respond(&mut raw, streams[2], &[(b":status", b"200")], b"four"));
    give(&mut client, bytes);
    assert_matches!(client.response(streams[0], at(0)), Err(error) if error.kind() == Kind::Overload);
    let collect = |client: &mut client::Http2, stream| {
        client
            .response(stream, at(0))
            .unwrap()
            .expect("the head of the response");
        let mut region = WriteLoan::new(Vec::with_capacity(64));
        let collect = client.collect(stream, at(0), &mut region).unwrap();
        (collect, region.filled().len())
    };
    assert_matches!(
        collect(&mut client, streams[1]),
        (Collect::Interrupted(Outcome::Malformed), 0)
    );
    assert_matches!(collect(&mut client, streams[2]), (Collect::Complete(None), 4));
}

/// A caller that owns its TLS runs the client over it (N216). Here the caller is the test: it
/// runs a TLS stream of its own to a TLS server, verifies the server with its roots, and reads
/// that the server selected `h2`. Then it carries the bytes of the client in that stream. The
/// server reads `:scheme: https`, as from a client that owns its TLS. The case
/// `http_conversion_mounts_a_caller_driven_http2_handler_over_cleartext_and_tls` holds the
/// schemes of `plain` and `tls`.
#[cfg(feature = "os-entropy")]
#[test]
fn a_client_over_a_transport_that_the_caller_secured_sends_the_https_scheme() {
    let limits = StreamLimits {
        tls: TLS,
        queue: QUEUE,
        handshake_timeout: None,
    };
    let config = client_config(&[b"h2"]);
    let mut tunnel = TlsStream::connect(&config, "server.test", limits, clock(), &budget()).unwrap();
    let config = server_config(&[b"h2", b"http/1.1"]);
    let mut server = Http::tls(&config, (SERVER_LIMITS, TLS), clock(), &budget()).unwrap();
    let mut client = client::Http2::secured(CLIENT_LIMITS, clock(), &budget()).unwrap();
    let now = at(0);
    // One round of the transport of the caller: the records of each end go to the other one, and
    // the plaintext of the tunnel goes to the client. Gives the request that the server read.
    let mut round = |client: &mut client::Http2, carry: bool| {
        if carry {
            client.drive(now).unwrap();
            let frames = take(client);
            if !frames.is_empty() {
                tunnel.write(&Lease::from(frames), now).unwrap();
            }
        }
        tunnel.drive(now).unwrap();
        let records = take(&mut tunnel);
        give(&mut server, records);
        let request = server.request(now).unwrap();
        let records = take(&mut server);
        give(&mut tunnel, records);
        tunnel.drive(now).unwrap();
        while let Some(Part::Data(data)) = tunnel.next(now).unwrap() {
            give(client, data.bytes());
        }
        (
            request,
            tunnel
                .negotiated()
                .map(|negotiated| negotiated.protocol == Some(&b"h2"[..])),
        )
    };
    // The caller negotiates HTTP/2 before the first byte of the client goes out.
    let negotiated = (0..16).find_map(|_| round(&mut client, false).1);
    assert_eq!(
        negotiated,
        Some(true),
        "the server selected h2 in the TLS of the caller"
    );
    for target in [&b"/first"[..], b"/second"] {
        let request = Request {
            target: Target::new(target).unwrap(),
            ..get(b"/")
        };
        client.send(&request, later(), now).unwrap().expect("a free stream");
        let (_, head) = (0..16)
            .find_map(|_| round(&mut client, true).0)
            .expect("the request came to the server");
        assert_eq!(head.target().as_bytes(), target);
        assert_eq!(head.scheme(), Some(Scheme::HTTPS));
    }
}

/// The contract of `Io::reset`: output that waits can never go, so no call waits for it. The
/// transport takes no byte of the client, so its answers to the PINGs of the server fill its output.
#[test]
fn a_reset_ends_a_client_whose_answers_wait_for_room() {
    let mut client = client::Http2::plain(CLIENT_LIMITS, clock(), &budget()).unwrap();
    let mut raw = Raw::new(Role::Server);
    let stream = client.send(&get(b"/"), later(), at(0)).unwrap().unwrap();
    raw.input(take(&mut client));
    give(&mut client, [raw.output(), pings(FULL + 1)].concat());
    client.drive(at(0)).unwrap();
    assert_matches!(
        client.wait(),
        Wait::Until {
            blocked: Blocked::Output,
            ..
        }
    );
    client.reset();
    client.drive(at(0)).unwrap();
    assert!(client.release().is_some());
    client.response(stream, at(0)).unwrap_err();
}

/// A host calls only the streams that `changed` gives. The wrong implementations that this test catches: a client
/// that does not give one kind of change, so its caller waits with no end, and one that gives the end of the
/// connection again at each drive.
#[test]
fn a_host_that_calls_only_the_changed_streams_of_an_http2_client_misses_no_change() {
    let mut raw = Raw::new(Role::Server);
    let mut client = client::Http2::plain(CLIENT_LIMITS, clock(), &budget()).unwrap();
    let post = Request {
        method: Method::POST,
        length: None,
        ..get(b"/")
    };
    let op = |deadline| client::Operation::new(deadline, NonZeroUsize::MIN);
    let mut open = |request: &Request<'_>, op| client.send(request, &op, at(0)).unwrap().unwrap();
    let answered = open(&post, op(later()));
    let late = open(&get(b"/"), op(Deadline::at(at(1_000))));
    let idle = op(later()).with_body_idle(Duration::from_millis(500)).unwrap();
    let idle = open(&get(b"/"), idle);
    let [reset, waiting, above] = [(); 3].map(|()| open(&get(b"/"), op(later())));
    // What the client gives after a drive at `now`, which takes `bytes` of the server.
    let changed = |client: &mut client::Http2, bytes: Vec<u8>, now| {
        if !bytes.is_empty() {
            give(client, bytes);
        }
        client.drive(now).unwrap();
        let mut streams = Vec::new();
        client.changed(|stream| streams.push(stream));
        streams
    };
    changed(&mut client, Vec::new(), at(0));
    // The chunk passes the window of its stream, so the client waits for the server to take it.
    client
        .write(answered, &Lease::from(vec![0; 4 * FRAME + 1]), at(0))
        .unwrap();
    raw.input(take(&mut client));
    raw.connection.release(&mut raw.outbound, 1, 1 << 14).unwrap();
    assert_eq!(changed(&mut client, raw.output(), at(0)), [answered]);
    for (stream, status) in [(answered, b"103"), (answered, b"200"), (idle, b"200")] {
        let line = FieldLine::new(b":status", status);
        let id = u32::try_from(stream.id()).unwrap();
        raw.connection
            .headers(&mut raw.outbound, id, [line].into_iter(), false)
            .unwrap();
        assert_eq!(changed(&mut client, raw.output(), at(0)), [stream]);
    }
    for (part, end) in [(&b"part"[..], false), (b"", true)] {
        raw.connection
            .data(&mut raw.outbound, 1, Lease::from(part), end)
            .unwrap();
        raw.input(Vec::new());
        assert_eq!(changed(&mut client, raw.output(), at(0)), [answered]);
    }
    raw.connection
        .reset(&mut raw.outbound, u32::try_from(reset.id()).unwrap(), ErrorCode::CANCEL)
        .unwrap();
    assert_eq!(changed(&mut client, raw.output(), at(0)), [reset]);
    for (stream, now) in [(idle, 500), (late, 1_000)] {
        let next = Deadline::at(at(now));
        assert_matches!(client.wait(), Wait::Until { deadline: Some(deadline), .. } if deadline == next);
        assert_eq!(changed(&mut client, Vec::new(), at(now)), [stream]);
    }
    let mut goaway = vec![0, 0, 8, 0x7, 0, 0, 0, 0, 0];
    goaway.extend(u32::try_from(waiting.id()).unwrap().to_be_bytes());
    goaway.extend(ErrorCode::NO_ERROR.0.to_be_bytes());
    assert_eq!(changed(&mut client, goaway, at(1_000)), [above]);
    client.end_input();
    // The upload of the first request is still open.
    assert_eq!(changed(&mut client, Vec::new(), at(1_000)), [answered, waiting]);
    assert_eq!(changed(&mut client, Vec::new(), at(1_000)), []);
}

#[test]
fn each_early_hint_of_a_stream_comes_in_order_before_its_final_head() {
    let mut raw = Raw::new(Role::Server);
    let mut client = client::Http2::plain(CLIENT_LIMITS, clock(), &budget()).unwrap();
    let stream = client.send(&get(b"/"), later(), at(0)).unwrap().unwrap();
    raw.input(take(&mut client));
    let id = u32::try_from(stream.id()).unwrap();
    for (status, link, end) in [
        (&b"103"[..], &b"</a.css>"[..], false),
        (b"103", b"</b.js>", false),
        (b"200", b"</c>", true),
    ] {
        let lines = [(&b":status"[..], status), (b"link", link)].map(|(name, value)| FieldLine::new(name, value));
        raw.connection
            .headers(&mut raw.outbound, id, lines.into_iter(), end)
            .unwrap();
        raw.input(Vec::new());
    }
    give(&mut client, raw.output());
    for link in [&b"</a.css>"[..], b"</b.js>"] {
        assert_matches!(
            client.informational(stream, at(0)).unwrap(),
            Some(client::Informational::Head(head))
                if head.status().code() == 103 && head.fields().next().is_some_and(|field| field.value() == link)
        );
    }
    assert_matches!(client.informational(stream, at(0)).unwrap(), None);
    assert_eq!(client.response(stream, at(0)).unwrap().unwrap().status().code(), 200);
}
