//! The server on HTTP/1.1, over TCP and over TLS. The test is the binding: it moves the bytes of
//! the transport, and it makes the calls of the exchange as the handler. `tests/http2.rs` runs
//! these rules on HTTP/2. The rules: a finished
//! response is not a delivered one, a shutdown drains the exchange in flight and refuses new work,
//! the report keeps the first failure, and the linger after the last output is bounded.

#[cfg(feature = "http")]
mod counting;
#[cfg(all(feature = "hook", feature = "os-entropy"))]
mod events;

use core::num::NonZeroUsize;
use std::assert_matches;

use rsnetwork::body::{Outcome, Part, Read};
use rsnetwork::buffer::{Backing, Buffer as _, Lease, WriteLoan};
use rsnetwork::drive::{Blocked, Kind};
use rsnetwork::host::{Io as _, Wait};
use rsnetwork::message::Stream;
use rsnetwork::server::{Cleartext, Closed, Delivery, Http, Limits, Response};
use rsnetwork::time::Deadline;
use rsnetwork::value::{Field, Status};
// The TLS cases draw from the generator of the operating system: the `os-entropy` feature.
#[cfg(feature = "os-entropy")]
use {
    core::task::{Context, Waker},
    rsnetwork::client,
    rsnetwork::drive::{Inbound, Outbound, Received},
    rsnetwork::h1::{self, Framing},
    rsnetwork::host::Connection,
    rsnetwork::message::RequestHead,
    rsnetwork::tls::{Closure, Tls},
    rsnetwork::value::{Authority, Method, Target},
};

#[expect(dead_code, reason = "each test file uses some of the fixtures")]
mod fixtures;
#[cfg(feature = "os-entropy")]
use fixtures::{
    BODY, CLIENT_LIMITS, ENDPOINT, HEAD, TURN, get,
    tls::{TLS, client_config, server_config},
};
use fixtures::{SERVER_LIMITS, at, budget, clock, end_of, give, ok, own_regions, take};

/// The content of a full TLS record: 2^14 bytes (RFC 8446, section 5.1).
const RECORD: usize = 1 << 14;

fn plain() -> Http {
    Http::plain(SERVER_LIMITS, clock(), &budget()).unwrap()
}

#[cfg(feature = "os-entropy")]
fn tls(protocols: &[&[u8]]) -> Http {
    Http::tls(&server_config(protocols), (SERVER_LIMITS, TLS), clock(), &budget()).unwrap()
}

/// The TLS client of the core, which offers `protocols`.
#[cfg(feature = "os-entropy")]
fn tls_client(protocols: &[&[u8]]) -> client::Http1 {
    let config = client_config(protocols);
    client::Http1::tls(&config, "server.test", (CLIENT_LIMITS, TLS), clock(), &budget()).unwrap()
}

/// Gives `bytes` to the client as one read-only received region. The next call of the client
/// reads them.
#[cfg(feature = "os-entropy")]
fn give_client(client: &mut client::Http1, bytes: &[u8]) {
    let received = Received {
        region: Lease::from(bytes.to_vec()),
        endpoint: ENDPOINT,
        capacity: 1 << 20,
    };
    assert!(client.receive(received).is_ok(), "the client takes the bytes");
}

/// Moves the bytes between a TLS client and the server until the server gives a request head.
#[cfg(feature = "os-entropy")]
fn handshake(client: &mut client::Http1, server: &mut Http) -> (Stream, RequestHead) {
    assert!(client.send(&get(b"/"), Deadline::at(at(60_000)), at(0)).unwrap());
    for _ in 0..16 {
        while let Some(output) = client.output(&mut own_regions()) {
            give(server, output.region.bytes());
            client.ack(output.id, output.region.initialized()).unwrap();
        }
        if let Some(head) = server.request(at(0)).unwrap() {
            return head;
        }
        let bytes = take(server);
        give_client(client, &bytes);
        assert!(client.response(at(0)).unwrap().is_none(), "the response comes later");
    }
    panic!("the request did not reach the server");
}

/// Each TLS record in `bytes`, which holds whole records: its bytes.
#[cfg(feature = "os-entropy")]
fn records(mut bytes: &[u8]) -> Vec<&[u8]> {
    let mut records = Vec::new();
    while let [_, _, _, high, low, ..] = *bytes {
        let (record, rest) = bytes.split_at(5 + usize::from(u16::from_be_bytes([high, low])));
        records.push(record);
        bytes = rest;
    }
    records
}

/// A full data record of the body: a header, 2^14 bytes of content, its content type, and a
/// 16-byte tag.
#[cfg(feature = "os-entropy")]
fn full_record(record: &[u8]) -> bool {
    record.len() == 5 + RECORD + 1 + 16
}

/// NET Instrumentation Hook: each event of HTTP/1.1 over TLS comes once, at its code point. The
/// client queues its first request before the end of the TLS handshake, so its exchange opens
/// before its connection is established.
#[cfg(all(feature = "hook", feature = "os-entropy"))]
#[test]
fn each_hook_event_of_http1_over_tls_comes_once_at_its_code_point() {
    use rsnetwork::hook::{Direction, End, Event, Head};
    use rsnetwork::message::Version;
    events::record();
    let (mut client, mut server) = (tls_client(&[b"http/1.1"]), tls(&[b"http/1.1"]));
    let (stream, _) = handshake(&mut client, &mut server);
    assert!(server.respond(stream, &ok(Some(3)), at(0)).unwrap());
    server.write(stream, &Lease::from(&b"one"[..]), at(0)).unwrap();
    server.finish(stream, at(0)).unwrap();
    let bytes = take(&mut server);
    give_client(&mut client, &bytes);
    assert!(client.response(at(0)).unwrap().is_some());
    let mut region = WriteLoan::new(Vec::with_capacity(16));
    assert_matches!(
        client.collect(at(0), &mut region).unwrap(),
        rsnetwork::body::Collect::Complete(None)
    );
    // The client cancels the next exchange before its response, and closes.
    assert!(client.send(&get(b"/"), Deadline::at(at(60_000)), at(0)).unwrap());
    client.cancel();
    client.close(at(0)).unwrap();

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
    let (near, far) = (first(Direction::Sent), first(Direction::Received));
    let streams: Vec<Stream> = events::of(near)
        .iter()
        .filter_map(|event| match *event {
            Event::Opened { stream, .. } => Some(stream),
            _ => None,
        })
        .collect();
    let [one, two] = streams[..] else {
        panic!("the client opened two exchanges: {streams:?}")
    };
    assert_eq!((one.id(), two.id(), stream.id()), (1, 2, 1));
    let head = |connection, stream, head| Event::Head {
        connection,
        stream,
        head,
    };
    let request = |direction, fields| Head::Request {
        direction,
        method: Some(Method::GET),
        fields,
    };
    let response = |direction, fields| Head::Response {
        direction,
        status: Status::OK,
        fields,
    };
    let selected = |connection| Event::Selected {
        connection,
        version: Version::Http11,
    };
    // The server receives the `host` field and the client the `content-length` field, which the
    // other end writes from the authority and from the length.
    assert_eq!(
        events::of(near),
        [
            Event::Opened {
                connection: near,
                stream: one
            },
            head(near, one, request(Direction::Sent, 0)),
            Event::Established { connection: near },
            selected(near),
            head(near, one, response(Direction::Received, 1)),
            Event::Ended {
                connection: near,
                stream: one,
                end: End::Complete,
            },
            Event::Opened {
                connection: near,
                stream: two
            },
            head(near, two, request(Direction::Sent, 0)),
            Event::Reset {
                connection: near,
                stream: two
            },
            Event::Ended {
                connection: near,
                stream: two,
                end: End::Cancelled,
            },
            Event::Closed { connection: near },
        ]
    );
    assert_eq!(
        events::of(far),
        [
            Event::Established { connection: far },
            selected(far),
            Event::Opened {
                connection: far,
                stream
            },
            head(far, stream, request(Direction::Received, 1)),
            Event::Ended {
                connection: far,
                stream,
                end: End::Complete,
            },
            head(far, stream, response(Direction::Sent, 0)),
        ]
    );
}

/// NET Instrumentation Hook: each exchange gives one end, so a count of the exchanges in flight goes back to zero. The
/// wrong implementations that this test catches: a server that drains an unread body with no end, and a client whose
/// deadline gives no end.
#[cfg(all(feature = "hook", feature = "os-entropy"))]
#[test]
fn an_exchange_that_ends_before_its_body_gives_one_end_to_the_hook() {
    use rsnetwork::hook::{End, Event};
    events::record();
    // The handler answers before it reads the body.
    let mut server = plain();
    give(&mut server, b"POST / HTTP/1.1\r\nhost: a\r\ncontent-length: 3\r\n\r\n");
    let (stream, _) = server.request(at(0)).unwrap().expect("a request");
    assert!(server.respond(stream, &ok(Some(0)), at(0)).unwrap());
    server.close(stream);
    give(&mut server, b"one");
    assert!(server.request(at(0)).unwrap().is_none());
    // The deadline comes before the response.
    let mut client = client::Http1::plain(CLIENT_LIMITS, clock(), &budget()).unwrap();
    assert!(client.send(&get(b"/"), Deadline::at(at(1)), at(0)).unwrap());
    assert_eq!(client.response(at(1)).unwrap_err().kind(), Kind::Deadline);
    let all = events::all();
    let ends = all.iter().filter_map(|event| match *event {
        Event::Ended { end, .. } => Some(end),
        _ => None,
    });
    assert_eq!(ends.collect::<Vec<_>>(), [End::Cancelled; 2]);
}

#[test]
fn a_reset_after_the_handler_finished_gives_a_partial_delivery_apart_from_the_finish() {
    // Over TCP the count is exact: the transport accepts the head and 20,000 bytes of the body.
    let mut server = plain();
    give(&mut server, b"GET / HTTP/1.1\r\nhost: a\r\n\r\n");
    let (stream, _) = server.request(at(0)).unwrap().expect("a request");
    assert!(server.respond(stream, &ok(Some(4 * RECORD as u64)), at(0)).unwrap());
    for _ in 0..4 {
        server.write(stream, &Lease::from(vec![b'x'; RECORD]), at(0)).unwrap();
    }
    server.finish(stream, at(0)).unwrap();
    assert_eq!(
        server.delivery(stream),
        Some(Delivery::Sending {
            finished: true,
            accepted: 0
        })
    );
    let head = server.output(&mut own_regions()).unwrap();
    assert!(head.region.bytes().starts_with(b"HTTP/1.1 200 "));
    server.ack(head.id, head.region.initialized()).unwrap();
    let first = server.output(&mut own_regions()).unwrap();
    server.ack(first.id, RECORD).unwrap();
    let second = server.output(&mut own_regions()).unwrap();
    server.ack(second.id, 20_000 - RECORD).unwrap();
    assert_eq!(
        server.delivery(stream),
        Some(Delivery::Sending {
            finished: true,
            accepted: 20_000
        })
    );
    server.reset();
    assert_matches!(
        server.delivery(stream),
        Some(Delivery::Partial { finished: true, accepted: 20_000, error }) if error.kind() == Kind::Partial
    );
    assert_matches!(server.release(), Some(Closed { result: Err(error), .. }) if error.kind() == Kind::Partial);
}

#[cfg(feature = "os-entropy")]
#[test]
fn over_tls_a_partial_delivery_counts_only_the_records_whose_bytes_each_went() {
    // Over TLS a record counts when each of its bytes went: two full records and 100 bytes of the
    // third give the head and the body bytes of two records.
    let mut client = tls_client(&[b"http/1.1"]);
    let mut server = tls(&[b"http/1.1"]);
    let (stream, _) = handshake(&mut client, &mut server);
    assert!(server.respond(stream, &ok(Some(4 * RECORD as u64)), at(0)).unwrap());
    for _ in 0..4 {
        server.write(stream, &Lease::from(vec![b'x'; RECORD]), at(0)).unwrap();
    }
    server.finish(stream, at(0)).unwrap();
    let mut whole = 0;
    let prefix = 'send: loop {
        let output = server
            .output(&mut own_regions())
            .expect("the four written records have output");
        let end = server.admit(output.id).unwrap();
        let mut start = end - output.region.initialized() as u64;
        for record in records(output.region.bytes()) {
            if full_record(record) && whole == 2 {
                break 'send start + 100;
            }
            whole += usize::from(full_record(record));
            start += record.len() as u64;
        }
    };
    assert_matches!(server.delivery(stream), Some(Delivery::Sending { accepted: 0, .. }));
    server.accept_through(prefix).unwrap();
    let head = b"HTTP/1.1 200 \r\ncontent-length: 65536\r\n\r\n";
    let accepted = (2 * RECORD - head.len()) as u64;
    assert_eq!(
        server.delivery(stream),
        Some(Delivery::Sending {
            finished: true,
            accepted
        })
    );
    server.reset();
    assert_matches!(
        server.delivery(stream),
        Some(Delivery::Partial { finished: true, accepted: two, error })
            if two == accepted && error.kind() == Kind::Partial
    );
}

#[test]
fn a_complete_delivery_needs_each_byte_of_the_response() {
    let mut server = plain();
    give(&mut server, b"GET / HTTP/1.1\r\nhost: a\r\n\r\n");
    let (stream, _) = server.request(at(0)).unwrap().expect("a request");
    assert!(server.respond(stream, &ok(None), at(0)).unwrap());
    server.write(stream, &Lease::from(&b"hello"[..]), at(0)).unwrap();
    server.finish(stream, at(0)).unwrap();
    let mut bytes = Vec::new();
    while let Some(output) = server.output(&mut own_regions()) {
        bytes.extend_from_slice(output.region.bytes());
        assert_eq!(server.admit(output.id), Ok(bytes.len() as u64));
    }
    assert!(bytes.ends_with(b"5\r\nhello\r\n0\r\n\r\n"));
    assert_matches!(
        server.delivery(stream),
        Some(Delivery::Sending {
            finished: true,
            accepted: 0
        })
    );
    server.accept_through(bytes.len() as u64 - 1).unwrap();
    assert_matches!(
        server.delivery(stream),
        Some(Delivery::Sending {
            finished: true,
            accepted: 5
        })
    );
    server.accept_through(bytes.len() as u64).unwrap();
    assert_eq!(server.delivery(stream), Some(Delivery::Complete { accepted: 5 }));
}

/// A server that writes the next head over one that still has a reader gives a handler the request of another one.
#[test]
fn a_clone_of_a_head_keeps_its_request_after_the_head_came_back() {
    let http1 = [
        &b"GET /first HTTP/1.1\r\nhost: a\r\n\r\n"[..],
        b"GET /second HTTP/1.1\r\nhost: b\r\n\r\n",
    ];
    // The preface with empty SETTINGS, and then GET with an authority and a path that no table keeps.
    let http2 = [
        &b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0\0\0\x0d\x01\x05\0\0\0\x01\x82\x86\x01\x01a\x04\x06/first"[..],
        b"\0\0\x0e\x01\x05\0\0\0\x03\x82\x86\x01\x01b\x04\x07/second",
    ];
    for (cleartext, [first, second]) in [(Cleartext::Http1, http1), (Cleartext::Http2, http2)] {
        let limits = Limits {
            cleartext,
            ..SERVER_LIMITS
        };
        let mut server = Http::plain(limits, clock(), &budget()).unwrap();
        give(&mut server, first);
        let (stream, head) = server.request(at(0)).unwrap().unwrap();
        assert!(server.respond(stream, &ok(Some(0)), at(0)).unwrap());
        let reader = head.clone();
        server.recycle(head);
        server.close(stream);
        take(&mut server);
        give(&mut server, second);
        let (_, next) = server.request(at(0)).unwrap().unwrap();
        for (head, target, authority) in [(&reader, &b"/first"[..], &b"a"[..]), (&next, b"/second", b"b")] {
            assert_eq!(head.target().as_bytes(), target);
            assert_eq!(head.authority().unwrap().as_bytes(), authority);
        }
    }
}

#[test]
fn a_shutdown_drains_the_request_in_flight_and_refuses_the_one_that_the_application_did_not_see() {
    let mut server = plain();
    give(
        &mut server,
        b"GET /a HTTP/1.1\r\nhost: a\r\n\r\nGET /b HTTP/1.1\r\nhost: a\r\n\r\n",
    );
    let (stream, a) = server.request(at(0)).unwrap().expect("the first request");
    assert_eq!(a.target().as_bytes(), b"/a");
    assert!(server.respond(stream, &ok(Some(2)), at(0)).unwrap());
    server.write(stream, &Lease::from(&b"ok"[..]), at(0)).unwrap();
    server.finish(stream, at(0)).unwrap();
    // The second request waits for the delivery of the first response.
    assert!(server.request(at(0)).unwrap().is_none());
    server.shutdown(Deadline::at(at(1_000)), at(0)).unwrap();
    let bytes = take(&mut server);
    let (first, refusal) = bytes.split_at(bytes.windows(2).position(|pair| pair == b"ok").unwrap() + 2);
    assert!(first.starts_with(b"HTTP/1.1 200 "));
    assert!(refusal.starts_with(b"HTTP/1.1 503 "));
    assert!(refusal.windows(17).any(|line| line == b"connection: close"));
    assert_eq!(server.delivery(stream), Some(Delivery::Complete { accepted: 2 }));
    // The application never sees the second request. After the last output, the server lingers.
    assert!(server.request(at(0)).unwrap().is_none());
    assert_eq!(
        server.wait(),
        Wait::Linger {
            deadline: Deadline::at(at(1_000))
        }
    );
    server.end_input();
    assert_eq!(
        server.release(),
        Some(Closed {
            result: Ok(()),
            cleanup: None
        })
    );
}

/// After a shutdown, the client learns which requests the server did not process: from
/// `connection: close` on the response in flight, or from `503` for its next request, also when
/// the bytes of that request arrived and the engine did not read them yet.
#[test]
fn a_shutdown_tells_the_client_which_requests_the_server_did_not_process() {
    const PIPELINED: &[u8] = b"GET /a HTTP/1.1\r\nhost: a\r\n\r\nGET /b HTTP/1.1\r\nhost: a\r\n\r\n";
    let has_close = |bytes: &[u8]| bytes.windows(17).any(|line| line == b"connection: close");
    let ends = |server: &mut Http| {
        while server.release().is_none() {
            assert!(server.request(at(0)).unwrap().is_none());
            server.end_input();
        }
        server.release().map(|closed| closed.result)
    };

    // The head of the response in flight is out with no `close`: the next request gets 503.
    let mut server = plain();
    give(&mut server, PIPELINED);
    let (stream, _) = server.request(at(0)).unwrap().expect("the first request");
    assert!(server.respond(stream, &ok(Some(2)), at(0)).unwrap());
    server.write(stream, &Lease::from(&b"o"[..]), at(0)).unwrap();
    server.shutdown(Deadline::at(at(1_000)), at(0)).unwrap();
    server.write(stream, &Lease::from(&b"k"[..]), at(0)).unwrap();
    server.finish(stream, at(0)).unwrap();
    assert!(server.request(at(0)).unwrap().is_none());
    let bytes = take(&mut server);
    let (first, refusal) = bytes.split_at(bytes.windows(2).position(|pair| pair == b"ok").unwrap() + 2);
    assert!(
        first.starts_with(b"HTTP/1.1 200 ") && !has_close(first),
        "{}",
        first.escape_ascii()
    );
    assert!(
        refusal.starts_with(b"HTTP/1.1 503 ") && has_close(refusal),
        "{}",
        refusal.escape_ascii()
    );
    assert_eq!(ends(&mut server), Some(Ok(())));

    // The head of the response in flight is not out: it gets `close`, and nothing follows it.
    let mut server = plain();
    give(&mut server, PIPELINED);
    let (stream, _) = server.request(at(0)).unwrap().expect("the first request");
    server.shutdown(Deadline::at(at(1_000)), at(0)).unwrap();
    assert!(server.respond(stream, &ok(Some(2)), at(0)).unwrap());
    server.write(stream, &Lease::from(&b"ok"[..]), at(0)).unwrap();
    server.finish(stream, at(0)).unwrap();
    assert!(server.request(at(0)).unwrap().is_none());
    let bytes = take(&mut server);
    assert!(bytes.starts_with(b"HTTP/1.1 200 ") && has_close(&bytes) && bytes.ends_with(b"ok"));
    assert_eq!(ends(&mut server), Some(Ok(())));

    // No exchange in flight, and a head that arrived whole: it gets 503, and the application
    // never sees it.
    let mut server = plain();
    give(&mut server, b"GET /c HTTP/1.1\r\nhost: a\r\n\r\n");
    server.shutdown(Deadline::at(at(1_000)), at(0)).unwrap();
    assert!(server.request(at(0)).unwrap().is_none());
    let bytes = take(&mut server);
    assert!(
        bytes.starts_with(b"HTTP/1.1 503 ") && has_close(&bytes),
        "{}",
        bytes.escape_ascii()
    );
    assert_eq!(ends(&mut server), Some(Ok(())));

    // A part of a head gets no response.
    let mut server = plain();
    give(&mut server, b"GET /c HTT");
    server.shutdown(Deadline::at(at(1_000)), at(0)).unwrap();
    assert!(server.request(at(0)).unwrap().is_none());
    assert_eq!(take(&mut server), b"");
    assert_eq!(ends(&mut server), Some(Ok(())));
}

#[cfg(feature = "os-entropy")]
#[test]
fn over_tls_a_shutdown_sends_close_notify_before_the_linger() {
    // The peer is the client engine of the core over TLS, which the test drives explicitly.
    let budget = budget();
    let limit = NonZeroUsize::new(16).unwrap();
    let queues = || {
        (
            Inbound::new(limit, &budget).unwrap(),
            Outbound::new(limit, &budget).unwrap(),
        )
    };
    let (inbound, outbound) = queues();
    let engine = h1::Client::new(HEAD, BODY, TURN, &outbound, &budget).unwrap();
    let config = client_config(&[b"http/1.1"]);
    let layer = Tls::client(&config, "server.test", engine, (inbound, outbound), TLS, &budget).unwrap();
    let (inbound, outbound) = queues();
    let mut peer = Connection::new(layer, inbound, outbound, Some(clock())).unwrap();
    let (engine, plaintext) = peer.parts().0.parts();
    let (target, authority) = (Target::new(b"/").unwrap(), Authority::new(b"server.test").unwrap());
    let head = Backing::from(Vec::with_capacity(256));
    engine
        .request(plaintext, Method::GET, target, authority, &[], Framing::Length(0), head)
        .unwrap();
    engine.finish(plaintext).unwrap();
    let mut server = tls(&[b"http/1.1"]);
    let exchange = |peer: &mut Connection<Tls<h1::Client>>, server: &mut Http| {
        while peer.drive(Some(at(0))).unwrap().is_some() {}
        while let Some(output) = peer.output(&mut own_regions()) {
            give(server, output.region.bytes());
            peer.ack(output.id, output.region.initialized()).unwrap();
        }
        let head = server.request(at(0)).unwrap();
        let received = Received {
            region: Lease::from(take(server)),
            endpoint: ENDPOINT,
            capacity: 1 << 20,
        };
        peer.receive(received).unwrap();
        head
    };
    let request = (0..8).find_map(|_| exchange(&mut peer, &mut server));
    let (stream, _) = request.expect("the request reached the server");
    server.shutdown(Deadline::at(at(1_000)), at(0)).unwrap();
    assert!(server.respond(stream, &ok(Some(2)), at(0)).unwrap());
    server.write(stream, &Lease::from(&b"ok"[..]), at(0)).unwrap();
    server.finish(stream, at(0)).unwrap();
    assert!(exchange(&mut peer, &mut server).is_none());
    while peer.drive(Some(at(0))).unwrap().is_some() {}
    // The transport did not end: the close_notify of the server ended the input of the client.
    assert_eq!(peer.parts().0.closure(), Some(Closure::Notified));
    assert!(server.request(at(0)).unwrap().is_none());
    assert_matches!(server.wait(), Wait::Linger { .. });
}

#[test]
fn a_failed_drain_keeps_the_original_failure() {
    let mut server = plain();
    // A field line with no colon: the server refuses the request with 400 and ends.
    give(&mut server, b"GET / HTTP/1.1\r\nhost: a\r\nbad\r\n\r\n");
    assert!(server.request(at(0)).unwrap().is_none());
    server.shutdown(Deadline::at(at(100)), at(0)).unwrap();
    // The client reads nothing, so the 400 response does not go before the deadline.
    assert!(server.request(at(50)).unwrap().is_none());
    assert!(server.release().is_none());
    assert!(server.request(at(100)).unwrap().is_none());
    let closed = server.release().expect("the shutdown deadline ends the connection");
    assert_matches!(closed.result, Err(error) if error.kind() == Kind::Malformed);
    assert_matches!(closed.cleanup, Some(error) if error.kind() == Kind::Deadline);
    assert!(!server.outstanding().is_empty(), "the 400 response did not go");
}

/// A response that no buffer of a transport holds whole: 16 MiB.
const LARGE: usize = 1 << 24;

/// A server over TCP and one over TLS, each with a whole response of [`LARGE`] bytes to send.
fn large_responses() -> Vec<(Http, Stream)> {
    let mut server = plain();
    give(&mut server, b"GET / HTTP/1.1\r\nhost: a\r\n\r\n");
    let (stream, _) = server.request(at(0)).unwrap().expect("a request");
    let mut servers = vec![(server, stream)];
    #[cfg(feature = "os-entropy")]
    {
        let mut server = tls(&[b"http/1.1"]);
        let (stream, _) = handshake(&mut tls_client(&[b"http/1.1"]), &mut server);
        servers.push((server, stream));
    }
    for (server, stream) in &mut servers {
        assert!(server.respond(*stream, &ok(Some(LARGE as u64)), at(0)).unwrap());
        server.write(*stream, &Lease::from(vec![b'x'; LARGE]), at(0)).unwrap();
        server.finish(*stream, at(0)).unwrap();
    }
    servers
}

/// The transport takes at most `room` bytes of the output of `server`.
fn take_part(server: &mut Http, mut room: usize) {
    while room > 0
        && let Some(output) = server.output(&mut own_regions())
    {
        let taken = room.min(output.region.initialized());
        server.ack(output.id, taken).unwrap();
        room -= taken;
    }
}

/// A client that asks for a large body and then does not read holds its connection and the body. The end of the
/// output timeout frees both.
#[test]
fn a_client_that_takes_no_byte_for_the_output_timeout_loses_its_connection() {
    for (mut server, stream) in large_responses() {
        take_part(&mut server, 100_000);
        // The server sees at its next call that the transport took bytes: the time starts again.
        assert!(server.request(at(1_000)).unwrap().is_none());
        assert_eq!(end_of(&mut server, at(1_000)), at(61_000));
        assert_matches!(server.release(), Some(Closed { result: Err(error), .. }) if error.kind() == Kind::Deadline);
        assert_matches!(
            server.delivery(stream),
            Some(Delivery::Partial { finished: true, error, .. }) if error.kind() == Kind::Deadline
        );
    }
}

/// The wrong implementation that this test catches: a time that starts at the head of the response, which cuts
/// each long download.
#[test]
fn a_client_that_takes_a_part_in_each_half_of_the_output_timeout_gets_the_whole_response() {
    for (mut server, stream) in large_responses() {
        for part in 1..=17 {
            take_part(&mut server, 1 << 20);
            assert!(server.request(at(30_000 * part)).unwrap().is_none());
            assert!(server.release().is_none(), "the connection ended after part {part}");
        }
        assert_eq!(
            server.delivery(stream),
            Some(Delivery::Complete { accepted: LARGE as u64 })
        );
    }
}

#[test]
fn the_linger_discards_late_bytes_and_ends_at_the_end_of_input_its_bytes_or_its_time() {
    // The server answers 413 and does not read the body, which is longer than the drain, so the
    // connection closes after the response.
    let closing = || {
        let mut server = plain();
        give(
            &mut server,
            b"POST / HTTP/1.1\r\nhost: a\r\ncontent-length: 100000\r\n\r\nfirst bytes",
        );
        let (stream, _) = server.request(at(0)).unwrap().expect("a request");
        let too_large = Response {
            status: Status::new(413).unwrap(),
            fields: &[],
            length: Some(0),
        };
        assert!(server.respond(stream, &too_large, at(0)).unwrap());
        assert!(server.request(at(0)).unwrap().is_none());
        // The linger starts after the last output.
        assert_matches!(
            server.wait(),
            Wait::Until {
                blocked: Blocked::Output,
                ..
            }
        );
        let response = take(&mut server);
        assert!(response.windows(17).any(|line| line == b"connection: close"));
        assert!(server.request(at(10)).unwrap().is_none());
        assert_eq!(
            server.wait(),
            Wait::Linger {
                deadline: Deadline::at(at(1_010))
            }
        );
        give(&mut server, [b'x'; 600]);
        assert!(server.release().is_none(), "the linger discards bytes within its limit");
        server
    };
    let mut ended = closing();
    ended.end_input();
    assert_eq!(ended.release().map(|closed| closed.result), Some(Ok(())));

    let mut flooded = closing();
    give(&mut flooded, [b'x'; 401]);
    assert_eq!(flooded.release().map(|closed| closed.result), Some(Ok(())));

    let mut slow = closing();
    assert!(slow.request(at(1_009)).unwrap().is_none());
    assert!(slow.release().is_none());
    assert!(slow.request(at(1_010)).unwrap().is_none());
    assert_eq!(slow.release().map(|closed| closed.result), Some(Ok(())));
}

#[test]
fn a_request_that_waits_for_100_continue_gets_it_at_the_first_read_of_its_body() {
    let mut server = plain();
    give(
        &mut server,
        b"POST / HTTP/1.1\r\nhost: a\r\ncontent-length: 2\r\nexpect: 100-continue\r\n\r\n",
    );
    let (stream, _) = server.request(at(0)).unwrap().expect("a request");
    assert!(
        take(&mut server).is_empty(),
        "no 100 before the application reads the body"
    );
    let mut region = WriteLoan::new(Backing::from(Vec::with_capacity(16)));
    assert_matches!(server.read_into(stream, at(0), &mut region).unwrap(), Read::Wait);
    assert_eq!(take(&mut server), b"HTTP/1.1 100 Continue\r\n\r\n");
    give(&mut server, b"ok");
    assert_matches!(server.read_into(stream, at(0), &mut region).unwrap(), Read::Bytes(2));
    assert_matches!(
        server.read_into(stream, at(0), &mut region).unwrap(),
        Read::Done(Outcome::Complete(_))
    );
}

#[test]
fn a_response_before_the_100_refuses_the_body_and_its_read_ends_cancelled() {
    // RFC 9110, section 10.1.1: with no 100, the client need not send the body, so a reader that
    // waited for it would wait for ever, and the response with it.
    let mut server = plain();
    give(
        &mut server,
        b"POST /echo HTTP/1.1\r\nhost: a\r\ntransfer-encoding: chunked\r\nexpect: 100-continue\r\n\r\n",
    );
    let (stream, _) = server.request(at(0)).unwrap().expect("a request");
    let streamed = Response {
        status: Status::OK,
        fields: &[],
        length: None,
    };
    assert!(server.respond(stream, &streamed, at(0)).unwrap());
    assert_matches!(server.next(stream, at(0)).unwrap(), Some(Part::End(Outcome::Cancelled)));
    assert_eq!(
        take(&mut server),
        b"HTTP/1.1 200 \r\nconnection: close\r\ntransfer-encoding: chunked\r\n\r\n"
    );
}

#[test]
fn an_accept_before_the_response_sends_100_and_the_body_comes_after_the_head() {
    // An echo responds before it reads its body: the accept asks for the body first, so the
    // client sends it, and the connection persists.
    let mut server = plain();
    give(
        &mut server,
        b"POST /echo HTTP/1.1\r\nhost: a\r\ntransfer-encoding: chunked\r\nexpect: 100-continue\r\n\r\n",
    );
    let (stream, _) = server.request(at(0)).unwrap().expect("a request");
    assert!(server.accept(stream, at(0)).unwrap());
    let streamed = Response {
        status: Status::OK,
        fields: &[],
        length: None,
    };
    assert!(server.respond(stream, &streamed, at(0)).unwrap());
    assert_eq!(
        take(&mut server),
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 \r\ntransfer-encoding: chunked\r\n\r\n"
    );
    give(&mut server, b"2\r\nok\r\n0\r\n\r\n");
    assert_matches!(server.next(stream, at(0)).unwrap(), Some(Part::Data(data)) if data.bytes() == b"ok");
    assert_matches!(
        server.next(stream, at(0)).unwrap(),
        Some(Part::End(Outcome::Complete(None)))
    );
}

#[cfg(feature = "http")]
#[test]
fn http_conversion_keeps_wire_targets_repeated_values_and_received_backing() {
    use rsnetwork::http::{Adapter, OriginalTarget, Uri, header};
    let adapter = Adapter::new(HEAD, &budget());
    let mut server = plain();
    give(
        &mut server,
        b"mIx-Verb /p%2f//?x=&x=%2F HTTP/1.1\r\nHost: a.test\r\nAccept: first\r\nACCEPT: \x81\r\n\r\n",
    );
    let (stream, head) = server.request(at(0)).unwrap().unwrap();
    let value = head.fields().nth(1).unwrap().value();
    let (request, allocs) = counting::allocations(|| adapter.request(&head, stream).unwrap());
    assert_eq!(allocs, 4, "one shared owner, two map arrays, and one extra-value array");
    assert_eq!(request.headers()[header::ACCEPT].as_bytes().as_ptr(), value.as_ptr());
    drop(head);
    assert!(request.extensions().get::<OriginalTarget>().is_none());
    let native = adapter.native_request(&request, Some(0)).unwrap();
    let head = native.head();
    assert_eq!(head.method.as_bytes(), b"mIx-Verb");
    assert_eq!(head.target.as_bytes(), b"/p%2f//?x=&x=%2F");
    assert_eq!(head.authority.as_bytes(), b"a.test");
    assert_eq!(
        head.fields.iter().map(Field::value).collect::<Vec<_>>(),
        [b"first".as_slice(), &[0x81]]
    );

    let mut server = plain();
    give(
        &mut server,
        b"GET HTTP://Example.test HTTP/1.1\r\nHost: Example.test\r\n\r\n",
    );
    let handler = |mut request: rsnetwork::http::Request<_>| {
        assert_eq!(
            request
                .extensions()
                .get::<OriginalTarget>()
                .unwrap()
                .target()
                .as_bytes(),
            b"HTTP://Example.test"
        );
        assert_eq!(
            adapter.native_request(&request, None).unwrap().head().target.as_bytes(),
            b"HTTP://Example.test"
        );
        *request.uri_mut() = Uri::from_static("http://EXAMPLE.test/replaced?");
        assert_eq!(
            adapter.native_request(&request, None).unwrap().head().target.as_bytes(),
            b"http://EXAMPLE.test/replaced?"
        );
        core::future::ready(Ok(rsnetwork::http::Response::new(())))
    };
    assert!(server.mount(&adapter, &handler, at(0)).unwrap().is_some());
}

#[test]
fn a_response_call_after_a_malformed_request_body_gives_the_failure_of_the_connection() {
    for answered in [false, true] {
        let mut server = plain();
        give(
            &mut server,
            b"POST / HTTP/1.1\r\nhost: a\r\ntransfer-encoding: chunked\r\n\r\nno size\r\n",
        );
        let (stream, _) = server.request(at(0)).unwrap().expect("the head arrived");
        if answered {
            assert!(server.respond(stream, &ok(None), at(0)).unwrap());
        }
        assert_matches!(server.next(stream, at(0)).unwrap(), Some(Part::End(Outcome::Malformed)));
        let call = if answered {
            server.write(stream, &Lease::from(&b"data"[..]), at(0))
        } else {
            server.respond(stream, &ok(None), at(0)).map(drop)
        };
        assert_matches!(call, Err(error) if error.kind() == Kind::Malformed);
    }
}

#[test]
fn a_reset_inside_the_request_body_ends_it_reset_not_truncated() {
    let mut server = plain();
    give(
        &mut server,
        b"POST / HTTP/1.1\r\nhost: a\r\ncontent-length: 10\r\n\r\nfour",
    );
    let (stream, _) = server.request(at(0)).unwrap().expect("a request");
    let mut region = WriteLoan::new(Backing::from(Vec::with_capacity(16)));
    assert_matches!(server.read_into(stream, at(0), &mut region).unwrap(), Read::Bytes(4));
    server.reset();
    assert_matches!(
        server.read_into(stream, at(0), &mut region).unwrap(),
        Read::Done(Outcome::Reset(None))
    );
    assert_matches!(server.release(), Some(Closed { result: Err(error), .. }) if error.kind() == Kind::Partial);
}

#[cfg(feature = "os-entropy")]
#[test]
fn over_tls_the_head_timeout_bounds_the_handshake() {
    let mut server = tls(&[b"http/1.1"]);
    assert!(server.request(at(0)).unwrap().is_none());
    // A part of a record header, and then nothing.
    give(&mut server, [22, 3, 1]);
    assert!(server.request(at(4_999)).unwrap().is_none());
    assert!(server.release().is_none());
    assert!(server.request(at(5_000)).unwrap().is_none());
    assert_matches!(server.release(), Some(Closed { result: Err(error), .. }) if error.kind() == Kind::Deadline);
}

/// Over TLS, a head comes in two records while another owner holds the budget. The connection lends
/// the wait of its HTTP engine, and a turn after the release goes on with no new input.
#[cfg(feature = "os-entropy")]
#[test]
fn over_tls_a_head_in_two_records_waits_for_a_full_budget_and_goes_on_after_a_release() {
    let memory = budget();
    let config = server_config(&[b"http/1.1"]);
    let mut server = Http::tls(&config, (SERVER_LIMITS, TLS), clock(), &memory).unwrap();
    let limits = rsnetwork::tls::StreamLimits {
        tls: TLS,
        queue: SERVER_LIMITS.queue,
        handshake_timeout: None,
    };
    let config = client_config(&[b"http/1.1"]);
    let mut client = rsnetwork::tls::Stream::connect(&config, "server.test", limits, clock(), &budget()).unwrap();
    // Moves the records each way until neither end has one. The host pays for the received regions,
    // as each binding does, so TLS opens a record in place.
    let run = |client: &mut rsnetwork::tls::Stream, server: &mut Http| loop {
        client.drive(at(0)).unwrap();
        while let Some(output) = client.output(&mut own_regions()) {
            let region = Backing::from(output.region.bytes().to_vec());
            server.received(region, ENDPOINT, 1 << 20).unwrap();
            client.ack(output.id, output.region.initialized()).unwrap();
        }
        let request = server.request(at(0)).unwrap();
        let bytes = take(server);
        if bytes.is_empty() {
            return request;
        }
        let received = Received {
            region: Lease::from(bytes),
            endpoint: ENDPOINT,
            capacity: 1 << 20,
        };
        assert!(client.receive(received).is_ok(), "the client takes the bytes");
    };
    assert!(run(&mut client, &mut server).is_none());
    let held = memory.reserve(memory.available()).unwrap();
    for part in [&b"GET / HTTP/1.1\r\n"[..], b"Host: server.test\r\n\r\n"] {
        client.write(&Lease::from(part), at(0)).unwrap();
        assert!(run(&mut client, &mut server).is_none());
    }
    let mut cx = Context::from_waker(Waker::noop());
    let wait = server.capacity_wait().expect("the head waits for capacity");
    assert!(wait.poll(&mut cx).is_pending());
    drop(held);
    assert!(wait.poll(&mut cx).is_ready());
    assert!(server.request(at(0)).unwrap().is_some());
}

/// Two servers in a TLS handshake, and one with a part of a request head over TCP, wait for one
/// budget. The units of one step of a handshake pay for the step of each server, one after the
/// other: a server uses the units that its wait got, and gives them back.
#[cfg(feature = "os-entropy")]
#[test]
fn two_handshakes_and_a_head_that_wait_for_one_budget_go_on_in_the_order_of_their_waits() {
    let memory = budget();
    let config = server_config(&[b"http/1.1"]);
    let tls = || Http::tls(&config, (SERVER_LIMITS, TLS), clock(), &memory).unwrap();
    let mut servers = [tls(), tls(), Http::plain(SERVER_LIMITS, clock(), &memory).unwrap()];
    let mut held = memory.reserve(memory.available()).unwrap();
    let hello = tls_client(&[b"http/1.1"]).output(&mut own_regions()).unwrap().region;
    let parts = [hello.bytes(), hello.bytes(), b"GET / HTTP/1.1\r\n"];
    let mut needs = [0; 3];
    for ((server, part), need) in servers.iter_mut().zip(parts).zip(&mut needs) {
        // The engine can write to this region, so it needs none of its own from the full budget.
        server
            .received(Backing::from(part.to_vec()), ENDPOINT, 1 << 20)
            .unwrap();
        assert!(server.request(at(0)).unwrap().is_none());
        let Wait::Until {
            blocked: Blocked::Capacity(units),
            ..
        } = server.wait()
        else {
            panic!("the server waits for {:?}", server.wait());
        };
        *need = units;
    }
    let ready = |servers: &mut [Http; 3]| {
        let mut cx = Context::from_waker(Waker::noop());
        servers
            .each_mut()
            .map(|server| server.capacity_wait().is_none_or(|wait| wait.poll(&mut cx).is_ready()))
    };
    assert_eq!(ready(&mut servers), [false; 3]);
    let [handshake, _, head] = needs;
    // The units are enough for the head, which waits behind the handshakes.
    drop(held.split(head).unwrap());
    assert_eq!(ready(&mut servers), [false; 3]);
    drop(held.split(handshake - head).unwrap());
    for (index, given) in [[true, false, false], [true, true, false]].into_iter().enumerate() {
        assert_eq!(ready(&mut servers), given);
        assert!(servers[index].request(at(0)).unwrap().is_none());
        assert!(
            !take(&mut servers[index]).is_empty(),
            "server {index} sends its first flight"
        );
    }
    assert_eq!(ready(&mut servers), [true; 3]);
    give(&mut servers[2], b"Host: server.test\r\n\r\n");
    assert!(servers[2].request(at(0)).unwrap().is_some());
}

#[cfg(feature = "os-entropy")]
#[test]
fn over_tls_a_client_that_selects_another_protocol_ends_the_server() {
    let mut client = tls_client(&[b"spdy/3.1"]);
    let mut server = tls(&[b"spdy/3.1", b"http/1.1"]);
    assert!(client.send(&get(b"/"), Deadline::at(at(60_000)), at(0)).unwrap());
    for _ in 0..8 {
        while let Some(output) = client.output(&mut own_regions()) {
            give(&mut server, output.region.bytes());
            client.ack(output.id, output.region.initialized()).unwrap();
        }
        assert!(server.request(at(0)).unwrap().is_none(), "the server takes no request");
        if server.release().is_some() {
            break;
        }
        let bytes = take(&mut server);
        give_client(&mut client, &bytes);
        // The client refuses the protocol too.
        if let Err(error) = client.response(at(0)) {
            assert_eq!(error.kind(), Kind::Unsupported);
        }
    }
    assert_matches!(server.release(), Some(Closed { result: Err(error), .. }) if error.kind() == Kind::Unsupported);
}

/// A client that refuses the certificate of the server and drops resets the connection with no
/// alert (N131). The handshake did not complete, so the server ends with the failure of a reset
/// as with the failure of an end of input, each with its reason, and not cleanly.
#[cfg(feature = "os-entropy")]
#[test]
fn over_tls_a_reset_or_an_end_before_the_handshake_completed_ends_the_server_with_its_failure() {
    for (reset, reason) in [
        (true, "the transport reset before the TLS handshake completed"),
        (false, "the transport ended before the TLS handshake completed"),
    ] {
        let mut client = tls_client(&[b"http/1.1"]);
        let mut server = tls(&[b"http/1.1"]);
        assert!(client.send(&get(b"/"), Deadline::at(at(60_000)), at(0)).unwrap());
        // The ClientHello reaches the server, which answers with its flight.
        while let Some(output) = client.output(&mut own_regions()) {
            give(&mut server, output.region.bytes());
            client.ack(output.id, output.region.initialized()).unwrap();
        }
        assert!(server.request(at(0)).unwrap().is_none());
        assert!(!take(&mut server).is_empty(), "the server sent its flight");
        if reset {
            server.reset();
        } else {
            server.end_input();
        }
        let _ended = server.request(at(0));
        assert_matches!(
            server.release(),
            Some(Closed { result: Err(error), .. }) if (error.kind(), error.reason()) == (Kind::Partial, reason),
            "reset: {reset}"
        );
    }
}

/// Response trailers wait for a place in a full output queue (N214). The test holds the
/// acknowledgements, so the queue stays full. Each chunk of a body takes three entries (its size
/// line, its data, and its CRLF) and the trailer section one, so a queue of 15 entries is full
/// when a write refuses with `Kind::Overload`: the trailer call then gives `false`. After the
/// transport accepted the output, it gives `true`, and the bytes are each part and then the last
/// chunk with the trailer section (RFC 9112, section 7.1.2).
#[test]
fn over_http1_response_trailers_wait_for_a_place_in_a_full_output_queue() {
    let limits = Limits {
        queue: NonZeroUsize::new(15).unwrap(),
        ..SERVER_LIMITS
    };
    let mut server = Http::plain(limits, clock(), &budget()).unwrap();
    give(&mut server, b"GET / HTTP/1.1\r\nhost: a\r\n\r\n");
    let (stream, _) = server.request(at(0)).unwrap().expect("a request");
    assert!(server.respond(stream, &ok(None), at(0)).unwrap());
    take(&mut server);
    let part = Lease::from(vec![b'b'; 1000]);
    let mut parts = 0;
    loop {
        match server.write(stream, &part, at(0)) {
            Ok(()) => parts += 1,
            Err(error) if error.kind() == Kind::Overload => break,
            Err(error) => panic!("{error}"),
        }
        assert!(parts < 1000, "the output queue is never full");
    }
    let trailers = [Field::new(b"x-response", b"done").unwrap()];
    let first = server.finish_with_trailers(stream, &trailers, at(0));
    assert_eq!(first.map_err(|error| error.kind()), Ok(false), "the trailers wait");
    let mut sent = take(&mut server);
    let second = server.finish_with_trailers(stream, &trailers, at(0));
    assert_eq!(second.map_err(|error| error.kind()), Ok(true));
    sent.extend(take(&mut server));
    assert_eq!(sent.iter().filter(|&&byte| byte == b'b').count(), parts * 1000);
    assert!(sent.ends_with(b"\r\n0\r\nx-response: done\r\n\r\n"), "{sent:?}");
}
