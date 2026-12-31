//! The memory of an idle connection. A connection charges each of its tables and regions at its
//! admission. It takes their memory when an exchange needs it, and gives it back 1 s after the last
//! exchange. So an idle connection takes the same memory for each of its limits.
#![cfg(feature = "os-entropy")]

mod charges;
#[expect(dead_code, reason = "the test reads the live heap, and counts no allocation")]
mod counting;
#[expect(dead_code, reason = "each test file uses some of the fixtures")]
mod fixtures;
#[expect(dead_code, reason = "the QUIC suites share the path and its impairment profiles")]
mod quic_path;

/// The datagrams of each pair move in memory.
type Net = quic_path::Memory;

use core::slice::from_mut;
use core::time::Duration;
use std::assert_matches;

use charges::{CLIENT_END, EXCESS, SERVER_END, budget, owned};
use fixtures::{CLIENT_LIMITS, HEAD, SERVER_LIMITS, at, clock, get, give, later, ok, received, take};
use quic_path::{Link, Pair, Setup, driven_at, give_at, ms, region, run_together, sent_at};
use rsnetwork::buffer::Lease;
use rsnetwork::client;
use rsnetwork::host::{Io as _, Wait};
use rsnetwork::quic::Event;
use rsnetwork::quic::frame::Direction;
use rsnetwork::server::{Cleartext, Http, Http3, Limits};
use rsnetwork::time::Instant;
use rsnetwork::{h1, h3, qpack};

/// The heap of a server: at its admission, at most during its exchanges, and 1 s after them.
#[derive(Debug)]
struct Heap {
    admitted: u64,
    busy: u64,
    idle: u64,
}

impl Heap {
    fn now() -> u64 {
        counting::LIVE.get()[SERVER_END]
    }

    /// What `server` holds, and the calls before it: `busy` is the most heap that they saw.
    fn of<T>(admitted: u64, busy: u64, server: T) -> Self {
        let before = Self::now();
        drop(server);
        let idle = before - Self::now();
        Self { admitted, busy, idle }
    }
}

/// Runs a server over TCP with `limits`, which gets the requests of `input` at once.
fn tcp(limits: Limits, input: &[u8]) -> Heap {
    let input = received(input);
    let budget = budget(SERVER_END, 1 << 24);
    counting::CHECK.set(Some(charges::check));
    let mut server = owned(SERVER_END, || Http::plain(limits, clock(), &budget).unwrap());
    let (admitted, mut busy) = (Heap::now(), 0);
    owned(SERVER_END, || {
        server.receive(input).unwrap();
        while let Some((stream, head)) = server.request(at(0)).unwrap() {
            assert!(server.respond(stream, &ok(None), at(0)).unwrap());
            server.write(stream, &Lease::from(&b"body"[..]), at(0)).unwrap();
            server.finish(stream, at(0)).unwrap();
            server.recycle(head);
            server.close(stream);
            busy = busy.max(Heap::now());
        }
    });
    while !take(&mut server).is_empty() {
        owned(SERVER_END, || server.advance(at(0)).unwrap());
    }
    assert_matches!(server.wait(), Wait::Until { deadline: Some(rest), .. } if rest.instant() == at(1000));
    owned(SERVER_END, || server.advance(at(1000)).unwrap());
    counting::CHECK.set(None);
    assert_eq!(EXCESS.get(), [0; 2], "the charge pays for each allocation");
    Heap::of(admitted, busy, server)
}

/// Runs an HTTP/3 server that gets `requests` requests at once, its limit, and again after its rest. The
/// second burst takes the charge of the first. Gives also what the QUIC connection holds after the rest.
fn http3(requests: usize) -> (Heap, u64) {
    let mut pair = owned(SERVER_END, || Pair::build(Setup::default(), usize::MAX, b"h3"));
    let default = h3::Limits::default();
    // The list of the blocked streams has a limit of its own.
    let decoder = qpack::Limits {
        blocked_streams: 1,
        ..default.decoder
    };
    let limits = h3::Limits {
        requests,
        decoder,
        ..default
    };
    let (budget, before) = (budget(SERVER_END, 1 << 24), Heap::now());
    let mut server = owned(SERVER_END, || {
        Http3::new(&mut pair.server, limits, 0, ms(0).domain(), &budget).unwrap()
    });
    let (admitted, mut busy, mut free) = (Heap::now() - before, 0, None);
    // The control stream of the client with empty SETTINGS, and GET https://a/ on each stream.
    let control = pair.open(Direction::Unidirectional);
    pair.client.send(control, Lease::from(&b"\0\x04\0"[..]), false).unwrap();
    for start in [0, 2000] {
        // The last ACK of the client waits for 20 ms, and so does the ACK of the credit for new streams.
        let [mut now, end, quiet, rest] = [0, 20, 40, 1040].map(|time| ms(start + time));
        let mut waits = [end, quiet].into_iter();
        for _ in 0..requests {
            let stream = pair.open(Direction::Bidirectional);
            let get = Lease::from(&b"\x01\x08\0\0\xd1\xd7\xc1\x50\x01a"[..]);
            pair.client.send(stream, get, true).unwrap();
        }
        let mut answers = 0;
        loop {
            driven_at(&mut pair.client, now);
            let up = sent_at(&mut pair.client, now);
            let down = owned(SERVER_END, || sent_at(&mut pair.server, now));
            if up.is_empty() && down.is_empty() {
                let Some(next) = waits.next() else { break };
                now = next;
            }
            for datagram in down {
                let events = give_at(&mut pair.client, &datagram, now);
                answers += events
                    .iter()
                    .filter(|e| matches!(e, Event::Stream { end: true, .. }))
                    .count();
            }
            for datagram in up {
                for event in owned(SERVER_END, || give_at(&mut pair.server, &datagram, now)) {
                    owned(SERVER_END, || server.event(&mut pair.server, event, now).unwrap());
                }
            }
            owned(SERVER_END, || {
                while let Some((stream, head)) = server.request(&mut pair.server, now).unwrap() {
                    assert!(server.respond(&mut pair.server, stream, &ok(Some(0)), now).unwrap());
                    server.recycle(head);
                    server.close(stream);
                    busy = busy.max(Heap::now() - before);
                }
            });
        }
        assert_eq!(answers, requests);
        let charged = pair.server_budget.available();
        assert_eq!(server.deadline().map(|rest| rest.instant()), Some(ms(start + 1020)));
        owned(SERVER_END, || {
            assert!(driven_at(&mut pair.server, now).is_empty());
            server.drive(&mut pair.server, rest).unwrap();
            assert!(driven_at(&mut pair.server, rest).is_empty());
        });
        assert_eq!(pair.server_budget.available(), charged, "a rest changes no charge");
        assert_eq!(
            *free.get_or_insert(charged),
            charged,
            "the second burst takes the charge of the first"
        );
    }
    (Heap::of(admitted, busy, server), Heap::of(0, 0, pair.server).idle)
}

/// Runs a QUIC connection whose server sends `bytes` bytes on each of two streams, with a rest after each.
/// The client first reads nothing for longer than the delay of a rest. Then the path drops half of the
/// datagrams for one round trip, and all of them for longer than that delay. Gives the charge and the heap
/// of the server, and those of the client.
fn quic(bytes: usize) -> [(u64, u64); 2] {
    let link = Link {
        delay: Duration::from_millis(10),
        ..Link::default()
    };
    owned(SERVER_END, || {
        let mut pair = Pair::with(Setup {
            up: link.clone(),
            down: link,
            ..Setup::default()
        });
        let later = |at: Instant, ms| at.checked_add(Duration::from_millis(ms)).unwrap();
        let charged = |pair: &Pair| [&pair.server_budget, &pair.client_budget].map(|b| b.bound() - b.available());
        let mut at = ms(0);
        for _ in 0..2 {
            let stream = pair.server.open(Direction::Unidirectional).unwrap().unwrap();
            pair.server.send(stream, region(0, bytes), true).unwrap();
            let (reads, mut next) = (later(at, 1500), at);
            while next.as_nanos() < reads.as_nanos() {
                pair.run_at(next, |_| false);
                next = pair.next(next).unwrap();
            }
            at = reads;
            let unread = pair.at_client.bytes(stream) as u64;
            pair.client.release(stream, unread).unwrap();
            for (loss, time) in [(0, 20), (500, 20), (1000, 1500), (0, 0)] {
                pair.down.loss_per_mille = loss;
                run_together(from_mut(&mut pair), at, later(at, time));
                at = later(at, time);
            }
            at = pair.run_until(at, |pair| pair.at_client.complete(stream, bytes));
            // The last acknowledgements arrive. The next steps are only at the deadlines of the turns.
            let quiet = later(at, 500);
            run_together(from_mut(&mut pair), at, quiet);
            let before = charged(&pair);
            at = later(quiet, 1500);
            run_together(from_mut(&mut pair), quiet, at);
            assert_eq!(charged(&pair), before, "a rest changes no charge");
        }
        let [server_charge, client_charge] = charged(&pair);
        let Pair { client, server, .. } = pair;
        let all = Heap::now();
        drop(server);
        let after = Heap::now();
        drop(client);
        [(server_charge, all - after), (client_charge, after - Heap::now())]
    })
}

/// Both ends of a QUIC connection after a large and after a small burst of data, 2 s after its end. The
/// tables of each end take more than 64 KiB in the large one: the packets in flight of the server, and the
/// data out of order of the client. A table that does not rest passes 4 KiB, the bound of the free table
/// space of a quiet connection.
#[test]
fn a_quiet_quic_connection_keeps_no_memory_of_a_burst_of_data() {
    for (small, large) in quic(1 << 10).into_iter().zip(quic(1 << 21)) {
        assert!(large.0 > small.0 + (64 << 10), "charge: {small:?}, {large:?}");
        assert!(large.1 <= small.1 + (4 << 10), "heap: {small:?}, {large:?}");
    }
}

/// A server of each protocol with a small and with a large limit. Both take the same memory at their
/// admission. After as many exchanges at once as the large limit allows, the server holds at most
/// 8 KiB: over HTTP/2, the dynamic table of the client can have 4 KiB. A table or a region that is
/// allocated whole at the admission takes more with the large limit, and one that does not rest
/// passes 8 KiB. Under HTTP/3, the QUIC connection holds at most what it holds after one exchange.
#[test]
fn an_idle_server_connection_takes_no_memory_for_its_limits() {
    let http1 = |head_bytes| {
        let head = h1::Limits { head_bytes, ..HEAD };
        tcp(Limits { head, ..SERVER_LIMITS }, b"GET / HTTP/1.1\r\nhost: a\r\n\r\n")
    };
    let http2 = |streams: u32| {
        let mut limits = SERVER_LIMITS;
        limits.cleartext = Cleartext::Http2;
        limits.h2.settings.max_concurrent_streams = streams;
        let mut input = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0".to_vec();
        for stream in (1..2 * streams).step_by(2) {
            // GET http://a/, from the static table of HPACK.
            input.extend(b"\0\0\x06\x01\x05");
            input.extend(stream.to_be_bytes());
            input.extend(b"\x82\x86\x84\x41\x01a");
        }
        tcp(limits, &input)
    };
    let ((one, small), (all, large)) = (http3(1), http3(100));
    assert!(large <= small, "QUIC: {small}, {large}");
    for (protocol, small, large) in [
        ("HTTP/1.1", http1(1 << 10), http1(1 << 14)),
        ("HTTP/2", http2(1), http2(100)),
        ("HTTP/3", one, all),
    ] {
        assert_eq!(small.admitted, large.admitted, "{protocol}: {small:?}, {large:?}");
        assert!(
            large.busy > 16 << 10 && large.idle < 8 << 10,
            "{protocol}: {small:?}, {large:?}"
        );
    }
}

/// The heap that `client` holds.
fn held<T>(client: T) -> u64 {
    let before = counting::LIVE.get()[CLIENT_END];
    drop(client);
    before - counting::LIVE.get()[CLIENT_END]
}

/// An HTTP/2 client after 12 bursts of 100 requests, and its rest. Its host never calls `changed`.
fn http2_client() -> u64 {
    let (mut near, mut far) = (CLIENT_LIMITS, SERVER_LIMITS);
    far.cleartext = Cleartext::Http2;
    near.h2.settings.max_concurrent_streams = 100;
    far.h2.settings.max_concurrent_streams = 100;
    let mut server = Http::plain(far, clock(), &budget(SERVER_END, 1 << 24)).unwrap();
    let budget = budget(CLIENT_END, 1 << 24);
    let mut client = owned(CLIENT_END, || client::Http2::plain(near, clock(), &budget).unwrap());
    for _ in 0..12 {
        let send = |_| owned(CLIENT_END, || client.send(&get(b"/"), later(), at(0)).unwrap().unwrap());
        let streams = [(); 100].map(send);
        loop {
            give(&mut server, take(&mut client));
            while let Some((stream, _)) = server.request(at(0)).unwrap() {
                assert!(server.respond(stream, &ok(Some(0)), at(0)).unwrap());
                server.close(stream);
            }
            let answers = take(&mut server);
            if answers.is_empty() {
                break;
            }
            owned(CLIENT_END, || {
                give(&mut client, answers);
                client.drive(at(0)).unwrap();
            });
        }
        owned(CLIENT_END, || {
            for stream in streams {
                assert!(client.response(stream, at(0)).unwrap().is_some());
                client.cancel(stream);
            }
            client.drive(at(0)).unwrap();
        });
    }
    owned(CLIENT_END, || client.drive(at(1000)).unwrap());
    held(client)
}

/// An HTTP/3 client after 100 requests at once, and its rest. Its caller leaves each stream before the server
/// acknowledged the end of the request.
fn http3_client() -> u64 {
    let mut pair = Pair::build(Setup::default(), usize::MAX, b"h3");
    let (q, server, budget) = (&mut pair.client, &mut pair.server, budget(CLIENT_END, 1 << 24));
    let limits = h3::Limits::default();
    let mut client = owned(CLIENT_END, || {
        client::Http3::new(q, limits, 0, ms(0).domain(), &budget).unwrap()
    });
    let send = |_| {
        owned(CLIENT_END, || {
            client.send(q, &get(b"/"), later(), ms(0)).unwrap().unwrap()
        })
    };
    let streams = [(); 100].map(send);
    // The last ACK of the server waits for 20 ms.
    for now in [0, 20, 40].map(ms) {
        loop {
            let up = sent_at(q, now);
            driven_at(server, now);
            let requests: Vec<_> = up.iter().flat_map(|datagram| give_at(server, datagram, now)).collect();
            for event in requests {
                if let Event::Stream { stream, end: true, .. } = event {
                    // A HEADERS frame with the status 200, from the static table of QPACK.
                    server
                        .send(stream, Lease::from(&b"\x01\x03\0\0\xd9"[..]), true)
                        .unwrap();
                }
            }
            let down = sent_at(server, now);
            owned(CLIENT_END, || {
                driven_at(q, now);
                for datagram in &down {
                    for event in give_at(q, datagram, now) {
                        client.event(q, event, now).unwrap();
                    }
                }
                client.drive(q, now).unwrap();
            });
            if up.is_empty() && down.is_empty() {
                break;
            }
        }
        if now == ms(0) {
            owned(CLIENT_END, || {
                for stream in streams {
                    assert!(client.response(q, stream, now).unwrap().is_some());
                    client.cancel(stream);
                }
            });
        }
    }
    owned(CLIENT_END, || client.drive(q, ms(1040)).unwrap());
    held(client)
}

/// A client of each multiplexed protocol, 1 s after its last request. The places of 100 requests take more than
/// 50 KiB, so a client whose table does not rest passes 8 KiB. So does one that keeps the stream of each request.
#[test]
fn an_idle_client_connection_keeps_no_memory_of_a_burst_of_requests() {
    for (protocol, idle) in [("HTTP/2", http2_client()), ("HTTP/3", http3_client())] {
        assert!(idle < 8 << 10, "{protocol}: {idle} B");
    }
}
