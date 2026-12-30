//! The memory of an idle server connection. A connection charges each of its tables and regions at its
//! admission. It takes their memory when an exchange needs it, and gives it back 1 s after the last
//! exchange. So an idle connection takes the same memory for each of its limits.
#![cfg(feature = "os-entropy")]

#[expect(dead_code, reason = "only the server has an owner")]
mod charges;
#[expect(dead_code, reason = "the test reads the live heap, and counts no allocation")]
mod counting;
#[expect(dead_code, reason = "each test file uses some of the fixtures")]
mod fixtures;
#[expect(dead_code, reason = "the QUIC suites share the path and its impairment profiles")]
mod quic_path;

/// The datagrams of each pair move in memory.
type Net = quic_path::Memory;

use std::assert_matches;

use charges::{EXCESS, SERVER_END, budget, owned};
use fixtures::{HEAD, SERVER_LIMITS, at, clock, ok, received, take};
use quic_path::{Pair, Setup, give_at, ms, sent_at};
use rsnetwork::buffer::Lease;
use rsnetwork::host::{Io as _, Wait};
use rsnetwork::quic::frame::Direction;
use rsnetwork::server::{Cleartext, Http, Http3, Limits};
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

/// Runs an HTTP/3 server that gets `requests` requests at once, its limit.
fn http3(requests: usize) -> Heap {
    let mut pair = Pair::build(Setup::default(), usize::MAX, b"h3");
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
    let budget = budget(SERVER_END, 1 << 24);
    let mut server = owned(SERVER_END, || {
        Http3::new(&mut pair.server, limits, 0, ms(0).domain(), &budget).unwrap()
    });
    let (admitted, mut busy) = (Heap::now(), 0);
    // The control stream of the client with empty SETTINGS, and GET https://a/ on each stream.
    let control = pair.open(Direction::Unidirectional);
    pair.client.send(control, Lease::from(&b"\0\x04\0"[..]), false).unwrap();
    for _ in 0..requests {
        let stream = pair.open(Direction::Bidirectional);
        let get = Lease::from(&b"\x01\x08\0\0\xd1\xd7\xc1\x50\x01a"[..]);
        pair.client.send(stream, get, true).unwrap();
    }
    loop {
        let up = sent_at(&mut pair.client, ms(0));
        let down = sent_at(&mut pair.server, ms(0));
        if up.is_empty() && down.is_empty() {
            break;
        }
        for datagram in down {
            give_at(&mut pair.client, &datagram, ms(0));
        }
        for datagram in up {
            for event in give_at(&mut pair.server, &datagram, ms(0)) {
                owned(SERVER_END, || server.event(&mut pair.server, event, ms(0)).unwrap());
            }
        }
        owned(SERVER_END, || {
            while let Some((stream, head)) = server.request(&mut pair.server, ms(0)).unwrap() {
                assert!(server.respond(&mut pair.server, stream, &ok(Some(0)), ms(0)).unwrap());
                server.recycle(head);
                server.close(stream);
                busy = busy.max(Heap::now());
            }
        });
    }
    assert_eq!(server.deadline().map(|rest| rest.instant()), Some(ms(1000)));
    owned(SERVER_END, || server.drive(&mut pair.server, ms(1000)).unwrap());
    Heap::of(admitted, busy, server)
}

/// A server of each protocol with a small and with a large limit. Both take the same memory at their
/// admission. After as many exchanges at once as the large limit allows, the server holds at most
/// 8 KiB: over HTTP/2, the dynamic table of the client can have 4 KiB. A table or a region that is
/// allocated whole at the admission takes more with the large limit, and one that does not rest
/// passes 8 KiB.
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
    for (protocol, small, large) in [
        ("HTTP/1.1", http1(1 << 10), http1(1 << 14)),
        ("HTTP/2", http2(1), http2(100)),
        ("HTTP/3", http3(1), http3(100)),
    ] {
        assert_eq!(small.admitted, large.admitted, "{protocol}: {small:?}, {large:?}");
        assert!(
            large.busy > 16 << 10 && large.idle < 8 << 10,
            "{protocol}: {small:?}, {large:?}"
        );
    }
}
