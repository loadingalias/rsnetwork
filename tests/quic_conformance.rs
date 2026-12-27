//! The QUIC conformance cells of the core (N310) on the deterministic path of `quic_path`: the four
//! cells on a pair of `quic_path/cells.rs`, in memory, and here an established transfer under a
//! flood of new handshakes, a connection on a full budget, and a host that is slower than its window
//! (N718). Each expected result comes from the RFC or from a run of the same engines with the flood
//! or the fault off, never from the code under test. The other cells are path tests of their own
//! engine tasks: the conformance page of the documentation names each one.
#![cfg(feature = "os-entropy")]

#[path = "quic_path/cells.rs"]
mod cells;
#[expect(dead_code, reason = "the QUIC suites share the path and its impairment profiles")]
mod quic_path;

/// The datagrams of each pair move in memory.
type Net = quic_path::Memory;

use core::net::{Ipv4Addr, SocketAddr};
use core::num::{NonZeroU64, NonZeroUsize};
use core::slice;
use core::time::Duration;
use std::sync::Arc;

use quic_path::*;
use rsnetwork::buffer::Buffer as _;
use rsnetwork::capacity::{Budget, Permit};
use rsnetwork::drive::Ecn;
use rsnetwork::quic::frame::Direction;
use rsnetwork::quic::{
    Connection, Endpoint, EndpointKeys, EndpointLimits, Event, Handle, Limits, Path, REDEEMED_BYTES_DEFAULT, Route,
    StreamId,
};
use rsnetwork::time::Instant;
use rsnetwork::tls::Resumption;

/// The server address of the flood cell, and the address of the flood datagram `index`.
fn flood_address(index: u32) -> SocketAddr {
    let [a, b] = u16::try_from(index / 60_000).unwrap().to_be_bytes();
    let port = u16::try_from(1024 + index % 60_000).unwrap();
    SocketAddr::from((Ipv4Addr::new(203, 0, a, b), port))
}

/// The bytes of an established upload that the server takes from 100 ms to 1,100 ms, with a
/// 20 ms round trip and an uplink of 1 MB/s, and with 1,000 client handshakes in each second of
/// that time when `flood`.
/// Each datagram of the flood is a copy of the first datagram of one of eight clients, from an
/// address of its own, and nothing answers the server there. Gives the bytes and the flood
/// datagrams that the listener answered with a Retry.
fn upload_beside(flood: bool) -> (usize, usize) {
    const LEN: usize = 4 << 20;
    let (client_config, server_config) = configs(Some(7));
    let keys = Arc::new(EndpointKeys::generate(&server_config, 1, REDEEMED_BYTES_DEFAULT).unwrap());
    let endpoint_budget = Budget::new(NonZeroU64::new(1 << 34).unwrap());
    let server_limits = Limits {
        stream_bytes_max: LEN as u64,
        data_bytes_max: LEN as u64,
        ..Limits::DEFAULT
    };
    let mut endpoint = Endpoint::new(
        &server_config,
        keys,
        0,
        EndpointLimits::default(),
        server_limits,
        &endpoint_budget,
    )
    .unwrap();
    let route = Path {
        local: client_address(4301),
        peer: SERVER_ADDRESS,
    };
    let mut client =
        Connection::client(&client_config, "server.test", route, Limits::DEFAULT, &budget(), ms(0)).unwrap();
    // The first datagram of each of eight other clients.
    let initials: Vec<Vec<u8>> = (0..8)
        .map(|port| {
            let route = Path {
                local: client_address(5000 + port),
                peer: SERVER_ADDRESS,
            };
            let mut other =
                Connection::client(&client_config, "server.test", route, Limits::DEFAULT, &budget(), ms(0)).unwrap();
            sent(&mut other).swap_remove(0)
        })
        .collect();
    let down = Link {
        delay: Duration::from_millis(10),
        ..Link::default()
    };
    let up = Link {
        bottleneck: Some(Bottleneck::new(1_000_000, 50_000)),
        ..down
    };
    let mut faults = root(7);
    let mut wire = Wire::default();
    let (mut established, mut flooded) = (None::<Handle>, Vec::<Handle>::new());
    let (mut stream, mut received, mut retries) = (None::<StreamId>, 0, 0);
    let mut reply = [0; 1200];
    let (start, end) = (ms(100), ms(1100));
    let mut next_flood = flood.then_some(0_u32);
    let mut at = ms(0);
    let mut counted = None;
    for _ in 0..1 << 20 {
        // The client: its events, the upload after its handshake, and its datagrams.
        driven_at(&mut client, at);
        if stream.is_none() && client.is_confirmed() {
            let opened = client.open(Direction::Unidirectional).unwrap().unwrap();
            feed(&mut client, opened, 0, LEN, LEN / 4);
            stream = Some(opened);
        }
        for datagram in sent_at(&mut client, at) {
            if let Some((arrival, mark)) = up.pass(at.as_nanos(), datagram.len(), Ecn::NotEct, &mut faults) {
                wire.push(arrival, End::Server, from_server(client_address(4301)), datagram, mark);
            }
        }
        // The flood: one datagram each millisecond from `start` to `end`.
        while let Some(index) = next_flood
            && ms(100 + u64::from(index)).as_nanos() <= at.as_nanos()
            && index < 1000
        {
            let path = from_server(flood_address(index));
            match endpoint
                .route(path, &initials[index as usize % 8], &mut reply, at)
                .unwrap()
            {
                Route::Accepted(handle) => {
                    endpoint.with_connection(handle, |server| {
                        give_on(server, path, &initials[index as usize % 8], at, Ecn::NotEct)
                    });
                    flooded.push(handle);
                }
                Route::Reply(_) => retries += 1,
                Route::Refused | Route::Dropped => {}
                other => panic!("a new address routes to {other:?}"),
            }
            next_flood = Some(index + 1);
        }
        // The listener: the datagrams of the client, and the work of each connection.
        while let Some(flight) = wire.pop(End::Server, at.as_nanos()) {
            let handle = match endpoint.route(flight.path, &flight.bytes, &mut reply, at).unwrap() {
                Route::Accepted(handle) => *established.insert(handle),
                Route::Existing(handle) => handle,
                other => panic!("the established client routes to {other:?}"),
            };
            let events = endpoint
                .with_connection(handle, |server| {
                    give_on(server, flight.path, &flight.bytes, at, flight.mark)
                })
                .unwrap();
            received += uploaded(&mut endpoint, handle, events);
        }
        for handle in established.iter().chain(&flooded).copied().collect::<Vec<_>>() {
            let (events, datagrams) = endpoint
                .with_connection(handle, |server| (driven_at(server, at), routed_at(server, at)))
                .unwrap();
            received += uploaded(&mut endpoint, handle, events);
            for (path, datagram) in datagrams {
                // Nothing answers the server at a flood address.
                if path.peer == client_address(4301)
                    && let Some((arrival, mark)) = down.pass(at.as_nanos(), datagram.len(), Ecn::NotEct, &mut faults)
                {
                    wire.push(arrival, End::Client, client.path(), datagram, mark);
                }
            }
        }
        while let Some(flight) = wire.pop(End::Client, at.as_nanos()) {
            give_on(&mut client, flight.path, &flight.bytes, at, flight.mark);
        }
        if counted.is_none() && at.as_nanos() >= start.as_nanos() {
            counted = Some(received);
        }
        if at.as_nanos() >= end.as_nanos() {
            return (received - counted.unwrap(), retries);
        }
        let flood_at = next_flood
            .filter(|&index| index < 1000)
            .map(|index| ms(100 + u64::from(index)));
        let deadlines = established.iter().chain(&flooded).filter_map(|&handle| {
            endpoint
                .with_connection(handle, |server| server.drive(at).1.deadline)
                .flatten()
        });
        at = deadlines
            .map(|deadline| deadline.instant())
            .chain(client.drive(at).1.deadline.map(|deadline| deadline.instant()))
            .chain(wire.next().map(|nanos| Instant::new(at.domain(), nanos)))
            .chain(flood_at)
            .chain([start, end].into_iter().filter(|time| time.as_nanos() > at.as_nanos()))
            .min_by_key(|instant| instant.as_nanos())
            .unwrap();
    }
    panic!("the upload does not reach 1,100 ms");
}

/// The stream bytes of `events` of the connection `handle`, which the server releases.
fn uploaded(endpoint: &mut Endpoint, handle: Handle, events: Vec<Event>) -> usize {
    let mut bytes = 0;
    for event in events {
        if let Event::Stream { stream, data, .. } = event {
            let len = data.initialized();
            endpoint.with_connection(handle, |server| server.release(stream, len as u64).unwrap());
            bytes += len;
        }
    }
    bytes
}

#[test]
fn a_flood_of_new_handshakes_leaves_an_established_upload_within_1_percent() {
    let (calm, _) = upload_beside(false);
    let (flooded, retries) = upload_beside(true);
    // The uplink of 1 MB/s limits the upload.
    assert!(calm >= 900_000, "the upload took {calm} bytes in 1 s");
    // The flood passed the Retry threshold of the listener.
    assert!(retries > 900, "the listener sent {retries} Retry packets to the flood");
    assert!(
        calm.abs_diff(flooded) * 100 <= calm,
        "{flooded} bytes beside the flood, {calm} with none"
    );
}

/// Another owner of `budget` takes each unit but `free`.
fn squeeze(budget: &Budget, free: u64) -> Permit {
    budget.reserve(budget.available().saturating_sub(free)).unwrap()
}

#[test]
fn a_full_budget_slows_a_connection_and_ends_it_at_no_point_of_its_life() {
    const LEN: usize = 8 << 10;
    let link = Link {
        delay: Duration::from_millis(10),
        loss_per_mille: 50,
        ..Link::default()
    };
    // Each step leaves room for one more thing that a connection keeps for its peer or for its own
    // packets: handshake data, the record of a packet, the list of its frames, and a lost range.
    for free in (0..8192).step_by(256) {
        let sessions = Resumption::Process(NonZeroUsize::new(4).unwrap());
        let configs = configs_with(Some(free), b"test", sessions, Default::default());
        let setup = Setup {
            seed: Some(free),
            up: link.clone(),
            down: link.clone(),
            ..Setup::default()
        };
        let mut pair = Pair::start(&configs, setup, usize::MAX);
        // The handshake waits for one second, and then for no other owner.
        let taken = [&pair.client_budget, &pair.server_budget].map(|budget| squeeze(budget, free));
        let at = run_together(slice::from_mut(&mut pair), now(), ms(1000));
        drop(taken);
        let at = pair.run_until(at, |pair| pair.client.negotiated().is_some());
        // The client has no room for its session tickets and for more than its first packets. The
        // server has the state of a busy connection when the other owner comes back.
        let streams = [(); 8].map(|()| pair.open(Direction::Bidirectional));
        for stream in streams {
            assert_eq!(feed(&mut pair.client, stream, 0, LEN, LEN / 4), LEN);
        }
        let _client = squeeze(&pair.client_budget, free);
        let at = pair.run_until(at, |pair| {
            streams.iter().all(|stream| pair.at_server.bytes(*stream) > 0)
        });
        for stream in streams {
            assert_eq!(feed(&mut pair.server, stream, 0, LEN, LEN / 4), LEN);
        }
        let _server = squeeze(&pair.server_budget, free);
        pair.run_until(at, |pair| {
            let complete = |received: &Received| streams.iter().all(|stream| received.complete(*stream, LEN));
            complete(&pair.at_client) && complete(&pair.at_server)
        });
    }
}

#[test]
fn a_window_that_the_host_does_not_use_does_not_grow() {
    // Data waits at all times, and the host sends four datagrams in each round trip of 20 ms.
    let mut pair = Pair::new(Limits::DEFAULT, Limits::DEFAULT);
    let stream = pair.open(Direction::Unidirectional);
    feed(&mut pair.client, stream, 0, 1 << 20, 1 << 18);
    let mut out = [0; 4 * 1200];
    for round in 1..=100 {
        let at = ms(20 * round);
        driven_at(&mut pair.client, at);
        let sent = pair.client.transmit(&mut out, SEGMENTS, at).unwrap().unwrap();
        for datagram in out[..sent.len].chunks(sent.segment_bytes) {
            let events = give_at(&mut pair.server, datagram, at);
            pair.at_server.take(&mut pair.server, events, |_| true);
        }
        for datagram in sent_at(&mut pair.server, at) {
            give_at(&mut pair.client, &datagram, ms(20 * round + 19));
        }
    }
    assert!(pair.at_server.bytes(stream) > 100 * 4000);
    // The initial window of ten datagrams (RFC 9002, sections 7.2 and 7.8).
    assert_eq!(pair.client.recovery().congestion_window, 12_000);
}
