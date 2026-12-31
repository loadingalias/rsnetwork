//! The QUIC conformance cells of the core (N310) on a `Pair`: a seeded run that replays byte for
//! byte, a transfer through seeded loss and reordering, an idle end that takes a deadline when its
//! application gives it work, and connections that share one bottleneck. Each binary runs them
//! through its `Net`: in memory, or through UDP sockets (N311).

use core::time::Duration;

use crate::quic_path::*;
use rsnetwork::quic::frame::Direction;
use rsnetwork::quic::{Event, Limits, StreamId};
use rsnetwork::time::Instant;

/// A path with each fault that draws from the seed: 10 ms of delay, 2 ms of jitter, 2% loss,
/// and 5% of the datagrams 15 ms late.
fn faulty() -> Link {
    Link {
        delay: Duration::from_millis(10),
        jitter: Duration::from_millis(2),
        loss_per_mille: 20,
        late_per_mille: 50,
        late: Duration::from_millis(15),
        ..Link::default()
    }
}

/// The datagrams of a seeded run: an upload over a faulty path whose uplink clears ECN marks, a
/// search for a datagram size of 1,452 bytes, and then a second upload after the path stops
/// carrying datagrams above 1,200 bytes.
fn seeded_run(seed: u64) -> Transcript {
    let limits = Limits {
        datagram_bytes_max: 1452,
        ..Limits::DEFAULT
    };
    let mut pair = Pair::with(Setup {
        client: limits,
        server: limits,
        seed: Some(seed),
        up: Link {
            marks: Marks::Clear,
            ..faulty()
        },
        down: faulty(),
        marking: Marking::Ecn,
        ..Setup::default()
    });
    let mut at = ms(0);
    for (len, path_bytes) in [(200_000, usize::MAX), (100_000, 1200)] {
        pair.path_bytes = path_bytes;
        let stream = pair.open(Direction::Unidirectional);
        feed(&mut pair.client, stream, 0, len, len / 4);
        at = pair.run_until(at, |pair| pair.at_server.complete(stream, len));
    }
    pair.transcript.take().unwrap()
}

#[test]
fn a_seeded_run_replays_each_byte_and_time_and_another_seed_changes_them() {
    let first = seeded_run(1);
    assert!(first.len() > 300, "the run sent {} datagrams", first.len());
    let again = seeded_run(1);
    let differs = first.iter().zip(&again).position(|(a, b)| a != b);
    assert_eq!(
        (differs, again.len()),
        (None, first.len()),
        "the first datagram that differs"
    );
    // Another seed gives other bytes, so the seed and not a constant made them.
    assert!(first != seeded_run(2), "the second seed sent the same datagrams");
}

#[test]
fn a_transfer_through_seeded_loss_and_reordering_delivers_each_byte_once_in_order() {
    const LEN: usize = 1 << 20;
    // 3% loss in each direction, and 10% of the datagrams 20 ms late: more than the packet
    // threshold passes them, so a late datagram can look lost.
    let link = Link {
        delay: Duration::from_millis(15),
        jitter: Duration::from_millis(1),
        loss_per_mille: 30,
        late_per_mille: 100,
        late: Duration::from_millis(20),
        ..Link::default()
    };
    let mut pair = Pair::with(Setup {
        client: Limits::DEFAULT,
        server: Limits::DEFAULT,
        seed: Some(11),
        up: link.clone(),
        down: link,
        marking: Marking::Off,
        ..Setup::default()
    });
    let stream = pair.open(Direction::Unidirectional);
    feed(&mut pair.client, stream, 0, LEN, LEN / 4);
    pair.run_until(ms(0), |pair| pair.at_server.complete(stream, LEN));
    let closed = |events: &[Event]| events.iter().any(|event| matches!(event, Event::Closed { .. }));
    assert!(!closed(&pair.at_client.other) && !closed(&pair.at_server.other));
}

#[test]
fn an_idle_end_takes_the_deadline_of_new_work_at_once_and_acts_at_it() {
    let limits = Limits {
        idle_timeout: Some(Duration::from_secs(5)),
        ..Limits::DEFAULT
    };
    let mut pair = Pair::new(limits, limits);
    // With no traffic since the handshake, which came 20 ms before, the next deadline is the idle timeout
    // (RFC 9000, section 10.1).
    let idle = pair.client.drive(ms(1000)).1.deadline.unwrap().instant();
    assert_eq!(idle, ms(4980));
    // The application gives the idle end work, and no datagram arrives: the PING leaves at once.
    pair.client.ping();
    assert_eq!(sent_at(&mut pair.client, ms(1000)).len(), 1);
    let deadline = pair.client.drive(ms(1000)).1.deadline.unwrap().instant();
    assert!(ms(1000).as_nanos() < deadline.as_nanos() && deadline.as_nanos() < idle.as_nanos());
    // Nothing leaves before that deadline, and the probe leaves at it (RFC 9002, section 6.2).
    let early = Instant::new(deadline.domain(), deadline.as_nanos() - 1);
    assert!(driven_at(&mut pair.client, early).is_empty());
    assert!(sent_at(&mut pair.client, early).is_empty());
    driven_at(&mut pair.client, deadline);
    assert!(
        !sent_at(&mut pair.client, deadline).is_empty(),
        "the probe after the deadline"
    );
}

#[test]
fn connections_that_share_a_bottleneck_each_get_their_fair_share_within_25_percent() {
    // 600 KB/s, a queue of 24 KB, and a 40 ms round trip: a window of one bandwidth-delay
    // product and one queue is 48 KB, about ten datagrams for each of four connections.
    const RATE: u64 = 600_000;
    let bottleneck = Bottleneck::new(RATE, 24_000);
    let server = Limits {
        send_bytes_max: 16 << 20,
        ..Limits::DEFAULT
    };
    let mut pairs: Vec<Pair> = (5..=8)
        .map(|seed| {
            Pair::with(Setup {
                client: Limits::DEFAULT,
                server,
                seed: Some(seed),
                up: Link {
                    delay: Duration::from_millis(20),
                    ..Link::default()
                },
                down: Link {
                    delay: Duration::from_millis(20),
                    jitter: Duration::from_millis(1),
                    bottleneck: Some(bottleneck.clone()),
                    ..Link::default()
                },
                marking: Marking::Off,
                ..Setup::default()
            })
        })
        .collect();
    let streams: Vec<StreamId> = pairs
        .iter_mut()
        .map(|pair| {
            let stream = pair.server.open(Direction::Unidirectional).unwrap().unwrap();
            feed(&mut pair.server, stream, 0, 16 << 20, 4 << 20);
            stream
        })
        .collect();
    let received = |pairs: &[Pair]| -> Vec<usize> {
        pairs
            .iter()
            .zip(&streams)
            .map(|(pair, stream)| pair.at_client.bytes(*stream))
            .collect()
    };
    // The windows converge in the first 5 s, and the shares count in the next 20 s: about 500
    // round trips, so that the sawtooth of each window averages out.
    let warm = run_together(&mut pairs, ms(0), ms(5000));
    let before = received(&pairs);
    run_together(&mut pairs, warm, ms(25_000));
    let shares: Vec<usize> = received(&pairs)
        .iter()
        .zip(&before)
        .map(|(after, before)| after - before)
        .collect();
    let total: usize = shares.iter().sum();
    assert!(
        total as u64 >= RATE * 20 * 9 / 10,
        "the bottleneck carried {total} bytes in 20 s"
    );
    let fair = total / shares.len();
    for share in &shares {
        assert!(
            share.abs_diff(fair) * 4 <= fair,
            "the shares {shares:?} of a fair share of {fair}"
        );
    }
}

#[test]
fn an_end_that_sends_only_acknowledgements_updates_its_keys_at_each_limit() {
    const LEN: usize = 1 << 20;
    // The server only receives, and each of its keys seals 100 packets. Each update after the
    // first one needs an acknowledgement of a packet of the phase before it (RFC 9001, section
    // 6.1), and no ACK frame of the server elicits one.
    const KEY_PACKETS: u64 = 100;
    // 10 Mbit/s: the server sends its 100 packets in about 8 round trips, so the acknowledgement
    // of each phase can arrive before the next limit.
    let link = Link {
        delay: Duration::from_millis(15),
        bottleneck: Some(Bottleneck::new(10_000_000 / 8, 25 * 1500)),
        ..Link::default()
    };
    let mut pair = Pair::with(Setup {
        client: Limits::DEFAULT,
        server: Limits {
            key_packets_max: KEY_PACKETS,
            ..Limits::DEFAULT
        },
        seed: Some(3),
        up: link.clone(),
        down: link,
        marking: Marking::Off,
        ..Setup::default()
    });
    let stream = pair.open(Direction::Unidirectional);
    feed(&mut pair.client, stream, 0, LEN, LEN / 4);
    let closed = |pair: &Pair| {
        let mut events = pair.at_client.other.iter().chain(&pair.at_server.other);
        events.any(|event| matches!(event, Event::Closed { .. }))
    };
    pair.run_until(ms(0), |pair| pair.at_server.complete(stream, LEN) || closed(pair));
    assert!(!closed(&pair), "the server reached a key limit with no update");
    let sent = pair.server.traffic().sent_datagrams;
    assert!(sent >= 3 * KEY_PACKETS, "the server sent only {sent} datagrams");
}
