//! The diagnostic sinks of a configuration on QUIC (N511): the key log of each end, the pcap
//! capture of each datagram, and the qlog of each connection. The expected bytes come from the
//! formats (NSS key log, pcap, RFC 791, RFC 8200, RFC 768, and JSON text sequences) and from the
//! datagrams that the test path carried, not from the writers.
#![cfg(feature = "os-entropy")]

#[expect(dead_code, reason = "the QUIC suites share the path and its impairment profiles")]
mod quic_path;

/// The datagrams of each pair move in memory.
type Net = quic_path::Memory;

use core::net::{IpAddr, SocketAddr};
use core::num::NonZeroUsize;
use core::task::{Context, Poll, Waker};
use std::collections::BTreeSet;

use quic_path::{Pair, Setup, budget, feed, ms};
use rsnetwork::diagnostic::{Capture, Format, KeyLog, Qlog, Sink, Sinks};
use rsnetwork::quic::frame::Direction;

/// The labels of the TLS 1.3 secrets in the NSS key log format.
const LABELS: [&str; 5] = [
    "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
    "SERVER_HANDSHAKE_TRAFFIC_SECRET",
    "CLIENT_TRAFFIC_SECRET_0",
    "SERVER_TRAFFIC_SECRET_0",
    "EXPORTER_SECRET",
];

fn sink<F: Format>(bytes: usize) -> Sink<F> {
    Sink::new(NonZeroUsize::new(bytes).unwrap(), &budget()).unwrap()
}

/// Each byte that `sink` holds now.
fn drain<F: Format>(sink: &Sink<F>) -> Vec<u8> {
    let mut all = Vec::new();
    let mut out = [0; 4096];
    loop {
        match sink.read(&mut out) {
            0 => return all,
            n => all.extend_from_slice(&out[..n]),
        }
    }
}

/// The lines of a key log, each one checked against the NSS format: a label, the 32-byte client
/// random, and a secret of 32 or 48 bytes, in lowercase hexadecimal.
fn key_lines(log: &[u8]) -> BTreeSet<(String, String, String)> {
    let text = core::str::from_utf8(log).unwrap();
    assert!(text.ends_with('\n'), "each line of a key log ends");
    let hex = |field: &str| field.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    text.lines()
        .map(|line| {
            let [label, random, secret] = line.split(' ').collect::<Vec<_>>()[..] else {
                panic!("a key log line has three fields: {line}");
            };
            assert!(random.len() == 64 && hex(random), "the client random of {label}");
            assert!([64, 96].contains(&secret.len()) && hex(secret), "the secret of {label}");
            (label.to_owned(), random.to_owned(), secret.to_owned())
        })
        .collect()
}

/// One record of a pcap stream: the IP source and destination, the UDP ports, and the payload.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Captured {
    from: SocketAddr,
    to: SocketAddr,
    payload: Vec<u8>,
}

/// Each record of a pcap stream of raw IP packets, after a check of the file header, of each
/// record header, and of the IP and UDP headers (RFC 791, RFC 8200, RFC 768). Fails on a record
/// that the stream cuts.
fn records(pcap: &[u8]) -> Vec<Captured> {
    let le = |bytes: &[u8]| u32::from_le_bytes(bytes.try_into().unwrap());
    let port = |bytes: &[u8]| u16::from_be_bytes(bytes.try_into().unwrap());
    let be = |bytes: &[u8]| usize::from(port(bytes));
    assert_eq!(le(&pcap[0..4]), 0xa1b2_3c4d, "a pcap stream with nanosecond times");
    assert_eq!(
        (&pcap[4..6], &pcap[6..8]),
        (&[2, 0][..], &[4, 0][..]),
        "pcap version 2.4"
    );
    assert_eq!(le(&pcap[20..24]), 101, "raw IP packets");
    let mut rest = &pcap[24..];
    let mut out = Vec::new();
    while !rest.is_empty() {
        let (included, original) = (le(&rest[8..12]) as usize, le(&rest[12..16]) as usize);
        assert!(le(&rest[4..8]) < 1_000_000_000, "the nanoseconds of a time");
        assert_eq!(included, original, "a capture keeps each byte of a datagram");
        let packet = &rest[16..16 + included];
        let (from, to, udp) = match packet[0] >> 4 {
            4 => {
                let header = &packet[..20];
                assert_eq!(be(&header[2..4]), included, "the total length of IPv4");
                assert_eq!(header[9], 17, "UDP");
                let sum: u32 = header
                    .chunks(2)
                    .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
                    .sum();
                assert_eq!((sum & 0xffff) + (sum >> 16), 0xffff, "the IPv4 header checksum");
                let ip = |at: usize| IpAddr::from(<[u8; 4]>::try_from(&header[at..at + 4]).unwrap());
                (ip(12), ip(16), &packet[20..])
            }
            6 => {
                assert_eq!(be(&packet[4..6]) + 40, included, "the payload length of IPv6");
                assert_eq!(packet[6], 17, "UDP");
                let ip = |at: usize| IpAddr::from(<[u8; 16]>::try_from(&packet[at..at + 16]).unwrap());
                (ip(8), ip(24), &packet[40..])
            }
            version => panic!("IP version {version}"),
        };
        assert_eq!(be(&udp[4..6]), udp.len(), "the UDP length");
        out.push(Captured {
            from: SocketAddr::new(from, port(&udp[0..2])),
            to: SocketAddr::new(to, port(&udp[2..4])),
            payload: udp[8..].to_vec(),
        });
        rest = &rest[16 + included..];
    }
    out
}

/// The records of a JSON text sequence: each one starts with RS (0x1E) and ends with LF.
fn sequence(qlog: &[u8]) -> Vec<&str> {
    let text = core::str::from_utf8(qlog).unwrap();
    let records: Vec<&str> = text.split('\u{1e}').collect();
    assert_eq!(records[0], "", "the stream starts with a record separator");
    records[1..]
        .iter()
        .map(|record| record.strip_suffix('\n').expect("each record ends with a line feed"))
        .collect()
}

#[test]
fn both_ends_of_a_quic_connection_log_the_same_secret_for_each_label_and_no_debug_output_shows_one() {
    let (client_keys, server_keys) = (sink::<KeyLog>(4096), sink::<KeyLog>(4096));
    let pair = Pair::with(Setup {
        sinks: [
            Sinks {
                key_log: Some(client_keys.clone()),
                ..Sinks::default()
            },
            Sinks {
                key_log: Some(server_keys.clone()),
                ..Sinks::default()
            },
        ],
        ..Setup::default()
    });
    let shown = format!("{client_keys:?} {server_keys:?} {:?} {:?}", pair.client, pair.server);
    let client = key_lines(&drain(&client_keys));
    let server = key_lines(&drain(&server_keys));
    let labels: BTreeSet<&str> = client.iter().map(|(label, ..)| label.as_str()).collect();
    assert_eq!(
        labels,
        LABELS.into_iter().collect(),
        "one line for each secret of the handshake"
    );
    assert_eq!(client.len(), LABELS.len());
    assert_eq!(client, server, "both ends derive each secret");
    for (_, _, secret) in &client {
        assert!(!shown.contains(secret.as_str()), "a Debug output shows a secret");
    }
}

#[test]
fn a_full_capture_drops_whole_datagrams_counts_them_and_the_connection_completes() {
    // The file header and about three datagrams of 1,200 bytes.
    let capture = sink::<Capture>(4096);
    let mut pair = Pair::with(Setup {
        sinks: [
            Sinks {
                capture: Some(capture.clone()),
                ..Sinks::default()
            },
            Sinks::default(),
        ],
        ..Setup::default()
    });
    const LEN: usize = 64 << 10;
    let stream = pair.open(Direction::Unidirectional);
    feed(&mut pair.client, stream, 0, LEN, LEN / 4);
    pair.run_until(ms(0), |pair| pair.at_server.complete(stream, LEN));
    let kept = records(&drain(&capture));
    let traffic = pair.client.traffic();
    let datagrams = traffic.sent_datagrams + traffic.received_datagrams;
    assert!(!kept.is_empty() && capture.dropped() > 0);
    assert_eq!(
        kept.len() as u64 + capture.dropped(),
        datagrams,
        "each datagram is kept or counted"
    );
}

#[test]
fn a_capture_holds_each_datagram_of_its_end_with_the_addresses_of_its_path() {
    let capture = sink::<Capture>(4 << 20);
    let mut pair = Pair::with(Setup {
        seed: Some(5),
        sinks: [
            Sinks {
                capture: Some(capture.clone()),
                ..Sinks::default()
            },
            Sinks::default(),
        ],
        ..Setup::default()
    });
    const LEN: usize = 64 << 10;
    let stream = pair.open(Direction::Unidirectional);
    feed(&mut pair.client, stream, 0, LEN, LEN / 4);
    pair.run_until(ms(0), |pair| pair.at_server.complete(stream, LEN));
    let mut kept = records(&drain(&capture));
    // The path of the test is lossless, so the client received each datagram that the server
    // sent. The transcript holds each datagram with the path of its sender.
    let mut carried: Vec<Captured> = pair
        .transcript
        .take()
        .unwrap()
        .into_iter()
        .map(|(_, _, path, payload)| Captured {
            from: path.local,
            to: path.peer,
            payload,
        })
        .collect();
    let mapped = |address: SocketAddr| SocketAddr::new(address.ip().to_canonical(), address.port());
    for record in carried.iter_mut().chain(kept.iter_mut()) {
        (record.from, record.to) = (mapped(record.from), mapped(record.to));
    }
    kept.sort();
    carried.sort();
    assert_eq!(capture.dropped(), 0);
    assert_eq!(kept, carried);
}

#[test]
fn a_sink_holds_only_the_records_of_its_own_configuration() {
    let (keys, capture, qlog) = (sink::<KeyLog>(4096), sink::<Capture>(4 << 20), sink::<Qlog>(4 << 20));
    let sinks = Sinks {
        key_log: Some(keys.clone()),
        capture: Some(capture.clone()),
        qlog: Some(qlog.clone()),
    };
    // The server of this pair, and each end of the other pair, have no sink.
    let mut pairs = [
        Pair::with(Setup {
            sinks: [sinks, Sinks::default()],
            ..Setup::default()
        }),
        Pair::with(Setup::default()),
    ];
    const LEN: usize = 16 << 10;
    for pair in &mut pairs {
        let stream = pair.open(Direction::Unidirectional);
        feed(&mut pair.client, stream, 0, LEN, LEN / 4);
        pair.run_until(ms(0), |pair| pair.at_server.complete(stream, LEN));
    }
    let lines = key_lines(&drain(&keys));
    let randoms: BTreeSet<&str> = lines.iter().map(|(_, random, _)| random.as_str()).collect();
    assert_eq!(
        (lines.len(), randoms.len()),
        (LABELS.len(), 1),
        "the key log of one end of one connection"
    );
    let traffic = pairs[0].client.traffic();
    assert_eq!(
        records(&drain(&capture)).len() as u64,
        traffic.sent_datagrams + traffic.received_datagrams,
        "the datagrams of one end of one connection"
    );
    let qlog = drain(&qlog);
    let records = sequence(&qlog);
    assert!(records[0].contains(r#""vantage_point":{"type":"client"}"#));
    let groups: BTreeSet<&str> = records[1..]
        .iter()
        .map(|event| {
            let (_, rest) = event
                .split_once(r#""group_id":""#)
                .expect("each event names its connection");
            rest.split_once('"').unwrap().0
        })
        .collect();
    assert_eq!(groups.len(), 1, "the qlog of one connection");
    for name in [
        "quic:connection_started",
        "quic:parameters_set",
        "quic:packet_sent",
        "quic:packet_received",
        "quic:recovery_metrics_updated",
    ] {
        assert!(qlog_has(&records, name), "the qlog has {name}");
    }
}

fn qlog_has(records: &[&str], name: &str) -> bool {
    let field = format!(r#""name":"{name}""#);
    records.iter().any(|record| record.contains(&field))
}

#[test]
fn a_reader_waits_while_a_configuration_holds_the_sink_and_reads_the_end_after_it_drops() {
    let capture = sink::<Capture>(1 << 20);
    let cx = Context::from_waker(Waker::noop());
    let mut out = [0; 64 << 10];
    let pair = Pair::with(Setup {
        sinks: [
            Sinks {
                capture: Some(capture.clone()),
                ..Sinks::default()
            },
            Sinks::default(),
        ],
        ..Setup::default()
    });
    assert!(matches!(capture.poll_read(&cx, &mut out), Poll::Ready(n) if n > 0));
    while let Poll::Ready(n) = capture.poll_read(&cx, &mut out) {
        assert_ne!(n, 0, "a live connection holds the sink, so the stream goes on");
    }
    drop(pair);
    assert_eq!(
        capture.poll_read(&cx, &mut out),
        Poll::Ready(0),
        "the end of the stream"
    );
}
