//! The DNS codec and resolver of N503 against answers that a public resolver gave:
//! `tests/dns/recorded/`, which `tests/dns/record.py` recorded from Cloudflare's DNS over HTTPS. The
//! expected values are Cloudflare's own presentation of each record (`expected.tsv`), so they do
//! not come from the code under test.
#![cfg(feature = "dns")]

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use core::num::NonZeroU64;
use std::collections::BTreeMap;

use rsnetwork::capacity::Budget;
use rsnetwork::dns::wire::{Data, Message, NameBuf, Param, Rcode, Service, Type};
use rsnetwork::dns::{Action, ChaCha20Rng, Config, Limits, Records, Resolver};
use rsnetwork::time::{ClockDomain, Deadline, Instant, Suspend};

const RECORDED: [(&str, &[u8]); 6] = [
    (
        "crypto.cloudflare.com-HTTPS",
        include_bytes!("dns/recorded/crypto.cloudflare.com-HTTPS.bin"),
    ),
    (
        "cloudflare.com-HTTPS",
        include_bytes!("dns/recorded/cloudflare.com-HTTPS.bin"),
    ),
    ("example.com-A", include_bytes!("dns/recorded/example.com-A.bin")),
    ("example.com-AAAA", include_bytes!("dns/recorded/example.com-AAAA.bin")),
    ("www.apple.com-A", include_bytes!("dns/recorded/www.apple.com-A.bin")),
    (
        "nxdomain.invalid-A",
        include_bytes!("dns/recorded/nxdomain.invalid-A.bin"),
    ),
];

const EXPECTED: &str = include_str!("dns/recorded/expected.tsv");

/// The bytes of standard base64 text with padding (RFC 4648, section 4).
fn base64(text: &str) -> Vec<u8> {
    let value = |byte: u8| match byte {
        b'A'..=b'Z' => u32::from(byte - b'A'),
        b'a'..=b'z' => u32::from(byte - b'a') + 26,
        b'0'..=b'9' => u32::from(byte - b'0') + 52,
        b'+' => 62,
        b'/' => 63,
        other => panic!("not base64: {other}"),
    };
    let digits: Vec<u32> = text.bytes().filter(|byte| *byte != b'=').map(value).collect();
    let mut bytes = Vec::new();
    for group in digits.chunks(4) {
        let bits = group.iter().fold(0, |bits, digit| bits << 6 | digit) << (6 * (4 - group.len()));
        let [_, high, middle, low] = bits.to_be_bytes();
        bytes.extend_from_slice(&[high, middle, low][..group.len() - 1]);
    }
    bytes
}

/// The record data of Cloudflare's presentation, for its type.
#[derive(Debug, PartialEq)]
enum Shown {
    Address(IpAddr),
    Alias(NameBuf),
    Binding(Binding),
}

/// A service binding in presentation format, with the keys that the recorded answers hold.
#[derive(Debug, Default, PartialEq)]
struct Binding {
    priority: u16,
    target: Vec<Vec<u8>>,
    alpn: Vec<Vec<u8>>,
    port: Option<u16>,
    ipv4hint: Vec<Ipv4Addr>,
    ipv6hint: Vec<Ipv6Addr>,
    ech: Option<Vec<u8>>,
}

fn shown(kind: &str, data: &str) -> Shown {
    match kind {
        "1" | "28" => Shown::Address(data.parse().unwrap()),
        "5" => Shown::Alias(NameBuf::from_ascii(data.as_bytes()).unwrap()),
        "65" => {
            let mut fields = data.split(' ');
            let mut binding = Binding {
                priority: fields.next().unwrap().parse().unwrap(),
                target: fields
                    .next()
                    .unwrap()
                    .split('.')
                    .filter(|label| !label.is_empty())
                    .map(|label| label.as_bytes().to_vec())
                    .collect(),
                ..Binding::default()
            };
            for field in fields {
                let (key, value) = field.split_once('=').unwrap();
                match key {
                    "alpn" => binding.alpn = value.split(',').map(|id| id.as_bytes().to_vec()).collect(),
                    "port" => binding.port = Some(value.parse().unwrap()),
                    "ipv4hint" => binding.ipv4hint = value.split(',').map(|ip| ip.parse().unwrap()).collect(),
                    "ipv6hint" => binding.ipv6hint = value.split(',').map(|ip| ip.parse().unwrap()).collect(),
                    "ech" => binding.ech = Some(base64(value)),
                    other => panic!("a key that the recorded answers do not hold: {other}"),
                }
            }
            Shown::Binding(binding)
        }
        other => panic!("a type that the recorded answers do not hold: {other}"),
    }
}

/// The binding of `service`, in the form of [`Binding`].
fn binding(service: &Service<'_>) -> Binding {
    let mut binding = Binding {
        priority: service.priority,
        target: service.target.labels().map(<[u8]>::to_vec).collect(),
        ..Binding::default()
    };
    for param in service.params() {
        match param {
            Param::Alpn(ids) => binding.alpn = ids.map(<[u8]>::to_vec).collect(),
            Param::Port(port) => binding.port = Some(port),
            Param::Ipv4Hint(hints) => binding.ipv4hint = hints.collect(),
            Param::Ipv6Hint(hints) => binding.ipv6hint = hints.collect(),
            Param::Ech(ech) => binding.ech = Some(ech.to_vec()),
            other => panic!("a parameter that the presentation does not show: {other:?}"),
        }
    }
    binding
}

#[test]
fn each_recorded_answer_parses_to_the_records_that_its_resolver_presents() {
    let mut shown_records: BTreeMap<&str, Vec<(NameBuf, Type, Shown)>> = BTreeMap::new();
    let mut statuses = BTreeMap::new();
    for line in EXPECTED.lines() {
        let fields: Vec<_> = line.split('\t').collect();
        match fields[..] {
            [stem, "status", status] => {
                statuses.insert(stem, status.parse::<u8>().unwrap());
            }
            [stem, owner, kind, data] => shown_records.entry(stem).or_default().push((
                NameBuf::from_ascii(owner.as_bytes()).unwrap(),
                Type(kind.parse().unwrap()),
                shown(kind, data),
            )),
            _ => panic!("a line of expected.tsv: {line}"),
        }
    }
    for (stem, bytes) in RECORDED {
        let message = Message::parse(bytes).unwrap_or_else(|_| panic!("{stem} parses"));
        assert_eq!(message.header().flags.rcode(), Rcode(statuses[stem]), "{stem}");
        let parsed: Vec<_> = message
            .answers()
            .filter(|record| record.kind != Type::OPT)
            .map(|record| {
                let data = match record.data {
                    Data::A(address) => Shown::Address(IpAddr::V4(address)),
                    Data::Aaaa(address) => Shown::Address(IpAddr::V6(address)),
                    Data::Cname(target) => Shown::Alias(target.to_buf()),
                    Data::Service(service) => Shown::Binding(binding(&service)),
                    other => panic!("{stem}: data that the presentation does not show: {other:?}"),
                };
                (record.name.to_buf(), record.kind, data)
            })
            .collect();
        let mut expected = shown_records.remove(stem).unwrap_or_default();
        // A record set has no order (RFC 2181, section 5), and resolvers rotate it.
        let mut parsed = parsed;
        for records in [&mut parsed, &mut expected] {
            records.sort_by_key(|record| format!("{record:?}"));
        }
        assert_eq!(parsed, expected, "{stem}");
    }
    assert!(shown_records.is_empty(), "each presented answer has its recording");
}

#[test]
fn the_resolver_gives_the_alpn_and_the_ech_of_a_recorded_https_answer() {
    let budget = Budget::new(NonZeroU64::new(1 << 26).unwrap());
    let server = "192.0.2.53:53".parse().unwrap();
    let mut resolver = Resolver::new(Config {
        servers: &[server],
        limits: Limits::DEFAULT,
        budget: &budget,
        entropy: ChaCha20Rng::from_seed([3; 32]),
    })
    .unwrap();
    let now = Instant::new(ClockDomain::new(1, Suspend::Pauses), 0);
    let deadline = Deadline::at(Instant::new(now.domain(), 10_000_000_000));
    let name = NameBuf::from_ascii(b"crypto.cloudflare.com").unwrap();
    resolver
        .lookup(&name, Records::AddressesAndHttps { port: 443 }, deadline, now)
        .unwrap();
    let mut queries = Vec::new();
    loop {
        match resolver.poll(now) {
            Action::Open { socket, .. } => resolver.opened(socket, rsnetwork::dns::Opened::Bound),
            Action::Send { socket, bytes, .. } => queries.push((socket, bytes.to_vec())),
            Action::Wait { .. } => break,
            other => panic!("an action before the answers: {other:?}"),
        }
    }
    let recorded = RECORDED[0].1;
    for (socket, query) in &queries {
        let kind = Message::parse(query).unwrap().questions().next().unwrap().kind;
        // The HTTPS answer is the recording, with the ID of the query: DNS over HTTPS gives ID 0.
        // Each address question gets the empty answer of a name with no record of its type.
        let mut answer = if kind == Type::HTTPS {
            recorded.to_vec()
        } else {
            let mut empty = query.clone();
            empty[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
            empty[10..12].copy_from_slice(&0_u16.to_be_bytes());
            empty.truncate(query.len() - 11);
            empty
        };
        answer[..2].copy_from_slice(&query[..2]);
        resolver.receive(*socket, server, &answer, now);
    }
    let resolution = loop {
        match resolver.poll(now) {
            Action::Close { .. } => {}
            Action::Done { result, .. } => break result.unwrap(),
            other => panic!("an action after the answers: {other:?}"),
        }
    };
    let services: Vec<_> = resolution.services().map(|service| binding(&service)).collect();
    let [service] = &services[..] else {
        panic!("one HTTPS record: {services:?}");
    };
    let line = EXPECTED.lines().next().unwrap();
    let Shown::Binding(expected) = shown("65", line.split('\t').nth(3).unwrap()) else {
        panic!("the first line presents the HTTPS record");
    };
    assert_eq!(*service, expected);
    assert!(service.ech.as_ref().is_some_and(|ech| !ech.is_empty()));
    assert!(!service.alpn.is_empty());
}
