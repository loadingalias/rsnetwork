//! The DNS stub resolver (N503) through its public API. The test is the host and the servers: it
//! does each action of the resolver, reads each query, and answers with a message that it builds
//! from the ID and the question of that query. Time is the time that the test gives each call.
#![cfg(feature = "dns")]

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use core::num::{NonZeroU8, NonZeroU64, NonZeroUsize};
use core::time::Duration;
use std::assert_matches;

use rsnetwork::buffer::{Buffer as _, Lease};
use rsnetwork::capacity::Budget;
use rsnetwork::dns::wire::{Message, NameBuf, Param, Type};
use rsnetwork::dns::{
    Action, ChaCha20Rng, Config, Event, Exchange, Family, Limits, LookupId, Opened, Records, Resolution, Resolver,
    SocketId, StreamId,
};
use rsnetwork::drive::{Ecn, Endpoint, Error, Inbound, Kind, Outbound, Progress, Received};
use rsnetwork::host::Engine as _;
use rsnetwork::time::{ClockDomain, Deadline, Instant, Suspend};

const FIRST: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53)), 53);
const SECOND: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 53)), 53);

fn at(ms: u64) -> Instant {
    Instant::new(ClockDomain::new(1, Suspend::Pauses), ms * 1_000_000)
}

fn budget() -> Budget {
    Budget::new(NonZeroU64::new(1 << 26).unwrap())
}

fn resolver(servers: &[SocketAddr], limits: Limits, budget: &Budget) -> Resolver {
    Resolver::new(Config {
        servers,
        limits,
        budget,
        entropy: ChaCha20Rng::from_seed([7; 32]),
    })
    .unwrap()
}

fn name(text: &str) -> NameBuf {
    NameBuf::from_ascii(text.as_bytes()).unwrap()
}

/// What the resolver asked of the host in one run.
#[derive(Default)]
struct Run {
    opens: Vec<(SocketId, SocketAddr)>,
    sends: Vec<(SocketId, SocketAddr, Vec<u8>)>,
    connects: Vec<(StreamId, SocketAddr, Vec<u8>)>,
    closes: Vec<SocketId>,
    done: Vec<(LookupId, Result<Resolution, Error>)>,
}

/// Does each action of `resolver` at `now` until it waits. Each open takes the result of `bind`.
fn run_with(resolver: &mut Resolver, now: Instant, mut bind: impl FnMut(SocketAddr) -> Opened) -> Run {
    let mut run = Run::default();
    for _ in 0..256 {
        match resolver.poll(now) {
            Action::Open { socket, local } => {
                run.opens.push((socket, local));
                let opened = bind(local);
                resolver.opened(socket, opened);
            }
            Action::Send { socket, peer, bytes } => run.sends.push((socket, peer, bytes.to_vec())),
            Action::Connect { stream, peer, query } => run.connects.push((stream, peer, query.to_vec())),
            Action::Close { socket } => run.closes.push(socket),
            Action::Done { lookup, result } => run.done.push((lookup, result)),
            Action::Wait { .. } => return run,
        }
    }
    panic!("the resolver does not wait after 256 actions");
}

fn run(resolver: &mut Resolver, now: Instant) -> Run {
    run_with(resolver, now, |_| Opened::Bound)
}

/// A record of an answer: its owner (`None` for the name of the question), type, TTL, and data.
struct Rr {
    owner: Option<NameBuf>,
    kind: u16,
    ttl: u32,
    data: Vec<u8>,
}

fn rr(kind: u16, ttl: u32, data: &[u8]) -> Rr {
    Rr {
        owner: None,
        kind,
        ttl,
        data: data.to_vec(),
    }
}

/// An SOA record of the zone `example.com` whose minimum is `minimum`.
fn soa(ttl: u32, minimum: u32) -> Rr {
    let mut data = b"\x02ns\x07example\x03com\x00\x04host\x07example\x03com\x00".to_vec();
    for field in [1_u32, 7200, 3600, 1_209_600, minimum] {
        data.extend_from_slice(&field.to_be_bytes());
    }
    Rr {
        owner: Some(name("example.com")),
        kind: 6,
        ttl,
        data,
    }
}

/// The response to `query` with `rcode`, the cut flag when `truncated`, and `answers` and
/// `authorities`.
fn respond(query: &[u8], rcode: u8, truncated: bool, answers: &[Rr], authorities: &[Rr]) -> Vec<u8> {
    let message = Message::parse(query).unwrap();
    let question = message.questions().next().unwrap();
    let qname = question.name.to_buf();
    let flags = 0x8180_u16 | u16::from(rcode) | if truncated { 0x0200 } else { 0 };
    let mut bytes = query[..2].to_vec();
    bytes.extend_from_slice(&flags.to_be_bytes());
    for count in [1, answers.len(), authorities.len(), 0] {
        bytes.extend_from_slice(&u16::try_from(count).unwrap().to_be_bytes());
    }
    bytes.extend_from_slice(qname.as_wire());
    bytes.extend_from_slice(&question.kind.0.to_be_bytes());
    bytes.extend_from_slice(&1_u16.to_be_bytes());
    for record in answers.iter().chain(authorities) {
        match &record.owner {
            Some(owner) => bytes.extend_from_slice(owner.as_wire()),
            None => bytes.extend_from_slice(&[0xc0, 0x0c]),
        }
        bytes.extend_from_slice(&record.kind.to_be_bytes());
        bytes.extend_from_slice(&1_u16.to_be_bytes());
        bytes.extend_from_slice(&record.ttl.to_be_bytes());
        bytes.extend_from_slice(&u16::try_from(record.data.len()).unwrap().to_be_bytes());
        bytes.extend_from_slice(&record.data);
    }
    bytes
}

/// The ID and the type of the question of `query`.
fn asked(query: &[u8]) -> (u16, Type, NameBuf) {
    let message = Message::parse(query).unwrap();
    let question = message.questions().next().unwrap();
    (message.header().id, question.kind, question.name.to_buf())
}

/// The send of `run` for `kind`.
fn send_of(run: &Run, kind: Type) -> &(SocketId, SocketAddr, Vec<u8>) {
    run.sends
        .iter()
        .find(|(_, _, query)| asked(query).1 == kind)
        .expect("a query of the type")
}

/// An HTTPS binding in ServiceMode with alpn=h3,h2, port=8443, and an ECH configuration list.
const BINDING: &[u8] =
    b"\x00\x01\x00\x00\x01\x00\x06\x02h3\x02h2\x00\x03\x00\x02\x20\xfb\x00\x05\x00\x04\xfe\x0d\x00\x00";

#[test]
fn a_lookup_asks_each_question_from_a_drawn_port_and_gives_the_addresses_and_the_https_records() {
    let budget = budget();
    let mut resolver = resolver(&[FIRST], Limits::DEFAULT, &budget);
    let lookup = resolver
        .lookup(
            &name("example.com"),
            Records::AddressesAndHttps { port: 443 },
            Deadline::at(at(10_000)),
            at(0),
        )
        .unwrap();
    let first = run(&mut resolver, at(0));
    let [(socket, local)] = first.opens[..] else {
        panic!("one socket: {:?}", first.opens);
    };
    assert_eq!(
        (socket.family, local.ip()),
        (Family::V4, IpAddr::V4(Ipv4Addr::UNSPECIFIED))
    );
    assert!(local.port() >= 1024);
    assert_eq!(first.sends.len(), 3);
    let mut ids: Vec<_> = first.sends.iter().map(|(_, _, query)| asked(query).0).collect();
    ids.dedup();
    assert_eq!(ids.len(), 3, "each query has its own ID");
    assert!(first.sends.iter().all(|(from, to, _)| *from == socket && *to == FIRST));

    let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7);
    // The A answer comes first: the IPv6 addresses still come first in the resolution.
    let answers = [
        (
            Type::A,
            respond(
                &send_of(&first, Type::A).2,
                0,
                false,
                &[rr(1, 60, &[192, 0, 2, 7])],
                &[],
            ),
        ),
        (
            Type::AAAA,
            respond(
                &send_of(&first, Type::AAAA).2,
                0,
                false,
                &[rr(28, 300, &v6.octets())],
                &[],
            ),
        ),
        (
            Type::HTTPS,
            respond(&send_of(&first, Type::HTTPS).2, 0, false, &[rr(65, 120, BINDING)], &[]),
        ),
    ];
    for (_, answer) in &answers {
        resolver.receive(socket, FIRST, answer, at(5));
    }
    let end = run(&mut resolver, at(5));
    assert_eq!(end.closes, [socket]);
    let [(done, Ok(resolution))] = &end.done[..] else {
        panic!("the lookup ended: {:?}", end.done.len());
    };
    assert_eq!(*done, lookup);
    assert!(resolution.exists());
    assert_eq!(
        resolution.addresses(),
        [IpAddr::V6(v6), IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))]
    );
    assert_eq!(resolution.expires(), at(60_005), "the A record expires first");
    let services: Vec<_> = resolution.services().collect();
    let [service] = &services[..] else {
        panic!("one HTTPS record");
    };
    let params: Vec<_> = service.params().collect();
    let [Param::Alpn(alpn), Param::Port(8443), Param::Ech(ech)] = &params[..] else {
        panic!("alpn, port, and ech: {params:?}");
    };
    assert_eq!(alpn.clone().collect::<Vec<_>>(), [b"h3".as_slice(), b"h2"]);
    assert_eq!(*ech, [0xfe, 0x0d, 0, 0]);
}

#[test]
fn the_https_records_of_another_port_have_their_own_name_which_says_nothing_about_the_host() {
    let budget = budget();
    let mut resolver = resolver(&[FIRST], Limits::DEFAULT, &budget);
    // The cache answers the second lookup.
    for sends in [3, 0] {
        resolver
            .lookup(
                &name("example.com"),
                Records::AddressesAndHttps { port: 8443 },
                Deadline::at(at(10_000)),
                at(0),
            )
            .unwrap();
        let mut run_of = run(&mut resolver, at(0));
        assert_eq!(run_of.sends.len(), sends);
        for (socket, peer, query) in core::mem::take(&mut run_of.sends) {
            let (_, kind, owner) = asked(&query);
            // RFC 9460, section 9.1.
            let expected = if kind == Type::HTTPS {
                "_8443._https.example.com"
            } else {
                "example.com"
            };
            assert_eq!(owner, name(expected));
            let answer = match kind {
                Type::A => respond(&query, 0, false, &[rr(1, 60, &[192, 0, 2, 7])], &[]),
                Type::HTTPS => respond(&query, 3, false, &[], &[soa(60, 60)]),
                _ => respond(&query, 0, false, &[], &[soa(60, 60)]),
            };
            resolver.receive(socket, peer, &answer, at(1));
        }
        run_of.done.extend(run(&mut resolver, at(1)).done);
        let [(_, Ok(resolution))] = &run_of.done[..] else {
            panic!("the lookup ended");
        };
        assert!(resolution.exists());
        assert_eq!(resolution.addresses(), [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))]);
    }
}

#[test]
fn an_answer_from_another_peer_or_with_another_id_or_question_changes_nothing() {
    let budget = budget();
    let mut resolver = resolver(&[FIRST], Limits::DEFAULT, &budget);
    resolver
        .lookup(
            &name("example.com"),
            Records::Addresses,
            Deadline::at(at(10_000)),
            at(0),
        )
        .unwrap();
    let first = run(&mut resolver, at(0));
    let (socket, _, query) = send_of(&first, Type::A);
    let answer = respond(query, 0, false, &[rr(1, 60, &[192, 0, 2, 7])], &[]);
    // Another source address.
    resolver.receive(*socket, SECOND, &answer, at(1));
    // Another ID.
    let mut other_id = answer.clone();
    other_id[1] ^= 1;
    resolver.receive(*socket, FIRST, &other_id, at(1));
    // Another question: a response for www.example.com with the ID of the query.
    let mut other_name = answer[..12].to_vec();
    other_name.extend_from_slice(b"\x03www\x07example\x03com\x00\x00\x01\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x09");
    other_name[6..8].copy_from_slice(&1_u16.to_be_bytes());
    resolver.receive(*socket, FIRST, &other_name, at(1));
    // A query, not a response.
    resolver.receive(*socket, FIRST, query, at(1));
    let later = run(&mut resolver, at(1));
    assert!(later.done.is_empty() && later.sends.is_empty(), "nothing changed");
    // The answer itself, and the empty answer of AAAA, end the lookup.
    resolver.receive(*socket, FIRST, &answer, at(2));
    let aaaa = respond(&send_of(&first, Type::AAAA).2, 0, false, &[], &[soa(60, 60)]);
    resolver.receive(*socket, FIRST, &aaaa, at(2));
    let end = run(&mut resolver, at(2));
    let [(_, Ok(resolution))] = &end.done[..] else {
        panic!("the lookup ended");
    };
    assert_eq!(resolution.addresses(), [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))]);
}

/// Resolves `example.com` for its addresses at `now`, with the answers that `answer` gives for
/// each query, and gives the run of the answers.
fn resolve(resolver: &mut Resolver, now: Instant, mut answer: impl FnMut(&[u8]) -> Vec<u8>) -> Run {
    resolver
        .lookup(
            &name("example.com"),
            Records::Addresses,
            Deadline::at(now.checked_add(Duration::from_secs(10)).unwrap()),
            now,
        )
        .unwrap();
    let first = run(resolver, now);
    for (socket, peer, query) in &first.sends {
        resolver.receive(*socket, *peer, &answer(query), now);
    }
    let mut end = run(resolver, now);
    end.opens.splice(0..0, first.opens);
    end.sends.splice(0..0, first.sends);
    end.connects.splice(0..0, first.connects);
    end.closes.splice(0..0, first.closes);
    end.done.splice(0..0, first.done);
    end
}

#[test]
fn a_cached_answer_expires_at_its_ttl() {
    let budget = budget();
    let mut resolver = resolver(&[FIRST], Limits::DEFAULT, &budget);
    let answer = |query: &[u8]| match asked(query).1 {
        Type::A => respond(query, 0, false, &[rr(1, 30, &[192, 0, 2, 7])], &[]),
        _ => respond(query, 0, false, &[], &[soa(3600, 30)]),
    };
    let first = resolve(&mut resolver, at(0), answer);
    assert_eq!(first.sends.len(), 2);
    // Just before the TTL ends, the cache answers: no query goes.
    let cached = resolve(&mut resolver, at(29_999), answer);
    assert!(cached.sends.is_empty());
    let [(_, Ok(resolution))] = &cached.done[..] else {
        panic!("the cache answered");
    };
    assert_eq!(resolution.addresses(), [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))]);
    assert_eq!(resolution.expires(), at(30_000));
    // At the TTL, each answer is gone.
    let expired = resolve(&mut resolver, at(30_000), answer);
    assert_eq!(expired.sends.len(), 2);
}

#[test]
fn an_address_limit_on_one_lookup_does_not_truncate_the_cached_record_set() {
    let budget = budget();
    let mut resolver = resolver(
        &[FIRST],
        Limits {
            addresses: NonZeroUsize::new(2).unwrap(),
            ..Limits::DEFAULT
        },
        &budget,
    );
    resolver
        .lookup(
            &name("example.com"),
            Records::Addresses,
            Deadline::at(at(10_000)),
            at(0),
        )
        .unwrap();
    let first = run(&mut resolver, at(0));
    // The A record arrives first. Only one of the two AAAA records fits this lookup.
    let (socket, peer, query) = send_of(&first, Type::A);
    resolver.receive(
        *socket,
        *peer,
        &respond(query, 0, false, &[rr(1, 30, &[192, 0, 2, 7])], &[]),
        at(0),
    );
    let (socket, peer, query) = send_of(&first, Type::AAAA);
    let records = [rr(28, 60, &[1; 16]), rr(28, 60, &[2; 16])];
    resolver.receive(*socket, *peer, &respond(query, 0, false, &records, &[]), at(0));
    assert_matches!(&run(&mut resolver, at(0)).done[..], [(_, Ok(result))] if result.addresses().iter().any(IpAddr::is_ipv4));
    let cached = resolve(&mut resolver, at(1), |_| panic!("both answers are live"));
    let [(_, Ok(result))] = &cached.done[..] else {
        panic!("the cache must answer");
    };
    assert_eq!(result.addresses(), [IpAddr::from([1; 16]), IpAddr::from([2; 16])]);
    assert_eq!(result.expires(), at(30_000));
}

#[test]
fn a_negative_answer_expires_at_its_ttl() {
    // RFC 2308, section 5: the TTL of the SOA record bounds by its minimum, here 30 s.
    let budget = budget();
    let mut resolver = resolver(&[FIRST], Limits::DEFAULT, &budget);
    let answer = |query: &[u8]| respond(query, 3, false, &[], &[soa(3600, 30)]);
    let first = resolve(&mut resolver, at(0), answer);
    let [(_, Ok(resolution))] = &first.done[..] else {
        panic!("the lookup ended");
    };
    assert!(!resolution.exists() && resolution.addresses().is_empty());
    let cached = resolve(&mut resolver, at(29_999), answer);
    assert!(cached.sends.is_empty(), "the negative answer is live");
    assert_matches!(&cached.done[..], [(_, Ok(resolution))] if !resolution.exists());
    let expired = resolve(&mut resolver, at(30_000), answer);
    assert_eq!(expired.sends.len(), 2, "the negative answer expired at its TTL");
}

#[test]
fn the_cache_keeps_at_most_its_entries_and_its_bytes() {
    let budget = budget();
    let limits = Limits {
        cache_entries: NonZeroUsize::new(2).unwrap(),
        cache_bytes: NonZeroUsize::new(256).unwrap(),
        ..Limits::DEFAULT
    };
    let mut resolver = resolver(&[FIRST], limits, &budget);
    let base = budget.bound() - budget.available();
    // Each lookup of a name stores two answers, A and AAAA, so a second name takes the place of
    // the first one.
    let answer = |query: &[u8]| match asked(query).1 {
        Type::A => respond(query, 0, false, &[rr(1, 300, &[192, 0, 2, 7])], &[]),
        _ => respond(
            query,
            0,
            false,
            &[rr(28, 300, &[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7])],
            &[],
        ),
    };
    for host in ["a.example.com", "b.example.com", "c.example.com"] {
        resolver
            .lookup(&name(host), Records::Addresses, Deadline::at(at(10_000)), at(0))
            .unwrap();
        let first = run(&mut resolver, at(0));
        for (socket, peer, query) in &first.sends {
            resolver.receive(*socket, *peer, &answer(query), at(0));
        }
        drop(run(&mut resolver, at(0)));
        // With each resolution dropped, the cache holds at most its 256 bytes of messages.
        assert!(budget.bound() - budget.available() - base <= 256);
    }
    resolver
        .lookup(
            &name("a.example.com"),
            Records::Addresses,
            Deadline::at(at(10_000)),
            at(1),
        )
        .unwrap();
    assert_eq!(
        run(&mut resolver, at(1)).sends.len(),
        2,
        "the first name left the cache"
    );
}

#[test]
fn a_cut_answer_asks_again_over_tcp() {
    let budget = budget();
    let mut resolver = resolver(&[FIRST], Limits::DEFAULT, &budget);
    resolver
        .lookup(
            &name("example.com"),
            Records::Addresses,
            Deadline::at(at(10_000)),
            at(0),
        )
        .unwrap();
    let first = run(&mut resolver, at(0));
    for (socket, peer, query) in &first.sends {
        let cut = asked(query).1 == Type::A;
        let answer = if cut {
            respond(query, 0, true, &[], &[])
        } else {
            respond(query, 0, false, &[], &[soa(60, 60)])
        };
        resolver.receive(*socket, *peer, &answer, at(1));
    }
    let tcp = run(&mut resolver, at(1));
    let [(stream, peer, query)] = &tcp.connects[..] else {
        panic!("one TCP exchange: {:?}", tcp.connects.len());
    };
    assert_eq!((*peer, asked(query).1), (FIRST, Type::A));
    let answer = respond(query, 0, false, &[rr(1, 60, &[192, 0, 2, 7])], &[]);
    resolver.receive_stream(*stream, &answer, at(2));
    let end = run(&mut resolver, at(2));
    let [(_, Ok(resolution))] = &end.done[..] else {
        panic!("the lookup ended");
    };
    assert_eq!(resolution.addresses(), [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))]);
}

#[test]
fn a_lost_query_goes_to_the_next_server_and_the_lookup_fails_after_its_attempts() {
    let budget = budget();
    let limits = Limits {
        attempts: NonZeroU8::new(3).unwrap(),
        ..Limits::DEFAULT
    };
    let mut resolver = resolver(&[FIRST, SECOND], limits, &budget);
    resolver
        .lookup(
            &name("example.com"),
            Records::Addresses,
            Deadline::at(at(60_000)),
            at(0),
        )
        .unwrap();
    let first = run(&mut resolver, at(0));
    assert!(first.sends.iter().all(|(_, peer, _)| *peer == FIRST));
    assert!(run(&mut resolver, at(999)).sends.is_empty(), "the first wait is 1 s");
    let second = run(&mut resolver, at(1000));
    assert_eq!(second.sends.len(), 2);
    assert!(second.sends.iter().all(|(_, peer, _)| *peer == SECOND));
    let ids = |run: &Run| run.sends.iter().map(|(_, _, query)| asked(query).0).collect::<Vec<_>>();
    assert!(
        ids(&second).iter().all(|id| !ids(&first).contains(id)),
        "each attempt has a new ID"
    );
    assert!(run(&mut resolver, at(2999)).sends.is_empty(), "the second wait is 2 s");
    let third = run(&mut resolver, at(3000));
    assert!(third.sends.iter().all(|(_, peer, _)| *peer == FIRST));
    let end = run(&mut resolver, at(7000));
    let [(_, Err(error))] = &end.done[..] else {
        panic!("the lookup failed");
    };
    assert_eq!(error.kind(), Kind::Deadline);
}

#[test]
fn a_server_failure_asks_the_next_server() {
    let budget = budget();
    let mut resolver = resolver(&[FIRST, SECOND], Limits::DEFAULT, &budget);
    resolver
        .lookup(
            &name("example.com"),
            Records::Addresses,
            Deadline::at(at(10_000)),
            at(0),
        )
        .unwrap();
    let first = run(&mut resolver, at(0));
    for (socket, peer, query) in &first.sends {
        resolver.receive(*socket, *peer, &respond(query, 2, false, &[], &[]), at(1));
    }
    let second = run(&mut resolver, at(1));
    assert_eq!(second.sends.len(), 2);
    assert!(second.sends.iter().all(|(_, peer, _)| *peer == SECOND));
}

#[test]
fn an_alias_chain_resolves_within_its_bound_and_fails_beyond_it() {
    let budget = budget();
    let limits = Limits {
        chain: 1,
        ..Limits::DEFAULT
    };
    let mut resolver = resolver(&[FIRST], limits, &budget);
    let cname = |target: &str| name(target).as_wire().to_vec();
    // One alias, then the address of its target.
    let one = |query: &[u8]| match asked(query).1 {
        Type::A => respond(
            query,
            0,
            false,
            &[
                rr(5, 60, &cname("cdn.example.net")),
                Rr {
                    owner: Some(name("cdn.example.net")),
                    kind: 1,
                    ttl: 60,
                    data: vec![192, 0, 2, 7],
                },
            ],
            &[],
        ),
        _ => respond(query, 0, false, &[], &[soa(60, 60)]),
    };
    let end = resolve(&mut resolver, at(0), one);
    let [(_, Ok(resolution))] = &end.done[..] else {
        panic!("the lookup ended");
    };
    assert_eq!(resolution.addresses(), [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))]);
    // Two aliases, for each question, pass the bound of one.
    let two = |query: &[u8]| {
        respond(
            query,
            0,
            false,
            &[
                rr(5, 60, &cname("one.example.net")),
                Rr {
                    owner: Some(name("one.example.net")),
                    kind: 5,
                    ttl: 60,
                    data: cname("two.example.net"),
                },
            ],
            &[],
        )
    };
    let mut resolver = self::resolver(&[FIRST], limits, &budget);
    let end = resolve(&mut resolver, at(0), two);
    let [(_, Err(error))] = &end.done[..] else {
        panic!("the lookup failed");
    };
    assert_eq!(error.kind(), Kind::Malformed);
}

#[test]
fn a_port_that_another_socket_holds_draws_another_port() {
    let budget = budget();
    let mut resolver = resolver(&[FIRST], Limits::DEFAULT, &budget);
    resolver
        .lookup(
            &name("example.com"),
            Records::Addresses,
            Deadline::at(at(10_000)),
            at(0),
        )
        .unwrap();
    let mut first_port = None;
    let first = run_with(&mut resolver, at(0), |local| {
        if first_port.is_none() {
            first_port = Some(local.port());
            Opened::PortInUse
        } else {
            Opened::Bound
        }
    });
    let [(_, held), (_, bound)] = first.opens[..] else {
        panic!("two opens: {:?}", first.opens);
    };
    assert_ne!(held.port(), bound.port());
    assert_eq!(first.sends.len(), 2);
}

/// One drive of `exchange`.
fn drive(exchange: &mut Exchange, inbound: &mut Inbound, outbound: &mut Outbound) -> (Option<Event>, Progress) {
    let (event, turn) = exchange.drive(inbound, outbound, None);
    (event, turn.progress)
}

fn give(inbound: &mut Inbound, bytes: &[u8]) {
    let received = Received {
        region: Lease::from(bytes.to_vec()),
        endpoint: Endpoint {
            peer: FIRST,
            local: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 40_000),
            ecn: Ecn::NotEct,
            segment: None,
        },
        capacity: 1 << 16,
    };
    inbound.push(received).unwrap();
}

#[test]
fn an_exchange_sends_its_query_after_its_length_and_reads_an_answer_in_pieces() {
    // RFC 1035, section 4.2.2: each message after its 2-byte length.
    let budget = budget();
    let (mut inbound, mut outbound) = (
        Inbound::new(NonZeroUsize::new(8).unwrap(), &budget).unwrap(),
        Outbound::new(NonZeroUsize::new(8).unwrap(), &budget).unwrap(),
    );
    let query = b"the query".as_slice();
    let mut exchange = Exchange::new(query, &budget).unwrap();
    assert_matches!(
        drive(&mut exchange, &mut inbound, &mut outbound),
        (None, Progress::Blocked(rsnetwork::drive::Blocked::Input))
    );
    let output = outbound.submit().expect("the query is out");
    assert_eq!(output.region.bytes(), b"\x00\x09the query");
    let answer = b"an answer of 22 bytes!";
    let framed = [&u16::try_from(answer.len()).unwrap().to_be_bytes()[..], answer].concat();
    for piece in [&framed[..1], &framed[1..4], &framed[4..]] {
        assert_eq!(exchange.answer(), None);
        give(&mut inbound, piece);
        let (event, _) = drive(&mut exchange, &mut inbound, &mut outbound);
        if event.is_some() {
            break;
        }
    }
    assert_eq!(exchange.answer(), Some(answer.as_slice()));
    assert_matches!(
        drive(&mut exchange, &mut inbound, &mut outbound),
        (None, Progress::Terminal(Ok(())))
    );
}

#[test]
fn an_exchange_whose_server_closes_before_its_whole_answer_ends_partial() {
    let budget = budget();
    let (mut inbound, mut outbound) = (
        Inbound::new(NonZeroUsize::new(8).unwrap(), &budget).unwrap(),
        Outbound::new(NonZeroUsize::new(8).unwrap(), &budget).unwrap(),
    );
    let mut exchange = Exchange::new(b"q", &budget).unwrap();
    let (None, _) = drive(&mut exchange, &mut inbound, &mut outbound) else {
        panic!("no answer yet");
    };
    give(&mut inbound, b"\x00\x10part");
    inbound.end();
    let (event, progress) = drive(&mut exchange, &mut inbound, &mut outbound);
    assert!(event.is_none());
    assert_matches!(progress, Progress::Terminal(Err(error)) if error.kind() == Kind::Partial);
}

#[test]
fn a_https_record_set_with_a_record_that_is_not_valid_gives_no_binding() {
    // RFC 9460, section 2.2: reject the whole record set, and resolve the addresses.
    let budget = budget();
    let mut resolver = resolver(&[FIRST], Limits::DEFAULT, &budget);
    resolver
        .lookup(
            &name("example.com"),
            Records::AddressesAndHttps { port: 443 },
            Deadline::at(at(10_000)),
            at(0),
        )
        .unwrap();
    let first = run(&mut resolver, at(0));
    for (socket, peer, query) in &first.sends {
        let answer = match asked(query).1 {
            // alpn with an empty ID, beside a valid binding.
            Type::HTTPS => respond(
                query,
                0,
                false,
                &[rr(65, 60, BINDING), rr(65, 60, b"\x00\x02\x00\x00\x01\x00\x01\x00")],
                &[],
            ),
            Type::A => respond(query, 0, false, &[rr(1, 60, &[192, 0, 2, 7])], &[]),
            _ => respond(query, 0, false, &[], &[soa(60, 60)]),
        };
        resolver.receive(*socket, *peer, &answer, at(1));
    }
    let end = run(&mut resolver, at(1));
    let [(_, Ok(resolution))] = &end.done[..] else {
        panic!("the lookup ended");
    };
    assert_eq!(resolution.services().count(), 0);
    assert_eq!(resolution.addresses().len(), 1);
}

#[test]
fn the_https_answer_has_50_ms_after_the_addresses_and_then_the_lookup_ends_without_it() {
    let budget = budget();
    let mut resolver = resolver(&[FIRST], Limits::DEFAULT, &budget);
    let deadline = Deadline::at(at(60_000));
    resolver
        .lookup(
            &name("example.com"),
            Records::AddressesAndHttps { port: 443 },
            deadline,
            at(0),
        )
        .unwrap();
    let sent = run(&mut resolver, at(0));
    let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets();
    for (kind, data) in [(Type::A, &[192, 0, 2, 1][..]), (Type::AAAA, &v6[..])] {
        let (socket, peer, query) = send_of(&sent, kind);
        resolver.receive(
            *socket,
            *peer,
            &respond(query, 0, false, &[rr(kind.0, 60, data)], &[]),
            at(10),
        );
    }
    assert!(run(&mut resolver, at(10)).done.is_empty());
    assert!(run(&mut resolver, at(59)).done.is_empty(), "the HTTPS answer has 50 ms");
    let end = run(&mut resolver, at(60));
    let [(_, Ok(resolution))] = &end.done[..] else {
        panic!("the lookup ends with its addresses");
    };
    assert_eq!(resolution.addresses().len(), 2);
    assert_eq!(resolution.services().count(), 0);
}
