//! The selection policy of a client (N505): which connection carries a request, with no I/O.
//!
//! The host here is caller-driven. It does the steps of the module page of `client::select`, with
//! a real pool, on a clock that the test moves. Its network is a table: each address of each
//! transport completes its handshake after a fixed time, fails after a fixed time, or gives no
//! answer.

use core::net::SocketAddr;
use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use core::task::Poll;
use core::time::Duration;
use std::assert_matches;
use std::io;

use rsnetwork::capacity::{Budget, Permit};
use rsnetwork::client::Operation;
use rsnetwork::client::establish::{Candidate, ConnectError, Dial, Outcome, Step, Transport};
use rsnetwork::client::pool::{self, KeyExchange, Pool};
use rsnetwork::client::select::{Late, Limits, Origin, Policy, Reason, Report, Selected, Selector, Service, Versions};
use rsnetwork::drive::{Error, Kind};
use rsnetwork::message::Version;
use rsnetwork::time::{ClockDomain, Deadline, Instant, Suspend};
use rsnetwork::value::{Authority, Host as Named, Scheme};

const MANY: NonZeroU32 = NonZeroU32::new(100).unwrap();
const TIMED_OUT: ConnectError = ConnectError::Io(io::ErrorKind::TimedOut);
const UNTRUSTED: ConnectError =
    ConnectError::Operation(Error::new(Kind::Trust, "the certificate is not valid for the name"));
const ANY: Policy = Policy {
    versions: Versions::ALL,
    need: KeyExchange::Classical,
};

fn at(ms: u64) -> Instant {
    Instant::new(ClockDomain::new(5, Suspend::Pauses), ms * 1_000_000)
}

fn ms(time: u64) -> Duration {
    Duration::from_millis(time)
}

fn v4() -> SocketAddr {
    "192.0.2.1:443".parse().unwrap()
}

fn v6() -> SocketAddr {
    "[2001:db8::1]:443".parse().unwrap()
}

/// `https://<authority>` for the partition `alice` on the network `network`.
fn origin<'a>(authority: &'a str, network: &'a [u8]) -> Origin<'a> {
    Origin {
        scheme: Scheme::HTTPS,
        authority: Authority::new(authority.as_bytes()).unwrap(),
        partition: b"alice",
        proxy: None,
        network,
    }
}

/// What one address of one transport does with an attempt.
#[derive(Clone, Copy)]
enum Answer {
    /// The handshake completes this many milliseconds after its start.
    After(u64),
    /// The attempt fails this many milliseconds after its start.
    Fails(u64, ConnectError),
    /// No answer comes.
    Never,
}

/// One attempt of the host: its candidate, the time and the kind of its end, and its place in the
/// work of the operation.
struct Attempt {
    candidate: Candidate,
    ends: Option<(u64, Result<(), ConnectError>)>,
    _place: Permit,
}

/// The connection that the pool holds: the host gives it no meaning but its version.
#[derive(Debug, PartialEq, Eq)]
struct Connection(Version);

/// The result of one request.
struct Done {
    report: Report,
    /// The connection of the request in the pool.
    id: pool::Id,
    late: Option<Late<Attempt>>,
}

struct Host {
    selector: Selector,
    pool: Pool<Connection>,
    budget: Budget,
    network: Vec<(Transport, SocketAddr, Answer)>,
    /// Each start of an attempt: its time in milliseconds, its transport, and its address.
    started: Vec<(u64, Transport, SocketAddr)>,
    /// The places that the last operation still held at its end.
    occupied: u64,
}

impl Host {
    fn new(origins: usize, network: &[(Transport, SocketAddr, Answer)]) -> Self {
        let budget = Budget::new(NonZeroU64::new(1 << 24).unwrap());
        let limits = Limits {
            origins: NonZeroUsize::new(origins).unwrap(),
            ..Limits::default()
        };
        Self {
            selector: Selector::new(limits, &budget).unwrap(),
            pool: Pool::new(pool::Limits::default(), &budget).unwrap(),
            budget,
            network: network.to_vec(),
            started: Vec::new(),
            occupied: 0,
        }
    }

    fn answer(&self, candidate: &Candidate) -> Answer {
        let found = self
            .network
            .iter()
            .find(|(transport, address, _)| (*transport, *address) == (candidate.transport, candidate.address));
        found.map_or(Answer::Never, |(.., answer)| *answer)
    }

    /// One request at `start` milliseconds, with the steps of the module page. A new connection
    /// on TCP is HTTP/2, as the server here selects, and it goes in the pool with its exchange.
    fn request(
        &mut self,
        origin: &Origin<'_>,
        policy: Policy,
        services: &[Service<'_>],
        start: u64,
    ) -> Result<Done, ConnectError> {
        self.started.clear();
        let addresses = services.first().map_or(&[][..], |service| service.addresses);
        for addresses in [&[][..], addresses] {
            let pooled = self
                .selector
                .pooled(&mut self.pool, origin, policy, addresses, at(start), |_| false);
            if let Some(report) = pooled {
                let Selected::Pooled(id) = report.selected else {
                    panic!("a pooled report names its connection");
                };
                return Ok(Done { report, id, late: None });
            }
        }
        let plan = self
            .selector
            .plan(origin, policy, services, &Dial::default(), at(start), &self.budget)?;
        let reason = plan.reason();
        let mut operation = Operation::new(Deadline::at(at(start + 30_000)), NonZeroUsize::new(8).unwrap());
        let mut race = plan.race(&mut operation, at(start), &self.budget)?;
        let mut now = start;
        let won = loop {
            let mut starts = Vec::new();
            // The next end of an attempt with no result: the host wakes at it, as at readiness.
            let mut wake = u64::MAX;
            let step = race.advance(
                at(now),
                |candidate, place| {
                    starts.push(*candidate);
                    Ok(Attempt {
                        candidate: *candidate,
                        ends: None,
                        _place: place,
                    })
                },
                |attempt: &mut Attempt| {
                    // The first poll of an attempt is its start: the network gives its end.
                    let (ends, end) = *attempt
                        .ends
                        .get_or_insert_with(|| match self.answer(&attempt.candidate) {
                            Answer::After(time) => (now + time, Ok(())),
                            Answer::Fails(time, error) => (now + time, Err(error)),
                            Answer::Never => (u64::MAX, Ok(())),
                        });
                    if now < ends {
                        wake = wake.min(ends);
                        return Poll::Pending;
                    }
                    Poll::Ready(end.map(|()| attempt.candidate))
                },
            );
            self.started.extend(
                starts
                    .iter()
                    .map(|candidate| (now, candidate.transport, candidate.address)),
            );
            match step {
                Ok(Step::Connected(candidate)) => break Ok(candidate),
                Ok(Step::Wait(deadline)) => now = wake.min(deadline.instant().as_nanos() / 1_000_000),
                Err(error) => break Err(error),
            }
        };
        let candidate = match won {
            Ok(candidate) => candidate,
            Err(error) => {
                drop(race);
                self.occupied = operation.occupied();
                return Err(error);
            }
        };
        let version = match candidate.transport {
            Transport::Quic => Version::Http3,
            Transport::Tcp => Version::Http2,
        };
        let (report, late) = self.selector.finish(origin, reason, race, version, at(now))?;
        let id = self.insert(origin, version, candidate.address, now);
        Ok(Done { report, id, late })
    }

    /// Puts a new connection of `version` in the pool, with one exchange.
    fn insert(&mut self, origin: &Origin<'_>, version: Version, peer: SocketAddr, now: u64) -> pool::Id {
        let key = origin.key(version);
        self.pool
            .insert(&key, peer, KeyExchange::Hybrid, MANY, Connection(version), at(now))
            .map_err(|(error, _)| error)
            .unwrap()
    }

    /// Drives the late attempt of a request to its end, as the network gives it. A connection
    /// that completes goes in the pool with no exchange. Gives the time of the end.
    fn settle(&mut self, origin: &Origin<'_>, late: Late<Attempt>) -> u64 {
        let (ends, end) = match self.answer(&late.attempt.candidate) {
            Answer::After(time) => (time, Ok(())),
            Answer::Fails(time, error) => (time, Err(error)),
            Answer::Never => panic!("a late attempt needs an end"),
        };
        let ends = late.started.as_nanos() / 1_000_000 + ends;
        self.selector.late(origin, late.started, end, at(ends));
        if end.is_ok() {
            let id = self.insert(origin, Version::Http3, late.attempt.candidate.address, ends);
            assert!(self.pool.release(id, at(ends)).is_none());
        }
        ends
    }

    /// Closes each connection of the pool, so the next request needs a new one.
    fn close(&mut self, ids: &[pool::Id]) {
        for id in ids {
            self.pool.remove(*id).unwrap();
        }
    }
}

/// The transport and the outcome of each candidate that started.
fn tried(report: &Report) -> Vec<(Transport, Outcome)> {
    report
        .tried()
        .map(|(candidate, outcome)| (candidate.transport, *outcome))
        .collect()
}

#[test]
fn a_request_uses_a_warm_pooled_connection_and_starts_no_handshake() {
    let mut host = Host::new(
        8,
        &[
            (Transport::Quic, v4(), Answer::After(30)),
            (Transport::Tcp, v4(), Answer::After(40)),
        ],
    );
    let origin = origin("server.test", b"wifi");
    let id = host.insert(&origin, Version::Http2, v4(), 0);
    assert!(host.pool.release(id, at(1)).is_none());
    // The origin offers HTTP/3 too. The pooled HTTP/2 connection needs no handshake, so it wins.
    let services = [Service {
        versions: Versions::ALL,
        addresses: &[v4()],
    }];
    let done = host.request(&origin, ANY, &services, 10).unwrap();
    assert_eq!(
        (done.report.version, done.report.selected),
        (Version::Http2, Selected::Pooled(id))
    );
    assert_eq!(done.report.reason, Reason::Pooled);
    assert_eq!((host.started.len(), done.report.tried().count()), (0, 0));
    assert_eq!(host.pool.get(done.id), Some(&mut Connection(Version::Http2)));
    // A policy that forbids HTTP/2 cannot take it: the request makes a connection.
    let no_h2 = Policy {
        versions: Versions::ALL.without(Version::Http2),
        ..ANY
    };
    let done = host.request(&origin, no_h2, &services, 20).unwrap();
    assert_eq!(
        (done.report.version, done.report.reason),
        (Version::Http3, Reason::Unmeasured)
    );
}

#[test]
fn a_proxy_never_uses_a_direct_connection_another_proxy_or_a_quic_alternative() {
    let network = [
        (Transport::Quic, v6(), Answer::After(1)),
        (Transport::Tcp, v6(), Answer::After(5)),
    ];
    let mut host = Host::new(8, &network);
    let direct = origin("server.test", b"wifi");
    let proxy = |origin| Origin {
        proxy: Some(rsnetwork::client::proxy::Id::new().unwrap()),
        ..origin
    };
    let (one, two) = (proxy(direct), proxy(direct));
    let services = [Service {
        versions: Versions::ALL,
        addresses: &[v6()],
    }];
    host.selector.advertise(&direct, [&b"h3=\":444\""[..]], at(0));
    host.selector.advertise(&one, [&b"h3=\":445\""[..]], at(0));
    assert!(host.selector.alternative(&one, at(1)).is_none());
    assert_eq!(host.selector.alternative(&direct, at(1)).unwrap().port, 444);
    let initial = host.request(&direct, ANY, &services, 1).unwrap();
    assert_eq!(initial.report.version, Version::Http3);
    for (route, start) in [(&one, 10), (&two, 20)] {
        let sent = host.request(route, ANY, &services, start).unwrap();
        assert_eq!(host.started, [(start, Transport::Tcp, v6())]);
        assert_eq!(
            (sent.report.version, sent.report.reason),
            (Version::Http2, Reason::Proxy)
        );
        let reused = host.request(route, ANY, &services, start + 6).unwrap();
        assert_eq!(reused.report.selected, Selected::Pooled(sent.id));
        assert_eq!(reused.report.reason, Reason::Proxy);
    }
    let forward = Origin {
        scheme: Scheme::HTTP,
        ..one
    };
    for (route, version) in [(&one, Version::Http3), (&forward, Version::Http2)] {
        let required = Policy {
            versions: Versions::only(version),
            ..ANY
        };
        let error = host.request(route, required, &services, 30).err();
        assert_matches!(error, Some(ConnectError::Operation(e)) if e.kind() == Kind::Unsupported);
        assert!(host.started.is_empty());
    }
    let plan = host
        .selector
        .plan(&forward, ANY, &services, &Dial::default(), at(30), &host.budget)
        .unwrap();
    assert_eq!(plan.reason(), Reason::Proxy);
    assert!(
        plan.candidates()
            .map(|candidate| candidate.transport)
            .eq([Transport::Tcp])
    );
}

#[test]
fn a_new_connection_to_an_origin_with_each_version_uses_http3_on_a_clean_path() {
    let network = [
        (Transport::Quic, v6(), Answer::After(30)),
        (Transport::Tcp, v6(), Answer::After(40)),
    ];
    let mut host = Host::new(8, &network);
    let origin = origin("server.test", b"wifi");
    let other_v6: SocketAddr = "[2001:db8::2]:443".parse().unwrap();
    let addresses = [v6(), other_v6, v4()];
    let services = [Service {
        versions: Versions::ALL,
        addresses: &addresses,
    }];
    // The order of Happy Eyeballs version 3: QUIC before TCP, and in each one the families in
    // turns, 250 ms after the one before.
    let plan = host
        .selector
        .plan(&origin, ANY, &services, &Dial::default(), at(0), &host.budget)
        .unwrap();
    let order: Vec<_> = plan
        .candidates()
        .map(|candidate| (candidate.transport, candidate.address, candidate.delay))
        .collect();
    let expected = [Transport::Quic, Transport::Tcp]
        .into_iter()
        .flat_map(|transport| [v6(), v4(), other_v6].map(|address| (transport, address, ms(250))));
    assert_eq!(order, expected.collect::<Vec<_>>());
    drop(plan);

    let done = host.request(&origin, ANY, &services, 0).unwrap();
    assert_eq!(
        (done.report.version, done.report.selected),
        (Version::Http3, Selected::New(v6()))
    );
    assert_eq!(done.report.reason, Reason::Unmeasured);
    assert_eq!(host.started, [(0, Transport::Quic, v6())]);
    assert_eq!(tried(&done.report), [(Transport::Quic, Outcome::Connected(ms(30)))]);
    assert!(done.late.is_none());
}

#[test]
fn blocked_udp_gives_http2_and_the_report_names_it() {
    let network = [
        (Transport::Quic, v4(), Answer::Fails(10_000, TIMED_OUT)),
        (Transport::Tcp, v4(), Answer::After(40)),
    ];
    let mut host = Host::new(8, &network);
    let origin = origin("server.test", b"office");
    let services = [Service {
        versions: Versions::ALL,
        addresses: &[v4()],
    }];
    // The first request does not know the network. QUIC gets its 250 ms, then TCP wins.
    let first = host.request(&origin, ANY, &services, 0).unwrap();
    assert_eq!(
        (first.report.version, first.report.reason),
        (Version::Http2, Reason::Raced)
    );
    assert_eq!(host.started, [(0, Transport::Quic, v4()), (250, Transport::Tcp, v4())]);
    let expected = [
        (Transport::Quic, Outcome::Unanswered(at(0))),
        (Transport::Tcp, Outcome::Connected(ms(40))),
    ];
    assert_eq!(tried(&first.report), expected);
    // The QUIC attempt ends with no answer. Then QUIC stays out for 5 minutes.
    let failed = host.settle(&origin, first.late.expect("the QUIC attempt stays"));
    assert_eq!(failed, 10_000);
    host.close(&[first.id]);
    let second = host.request(&origin, ANY, &services, 20_000).unwrap();
    let until = at(10_000 + 300_000);
    assert_eq!(
        (second.report.version, second.report.reason),
        (Version::Http2, Reason::Blocked { until })
    );
    assert_eq!(host.started, [(20_000, Transport::Tcp, v4())]);
    host.close(&[second.id]);
    // After that time, a request tries QUIC first again. The next failure doubles the time.
    let third = host.request(&origin, ANY, &services, 310_000).unwrap();
    assert_eq!(third.report.reason, Reason::Raced);
    assert_eq!(
        host.started,
        [(310_000, Transport::Quic, v4()), (310_250, Transport::Tcp, v4())]
    );
    assert_eq!(host.settle(&origin, third.late.unwrap()), 320_000);
    host.close(&[third.id]);
    let fourth = host.request(&origin, ANY, &services, 320_000 + 599_000).unwrap();
    let until = at(320_000 + 600_000);
    assert_eq!(fourth.report.reason, Reason::Blocked { until });
}

#[test]
fn a_slower_quic_handshake_in_the_learned_state_starts_tcp_first_and_the_report_names_the_times() {
    let network = [
        (Transport::Quic, v4(), Answer::After(300)),
        (Transport::Tcp, v4(), Answer::After(40)),
    ];
    let mut host = Host::new(8, &network);
    let origin = origin("server.test", b"wifi");
    let services = [Service {
        versions: Versions::ALL,
        addresses: &[v4()],
    }];
    // The first request measures both: TCP completes at 290 ms, and QUIC at 300 ms.
    let first = host.request(&origin, ANY, &services, 0).unwrap();
    assert_eq!(
        (first.report.version, first.report.reason),
        (Version::Http2, Reason::Raced)
    );
    assert_eq!(host.settle(&origin, first.late.expect("the QUIC attempt stays")), 300);
    // The QUIC connection that completed after the TCP win is in the pool. It serves the next
    // request, with no handshake.
    let pooled = host.request(&origin, ANY, &services, 400).unwrap();
    assert_eq!(
        (pooled.report.version, pooled.report.reason),
        (Version::Http3, Reason::Pooled)
    );
    assert_eq!(host.started, []);
    // A request that needs a new connection starts TCP first, because the measured QUIC handshake
    // was slower. TCP completes before its delay ends, so no QUIC candidate starts.
    host.close(&[first.id, pooled.id]);
    let second = host.request(&origin, ANY, &services, 1_000).unwrap();
    let measured = Reason::Measured {
        quic: ms(300),
        tcp: ms(40),
    };
    assert_eq!(
        (second.report.version, second.report.reason),
        (Version::Http2, measured)
    );
    assert_eq!(host.started, [(1_000, Transport::Tcp, v4())]);
    // After 5 minutes with no new QUIC time, the old time is no evidence, and a request measures
    // QUIC in first place again. QUIC completes in 300 ms, before its learned delay ends: one
    // handshake of 300 ms gives 300 ms + 4 * 150 ms.
    host.close(&[second.id]);
    let third = host.request(&origin, ANY, &services, 301_000).unwrap();
    assert_eq!(host.started, [(301_000, Transport::Quic, v4())]);
    assert_eq!(
        (third.report.version, third.report.reason),
        (Version::Http3, Reason::Unmeasured)
    );
}

#[test]
fn the_delay_before_the_next_candidate_comes_from_the_learned_handshake_time() {
    let silent: SocketAddr = "192.0.2.9:443".parse().unwrap();
    let mut host = Host::new(8, &[(Transport::Tcp, v4(), Answer::After(40))]);
    let origin = origin("server.test", b"wifi");
    fn tcp(addresses: &[SocketAddr]) -> Service<'_> {
        Service {
            versions: Versions::TCP,
            addresses,
        }
    }
    // An origin with HTTP/2 and HTTP/1.1 only has TCP candidates only.
    let first = host.request(&origin, ANY, &[tcp(&[v4()])], 0).unwrap();
    assert_eq!(
        (first.report.version, first.report.reason),
        (Version::Http2, Reason::Only)
    );
    host.close(&[first.id]);
    // One handshake of 40 ms gives a deviation of 20 ms (RFC 6298, section 2.2). The next
    // candidate starts when the handshake is later than 40 ms + 4 * 20 ms, not after 250 ms.
    let second = host.request(&origin, ANY, &[tcp(&[silent, v4()])], 1_000).unwrap();
    assert_eq!(
        host.started,
        [(1_000, Transport::Tcp, silent), (1_120, Transport::Tcp, v4())]
    );
    assert_eq!(second.report.selected, Selected::New(v4()));
}

#[test]
fn after_a_change_of_the_network_key_the_first_request_races_again() {
    let network = [
        (Transport::Quic, v4(), Answer::Fails(5_000, TIMED_OUT)),
        (Transport::Tcp, v4(), Answer::After(40)),
    ];
    let mut host = Host::new(8, &network);
    let services = [Service {
        versions: Versions::ALL,
        addresses: &[v4()],
    }];
    let office = origin("server.test", b"office");
    let first = host.request(&office, ANY, &services, 0).unwrap();
    host.settle(&office, first.late.unwrap());
    host.close(&[first.id]);
    let blocked = host.request(&office, ANY, &services, 6_000).unwrap();
    assert_matches!(blocked.report.reason, Reason::Blocked { .. });
    host.close(&[blocked.id]);
    // The same origin on another network has no learned state: QUIC is first again.
    let home = origin("server.test", b"home");
    host.network[0].2 = Answer::After(30);
    let moved = host.request(&home, ANY, &services, 7_000).unwrap();
    assert_eq!(
        (moved.report.version, moved.report.reason),
        (Version::Http3, Reason::Unmeasured)
    );
    assert_eq!(host.started, [(7_000, Transport::Quic, v4())]);
    host.close(&[moved.id]);
    // The first network keeps its state.
    let back = host.request(&office, ANY, &services, 8_000).unwrap();
    assert_matches!(back.report.reason, Reason::Blocked { .. });
}

#[test]
fn a_quic_trust_failure_ends_the_request_and_starts_no_tcp() {
    let network = [
        (Transport::Quic, v4(), Answer::Fails(30, UNTRUSTED)),
        (Transport::Tcp, v4(), Answer::After(10)),
    ];
    let mut host = Host::new(8, &network);
    let origin = origin("server.test", b"wifi");
    let services = [Service {
        versions: Versions::ALL,
        addresses: &[v4()],
    }];
    assert_eq!(host.request(&origin, ANY, &services, 0).err(), Some(UNTRUSTED));
    assert_eq!(host.started, [(0, Transport::Quic, v4())]);
    // The failure did not make TCP the selection: the next request tries QUIC first again.
    assert_eq!(host.request(&origin, ANY, &services, 1_000).err(), Some(UNTRUSTED));
    assert_eq!(host.started, [(1_000, Transport::Quic, v4())]);
    // A trust failure that comes after the start of TCP ends the TCP attempt too.
    host.network[0].2 = Answer::Fails(260, UNTRUSTED);
    host.network[1].2 = Answer::After(40);
    assert_eq!(host.request(&origin, ANY, &services, 2_000).err(), Some(UNTRUSTED));
    assert_eq!(
        host.started,
        [(2_000, Transport::Quic, v4()), (2_250, Transport::Tcp, v4())]
    );
    assert_eq!((host.occupied, host.pool.len()), (0, 0));
}

#[test]
fn a_policy_that_requires_http3_gets_a_typed_refusal_when_udp_is_blocked() {
    let network = [
        (Transport::Quic, v4(), Answer::Fails(3_000, TIMED_OUT)),
        (Transport::Tcp, v4(), Answer::After(40)),
    ];
    let mut host = Host::new(8, &network);
    let origin = origin("server.test", b"office");
    let services = [Service {
        versions: Versions::ALL,
        addresses: &[v4()],
    }];
    let only_h3 = Policy {
        versions: Versions::only(Version::Http3),
        ..ANY
    };
    assert_eq!(host.request(&origin, only_h3, &services, 0).err(), Some(TIMED_OUT));
    assert_eq!(host.started, [(0, Transport::Quic, v4())]);
    // The network is known to block QUIC. The policy allows nothing else, so the request tries.
    let any = host.request(&origin, ANY, &services, 4_000).unwrap();
    host.settle(&origin, any.late.unwrap());
    host.close(&[any.id]);
    assert_eq!(host.request(&origin, only_h3, &services, 8_000).err(), Some(TIMED_OUT));
    assert_eq!(host.started, [(8_000, Transport::Quic, v4())]);
    // A policy with no version that the scheme can use refuses before any attempt.
    let http = Origin {
        scheme: Scheme::HTTP,
        ..origin
    };
    assert_matches!(
        host.request(&http, only_h3, &services, 9_000).err(),
        Some(ConnectError::Operation(error)) if error.kind() == Kind::Unsupported
    );
    assert_eq!(host.started, []);
    // The `http` scheme has no QUIC, also when the endpoint offers HTTP/3.
    host.request(&http, ANY, &services, 9_000).unwrap();
    assert_eq!(host.started, [(9_000, Transport::Tcp, v4())]);
}

#[test]
fn learned_state_stays_in_its_bound_with_many_origins() {
    let mut host = Host::new(4, &[]);
    let names: Vec<String> = (0..100).map(|n| format!("server-{n:03}.test")).collect();
    let field = [&b"h3=\":8443\""[..]];
    let mut steady = None;
    for (n, name) in names.iter().enumerate() {
        host.selector.advertise(&origin(name, b"wifi"), field, at(n as u64));
        assert!(host.selector.len() <= 4);
        // With the table full, one more origin of the same size charges nothing more.
        if n >= 3 {
            assert_eq!(
                *steady.get_or_insert_with(|| host.budget.available()),
                host.budget.available()
            );
        }
    }
    // The four origins of the last uses have their state, and each older one has none.
    for (n, name) in names.iter().enumerate() {
        let kept = host.selector.alternative(&origin(name, b"wifi"), at(100)).is_some();
        assert_eq!(kept, n >= 96, "{name}");
    }
    // The state of an origin ends one day after its last use: here the read before.
    let last = origin(&names[99], b"wifi");
    let day = 86_400_000;
    assert!(host.selector.alternative(&last, at(day)).is_some());
    assert_eq!(host.selector.len(), 4);
    assert!(host.selector.alternative(&last, at(2 * day)).is_none());
    assert_eq!(host.selector.len(), 3);
}

#[test]
fn the_pool_gives_the_connection_of_the_transport_with_the_lower_learned_round_trip_time() {
    let mut host = Host::new(8, &[]);
    let origin = origin("server.test", b"wifi");
    let (h2, h3) = (
        host.insert(&origin, Version::Http2, v4(), 0),
        host.insert(&origin, Version::Http3, v4(), 0),
    );
    let selected = |host: &mut Host, now| {
        let report = host
            .selector
            .pooled(&mut host.pool, &origin, ANY, &[], at(now), |_| false)
            .unwrap();
        report.selected
    };
    // With no measurement, the connection that QUIC carries is first.
    assert_eq!(selected(&mut host, 1), Selected::Pooled(h3));
    // TCP at 20 ms is sooner than QUIC at 80 ms.
    host.selector
        .measured(&origin, Transport::Tcp, ms(20), (1_000, 0), at(2));
    host.selector
        .measured(&origin, Transport::Quic, ms(80), (1_000, 0), at(2));
    assert_eq!(selected(&mut host, 3), Selected::Pooled(h2));
    // Loss repeats round trips. Another origin has QUIC at 20 ms with half of its packets lost,
    // which is 40 ms for each round trip that arrives: later than TCP at 30 ms.
    let lossy = self::origin("lossy.test", b"wifi");
    let (h2, _h3) = (
        host.insert(&lossy, Version::Http2, v4(), 4),
        host.insert(&lossy, Version::Http3, v4(), 4),
    );
    host.selector
        .measured(&lossy, Transport::Tcp, ms(30), (1_000, 0), at(4));
    host.selector
        .measured(&lossy, Transport::Quic, ms(20), (1_000, 500), at(4));
    let report = host
        .selector
        .pooled(&mut host.pool, &lossy, ANY, &[], at(5), |_| false)
        .unwrap();
    assert_eq!(report.selected, Selected::Pooled(h2));
}

#[test]
fn the_alternative_of_an_alt_svc_field_stays_for_its_lifetime_and_only_for_its_origin() {
    let mut host = Host::new(8, &[]);
    let origin = origin("server.test", b"wifi");
    let advertised = |host: &mut Host, field: &[u8], now| {
        host.selector.advertise(&origin, [field], at(now));
        let alternative = host.selector.alternative(&origin, at(now))?;
        Some((alternative.host.is_some(), alternative.port))
    };
    // The first `h3` alternative of the field, with the port of another protocol before it.
    assert_eq!(
        advertised(&mut host, b"h2=\":8000\", h3=\":8443\"; ma=60, h3=\":9000\"", 0),
        Some((false, 8443))
    );
    assert!(host.selector.alternative(&origin, at(59_999)).is_some());
    assert!(host.selector.alternative(&origin, at(60_000)).is_none());
    // An alternative on another host keeps that host. A comma in a quoted string is no separator.
    host.selector.advertise(
        &origin,
        [&b"x=\"a,h3=b\"; ma=1, h3=\"alt.example:443\"; persist=1; ma=\"7200\""[..]],
        at(0),
    );
    let alternative = host.selector.alternative(&origin, at(3_600_000)).unwrap();
    assert_matches!(alternative.host, Some(Named::Name(b"alt.example")));
    assert_eq!(alternative.port, 443);
    // A new field replaces the alternative. `clear` and a field with no `h3` remove it.
    for field in [&b"clear"[..], b"h2=\":443\"; ma=3600", b"h3-29=\":443\""] {
        assert_eq!(advertised(&mut host, b"h3=\":443\"", 0), Some((false, 443)));
        assert_eq!(advertised(&mut host, field, 1), None, "{field:?}");
    }
    // A value that is not an alternative gives none: no quotes, no port, a port of zero or above
    // 65535, user information, and a name that is no host.
    for field in [
        &b"h3=:443"[..],
        b"h3=\"alt.example\"",
        b"h3=\":0\"",
        b"h3=\":65536\"",
        b"h3=\":+443\"",
        b"h3=\"user@alt.example:443\"",
        b"h3=\"alt example:443\"",
        b"H3=\":443\"",
    ] {
        assert_eq!(advertised(&mut host, field, 2), None, "{field:?}");
    }
    // Another partition, another network, and an `http` origin learn nothing from the field.
    host.selector.advertise(&origin, [&b"h3=\":443\""[..]], at(3));
    let other_partition = Origin {
        partition: b"bob",
        ..origin
    };
    let other_network = Origin {
        network: b"lte",
        ..origin
    };
    let http = Origin {
        scheme: Scheme::HTTP,
        ..origin
    };
    host.selector.advertise(&http, [&b"h3=\":443\""[..]], at(3));
    for other in [other_partition, other_network, http] {
        assert!(host.selector.alternative(&other, at(4)).is_none());
    }
    // A response with no `alt-svc` field changes nothing.
    host.selector.advertise(&origin, [], at(5));
    assert!(host.selector.alternative(&origin, at(6)).is_some());
}

#[cfg(all(feature = "dns", feature = "tls"))]
#[path = "fixtures/ech.rs"]
mod ech;

#[cfg(all(feature = "dns", feature = "tls"))]
mod https_records {
    use super::ech::ech_list;
    use rsnetwork::client::select::{Records, Versions, records};
    use rsnetwork::dns::wire::{Data, Message, NameBuf};
    use rsnetwork::message::Version;

    /// The response to an HTTPS question for `example.com` whose answers have `records` as their
    /// data.
    fn response(records: &[&[u8]]) -> Vec<u8> {
        let mut bytes = vec![
            0,
            1,
            0x81,
            0x80,
            0,
            1,
            0,
            u8::try_from(records.len()).unwrap(),
            0,
            0,
            0,
            0,
        ];
        bytes.extend_from_slice(NameBuf::from_ascii(b"example.com").unwrap().as_wire());
        bytes.extend_from_slice(&[0, 65, 0, 1]);
        for data in records {
            // The owner is the name of the question, 65 is HTTPS, and the TTL is 300 s.
            bytes.extend_from_slice(&[0xc0, 0x0c, 0, 65, 0, 1, 0, 0, 1, 0x2c]);
            bytes.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
            bytes.extend_from_slice(data);
        }
        bytes
    }

    fn read(bytes: &[u8]) -> Records<'_> {
        let message = Message::parse(bytes).unwrap();
        records(message.answers().filter_map(|record| match record.data {
            Data::Service(service) => Some(service),
            _ => None,
        }))
    }

    #[test]
    fn https_records_give_the_endpoints_that_the_client_can_use_in_the_order_of_their_priority() {
        let list = ech_list([9; 32], "public.example", 0);
        let len = u8::try_from(list.len()).unwrap();
        let bytes = response(&[
            // Priority 4, the owner, `mandatory=ech`, `alpn=h2`, and a list that the client can use.
            &[
                b"\x00\x04\x00\x00\x00\x00\x02\x00\x05\x00\x01\x00\x03\x02h2\x00\x05\x00",
                &[len][..],
                &list,
            ]
            .concat(),
            // Priority 3, the owner, `alpn=h3` with no default protocol.
            b"\x00\x03\x00\x00\x01\x00\x03\x02h3\x00\x02\x00\x00",
            // Priority 2, the target `svc.example`, `alpn=h2`.
            b"\x00\x02\x03svc\x07example\x00\x00\x01\x00\x03\x02h2",
            // Priority 1, the owner, `mandatory=ech`, and a list with nothing that the client can use.
            b"\x00\x01\x00\x00\x00\x00\x02\x00\x05\x00\x01\x00\x03\x02h3\x00\x05\x00\x04\xfe\x0d\x00\x00",
            // Priority 1, the owner, `alpn=h3,h2` and `port=8443`.
            b"\x00\x01\x00\x00\x01\x00\x06\x02h3\x02h2\x00\x03\x00\x02\x20\xfb",
            // Priority 2 again, with no parameter: the default protocol only.
            b"\x00\x02\x00",
        ]);
        let Records::Endpoints(endpoints) = read(&bytes) else {
            panic!("the records are in ServiceMode");
        };
        let svc = NameBuf::from_ascii(b"svc.example").unwrap();
        let read: Vec<_> = endpoints
            .iter()
            .flatten()
            .map(|endpoint| {
                let target = endpoint.target.map(|target| target.eq_ignore_case(&svc));
                (target, endpoint.port, endpoint.versions, endpoint.ech)
            })
            .collect();
        let expected = [
            (None, Some(8443), Versions::ALL, None),
            (Some(true), None, Versions::TCP, None),
            (None, None, Versions::TCP, None),
            (None, None, Versions::only(Version::Http3), None),
            (None, None, Versions::TCP, Some(&list[..])),
        ];
        assert_eq!(read, expected);
    }

    #[test]
    fn a_record_in_alias_mode_gives_its_name_and_no_endpoint() {
        let bytes = response(&[
            b"\x00\x01\x00\x00\x01\x00\x03\x02h3",
            b"\x00\x00\x03www\x07example\x03com\x00",
        ]);
        let Records::Alias(name) = read(&bytes) else {
            panic!("a record set with an alias gives the alias");
        };
        assert!(name.eq_ignore_case(&NameBuf::from_ascii(b"www.example.com").unwrap()));
    }

    #[test]
    fn more_records_than_the_bound_keep_the_ones_of_the_lowest_priority() {
        let data: Vec<[u8; 3]> = (1..=12_u8).rev().map(|priority| [0, priority, 0]).collect();
        let records: Vec<&[u8]> = data.iter().map(|data| &data[..]).collect();
        let bytes = response(&records);
        let Records::Endpoints(endpoints) = read(&bytes) else {
            panic!("the records are in ServiceMode");
        };
        assert_eq!(endpoints.iter().flatten().count(), 8);
    }
}

#[test]
fn a_plan_keeps_the_most_preferred_addresses_of_each_transport_up_to_its_limit() {
    let budget = Budget::new(NonZeroU64::new(1 << 20).unwrap());
    let mut selector = Selector::new(Limits::default(), &budget).unwrap();
    let address = |last: u8| SocketAddr::from(([192, 0, 2, last], 443));
    // The HTTPS record and the origin share the first address.
    let (record, own) = ([address(1), address(2)], [address(1), address(3), address(4)]);
    let services = [
        Service {
            versions: Versions::TCP,
            addresses: &record,
        },
        Service {
            versions: Versions::TCP,
            addresses: &own,
        },
    ];
    let dial = Dial {
        addresses_max: NonZeroUsize::new(3).unwrap(),
        ..Dial::default()
    };
    let plan = selector
        .plan(&origin("example.com", b"n1"), ANY, &services, &dial, at(0), &budget)
        .unwrap();
    // A shared address belongs to the first service.
    let started: Vec<_> = (plan.candidates())
        .map(|candidate| (candidate.address, candidate.service))
        .collect();
    assert_eq!(started, [(address(1), 0), (address(2), 0), (address(3), 1)]);
}
