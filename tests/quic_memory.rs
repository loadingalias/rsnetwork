//! The memory of a QUIC connection against its charges: at each allocation, the live heap of each
//! end stays within the charges of its budgets, in the handshake and with stream data out of order
//! (N303, N305, [NET Resource and Progress Bounds]). A stream limit costs no memory for the
//! streams that are not in use. A rustls call keeps what it gives with the charges that it
//! reserved, so capacity that another owner of the budget takes while it runs fails no handshake
//! (N116).
#![cfg(feature = "os-entropy")]

mod charges;
mod counting;

use charges::{BUDGETS, CLIENT_END, EXCESS, SERVER_END, budget, check, owned};
use counting::allocations;

use core::net::{Ipv4Addr, SocketAddr};
use core::num::{NonZeroU64, NonZeroUsize};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use core::task::{Context, Waker};
use core::time::Duration;
use std::sync::{Arc, Mutex};

use rsnetwork::buffer::{Backing, Lease};
use rsnetwork::capacity::{Budget, Permit};
use rsnetwork::drive::{Blocked, Kind, Progress};
use rsnetwork::quic::frame::Direction;
use rsnetwork::quic::packet::ProtectionVersion::V1;
use rsnetwork::quic::packet::{Datagrams, Header, Kind as PacketKind};
use rsnetwork::quic::{
    Connection, Endpoint, EndpointKeys, EndpointLimits, Event, Limits, Path, REDEEMED_BYTES_DEFAULT, Route,
};
use rsnetwork::time::{ClockDomain, Instant, Suspend};
use rsnetwork::tls::{
    ClientConfig, ClientOptions, Entropy, Handshake, HostTrust, Identity, PrivateKeyDer, Resumption, ServerConfig,
    ServerOptions, TimeProvider, Trust, UnixTime,
};

#[expect(dead_code, reason = "each test file uses some of the fixtures")]
mod fixtures;
#[cfg(target_os = "macos")]
#[expect(dead_code, reason = "each test file uses some of the fixtures")]
#[path = "fixtures/host_trust.rs"]
mod host;
use fixtures::{At, certificate};

const CA: &[u8] = include_bytes!("tls/ca.der");
const SERVER: (&[u8], &[u8]) = (include_bytes!("tls/server.der"), include_bytes!("tls/server.key.der"));
const MLDSA_CA: &[u8] = include_bytes!("tls/mldsa-ca.der");
const MLDSA_INTERMEDIATE: &[u8] = include_bytes!("tls/mldsa-intermediate.der");
const MLDSA65: (&[u8], &[u8]) = (include_bytes!("tls/mldsa65.der"), include_bytes!("tls/mldsa65.key.der"));
const MLDSA87: (&[u8], &[u8]) = (include_bytes!("tls/mldsa87.der"), include_bytes!("tls/mldsa87.key.der"));
/// 2027-01-01, inside the validity of each certificate.
const VALID: u64 = 1_798_761_600;

fn now() -> Instant {
    Instant::new(ClockDomain::new(1, Suspend::Pauses), 0)
}

/// A shape of a handshake between a client and a server.
struct Profile {
    name: &'static str,
    /// The leaf of the server with its key.
    leaf: (&'static [u8], &'static [u8]),
    /// The certificates of the server after its leaf.
    chain: Vec<&'static [u8]>,
    /// The root that the client trusts.
    root: &'static [u8],
    /// The trust service of the host in place of the root, or `None`.
    host: Option<HostTrust>,
    resumption: Resumption,
    /// The connections in a row: each later one resumes when the profile has resumption.
    connections: usize,
    /// The server sends each of its packets in its own region, from the last one, so its CRYPTO
    /// data waits out of order.
    reversed: bool,
    /// The packets that one 1-RTT key of the server seals, and the PINGs that it sends after the
    /// handshake.
    keys: (u64, usize),
    /// The bytes that the client sends on one stream after the handshake. The server gets its
    /// datagrams in groups of 32, each from its last datagram, so the data waits out of order.
    stream_bytes: usize,
    /// The streams of each direction that each end lets its peer open.
    streams: u64,
    /// The ALPN names of 200 bytes that the client offers before `h3`, for a large ClientHello.
    names: usize,
}

impl Profile {
    fn new(name: &'static str) -> Self {
        Self {
            name,
            leaf: SERVER,
            chain: Vec::new(),
            root: CA,
            host: None,
            resumption: Resumption::Off,
            connections: 1,
            reversed: false,
            keys: (u64::MAX, 0),
            stream_bytes: 0,
            streams: 100,
            names: 0,
        }
    }
}

/// The path from the local port `local` to the port `peer`, on the loopback address.
fn path(local: u16, peer: u16) -> Path {
    Path {
        local: SocketAddr::from((Ipv4Addr::LOCALHOST, local)),
        peer: SocketAddr::from((Ipv4Addr::LOCALHOST, peer)),
    }
}

/// The datagrams that `connection` of `owner` sends.
fn send(owner: usize, connection: &mut Connection) -> Vec<Vec<u8>> {
    let mut datagrams = Vec::new();
    for _ in 0..512 {
        let mut out = vec![0; 1500];
        match owned(owner, || connection.transmit(&mut out, NonZeroUsize::MIN, now())).unwrap() {
            Some(sent) => {
                out.truncate(sent.len);
                datagrams.push(out);
            }
            None => return datagrams,
        }
    }
    panic!("a connection sends at most 512 datagrams at once");
}

/// Gives `datagram`, a region of the transport, to `connection` of `owner`, and gives the stream
/// bytes of its events.
fn give(owner: usize, connection: &mut Connection, datagram: Vec<u8>) -> usize {
    let len = connection.local_cid().as_bytes().len();
    let mut datagrams = Datagrams::new(Backing::from(datagram), None, len);
    let mut bytes = 0;
    let path = connection.path();
    while let (Some(event), _) = owned(owner, || connection.receive(&mut datagrams, path, now())) {
        if let Event::Stream { data, .. } = event {
            bytes += data.as_ref().len();
        }
    }
    bytes
}

/// Each long-header packet of `datagrams` in its own region: the Initial packets in order, and
/// then the others from the last one.
fn reversed(datagrams: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let mut packets = Vec::new();
    for datagram in &datagrams {
        let mut rest = &datagram[..];
        while let Ok(header) = Header::parse(V1, rest, 0)
            && !rest.is_empty()
        {
            let (packet, after) = rest.split_at(header.end());
            packets.push(packet.to_vec());
            rest = after;
        }
    }
    // The Initial packets go first, in order: their ServerHello gives the Handshake keys.
    let initial = |packet: &Vec<u8>| {
        matches!(
            Header::parse(V1, packet, 0),
            Ok(Header::Protected {
                kind: PacketKind::Initial,
                ..
            })
        )
    };
    let (mut first, rest): (Vec<_>, Vec<_>) = packets.into_iter().partition(initial);
    first.extend(rest.into_iter().rev());
    first
}

/// The configurations of `profile`. They belong to the application: only the sessions of their
/// stores are charged, to their own budgets.
fn configs(profile: &Profile) -> (ClientConfig, ServerConfig) {
    let ((leaf, key), chain, root) = (profile.leaf, &profile.chain, profile.root);
    let names: Vec<Vec<u8>> = (0..profile.names)
        .map(|at| [vec![b'x'; 199], vec![u8::try_from(at).unwrap()]].concat())
        .collect();
    let mut protocols: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
    protocols.push(b"h3");
    let roots = [certificate(root)];
    let client_config = {
        ClientConfig::new(ClientOptions {
            profile: Default::default(),
            trust: profile.host.as_ref().map_or(Trust::Roots(&roots), Trust::Host),
            identity: None,
            protocols: &protocols,
            resumption: profile.resumption,
            budget: &budget(CLIENT_END, 1 << 24),
            clock: Arc::new(At(VALID)),
            entropy: Entropy::System,
            diagnostics: Default::default(),
        })
        .unwrap()
    };
    let server_config = {
        let mut certificates = vec![certificate(leaf)];
        certificates.extend(chain.iter().map(|der| certificate(der)));
        ServerConfig::new(ServerOptions {
            profile: Default::default(),
            identity: Identity {
                chain: certificates,
                key: PrivateKeyDer::try_from(key.to_vec()).unwrap(),
            },
            client_roots: None,
            protocols: &[b"h3"],
            resumption: profile.resumption,
            budget: &budget(SERVER_END, 1 << 24),
            clock: Arc::new(At(VALID)),
            entropy: Entropy::System,
            diagnostics: Default::default(),
        })
        .unwrap()
    };
    (client_config, server_config)
}

/// Runs the connections of `profile`, and gives the excess of each end, the handshake of each
/// connection, and the live heap of each end before its last connection drops.
fn run(profile: &Profile) -> ([u64; 2], Vec<Option<Handshake>>, [u64; 2]) {
    EXCESS.set([0; 2]);
    BUDGETS.with_borrow_mut(|budgets| budgets.iter_mut().for_each(Vec::clear));
    let (client_config, server_config) = configs(profile);
    let client_limits = Limits {
        streams_bidi_max: profile.streams,
        streams_uni_max: profile.streams,
        ..Limits::DEFAULT
    };
    let server_limits = Limits {
        key_packets_max: profile.keys.0,
        ..client_limits
    };
    let mut handshakes = Vec::new();
    let mut live = [0; 2];
    for _ in 0..profile.connections {
        let client_budget = budget(CLIENT_END, 1 << 24);
        let server_budget = budget(SERVER_END, 1 << 24);
        let mut client = owned(CLIENT_END, || {
            let route = path(4301, 443);
            Connection::client(
                &client_config,
                "server.test",
                route,
                client_limits,
                &client_budget,
                now(),
            )
        })
        .unwrap();
        let mut server: Option<Connection> = None;
        for _ in 0..64 {
            let to_server = send(CLIENT_END, &mut client);
            let to_client = server
                .as_mut()
                .map(|server| send(SERVER_END, server))
                .unwrap_or_default();
            if to_server.is_empty() && to_client.is_empty() {
                break;
            }
            for datagram in to_server {
                let server = server.get_or_insert_with(|| {
                    let header = Header::parse(V1, &datagram, 0).unwrap();
                    owned(SERVER_END, || {
                        let route = path(443, 4301);
                        Connection::server(&server_config, &header, route, server_limits, &server_budget, now())
                    })
                    .unwrap()
                });
                give(SERVER_END, server, datagram);
            }
            let to_client = if profile.reversed && !client.is_confirmed() && !to_client.is_empty() {
                reversed(to_client)
            } else {
                to_client
            };
            for datagram in to_client {
                give(CLIENT_END, &mut client, datagram);
            }
        }
        let server = server.as_mut().expect("the client reached the server");
        for _ in 0..profile.keys.1 {
            owned(SERVER_END, || server.ping());
            for datagram in send(SERVER_END, server) {
                give(CLIENT_END, &mut client, datagram);
            }
        }
        assert!(client.is_confirmed(), "{}: the handshake completed", profile.name);
        handshakes.push(client.negotiated().map(|evidence| evidence.handshake));
        if profile.stream_bytes > 0 {
            let stream = owned(CLIENT_END, || client.open(Direction::Unidirectional))
                .unwrap()
                .expect("the server lets the client open a stream");
            // The data of the application is its own memory.
            let data = Lease::from(vec![7; profile.stream_bytes]);
            owned(CLIENT_END, || client.send(stream, data, true)).unwrap();
            let mut received = 0;
            for _ in 0..512 {
                let datagrams = send(CLIENT_END, &mut client);
                if datagrams.is_empty() {
                    break;
                }
                for datagram in datagrams.into_iter().rev() {
                    received += give(SERVER_END, server, datagram);
                }
                for ack in send(SERVER_END, server) {
                    give(CLIENT_END, &mut client, ack);
                }
            }
            assert_eq!(received, profile.stream_bytes, "{}: the stream arrived", profile.name);
        }
        let heap = counting::LIVE.get();
        live = [heap[CLIENT_END], heap[SERVER_END]];
    }
    (EXCESS.get(), handshakes, live)
}

#[test]
fn the_heap_of_each_end_of_a_quic_connection_stays_within_its_charges() {
    counting::CHECK.set(Some(check));
    let sessions = Resumption::Process(NonZeroUsize::new(8).unwrap());
    let profiles = [
        Profile::new("a full handshake"),
        Profile {
            leaf: MLDSA65,
            chain: vec![MLDSA_INTERMEDIATE],
            root: MLDSA_CA,
            ..Profile::new("an ML-DSA-65 chain")
        },
        Profile {
            leaf: MLDSA87,
            chain: vec![MLDSA_INTERMEDIATE],
            root: MLDSA_CA,
            ..Profile::new("an ML-DSA-87 chain")
        },
        // About 55 KB of chain, which waits out of order in the CRYPTO buffer of the client.
        Profile {
            leaf: MLDSA65,
            chain: vec![MLDSA_INTERMEDIATE; 9],
            root: MLDSA_CA,
            reversed: true,
            ..Profile::new("a large chain out of order")
        },
        // The evaluation keeps its own copy of the chain.
        #[cfg(target_os = "macos")]
        Profile {
            leaf: host::SERVER,
            chain: vec![host::INTERMEDIATE; 60],
            host: Some(host::immediate()),
            ..Profile::new("host trust with a large chain")
        },
        Profile {
            resumption: sessions,
            connections: 2,
            ..Profile::new("resumption")
        },
        Profile {
            keys: (3, 3),
            ..Profile::new("a key update of the server")
        },
        // About 40 KB of ALPN names: the client encodes them in a ClientHello whose vector grows,
        // and the server keeps them decoded while it chooses its configuration.
        Profile {
            names: 200,
            ..Profile::new("a large ClientHello")
        },
        // About 170 datagrams, which wait in the pages of the server out of order.
        Profile {
            stream_bytes: 200 * 1024,
            ..Profile::new("a stream out of order")
        },
    ];
    for profile in &profiles {
        let (excess, handshakes, _) = run(profile);
        assert_eq!(
            excess,
            [0, 0],
            "{}: the excess of the client and of the server",
            profile.name
        );
        let resumed = profile.resumption != Resumption::Off;
        for (connection, handshake) in handshakes.into_iter().enumerate() {
            let expected = if resumed && connection > 0 {
                Handshake::Resumed
            } else {
                Handshake::Full
            };
            assert_eq!(handshake, Some(expected), "{}: connection {connection}", profile.name);
        }
    }
}

#[test]
fn the_heap_of_a_client_that_sends_early_data_stays_within_its_charges() {
    counting::CHECK.set(Some(check));
    let (client_config, server_config) = configs(&Profile {
        resumption: Resumption::Process(NonZeroUsize::new(8).unwrap()),
        ..Profile::new("early data")
    });
    let keys = Arc::new(EndpointKeys::generate(&server_config, 0, REDEEMED_BYTES_DEFAULT).unwrap());
    let admission = EndpointLimits {
        early_bytes_max: 1 << 16,
        ..EndpointLimits::default()
    };
    let shared = Budget::new(NonZeroU64::new(1 << 24).unwrap());
    let mut endpoint = Endpoint::new(&server_config, keys, 1, admission, Limits::DEFAULT, &shared).unwrap();
    // The first connection gives the session.
    for early_bytes in [0, 20_000] {
        let client_budget = budget(CLIENT_END, 1 << 24);
        let route = path(4301, 443);
        let mut client = owned(CLIENT_END, || {
            Connection::client(
                &client_config,
                "server.test",
                route,
                Limits::DEFAULT,
                &client_budget,
                now(),
            )
        })
        .unwrap();
        if early_bytes > 0 {
            let stream = owned(CLIENT_END, || client.open_early(Direction::Unidirectional)).unwrap();
            let data = Lease::from(vec![7; early_bytes]);
            owned(CLIENT_END, || client.send(stream.expect("early data"), data, true)).unwrap();
        }
        let (mut server, mut received) = (None, 0);
        for _ in 0..16 {
            for datagram in send(CLIENT_END, &mut client) {
                let route = endpoint
                    .route(path(443, 4301), &datagram, &mut [0; 1200], now())
                    .unwrap();
                let (Route::Accepted(handle) | Route::Existing(handle)) = route else {
                    panic!("unexpected route {route:?}")
                };
                server = Some(handle);
                let took = endpoint.with_connection(handle, |server| give(SERVER_END, server, datagram));
                received += took.unwrap();
            }
            let answer = endpoint.with_connection(server.expect("a connection"), |server| send(SERVER_END, server));
            for datagram in answer.unwrap() {
                give(CLIENT_END, &mut client, datagram);
            }
        }
        assert!(client.is_confirmed());
        assert_eq!(received, early_bytes);
        assert_eq!(
            EXCESS.get()[CLIENT_END - 1],
            0,
            "with {early_bytes} bytes of early data"
        );
    }
}

#[test]
fn a_stream_limit_of_10_000_allocates_nothing_for_the_streams_that_are_not_in_use() {
    // Each end lets its peer open 100 streams, and then 10,000: the same handshake and the same
    // one stream of data keep the same heap (NET-MEM-7).
    let heap = |streams| {
        let profile = Profile {
            stream_bytes: 4 * 1024,
            streams,
            ..Profile::new("a stream limit")
        };
        run(&profile).2
    };
    let (few, many) = (heap(100), heap(10_000));
    assert!(few[0] > 0 && few[1] > 0, "the heap of each end is counted");
    assert_eq!(few, many);
}

#[test]
fn a_client_or_server_that_the_budget_refuses_allocates_nothing() {
    let config = ClientConfig::new(ClientOptions {
        profile: Default::default(),
        trust: Trust::Roots(&[certificate(CA)]),
        identity: None,
        protocols: &[b"h3"],
        resumption: Resumption::Off,
        budget: &Budget::new(NonZeroU64::new(1 << 20).unwrap()),
        clock: Arc::new(At(VALID)),
        entropy: Entropy::System,
        diagnostics: Default::default(),
    })
    .unwrap();
    let small = Budget::new(NonZeroU64::new(1024).unwrap());
    let (refused, count) = allocations(|| {
        Connection::client(&config, "server.test", path(4301, 443), Limits::DEFAULT, &small, now()).map(drop)
    });
    assert_eq!((refused.map_err(|error| error.kind()), count), (Err(Kind::Overload), 0));

    // The first datagram of a client, for the header of the server.
    let budget = Budget::new(NonZeroU64::new(1 << 24).unwrap());
    let mut client =
        Connection::client(&config, "server.test", path(4301, 443), Limits::DEFAULT, &budget, now()).unwrap();
    let mut out = vec![0; 1500];
    let len = client
        .transmit(&mut out, NonZeroUsize::MIN, now())
        .unwrap()
        .unwrap()
        .len;
    let header = Header::parse(V1, &out[..len], 0).unwrap();
    let server = ServerConfig::new(ServerOptions {
        profile: Default::default(),
        identity: Identity {
            chain: vec![certificate(SERVER.0)],
            key: PrivateKeyDer::try_from(SERVER.1.to_vec()).unwrap(),
        },
        client_roots: None,
        protocols: &[b"h3"],
        resumption: Resumption::Off,
        budget: &budget,
        clock: Arc::new(At(VALID)),
        entropy: Entropy::System,
        diagnostics: Default::default(),
    })
    .unwrap();
    let (refused, count) =
        allocations(|| Connection::server(&server, &header, path(443, 4301), Limits::DEFAULT, &small, now()).map(drop));
    assert_eq!((refused.map_err(|error| error.kind()), count), (Err(Kind::Overload), 0));
}

/// A wall clock that shares the budget of its end with another owner: at each read while it is
/// armed, the owner takes each free unit, as another connection of the budget can while rustls
/// runs. rustls reads the clock to check a certificate and the age of a ticket.
#[derive(Debug)]
struct Taking {
    budget: Budget,
    armed: AtomicBool,
    taken: Mutex<Vec<Permit>>,
    /// The reads that took units.
    reads: AtomicUsize,
}

impl Taking {
    fn new(budget: &Budget) -> Arc<Self> {
        Arc::new(Self {
            budget: budget.clone(),
            armed: AtomicBool::new(false),
            taken: Mutex::new(Vec::new()),
            reads: AtomicUsize::new(0),
        })
    }

    /// The other owner gives its units back.
    fn give_back(&self) {
        self.taken.lock().unwrap().clear();
    }
}

impl TimeProvider for Taking {
    fn current_time(&self) -> Option<UnixTime> {
        let free = self.budget.available();
        if self.armed.load(Ordering::Relaxed) && free > 0 {
            self.taken.lock().unwrap().push(self.budget.reserve(free).unwrap());
            self.reads.fetch_add(1, Ordering::Relaxed);
        }
        Some(UnixTime::since_unix_epoch(Duration::from_secs(VALID)))
    }
}

/// Gives `datagram` to `connection`, then gives the units of the other owner back, and drives
/// the connection while it has work or waits for capacity.
fn give_shared(connection: &mut Connection, datagram: Vec<u8>, other: &Taking) {
    let len = connection.local_cid().as_bytes().len();
    let mut datagrams = Datagrams::new(Backing::from(datagram), None, len);
    let path = connection.path();
    while connection.receive(&mut datagrams, path, now()).0.is_some() {}
    other.give_back();
    for _ in 0..64 {
        match connection.drive(now()) {
            (Some(_), _) => {}
            (None, turn)
                if matches!(
                    turn.progress,
                    Progress::Pending | Progress::Blocked(Blocked::Capacity(_))
                ) => {}
            (None, _) => return,
        }
    }
    panic!("a connection drives at most 64 times after a datagram");
}

#[test]
fn capacity_that_another_owner_takes_while_rustls_runs_fails_no_handshake() {
    // Each end shares its budget with an owner that takes each free unit while rustls reads the
    // clock, so the call has only the charges that it reserved before it ran. In the first
    // connection, the client is squeezed when it checks the certificate of the server. In the
    // second, the server is squeezed when it checks the ticket age in the ClientHello, up to its
    // first flight. A session that a squeezed connection cannot pay for stays in its store.
    let (client_budget, server_budget) = (budget(CLIENT_END, 1 << 24), budget(SERVER_END, 1 << 24));
    let (client_clock, server_clock) = (Taking::new(&client_budget), Taking::new(&server_budget));
    let sessions = Resumption::Process(NonZeroUsize::new(8).unwrap());
    let client_config = ClientConfig::new(ClientOptions {
        profile: Default::default(),
        trust: Trust::Roots(&[certificate(CA)]),
        identity: None,
        protocols: &[b"h3"],
        resumption: sessions,
        budget: &Budget::new(NonZeroU64::new(1 << 20).unwrap()),
        clock: client_clock.clone(),
        entropy: Entropy::System,
        diagnostics: Default::default(),
    })
    .unwrap();
    let server_config = ServerConfig::new(ServerOptions {
        profile: Default::default(),
        identity: Identity {
            chain: vec![certificate(SERVER.0)],
            key: PrivateKeyDer::try_from(SERVER.1.to_vec()).unwrap(),
        },
        client_roots: None,
        protocols: &[b"h3"],
        resumption: sessions,
        budget: &Budget::new(NonZeroU64::new(1 << 20).unwrap()),
        clock: server_clock.clone(),
        entropy: Entropy::System,
        diagnostics: Default::default(),
    })
    .unwrap();
    for squeezed in [&client_clock, &server_clock] {
        let mut client = Connection::client(
            &client_config,
            "server.test",
            path(4301, 443),
            Limits::DEFAULT,
            &client_budget,
            now(),
        )
        .unwrap();
        squeezed.armed.store(true, Ordering::Relaxed);
        let mut server: Option<Connection> = None;
        for _ in 0..64 {
            let to_server = send(CLIENT_END, &mut client);
            let to_client = server
                .as_mut()
                .map(|server| send(SERVER_END, server))
                .unwrap_or_default();
            if to_server.is_empty() && to_client.is_empty() {
                break;
            }
            if !to_client.is_empty() {
                server_clock.armed.store(false, Ordering::Relaxed);
            }
            for datagram in to_server {
                let server = server.get_or_insert_with(|| {
                    let header = Header::parse(V1, &datagram, 0).unwrap();
                    let route = path(443, 4301);
                    Connection::server(&server_config, &header, route, Limits::DEFAULT, &server_budget, now()).unwrap()
                });
                give_shared(server, datagram, &server_clock);
            }
            for datagram in to_client {
                give_shared(&mut client, datagram, &client_clock);
            }
        }
        squeezed.armed.store(false, Ordering::Relaxed);
        let server = server.expect("the client reached the server");
        assert!(client.is_confirmed() && server.is_confirmed());
        assert!(
            squeezed.reads.swap(0, Ordering::Relaxed) > 0,
            "the owner took the free units"
        );
    }
}

/// Two servers wait for one budget in their handshakes. The application closes the first one, which
/// stays for its closing period. It gives up its place, so the next units go to the second one.
#[test]
fn a_connection_that_ends_while_its_handshake_waits_for_capacity_holds_back_no_other_one() {
    let (client_config, server_config) = configs(&Profile::new("two waits"));
    let (roomy, memory) = [1 << 24; 2]
        .map(|units| Budget::new(NonZeroU64::new(units).unwrap()))
        .into();
    let route = path(4301, 443);
    let mut client = Connection::client(&client_config, "server.test", route, Limits::DEFAULT, &roomy, now()).unwrap();
    let hello = send(CLIENT_END, &mut client);
    let header = Header::parse(V1, &hello[0], 0).unwrap();
    let mut servers = [(); 2].map(|()| {
        let route = path(443, 4301);
        Connection::server(&server_config, &header, route, Limits::DEFAULT, &memory, now()).unwrap()
    });
    // The budget pays for the packets of the client, and for no call of rustls.
    let mut held = memory.reserve(memory.available() - 32 * 1024).unwrap();
    let mut cx = Context::from_waker(Waker::noop());
    let needs = servers.each_mut().map(|server| {
        for datagram in &hello {
            give(SERVER_END, server, datagram.clone());
        }
        assert!(
            server
                .capacity_wait()
                .expect("the handshake waits")
                .poll(&mut cx)
                .is_pending()
        );
        let Progress::Blocked(Blocked::Capacity(units)) = server.drive(now()).1.progress else {
            panic!("the handshake waits for capacity");
        };
        units
    });
    servers[0].close(0, now()).unwrap();
    servers[0].drive(now());
    drop(held.split(needs[1]).unwrap());
    let wait = servers[1].capacity_wait().expect("the handshake waits");
    assert!(wait.poll(&mut cx).is_ready());
    servers[1].drive(now());
    assert!(servers[1].capacity_wait().is_none());
}

/// The units come back between the last `transmit` of the host and the `drive` that gives it its
/// deadline, as from another thread. That call runs the handshake, so the host has no wait: it sends
/// the flight at once, and only then waits for a timer.
#[test]
fn a_handshake_that_goes_on_after_the_last_transmit_gives_the_host_no_wait() {
    let (client_config, server_config) = configs(&Profile::new("late units"));
    let (roomy, memory) = [1 << 24; 2]
        .map(|units| Budget::new(NonZeroU64::new(units).unwrap()))
        .into();
    let route = path(4301, 443);
    let mut client = Connection::client(&client_config, "server.test", route, Limits::DEFAULT, &roomy, now()).unwrap();
    let hello = send(CLIENT_END, &mut client);
    let header = Header::parse(V1, &hello[0], 0).unwrap();
    let route = path(443, 4301);
    let mut server = Connection::server(&server_config, &header, route, Limits::DEFAULT, &memory, now()).unwrap();
    let held = memory.reserve(memory.available() - 32 * 1024).unwrap();
    for datagram in hello {
        give(SERVER_END, &mut server, datagram);
    }
    let deadline = |server: &mut Connection| server.drive(now()).1.deadline.unwrap().instant();
    assert_ne!(deadline(&mut server), now(), "the handshake waits for capacity");
    send(SERVER_END, &mut server);
    drop(held);
    assert_eq!(deadline(&mut server), now());
    assert!(!send(SERVER_END, &mut server).is_empty());
    assert_ne!(deadline(&mut server), now());
}
