//! The QUIC handshake of the connection engine (N303): RFC 9000 and RFC 9001 over a transport in
//! memory, with the certificates of `tests/tls/`.
#![cfg(feature = "os-entropy")]

use core::net::{Ipv4Addr, SocketAddr};
use core::num::NonZeroUsize;
use core::time::Duration;
use std::assert_matches;
use std::collections::VecDeque;
use std::sync::Arc;

#[path = "quic/early.rs"]
mod early;
#[path = "quic/endpoint.rs"]
mod endpoint;
#[cfg(any(target_os = "macos", target_os = "windows"))]
#[path = "quic/host_trust.rs"]
mod host_trust;

use rsnetwork::buffer::Backing;
use rsnetwork::drive::{Error, Kind, Progress};
use rsnetwork::quic::frame::Frame;
use rsnetwork::quic::packet::ProtectionVersion::V1;
use rsnetwork::quic::packet::{self, Builder, Datagrams, Header, Kind as PacketKind, Outgoing, Side};
use rsnetwork::quic::params::{Migration, ParameterError, Parameters, PreferredAddress, Sender};
use rsnetwork::quic::{CRYPTO_BUFFER_BYTES_MAX, Connection, ConnectionId, ErrorCode, Event, Limits, Path, PeerClose};
use rsnetwork::time::Instant;
use rsnetwork::tls::{
    Authentication, ClassicalSelection, ClientConfig, ClientOptions, ExportError, Group, Handshake, KeyExchangeProfile,
    Profile, RESERVED_LABEL_PREFIX, Resumption, ServerConfig, ServerOptions, Trust,
};

#[expect(dead_code, reason = "each test file uses some of the fixtures")]
mod fixtures;
#[path = "fixtures/suites.rs"]
mod suites;
use fixtures::tls::{
    At, CA, CLIENT, END, MLDSA_CA, MLDSA_INTERMEDIATE, MLDSA44, MLDSA65, MLDSA87, Moving, OTHER_CA, ROTATED, SERVER,
    VALID, certificate, identity, issued,
};
use fixtures::{at, budget};

/// A leaf certificate and its key.
type Leaf = (&'static [u8], &'static [u8]);
/// The certificates of a server after its leaf.
type Chain = &'static [&'static [u8]];

const ALPN: &[u8] = b"h3";
const SESSIONS: Resumption = Resumption::Process(NonZeroUsize::new(8).unwrap());

/// The path from the local port `local` to the port `peer`, on the loopback address.
fn path(local: u16, peer: u16) -> Path {
    Path {
        local: SocketAddr::from((Ipv4Addr::LOCALHOST, local)),
        peer: SocketAddr::from((Ipv4Addr::LOCALHOST, peer)),
    }
}

/// The port of the server, and the port of each client that does not move.
const SERVER_PORT: u16 = 443;
const CLIENT_PORT: u16 = 4301;

fn client_config(root: &[u8], resumption: Resumption) -> ClientConfig {
    client_profile(root, resumption, Profile::default())
}

fn client_profile(root: &[u8], resumption: Resumption, profile: Profile<'_>) -> ClientConfig {
    client_trust(Trust::Roots(&[certificate(root)]), resumption, profile)
}

fn client_trust(trust: Trust<'_>, resumption: Resumption, profile: Profile<'_>) -> ClientConfig {
    ClientConfig::new(ClientOptions {
        profile,
        resumption,
        clock: Arc::new(At(VALID)),
        ..ClientOptions::new(trust, &[ALPN], &budget())
    })
    .unwrap()
}

/// A server with the leaf `(leaf, key)`, and `chain` after it.
fn server_config(leaf: (&[u8], &[u8]), chain: &[&[u8]], resumption: Resumption) -> ServerConfig {
    server_profile(leaf, chain, resumption, Profile::default())
}

fn server_profile(leaf: (&[u8], &[u8]), chain: &[&[u8]], resumption: Resumption, profile: Profile<'_>) -> ServerConfig {
    ServerConfig::new(ServerOptions {
        profile,
        resumption,
        clock: Arc::new(At(VALID)),
        ..ServerOptions::new(issued(leaf, chain), &[ALPN], &budget())
    })
    .unwrap()
}

/// The datagrams of each direction, with the order in which a test delivers them.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Order {
    Sent,
    /// Each coalesced packet in its own region: the Initial packets first, in order, and then the
    /// other packets from the last one.
    HandshakeReversed,
}

impl Order {
    fn flight(self, datagrams: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        if self == Self::Sent {
            return datagrams;
        }
        let (initial, rest): (Vec<_>, Vec<_>) = datagrams.iter().flat_map(|d| packets(d)).partition(|d| is_initial(d));
        initial.into_iter().chain(rest.into_iter().rev()).collect()
    }
}

/// A client and the server that its first datagram makes, and the datagrams between them.
struct Pair {
    client: Connection,
    server: Option<Connection>,
    config: ServerConfig,
    limits: Limits,
    to_server: VecDeque<Vec<u8>>,
    to_client: VecDeque<Vec<u8>>,
}

impl Pair {
    fn new(client: &ClientConfig, server: ServerConfig, limits: (Limits, Limits)) -> Self {
        Self {
            client: Connection::client(
                client,
                "server.test",
                path(CLIENT_PORT, SERVER_PORT),
                limits.0,
                &budget(),
                at(0),
            )
            .unwrap(),
            server: None,
            config: server,
            limits: limits.1,
            to_server: VecDeque::new(),
            to_client: VecDeque::new(),
        }
    }

    fn server(&mut self) -> &mut Connection {
        self.server
            .as_mut()
            .expect("the first datagram of the client made the server")
    }

    /// The datagrams that `connection` sends now.
    fn send(connection: &mut Connection, now: Instant) -> Vec<Vec<u8>> {
        let mut datagrams = Vec::new();
        let mut out = vec![0; 65_527];
        for _ in 0..512 {
            match connection.transmit(&mut out, NonZeroUsize::MIN, now).unwrap() {
                Some(sent) => {
                    datagrams.push(out[..sent.len].to_vec());
                }
                None => return datagrams,
            }
        }
        panic!("a connection sends at most 512 datagrams at once");
    }

    /// Gives `datagram` to `connection`, on the path of the connection. It calls `receive` again
    /// while it gives an event, as the contract of `receive` says, and drops the events.
    fn give(connection: &mut Connection, datagram: Vec<u8>, now: Instant) -> Progress {
        let len = connection.local_cid().as_bytes().len();
        let mut datagrams = Datagrams::new(Backing::from(datagram), None, len);
        for _ in 0..64 {
            if let (None, turn) = connection.receive(&mut datagrams, connection.path(), now) {
                return turn.progress;
            }
        }
        panic!("one datagram gives at most 64 events");
    }

    fn deliver(&mut self, datagram: Vec<u8>, now: Instant) -> Progress {
        if self.server.is_none() {
            let header = Header::parse(V1, &datagram, 0).unwrap();
            let route = path(SERVER_PORT, CLIENT_PORT);
            self.server = Some(Connection::server(&self.config, &header, route, self.limits, &budget(), now).unwrap());
        }
        Self::give(self.server(), datagram, now)
    }

    /// Moves the datagrams of both ends until no datagram moves, with the server datagrams in
    /// `order`.
    fn run(&mut self, now: Instant, order: Order) {
        for _ in 0..64 {
            self.to_server.extend(Self::send(&mut self.client, now));
            if let Some(server) = &mut self.server {
                self.to_client.extend(Self::send(server, now));
            }
            if self.to_server.is_empty() && self.to_client.is_empty() {
                return;
            }
            while let Some(datagram) = self.to_server.pop_front() {
                self.deliver(datagram, now);
            }
            for datagram in order.flight(self.to_client.drain(..).collect()) {
                Self::give(&mut self.client, datagram, now);
            }
        }
        panic!("the handshake moves no datagram after 64 rounds");
    }

    fn client_outcome(&mut self, now: Instant) -> Progress {
        self.client.drive(now).1.progress
    }
}

/// Whether `datagram` starts with an Initial packet.
fn is_initial(datagram: &[u8]) -> bool {
    matches!(
        Header::parse(V1, datagram, 0),
        Ok(Header::Protected {
            kind: PacketKind::Initial,
            ..
        })
    )
}

/// The coalesced long-header packets of `datagram`, each on its own.
fn packets(datagram: &[u8]) -> Vec<Vec<u8>> {
    let mut packets = Vec::new();
    let mut rest = datagram;
    while let Ok(header) = Header::parse(V1, rest, 0)
        && !rest.is_empty()
    {
        let (packet, after) = rest.split_at(header.end());
        packets.push(packet.to_vec());
        rest = after;
    }
    packets
}

/// The kinds of the packets of `datagram`, coalesced, with a short header of `cid_bytes`.
fn kinds(datagram: &[u8], cid_bytes: usize) -> Vec<PacketKind> {
    let mut kinds = Vec::new();
    let mut rest = datagram;
    while !rest.is_empty() {
        let Ok(header) = Header::parse(V1, rest, cid_bytes) else {
            break;
        };
        if let Header::Protected { kind, .. } = header {
            kinds.push(kind);
        }
        rest = &rest[header.end()..];
    }
    kinds
}

fn terminal(progress: Progress) -> Option<Result<(), Error>> {
    match progress {
        Progress::Terminal(outcome) => Some(outcome),
        _ => None,
    }
}

#[test]
fn quic_negotiates_only_a_shared_cipher_suite_in_policy_order() {
    for (client, server, expected) in suites::cases() {
        use rsnetwork::quic::{Endpoint, EndpointKeys, EndpointLimits, REDEEMED_BYTES_DEFAULT};
        use rsnetwork::tls::CipherSuite;

        let config = server_profile(SERVER, &[], Resumption::Off, server);
        if server
            .cipher_suites
            .is_some_and(|s| !s.contains(&CipherSuite::AES_128_GCM_SHA256))
        {
            let keys = Arc::new(EndpointKeys::generate(&config, 2, REDEEMED_BYTES_DEFAULT).unwrap());
            let listener = Endpoint::new(&config, keys, 0, EndpointLimits::default(), Limits::DEFAULT, &budget());
            assert_eq!(listener.unwrap_err().kind(), Kind::Misuse);
            let client = client_profile(CA, Resumption::Off, server);
            let connect = Connection::client(
                &client,
                "server.test",
                path(CLIENT_PORT, SERVER_PORT),
                Limits::DEFAULT,
                &budget(),
                at(0),
            );
            assert_eq!(connect.unwrap_err().kind(), Kind::Misuse);
            continue;
        }
        let mut pair = Pair::new(
            &client_profile(CA, Resumption::Off, client),
            config,
            (Limits::DEFAULT, Limits::DEFAULT),
        );
        pair.run(at(0), Order::Sent);
        assert!(pair.client.is_confirmed() && pair.server().is_confirmed());
        assert_eq!(pair.client.negotiated().map(|facts| facts.cipher_suite), expected);
        assert_eq!(pair.server().negotiated().map(|facts| facts.cipher_suite), expected);
    }
}

#[test]
fn quic_reports_the_classical_choice_and_rejects_peers_outside_the_strict_profile() {
    use ClassicalSelection::{ExplicitProfile, NoHybridOffer, PeerSelected};
    use KeyExchangeProfile::{Classical, Default, Strict};
    let profile = |key_exchange| Profile {
        key_exchange,
        ..Profile::default()
    };
    let make = |client, server| {
        Pair::new(
            &client_profile(CA, Resumption::Off, profile(client)),
            server_profile(SERVER, &[], Resumption::Off, profile(server)),
            (Limits::DEFAULT, Limits::DEFAULT),
        )
    };
    for (client, server, group, at_client, at_server) in [
        (
            Default,
            Classical,
            Group::X25519,
            Some(PeerSelected),
            Some(ExplicitProfile),
        ),
        (
            Classical,
            Default,
            Group::X25519,
            Some(ExplicitProfile),
            Some(NoHybridOffer),
        ),
        (Strict, Strict, Group::X25519_MLKEM768, None, None),
    ] {
        let mut pair = make(client, server);
        pair.run(at(0), Order::Sent);
        assert!(pair.client.is_confirmed() && pair.server().is_confirmed());
        let facts = pair.client.negotiated().unwrap();
        assert_eq!(
            (facts.group, facts.classical_selection, facts.handshake),
            (group, at_client, Handshake::Full)
        );
        assert_eq!(facts.peer.unwrap().authentication, Authentication::EcdsaP256);
        let facts = pair.server().negotiated().unwrap();
        assert_eq!((facts.group, facts.classical_selection), (group, at_server));
    }
    for (client, server) in [(Strict, Classical), (Classical, Strict)] {
        let mut pair = make(client, server);
        pair.run(at(0), Order::Sent);
        assert_eq!(
            terminal(pair.client_outcome(at(0))).unwrap().unwrap_err().kind(),
            Kind::Unsupported
        );
        assert!(pair.client.negotiated().is_none() && pair.server().negotiated().is_none());
    }
}

#[test]
fn a_client_and_a_server_complete_the_handshake_with_classical_and_ml_dsa_chains() {
    // The root of the client, the leaf of the server, its chain, and the class of the leaf.
    let cases: [(&[u8], Leaf, Chain, Authentication); 4] = [
        (CA, SERVER, &[], Authentication::EcdsaP256),
        (MLDSA_CA, MLDSA65, &[MLDSA_INTERMEDIATE], Authentication::MlDsa65),
        (MLDSA_CA, MLDSA44, &[MLDSA_INTERMEDIATE], Authentication::MlDsa44),
        (MLDSA_CA, MLDSA87, &[MLDSA_INTERMEDIATE], Authentication::MlDsa87),
    ];
    for (root, leaf, chain, authentication) in cases {
        let mut pair = Pair::new(
            &client_config(root, Resumption::Off),
            server_config(leaf, chain, Resumption::Off),
            (Limits::DEFAULT, Limits::DEFAULT),
        );
        pair.run(at(0), Order::Sent);
        assert!(
            pair.client.is_confirmed() && pair.server().is_confirmed(),
            "{authentication:?}"
        );
        let evidence = pair.client.negotiated().expect("the handshake completed");
        assert_eq!(evidence.group, Group::X25519_MLKEM768);
        assert_eq!(evidence.protocol, Some(ALPN));
        assert_eq!(evidence.handshake, Handshake::Full);
        let peer = evidence.peer.expect("the server showed its chain");
        assert_eq!((peer.certificate, peer.authentication), (leaf.0, authentication));
        assert_eq!(pair.server().negotiated().expect("the handshake completed").peer, None);
        // Each end checked the connection IDs of the other in its transport parameters.
        let parameters = pair.client.peer_parameters().expect("the server sent its parameters");
        assert_eq!(parameters.idle_timeout, Limits::DEFAULT.idle_timeout);
    }
}

#[test]
fn an_unvalidated_server_counts_udp_bytes_and_stops_its_probe_timer_at_the_limit() {
    let mut pair = Pair::new(
        &client_config(MLDSA_CA, Resumption::Off),
        server_config(MLDSA65, &[MLDSA_INTERMEDIATE], Resumption::Off),
        (Limits::DEFAULT, Limits::DEFAULT),
    );
    let initial = Pair::send(&mut pair.client, at(0));
    let received: usize = initial.iter().map(Vec::len).sum();
    for datagram in initial {
        pair.deliver(datagram, at(0));
    }
    let flight = Pair::send(pair.server(), at(0));
    let sent: usize = flight.iter().map(Vec::len).sum();
    assert!(sent <= 3 * received && sent > 3 * received - 1200);
    assert_eq!(pair.server().recovery().amplification_blocked_round_trips, 1);
    assert!(Pair::send(pair.server(), at(2000)).is_empty());
    let next = pair.server().drive(at(2000)).1.deadline.unwrap().instant();
    assert!(next.as_nanos() > at(2000).as_nanos());
    assert_eq!(pair.server().recovery().amplification_blocked_round_trips, 1);
    for datagram in flight {
        Pair::give(&mut pair.client, datagram, at(2000));
    }
    let mut now = at(2000);
    for _ in 0..64 {
        pair.run(now, Order::Sent);
        if pair.client.is_confirmed() {
            break;
        }
        now = [pair.client.drive(now).1, pair.server().drive(now).1]
            .into_iter()
            .filter_map(|turn| turn.deadline.map(|d| d.instant()))
            .min_by_key(|instant| instant.as_nanos())
            .expect("a pending handshake has a deadline");
    }
    assert!(pair.client.is_confirmed());
    assert_eq!(pair.server().recovery().amplification_blocked_round_trips, 1);
}

#[test]
fn a_handshake_message_in_two_datagrams_waits_for_its_rest_with_no_work() {
    let mut pair = Pair::new(
        &client_config(CA, Resumption::Off),
        server_config(SERVER, &[], Resumption::Off),
        (Limits::DEFAULT, Limits::DEFAULT),
    );
    // The ClientHello with its X25519MLKEM768 key share has more bytes than one datagram.
    let flight = Pair::send(&mut pair.client, at(0));
    assert!(flight.len() >= 2, "the ClientHello spans {} datagrams", flight.len());
    let mut flight = flight.into_iter();
    let first_packet = flight.next().unwrap();
    let Header::Protected { dcid, .. } = Header::parse(V1, &first_packet, 0).unwrap() else {
        panic!("an Initial packet")
    };
    let first = pair.deliver(first_packet, at(0));
    assert_eq!(first, Progress::Blocked(rsnetwork::drive::Blocked::Input));
    let acks = Pair::send(pair.server(), at(0));
    assert_eq!(acks.len(), 1, "the server acknowledges the first packet");
    let keys = packet::initial_keys(V1, &dcid, Side::Client);
    let mut region = Datagrams::new(Backing::from(acks.into_iter().next().unwrap()), None, 0);
    let opened = region
        .next_packet(V1)
        .unwrap()
        .unwrap()
        .unmask(&*keys.remote.header, 0)
        .unwrap()
        .open(&*keys.remote.packet)
        .unwrap()
        .payload();
    let mut frames = opened.as_ref();
    let (Frame::Ack(ack), used) = Frame::parse(frames).unwrap() else {
        panic!("the Initial packet starts with an ACK")
    };
    assert!(ack.ranges().eq(core::iter::once(0..=0)));
    frames = &frames[used..];
    assert!(
        frames.iter().all(|byte| *byte == 0),
        "TLS waits for the rest of the ClientHello"
    );
    for datagram in flight {
        pair.deliver(datagram, at(0));
    }
    pair.run(at(0), Order::Sent);
    assert!(pair.client.is_confirmed());
}

#[test]
fn a_chain_inside_the_crypto_bound_completes_out_of_order() {
    // Copies of the ML-DSA-65 intermediate, about 5.5 KB each, after the leaf. The server sends
    // its Handshake datagrams from the last one, so each CRYPTO frame waits ahead of the bytes
    // that rustls reads.
    let inside = [MLDSA_INTERMEDIATE; 9];
    assert!(inside.len() * MLDSA_INTERMEDIATE.len() + 2 * MLDSA65.0.len() < CRYPTO_BUFFER_BYTES_MAX);
    let mut pair = Pair::new(
        &client_config(MLDSA_CA, Resumption::Off),
        server_config(MLDSA65, &inside, Resumption::Off),
        (Limits::DEFAULT, Limits::DEFAULT),
    );
    pair.run(at(0), Order::HandshakeReversed);
    assert!(pair.client.is_confirmed(), "a chain inside the bound completes");
}

#[test]
fn a_chain_past_the_crypto_bound_refuses_at_both_ends_with_the_tls_alert_of_the_client() {
    // Its Certificate message passes the limit of rustls, which is the CRYPTO bound. The flight
    // arrives in order inside the window of the server, so rustls refuses the message, and not
    // the CRYPTO buffer.
    let past = [MLDSA_INTERMEDIATE; 13];
    assert!(past.len() * MLDSA_INTERMEDIATE.len() > CRYPTO_BUFFER_BYTES_MAX);
    let mut pair = Pair::new(
        &client_config(MLDSA_CA, Resumption::Off),
        server_config(MLDSA65, &past, Resumption::Off),
        (Limits::DEFAULT, Limits::DEFAULT),
    );
    pair.run(at(0), Order::Sent);
    let client = terminal(pair.client_outcome(at(0)))
        .expect("the client ended")
        .unwrap_err();
    assert_eq!(
        (client.kind(), client.reason()),
        (
            Kind::Overload,
            "a TLS handshake message of the peer passed the limit of 65,535 bytes"
        )
    );
    // The client sent the alert decode_error of rustls on the CRYPTO frame (RFC 9001, section 4.8).
    let server = terminal(pair.server().drive(at(0)).1.progress)
        .expect("the close ended the server")
        .unwrap_err();
    assert_eq!(
        (server.kind(), server.reason()),
        (Kind::Malformed, "the peer ended the TLS connection with an alert")
    );
    assert_eq!(
        pair.server().peer_close(),
        Some(PeerClose::Transport {
            code: ErrorCode(0x100 + 50),
            frame_type: 0x06,
        })
    );
}

#[test]
fn a_trust_failure_closes_with_its_tls_alert_and_the_peer_reads_it() {
    let mut pair = Pair::new(
        &client_config(OTHER_CA, Resumption::Off),
        server_config(SERVER, &[], Resumption::Off),
        (Limits::DEFAULT, Limits::DEFAULT),
    );
    pair.run(at(0), Order::Sent);
    let client = terminal(pair.client_outcome(at(0)))
        .expect("the client ended")
        .unwrap_err();
    assert_eq!(
        (client.kind(), client.reason()),
        (Kind::Trust, "the peer certificate chain reaches no trusted root")
    );
    // The alert went in the CRYPTO_ERROR range (RFC 9001, section 4.8).
    let server = terminal(pair.server().drive(at(0)).1.progress)
        .expect("the close ended the server")
        .unwrap_err();
    assert_eq!(
        (server.kind(), server.reason()),
        (Kind::Trust, "the peer refused the certificate of this end")
    );
}

#[test]
fn each_server_name_shows_its_own_identity_and_a_name_with_none_gets_the_alert_unrecognized_name() {
    let budget = budget();
    let options = ServerOptions {
        clock: Arc::new(At(VALID)),
        ..ServerOptions::new(identity(SERVER), &[ALPN], &budget)
    };
    let server = ServerConfig::for_name("server.test", options).unwrap();
    server.insert_name("rotated.test", identity(ROTATED)).unwrap();
    let client = client_config(CA, Resumption::Off);
    let connect = |name| {
        let limits = Limits::DEFAULT;
        let mut pair = Pair::new(&client, server.clone(), (limits, limits));
        let path = path(CLIENT_PORT, SERVER_PORT);
        pair.client = Connection::client(&client, name, path, limits, &budget, at(0)).unwrap();
        pair.run(at(0), Order::Sent);
        pair
    };
    for (name, leaf) in [("server.test", SERVER), ("rotated.test", ROTATED)] {
        let mut pair = connect(name);
        let shown = pair.client.negotiated().and_then(|facts| facts.peer);
        assert_eq!(shown.map(|peer| peer.certificate), Some(leaf.0));
        let asked = pair.server().negotiated().and_then(|facts| facts.server_name);
        assert_eq!(asked, Some(name));
    }
    // CRYPTO_ERROR with the alert 112 (RFC 9001, section 4.8), for a CRYPTO frame.
    let close = PeerClose::Transport {
        code: ErrorCode(0x100 + 112),
        frame_type: 6,
    };
    assert_eq!(connect("other.test").client.peer_close(), Some(close));
}

#[test]
fn an_idle_connection_reaches_its_idle_deadline_with_no_peer_traffic() {
    let limits = Limits {
        idle_timeout: Some(Duration::from_secs(5)),
        handshake_timeout: Duration::from_secs(60),
        ..Limits::DEFAULT
    };
    // A client that hears nothing after its first datagram.
    let config = client_config(CA, Resumption::Off);
    let route = path(CLIENT_PORT, SERVER_PORT);
    let mut client = Connection::client(&config, "server.test", route, limits, &budget(), at(0)).unwrap();
    assert!(!Pair::send(&mut client, at(0)).is_empty());
    let _probe_timeout = client.drive(at(4_999));
    let (_, turn) = client.drive(at(4_999));
    assert_eq!(turn.progress, Progress::Blocked(rsnetwork::drive::Blocked::Input));
    assert_eq!(turn.deadline.map(|deadline| deadline.instant()), Some(at(5_000)));
    let idle = terminal(client.drive(at(5_000)).1.progress).expect("the idle deadline ended the client");
    assert_eq!(
        idle.unwrap_err().reason(),
        "the QUIC connection was idle past its timeout"
    );
    assert_eq!(
        client.transmit(&mut [0; 1500], NonZeroUsize::MIN, at(5_000)),
        Ok(None),
        "an idle end sends nothing"
    );

    // Two ends with no traffic after the handshake.
    let mut pair = Pair::new(&config, server_config(SERVER, &[], Resumption::Off), (limits, limits));
    pair.run(at(0), Order::Sent);
    assert!(pair.client.is_confirmed());
    for connection in [&mut pair.client, pair.server.as_mut().unwrap()] {
        assert_eq!(terminal(connection.drive(at(4_999)).1.progress), None);
        let (event, turn) = connection.drive(at(5_000));
        assert_matches!(event, Some(Event::Closed(Err(error))) if error.kind() == Kind::Deadline);
        let idle = terminal(turn.progress).expect("the idle deadline ended the end");
        assert_eq!(idle.unwrap_err().kind(), Kind::Deadline);
        assert!(connection.drive(at(5_000)).0.is_none(), "the event comes one time");
    }
}

#[test]
fn a_handshake_that_does_not_confirm_by_its_deadline_ends() {
    let limits = Limits {
        handshake_timeout: Duration::from_secs(2),
        ..Limits::DEFAULT
    };
    let config = client_config(CA, Resumption::Off);
    let route = path(CLIENT_PORT, SERVER_PORT);
    let mut client = Connection::client(&config, "server.test", route, limits, &budget(), at(0)).unwrap();
    Pair::send(&mut client, at(0));
    let _probe_timeout = client.drive(at(1_999));
    assert_eq!(
        client.drive(at(1_999)).1.deadline.map(|deadline| deadline.instant()),
        Some(at(2_000))
    );
    let late = terminal(client.drive(at(2_000)).1.progress).expect("the handshake deadline ended the client");
    let error = late.unwrap_err();
    assert_eq!(
        (error.kind(), error.reason()),
        (
            Kind::Deadline,
            "the QUIC handshake did not complete before its deadline"
        )
    );
}

#[test]
fn loss_of_the_client_initial_or_handshake_done_recovers_on_the_reported_deadline() {
    for drop_initial in [true, false] {
        let mut pair = Pair::new(
            &client_config(CA, Resumption::Off),
            server_config(SERVER, &[], Resumption::Off),
            (Limits::DEFAULT, Limits::DEFAULT),
        );
        let mut time = at(0);
        let mut dropped = false;
        for _ in 0..64 {
            let outgoing = Pair::send(&mut pair.client, time);
            let drop_flight = drop_initial && !dropped && !outgoing.is_empty();
            for datagram in outgoing {
                if drop_flight {
                    dropped = true;
                } else {
                    pair.deliver(datagram, time);
                }
            }
            if let Some(server) = &mut pair.server {
                let drop_flight = !drop_initial && !dropped && server.is_confirmed();
                for datagram in Pair::send(server, time) {
                    if drop_flight {
                        dropped = true;
                    } else {
                        Pair::give(&mut pair.client, datagram, time);
                    }
                }
            }
            if pair.client.is_confirmed() {
                break;
            }
            if pair.client.recovery().bytes_in_flight == 0 && !dropped {
                continue;
            }
            let client = pair.client.drive(time).1.deadline;
            let server = pair.server.as_mut().and_then(|server| server.drive(time).1.deadline);
            // Give the next pending flight its turn before advancing the clock.
            let to_server = Pair::send(&mut pair.client, time);
            if !to_server.is_empty() {
                for datagram in to_server {
                    pair.deliver(datagram, time);
                }
                continue;
            }
            time = [client, server]
                .into_iter()
                .flatten()
                .map(|d| d.instant())
                .min_by_key(|t| t.as_nanos())
                .unwrap();
            pair.client.drive(time);
            if let Some(server) = &mut pair.server {
                server.drive(time);
            }
        }
        assert!(dropped && pair.client.is_confirmed() && pair.server().is_confirmed());
        assert!(pair.client.recovery().probes_sent + pair.server().recovery().probes_sent > 0);
    }
}

#[test]
fn a_key_update_keeps_the_connection_and_the_crypto_stream_of_its_data_space() {
    let config = client_config(CA, SESSIONS);
    // The last packet of each key is kept for a close, so each key seals two packets here.
    let server_limits = Limits {
        key_packets_max: 3,
        ..Limits::DEFAULT
    };
    let mut pair = Pair::new(
        &config,
        server_config(SERVER, &[], SESSIONS),
        (Limits::DEFAULT, server_limits),
    );
    // The handshake, up to the first 1-RTT datagram of the server: it holds HANDSHAKE_DONE and
    // the session tickets, in phase 0.
    for _ in 0..16 {
        pair.to_server.extend(Pair::send(&mut pair.client, at(0)));
        while let Some(datagram) = pair.to_server.pop_front() {
            pair.deliver(datagram, at(0));
        }
        if pair.server().is_confirmed() {
            break;
        }
        for datagram in Pair::send(pair.server(), at(0)) {
            Pair::give(&mut pair.client, datagram, at(0));
        }
    }
    let late = Pair::send(pair.server(), at(0));
    assert!(!late.is_empty(), "the server sends HANDSHAKE_DONE and its tickets");
    assert_eq!(pair.server().key_phase(), Some(false));
    // Two PINGs reach the key limit of the server, which then updates its keys.
    for _ in 0..2 {
        pair.server().ping();
        let _ = Pair::send(pair.server(), at(0));
    }
    assert_eq!(pair.server().key_phase(), Some(true), "the server updated its keys");
    pair.server().ping();
    let updated = Pair::send(pair.server(), at(0));
    // The client reads the packet of phase 1 first: it follows the update. Then the late packets
    // of phase 0 open with the previous key, with HANDSHAKE_DONE and the tickets.
    for datagram in updated {
        Pair::give(&mut pair.client, datagram, at(0));
    }
    assert_eq!(pair.client.key_phase(), Some(true), "the client followed the update");
    assert!(!pair.client.is_confirmed());
    for datagram in late {
        Pair::give(&mut pair.client, datagram, at(0));
    }
    assert!(
        pair.client.is_confirmed(),
        "the late HANDSHAKE_DONE opened with the previous key"
    );
    // Both ends go on in the new phase.
    pair.client.ping();
    for datagram in Pair::send(&mut pair.client, at(0)) {
        assert_eq!(terminal(Pair::give(pair.server(), datagram, at(0))), None);
    }
    // The client acknowledged phase 1. The server can now use the next key with phase bit zero.
    pair.server().ping();
    let following = Pair::send(pair.server(), at(0));
    assert_eq!(following.len(), 1);
    assert_eq!(pair.server().key_phase(), Some(false));
    Pair::give(&mut pair.client, following.into_iter().next().unwrap(), at(0));
    assert_eq!(pair.client.key_phase(), Some(false));
    // The ticket of the late packet resumes the next connection.
    let mut next = Pair::new(&config, pair.config.clone(), (Limits::DEFAULT, Limits::DEFAULT));
    next.run(at(0), Order::Sent);
    assert_eq!(next.client.negotiated().unwrap().handshake, Handshake::Resumed);
}

#[test]
fn each_of_two_connections_that_start_together_resumes_a_session_of_the_first_one() {
    let (config, server) = (client_config(CA, SESSIONS), server_config(SERVER, &[], SESSIONS));
    let start = || Pair::new(&config, server.clone(), (Limits::DEFAULT, Limits::DEFAULT));
    start().run(at(0), Order::Sent);
    // The first connection got two tickets, in one packet.
    for mut pair in [start(), start()] {
        pair.run(at(0), Order::Sent);
        assert_eq!(pair.client.negotiated().unwrap().handshake, Handshake::Resumed);
    }
}

#[test]
fn a_session_ends_with_the_certificate_that_authenticated_its_peer() {
    let roots = [certificate(CA)];
    for late in [0, 1] {
        let clocks = [Moving::new(END - 1), Moving::new(END - 1)];
        let client = ClientConfig::new(ClientOptions {
            identity: Some(identity(CLIENT)),
            resumption: SESSIONS,
            clock: clocks[0].clone(),
            ..ClientOptions::new(Trust::Roots(&roots), &[ALPN], &budget())
        });
        let server = ServerConfig::new(ServerOptions {
            client_roots: Some(&roots),
            resumption: SESSIONS,
            clock: clocks[1].clone(),
            ..ServerOptions::new(identity(SERVER), &[ALPN], &budget())
        });
        let (client, server) = (client.unwrap(), server.unwrap());
        let connect = || {
            let mut pair = Pair::new(&client, server.clone(), (Limits::DEFAULT, Limits::DEFAULT));
            pair.run(at(0), Order::Sent);
            pair
        };
        for handshake in [Handshake::Full, Handshake::Resumed] {
            assert_eq!(connect().client.negotiated().unwrap().handshake, handshake);
        }
        clocks[late].set(END + 1);
        let mut pair = connect();
        let end = [pair.client.drive(at(0)), pair.server().drive(at(0))][late].1.progress;
        assert_eq!(
            terminal(end),
            Some(Err(Error::new(Kind::Trust, "the peer certificate expired")))
        );
    }
}

/// The exporter of a QUIC connection (N514), as a native session profile uses it: each end derives
/// a proof of possession for one authentication instance. Both ends of one connection derive the
/// same proof. No end derives before its handshake completes, also on a resumed connection, whose
/// client holds the secret of its ticket from its first flight: the proof comes only from the
/// regular exporter of this connection, so the proof of the first connection does not verify on
/// the second one. A closed connection derives nothing.
#[test]
fn a_quic_proof_binds_one_connection_from_its_complete_handshake_to_its_close() {
    const LABEL: &[u8] = b"EXPERIMENTAL-example-possession";
    let prove = |connection: &Connection, context: &[u8]| {
        let mut proof = [0; 32];
        connection.export(LABEL, context, &mut proof).map(|()| proof)
    };
    let config = client_config(CA, SESSIONS);
    let server = server_config(SERVER, &[], SESSIONS);
    let mut first = Pair::new(&config, server.clone(), (Limits::DEFAULT, Limits::DEFAULT));
    assert_eq!(prove(&first.client, b"instance 1"), Err(ExportError::Handshake));
    first.run(at(0), Order::Sent);
    let proof = prove(&first.client, b"instance 1").unwrap();
    assert_eq!(prove(first.server(), b"instance 1"), Ok(proof));
    assert_ne!(
        prove(first.server(), b"instance 2"),
        Ok(proof),
        "a renewal needs a new proof"
    );

    let mut resumed = Pair::new(&config, server, (Limits::DEFAULT, Limits::DEFAULT));
    for datagram in Pair::send(&mut resumed.client, at(0)) {
        resumed.deliver(datagram, at(0));
    }
    assert_eq!(prove(&resumed.client, b"instance 1"), Err(ExportError::Handshake));
    assert_eq!(prove(resumed.server(), b"instance 1"), Err(ExportError::Handshake));
    resumed.run(at(0), Order::Sent);
    assert_eq!(resumed.client.negotiated().unwrap().handshake, Handshake::Resumed);
    let again = prove(&resumed.client, b"instance 1").unwrap();
    assert_eq!(prove(resumed.server(), b"instance 1"), Ok(again));
    assert_ne!(
        again, proof,
        "a second connection with the same peer expects other bytes"
    );
    // The labels of the family stay reserved on QUIC too, and a refusal leaves zeros.
    let mut output = [1; 32];
    let reserved = [RESERVED_LABEL_PREFIX, b"proof"].concat();
    assert_eq!(
        resumed.client.export(&reserved, b"", &mut output),
        Err(ExportError::Label)
    );
    assert_eq!(output, [0; 32]);

    resumed.client.close(0, at(0)).unwrap();
    assert_eq!(prove(&resumed.client, b"instance 1"), Err(ExportError::Closed));
    for datagram in Pair::send(&mut resumed.client, at(0)) {
        resumed.deliver(datagram, at(0));
    }
    assert_eq!(prove(resumed.server(), b"instance 1"), Err(ExportError::Closed));
}

#[test]
fn zero_rtt_is_refused_with_no_replay_contract() {
    let config = client_config(CA, SESSIONS);
    let server = server_config(SERVER, &[], SESSIONS);
    let mut first = Pair::new(&config, server.clone(), (Limits::DEFAULT, Limits::DEFAULT));
    first.run(at(0), Order::Sent);
    // A resumed client, which could send early data, sends no 0-RTT packet.
    let mut resumed = Pair::new(&config, server, (Limits::DEFAULT, Limits::DEFAULT));
    let flight = Pair::send(&mut resumed.client, at(0));
    let cid_bytes = resumed.client.local_cid().as_bytes().len();
    assert!(
        flight
            .iter()
            .all(|datagram| !kinds(datagram, cid_bytes).contains(&PacketKind::ZeroRtt))
    );
    // A server discards a 0-RTT packet: no key opens it, and the handshake goes on.
    let Ok(Header::Protected { dcid, scid, .. }) = Header::parse(V1, &flight[0], 0) else {
        panic!("the first datagram has an Initial packet");
    };
    let keys = packet::initial_keys(V1, &dcid, Side::Client);
    let mut zero_rtt = vec![0; 1200];
    let mut builder = Builder::new(
        V1,
        &mut zero_rtt,
        Outgoing::ZeroRtt {
            dcid: &dcid,
            scid: &scid,
        },
        0,
        1,
    )
    .unwrap();
    builder.frame(&rsnetwork::quic::frame::Frame::Ping).unwrap();
    let len = builder.seal(&keys.local).unwrap();
    zero_rtt.truncate(len);
    for datagram in flight {
        resumed.deliver(datagram, at(0));
    }
    assert_eq!(terminal(resumed.deliver(zero_rtt, at(0))), None);
    resumed.run(at(0), Order::Sent);
    assert!(resumed.client.is_confirmed());
    assert_eq!(resumed.client.negotiated().unwrap().handshake, Handshake::Resumed);
}

#[test]
fn transport_parameters_write_and_parse_back_and_the_defaults_take_no_bytes() {
    assert_eq!(Parameters::default().encoded_len(), Some(0));
    let parameters = Parameters {
        original_destination_cid: ConnectionId::new(&[1; 8]),
        idle_timeout: Some(Duration::from_millis(30_000)),
        stateless_reset_token: Some([7; 16]),
        udp_payload_bytes_max: 1_472,
        data_bytes_initial: 1 << 20,
        stream_bytes_bidi_local_initial: 1 << 16,
        stream_bytes_bidi_remote_initial: 1 << 16,
        stream_bytes_uni_initial: 1 << 15,
        streams_bidi_initial: 100,
        streams_uni_initial: 3,
        ack_delay_exponent: 10,
        ack_delay_max: Duration::from_millis(40),
        migration: Migration::Disabled,
        preferred_address: Some(PreferredAddress {
            ipv4: ([192, 0, 2, 1], 443),
            ipv6: ([0; 16], 0),
            connection_id: ConnectionId::new(&[9; 4]).unwrap(),
            reset_token: [3; 16],
        }),
        connection_ids_active_max: 4,
        initial_source_cid: ConnectionId::new(&[2; 8]),
        retry_source_cid: ConnectionId::new(&[5; 8]),
        datagram_bytes_max: Some(1_200),
        attached_channels_max: Some(8),
    };
    let mut bytes = vec![0; parameters.encoded_len().unwrap()];
    assert_eq!(parameters.write(&mut bytes), Some(bytes.len()));
    assert_eq!(Parameters::parse(&bytes, Sender::Server), Ok(parameters));
    // The idle timeout of RFC 9000, section 18.2: identifier 0x01, length 4, value 30000 ms.
    assert!(
        bytes
            .windows(6)
            .any(|window| window == [0x01, 0x04, 0x80, 0x00, 0x75, 0x30])
    );
}

#[test]
fn transport_parameters_that_break_a_rule_refuse_with_their_identifier() {
    // A preferred address whose connection ID has no bytes (RFC 9000, section 18.2): IPv4 and its
    // port, IPv6 and its port, the length 0, and the reset token.
    let mut empty_id = vec![0x0d, 41];
    empty_id.extend([192, 0, 2, 1, 0x01, 0xbb]);
    empty_id.extend([0; 18]);
    empty_id.push(0);
    empty_id.extend([7; 16]);
    let cases: [(&[u8], Sender, Option<u64>); 10] = [
        // A parameter two times.
        (&[0x01, 0x01, 0x05, 0x01, 0x01, 0x06], Sender::Client, Some(0x01)),
        // A UDP payload size below 1,200 bytes.
        (&[0x03, 0x02, 0x44, 0xaf], Sender::Client, Some(0x03)),
        // An ACK delay exponent above 20.
        (&[0x0a, 0x01, 0x15], Sender::Client, Some(0x0a)),
        // An ACK delay of 2^14 ms.
        (&[0x0b, 0x04, 0x80, 0x00, 0x40, 0x00], Sender::Client, Some(0x0b)),
        // An active connection ID limit below 2.
        (&[0x0e, 0x01, 0x01], Sender::Client, Some(0x0e)),
        // A stream limit above 2^60.
        (&[0x08, 0x08, 0xd0, 0, 0, 0, 0, 0, 0, 1], Sender::Client, Some(0x08)),
        // Parameters that only a server sends.
        (&[0x00, 0x01, 0x07], Sender::Client, Some(0x00)),
        (&[0x10, 0x01, 0x07], Sender::Client, Some(0x10)),
        // A value that ends past the parameters.
        (&[0x04, 0x02, 0x01], Sender::Server, Some(0x04)),
        (&empty_id, Sender::Server, Some(0x0d)),
    ];
    for (bytes, sender, id) in cases {
        assert_eq!(
            Parameters::parse(bytes, sender),
            Err(ParameterError { id }),
            "{bytes:02x?}"
        );
    }
    // A reserved parameter of RFC 9000, section 18.1 (31 * 1 + 27 = 58) is ignored.
    assert_eq!(
        Parameters::parse(&[0x40, 0x3a, 0x02, 0xff, 0xff], Sender::Client),
        Ok(Parameters::default())
    );
}

#[test]
fn a_probe_timeout_of_a_client_sends_its_client_hello_again() {
    let mut pair = Pair::new(
        &client_config(CA, Resumption::Off),
        server_config(SERVER, &[], Resumption::Off),
        (Limits::DEFAULT, Limits::DEFAULT),
    );
    // The first flight has the ClientHello in two datagrams, and the path loses both.
    let (mut now, mut flight) = (at(0), Pair::send(&mut pair.client, at(0)));
    assert_eq!(flight.len(), 2);
    // Each probe timeout sends both again, also when they pass the window of ten datagrams (RFC
    // 9002, sections 6.2.4 and 7.5). The first timeout is at 300 ms, and each one doubles.
    for timeout in [300, 900, 2100, 4500, 9300].map(at) {
        let deadline = pair.client.drive(now).1.deadline.map(|deadline| deadline.instant());
        assert_eq!(deadline, Some(timeout));
        now = timeout;
        // The probes wait for the next `transmit`, so a host that drives only after its last one
        // must not wait for a later timer.
        let deadline = pair.client.drive(now).1.deadline.map(|deadline| deadline.instant());
        assert_eq!(deadline, Some(now));
        flight = Pair::send(&mut pair.client, now);
        assert_eq!(flight.len(), 2, "the ClientHello has two datagrams");
    }
    for datagram in flight {
        pair.deliver(datagram, now);
    }
    // The server has the whole ClientHello: it sends its ServerHello and its flight. An
    // acknowledgement alone has less than 100 bytes.
    let flight: usize = Pair::send(pair.server(), now).iter().map(Vec::len).sum();
    assert!(flight > 1200, "the server sent {flight} bytes");
}

#[test]
fn a_server_sends_its_initial_data_again_at_once_when_the_client_hello_comes_again() {
    let mut pair = Pair::new(
        &client_config(CA, Resumption::Off),
        server_config(SERVER, &[], Resumption::Off),
        (Limits::DEFAULT, Limits::DEFAULT),
    );
    // The ClientHello arrives after 10 ms, and the path loses the first flight of the server.
    for datagram in Pair::send(&mut pair.client, at(0)) {
        pair.deliver(datagram, at(10));
    }
    assert!(!Pair::send(pair.server(), at(10)).is_empty());
    let timeout = pair
        .server()
        .drive(at(10))
        .1
        .deadline
        .expect("a probe timeout")
        .instant();
    // The probe timeout of the client comes first, and its probe has the ClientHello again.
    let now = pair.client.drive(at(0)).1.deadline.expect("a probe timeout").instant();
    assert!(now.as_nanos() < timeout.as_nanos());
    let _timers = pair.client.drive(now);
    for datagram in Pair::send(&mut pair.client, now) {
        pair.deliver(datagram, now);
    }
    // CRYPTO data that the server read before shows that the client did not get the Initial data
    // of the server. The server sends that data again at once, and not at its own probe timeout
    // (RFC 9002, section 6.2.3), with its Handshake data in the same probe. An acknowledgement
    // alone has less than 100 bytes.
    let _turn = pair.server().drive(now);
    let again = Pair::send(pair.server(), now);
    let sizes = again.iter().map(Vec::len).collect::<Vec<_>>();
    assert!(
        again
            .iter()
            .any(|datagram| is_initial(datagram) && datagram.len() >= 1200),
        "the server sent {sizes:?} bytes"
    );
    let handshake = again
        .iter()
        .flat_map(|datagram| packets(datagram))
        .any(|packet| !is_initial(&packet));
    assert!(handshake, "no Handshake packet in {sizes:?} bytes");
}

#[test]
fn a_client_sends_its_client_hello_again_at_once_when_a_handshake_packet_comes_first() {
    let mut pair = Pair::new(
        &client_config(CA, Resumption::Off),
        server_config(SERVER, &[], Resumption::Off),
        (Limits::DEFAULT, Limits::DEFAULT),
    );
    for datagram in Pair::send(&mut pair.client, at(0)) {
        pair.deliver(datagram, at(0));
    }
    // The path loses the Initial packets of the server, and a Handshake packet arrives, which the
    // client cannot open with no ServerHello.
    let handshake = Pair::send(pair.server(), at(0))
        .iter()
        .flat_map(|datagram| packets(datagram))
        .find(|packet| !is_initial(packet))
        .expect("a Handshake packet");
    Pair::give(&mut pair.client, handshake, at(10));
    // So the client knows that the Initial data of the server was lost, and sends its ClientHello
    // again at once, for the server to send its Initial data again (RFC 9002, section 6.2.3).
    let _turn = pair.client.drive(at(10));
    assert_eq!(
        Pair::send(&mut pair.client, at(10)).len(),
        2,
        "the ClientHello has two datagrams"
    );
}

#[test]
fn a_client_sends_its_last_flight_again_at_once_one_time_when_the_server_repeats_its_flight() {
    let mut pair = Pair::new(
        &client_config(CA, Resumption::Off),
        server_config(SERVER, &[], Resumption::Off),
        (Limits::DEFAULT, Limits::DEFAULT),
    );
    for datagram in Pair::send(&mut pair.client, at(0)) {
        pair.deliver(datagram, at(0));
    }
    for datagram in Pair::send(pair.server(), at(0)) {
        Pair::give(&mut pair.client, datagram, at(250));
    }
    // The path loses the last flight of the client. The probe timeout of the client is after both
    // timeouts of the server, because the client measured a round trip of 250 ms.
    assert!(!Pair::send(&mut pair.client, at(250)).is_empty());
    let [first, second] = [at(300), at(900)].map(|now| {
        let _timers = pair.server().drive(now);
        for datagram in Pair::send(pair.server(), now) {
            Pair::give(&mut pair.client, datagram, now);
        }
        Pair::send(&mut pair.client, now)
    });
    // The first repeat shows that the server did not get the flight, so the client sends it again
    // (RFC 9002, section 6.2.3). The second one gets only acknowledgements, so two ends that
    // repeat their data cannot answer each other with no end.
    assert!(
        second.iter().all(|datagram| datagram.len() < 60),
        "the client sent its flight two times"
    );
    for datagram in first {
        pair.deliver(datagram, at(900));
    }
    assert!(pair.server().is_confirmed());
}

#[test]
fn the_second_probe_of_the_last_client_flight_completes_the_handshake_alone() {
    let mut pair = Pair::new(
        &client_config(CA, Resumption::Off),
        server_config(SERVER, &[], Resumption::Off),
        (Limits::DEFAULT, Limits::DEFAULT),
    );
    for datagram in Pair::send(&mut pair.client, at(0)) {
        pair.deliver(datagram, at(0));
    }
    for datagram in Pair::send(pair.server(), at(0)) {
        Pair::give(&mut pair.client, datagram, at(10));
    }
    // The path loses the last flight of the client, and then its first probe.
    assert!(!Pair::send(&mut pair.client, at(10)).is_empty());
    let now = pair.client.drive(at(10)).1.deadline.expect("a probe timeout").instant();
    let _timers = pair.client.drive(now);
    let second = Pair::send(&mut pair.client, now)
        .into_iter()
        .nth(1)
        .expect("two probes");
    pair.deliver(second, now);
    assert!(pair.server().is_confirmed());
}

#[test]
fn the_wait_of_a_packet_for_its_keys_does_not_change_the_round_trip_time() {
    let mut pair = Pair::new(
        &client_config(CA, Resumption::Off),
        server_config(SERVER, &[], Resumption::Off),
        (Limits::DEFAULT, Limits::DEFAULT),
    );
    // Each direction takes 5 ms.
    for datagram in Pair::send(&mut pair.client, at(0)) {
        pair.deliver(datagram, at(5));
    }
    for datagram in Pair::send(pair.server(), at(5)) {
        Pair::give(&mut pair.client, datagram, at(10));
    }
    let flight = Pair::send(&mut pair.client, at(10));
    pair.client.ping();
    // The PING arrives in time. The Finished message, which gives the server its keys, comes 100
    // ms late.
    for datagram in Pair::send(&mut pair.client, at(10)) {
        pair.deliver(datagram, at(15));
    }
    for datagram in flight {
        pair.deliver(datagram, at(115));
    }
    for datagram in Pair::send(pair.server(), at(115)) {
        Pair::give(&mut pair.client, datagram, at(120));
    }
    // The acknowledgement of the PING tells the wait of 100 ms (RFC 9000, section 13.2.5).
    let recovery = pair.client.recovery();
    assert_eq!(recovery.latest_rtt, Some(Duration::from_millis(110)));
    assert_eq!(recovery.smoothed_rtt, Some(Duration::from_millis(10)));
}

#[test]
fn the_last_client_flight_leaves_when_the_flight_of_the_server_arrives() {
    let mut pair = Pair::new(
        &client_config(CA, Resumption::Off),
        server_config(SERVER, &[], Resumption::Off),
        (Limits::DEFAULT, Limits::DEFAULT),
    );
    for datagram in Pair::send(&mut pair.client, at(0)) {
        pair.deliver(datagram, at(50));
    }
    // The client answers each datagram on its own, as on a socket. Its last flight does not wait
    // for the pacer behind the padded acknowledgement of the first datagram.
    let mut flight = Vec::new();
    for datagram in Pair::send(pair.server(), at(50)) {
        Pair::give(&mut pair.client, datagram, at(100));
        flight.extend(Pair::send(&mut pair.client, at(100)));
    }
    for datagram in flight {
        pair.deliver(datagram, at(150));
    }
    assert!(pair.server().is_confirmed());
}

#[test]
fn a_probe_timeout_sends_again_the_data_of_each_space_in_flight() {
    let mut pair = Pair::new(
        &client_config(CA, Resumption::Off),
        server_config(SERVER, &[], Resumption::Off),
        (Limits::DEFAULT, Limits::DEFAULT),
    );
    for datagram in Pair::send(&mut pair.client, at(0)) {
        pair.deliver(datagram, at(0));
    }
    // The path loses the first flight of the server, with its Initial and Handshake data.
    assert!(!Pair::send(pair.server(), at(0)).is_empty());
    let timeout = pair
        .server()
        .drive(at(0))
        .1
        .deadline
        .expect("a probe timeout")
        .instant();
    let _turn = pair.server().drive(timeout);
    // One probe carries the data of both spaces, so the client can complete the flight with it
    // (RFC 9002, section 6.2.4).
    let probe: Vec<_> = Pair::send(pair.server(), timeout)
        .iter()
        .flat_map(|d| packets(d))
        .collect();
    let initial = probe.iter().filter(|packet| is_initial(packet)).count();
    assert!(
        initial > 0 && initial < probe.len(),
        "{initial} of {} packets are Initial",
        probe.len()
    );
}

#[test]
fn a_client_opens_the_handshake_packets_that_arrive_before_the_server_hello_when_it_arrives() {
    let mut pair = Pair::new(
        &client_config(CA, Resumption::Off),
        server_config(SERVER, &[], Resumption::Off),
        (Limits::DEFAULT, Limits::DEFAULT),
    );
    for datagram in Pair::send(&mut pair.client, at(0)) {
        pair.deliver(datagram, at(0));
    }
    // The Handshake packets of the server arrive before its Initial packets.
    let flight: Vec<_> = Pair::send(pair.server(), at(0))
        .iter()
        .flat_map(|datagram| packets(datagram))
        .collect();
    let (initial, handshake): (Vec<_>, Vec<_>) = flight.into_iter().partition(|packet| is_initial(packet));
    for packet in handshake {
        Pair::give(&mut pair.client, packet, at(5));
    }
    for packet in initial {
        Pair::give(&mut pair.client, packet, at(10));
    }
    // The client kept the Handshake packets until it had their keys (RFC 9001, section 4.1.4), so
    // the first flight of the server completes its handshake: its Finished message goes out.
    let _turn = pair.client.drive(at(10));
    let sent: Vec<_> = Pair::send(&mut pair.client, at(10))
        .iter()
        .flat_map(|d| packets(d))
        .collect();
    assert!(sent.iter().any(|packet| !is_initial(packet)), "no Handshake packet");
}
