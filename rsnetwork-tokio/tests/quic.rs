//! The raw QUIC API on Tokio (N313), through its public calls only: an endpoint on a UDP socket of
//! each end, over loopback, on a current-thread and on a multi-thread runtime.
#![cfg(test)]
#![cfg(any(
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
    all(target_os = "macos", target_arch = "aarch64")
))]
#![feature(future_join)]

#[expect(
    dead_code,
    reason = "these cases need only the TLS fixtures and the runtimes of the support"
)]
mod support;

use core::alloc::Layout;
use core::future::{join, poll_fn};
use core::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use core::num::{NonZeroU32, NonZeroUsize};
use core::ops::RangeInclusive;
use core::pin::Pin;
use core::time::Duration;
use std::io;
use std::net::UdpSocket;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use rsnetwork::body::{Collect, Outcome};
use rsnetwork::buffer::{Lease, WriteLoan};
use rsnetwork::drive::{Ecn, Endpoint as Addresses, Kind};
use rsnetwork::quic::{self, EndpointKeys, EndpointLimits, Limits, PeerClose, REDEEMED_BYTES_DEFAULT};
use rsnetwork::tls::{
    self, CertificateDer, ClientConfig, ClientOptions, Entropy, Identity, PrivateKeyDer, Resumption, ServerConfig,
    ServerOptions,
};
use rsnetwork_tokio::quic::{Connection, Endpoint, RecvStream, SendStream};
use rsnetwork_tokio::udp::{Arrival, Batch, Udp};
use rsnetwork_tokio::{Clock, Pools};
use support::{At, CA, PATIENCE, SERVER, budget, on_each_runtime};

/// The application protocol of the tests.
const ALPN: &[u8] = b"echo";

/// Receive regions of 64 KiB, which hold the largest coalesced receive.
fn pools() -> Pools {
    Pools::new(
        &budget(),
        NonZeroU32::new(8).unwrap(),
        Layout::array::<u8>(64 * 1024).unwrap(),
    )
}

/// The certificates of a server: the root that its client trusts, the leaf with its key, and
/// the certificates that the server sends after the leaf.
type Chain = (&'static [u8], (&'static [u8], &'static [u8]), &'static [&'static [u8]]);

const CLASSICAL: Chain = (CA, SERVER, &[]);
const MLDSA_INTERMEDIATE: &[u8] = include_bytes!("../../tests/tls/mldsa-intermediate.der");
const MLDSA65: (&[u8], &[u8]) = (
    include_bytes!("../../tests/tls/mldsa65.der"),
    include_bytes!("../../tests/tls/mldsa65.key.der"),
);
/// An ML-DSA-65 leaf alone, for a client that trusts its intermediate: a flight of about 11 KB.
const MLDSA65_LEAF: Chain = (MLDSA_INTERMEDIATE, MLDSA65, &[]);
/// An ML-DSA-65 leaf and its intermediate: a flight of about 16.5 KB.
const MLDSA65_CHAIN: Chain = (
    include_bytes!("../../tests/tls/mldsa-ca.der"),
    MLDSA65,
    &[MLDSA_INTERMEDIATE],
);
/// An ECDSA P-256 leaf of the server name `rotated.test`, from the root of [`CLASSICAL`].
const ROTATED: Chain = (
    CA,
    (
        include_bytes!("../../tests/tls/rotated.der"),
        include_bytes!("../../tests/tls/rotated.key.der"),
    ),
    &[],
);
/// The server names of the certificates.
const NAME: &str = "server.test";
const ROTATED_NAME: &str = "rotated.test";

fn configs() -> (ClientConfig, ServerConfig) {
    configs_for(CLASSICAL)
}

fn configs_for((root, leaf, rest): Chain) -> (ClientConfig, ServerConfig) {
    let client = ClientConfig::new(ClientOptions {
        roots: &[CertificateDer::from(root.to_vec())],
        identity: None,
        protocols: &[ALPN],
        resumption: Resumption::Off,
        budget: &budget(),
        clock: Arc::new(At),
        entropy: Entropy::System,
        diagnostics: Default::default(),
    })
    .unwrap();
    let server = ServerConfig::new(ServerOptions {
        identity: Identity {
            chain: [leaf.0]
                .iter()
                .chain(rest)
                .map(|certificate| CertificateDer::from(certificate.to_vec()))
                .collect(),
            key: PrivateKeyDer::try_from(leaf.1.to_vec()).unwrap(),
        },
        client_roots: None,
        protocols: &[ALPN],
        resumption: Resumption::Off,
        budget: &budget(),
        clock: Arc::new(At),
        entropy: Entropy::System,
        diagnostics: Default::default(),
    })
    .unwrap();
    (client, server)
}

/// A listener whose connections have `limits`.
fn listener(config: &ServerConfig, limits: Limits) -> quic::Endpoint {
    let keys = Arc::new(EndpointKeys::generate(config, 1, REDEEMED_BYTES_DEFAULT).unwrap());
    quic::Endpoint::new(config, keys, 0, EndpointLimits::default(), limits, &budget()).unwrap()
}

/// A server endpoint on loopback, whose connections have `limits`.
fn server(config: &ServerConfig, limits: Limits) -> Endpoint {
    Endpoint::server(
        UdpSocket::bind("127.0.0.1:0").unwrap(),
        listener(config, limits),
        pools(),
    )
    .unwrap()
}

/// A client endpoint on loopback.
fn client() -> Endpoint {
    Endpoint::client(UdpSocket::bind("127.0.0.1:0").unwrap(), pools()).unwrap()
}

/// Connects `client` to the server at `address`, which `server` accepts, with the client limits
/// `limits`. Gives the connection at the client and at the server.
async fn connect(
    client: &Endpoint,
    server: &Endpoint,
    address: SocketAddr,
    config: &ClientConfig,
    limits: Limits,
) -> (Connection, Connection) {
    let path = client.path(address).unwrap();
    let core = quic::Connection::client(config, NAME, path, limits, &budget(), Clock.now()).unwrap();
    let (at_client, at_server) =
        tokio::time::timeout(PATIENCE, async { join!(client.connect(core), server.accept()).await })
            .await
            .unwrap();
    (at_client.unwrap(), at_server.unwrap())
}

/// The two endpoints, and one connection between them with the limits `client` and `server`.
struct Ends {
    server: Endpoint,
    client: Endpoint,
    at_client: Connection,
    at_server: Connection,
}

async fn ends(client_limits: Limits, server_limits: Limits) -> Ends {
    let (client_config, server_config) = configs();
    let server = server(&server_config, server_limits);
    let client = client();
    let (at_client, at_server) = connect(&client, &server, server.local_addr(), &client_config, client_limits).await;
    Ends {
        server,
        client,
        at_client,
        at_server,
    }
}

impl Ends {
    /// Closes both endpoints, and joins their drivers.
    async fn close(self) {
        drop((self.at_client, self.at_server));
        let (client, server) = join!(self.client.close(0), self.server.close(0)).await;
        assert_eq!((client, server), (Ok(()), Ok(())));
    }
}

/// Collects the rest of `stream` into a region of `max` bytes.
async fn collect(stream: &mut RecvStream, max: usize) -> (Vec<u8>, Collect) {
    let mut region = WriteLoan::new(Vec::with_capacity(max));
    let collected = tokio::time::timeout(PATIENCE, stream.collect(&mut region))
        .await
        .unwrap()
        .unwrap();
    (region.into_inner(), collected)
}

/// Sends `bytes` on a new bidirectional stream of `from`, accepts it on `to`, echoes `reply`
/// bytes back, and checks both complete streams.
async fn echo(from: &Connection, to: &Connection, bytes: &[u8], reply: usize) {
    let (mut send, mut recv) = from.open_bi().await.unwrap();
    send.write(&Lease::from(bytes.to_vec())).await.unwrap();
    send.finish().await.unwrap();
    let (mut answer, mut request) = tokio::time::timeout(PATIENCE, to.accept_bi()).await.unwrap().unwrap();
    let (received, collected) = collect(&mut request, bytes.len()).await;
    assert!(matches!(collected, Collect::Complete(None)), "{collected:?}");
    assert_eq!(received, bytes);
    let replied: Vec<u8> = (0..reply).map(|at| u8::try_from(at % 251).unwrap()).collect();
    answer.write(&Lease::from(replied.clone())).await.unwrap();
    answer.finish().await.unwrap();
    let (received, collected) = collect(&mut recv, reply).await;
    assert!(matches!(collected, Collect::Complete(None)), "{collected:?}");
    assert_eq!(received, replied);
}

#[test]
fn streams_open_and_accept_in_each_direction_and_each_end_of_a_stream_is_distinct() {
    on_each_runtime(|| async {
        let ends = ends(Limits::DEFAULT, Limits::DEFAULT).await;
        // A complete request and reply on a bidirectional stream of each end.
        echo(&ends.at_client, &ends.at_server, b"ping", 5).await;
        echo(&ends.at_server, &ends.at_client, b"pong", 7).await;
        // A complete unidirectional stream.
        let mut send = ends.at_client.open_uni().await.unwrap();
        send.write(&Lease::from(b"one way".to_vec())).await.unwrap();
        send.finish().await.unwrap();
        let mut recv = ends.at_server.accept_uni().await.unwrap();
        let (received, collected) = collect(&mut recv, 64).await;
        assert!(matches!(collected, Collect::Complete(None)) && received == b"one way");

        // A reset with a code: the peer reads the reset and its code, never a complete stream.
        let (mut send, _recv) = ends.at_client.open_bi().await.unwrap();
        send.write(&Lease::from(b"part".to_vec())).await.unwrap();
        send.reset(7).unwrap();
        let (_answer, mut request) = ends.at_server.accept_bi().await.unwrap();
        let (_, collected) = collect(&mut request, 64).await;
        assert!(
            matches!(collected, Collect::Interrupted(Outcome::Reset(Some(7)))),
            "{collected:?}"
        );

        // A send half that drops before its end resets with the code 0, so the cut is no end.
        let mut send = ends.at_client.open_uni().await.unwrap();
        send.write(&Lease::from(b"cut".to_vec())).await.unwrap();
        drop(send);
        let mut recv = ends.at_server.accept_uni().await.unwrap();
        let (_, collected) = collect(&mut recv, 64).await;
        assert!(
            matches!(collected, Collect::Interrupted(Outcome::Reset(Some(0)))),
            "{collected:?}"
        );

        // A stop with a code: the next writes refuse, and the writer reads the code.
        let (mut send, _recv) = ends.at_client.open_bi().await.unwrap();
        send.write(&Lease::from(b"x".to_vec())).await.unwrap();
        let (_answer, mut request) = ends.at_server.accept_bi().await.unwrap();
        request.stop(9).unwrap();
        let refused = tokio::time::timeout(PATIENCE, async {
            loop {
                if let Err(error) = send.write(&Lease::from(b"y".to_vec())).await {
                    return error;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!((refused.kind(), send.stopped()), (Kind::Cancelled, Some(9)));
        ends.close().await;
    });
}

#[test]
fn unreliable_datagrams_go_each_way_when_both_ends_take_them_and_else_refuse() {
    on_each_runtime(|| async {
        let limits = Limits {
            unreliable_bytes_max: Some(64 * 1024),
            ..Limits::DEFAULT
        };
        let ends = ends(limits, limits).await;
        ends.at_client.send_datagram(&Lease::from(b"up".to_vec())).unwrap();
        let up = tokio::time::timeout(PATIENCE, ends.at_server.read_datagram())
            .await
            .unwrap()
            .unwrap();
        ends.at_server.send_datagram(&Lease::from(b"down".to_vec())).unwrap();
        let down = tokio::time::timeout(PATIENCE, ends.at_client.read_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!((up.as_ref(), down.as_ref()), (&b"up"[..], &b"down"[..]));
        ends.close().await;

        // With no unreliable datagrams at the server, the client cannot send one.
        let ends = self::ends(limits, Limits::DEFAULT).await;
        let refused = ends.at_client.send_datagram(&Lease::from(b"up".to_vec())).unwrap_err();
        assert_eq!(refused.kind(), Kind::Unsupported);
        ends.close().await;
    });
}

#[test]
fn a_close_with_a_code_reaches_the_peer_and_each_later_call_refuses() {
    on_each_runtime(|| async {
        let ends = ends(Limits::DEFAULT, Limits::DEFAULT).await;
        ends.at_client.close(42).unwrap();
        let closed = tokio::time::timeout(PATIENCE, ends.at_server.closed()).await.unwrap();
        assert_eq!(closed, Ok(()));
        assert_eq!(ends.at_server.peer_close(), Some(PeerClose::Application(42)));
        // The end that closed has no close of its peer, and each of its calls refuses.
        let closed = tokio::time::timeout(PATIENCE, ends.at_client.closed()).await.unwrap();
        assert_eq!((closed, ends.at_client.peer_close()), (Ok(()), None));
        ends.at_client.open_bi().await.unwrap_err();
        ends.at_server.accept_bi().await.unwrap_err();
        ends.close().await;
    });
}

#[test]
fn the_negotiated_evidence_names_the_group_the_protocol_and_the_authentication_of_the_server() {
    on_each_runtime(|| async {
        let ends = ends(Limits::DEFAULT, Limits::DEFAULT).await;
        let evidence = |negotiated: Option<tls::Negotiated<'_>>| {
            let negotiated = negotiated.unwrap();
            (
                negotiated.group,
                negotiated.protocol.map(<[u8]>::to_vec),
                negotiated.peer.map(|peer| peer.authentication),
            )
        };
        let at_client = ends.at_client.negotiated(evidence).unwrap();
        let at_server = ends.at_server.negotiated(evidence).unwrap();
        assert_eq!(
            at_client,
            (
                tls::Group::X25519_MLKEM768,
                Some(ALPN.to_vec()),
                Some(tls::Authentication::EcdsaP256)
            )
        );
        // The client gave no certificate.
        assert_eq!(at_server, (tls::Group::X25519_MLKEM768, Some(ALPN.to_vec()), None));
        // Both ends derive the same keying material.
        let (mut up, mut down) = ([0; 32], [0; 32]);
        ends.at_client.export(b"test", b"context", &mut up).unwrap();
        ends.at_server.export(b"test", b"context", &mut down).unwrap();
        assert_eq!(up, down);
        ends.close().await;
    });
}

/// A client connection of the core to the server at `address` for the server name `name`.
fn core(client: &Endpoint, address: SocketAddr, config: &ClientConfig, name: &str) -> quic::Connection {
    let path = client.path(address).unwrap();
    quic::Connection::client(config, name, path, Limits::DEFAULT, &budget(), Clock.now()).unwrap()
}

/// The round trips that the server of `at_server` waited under the amplification limit.
fn waited(at_server: &Connection) -> u64 {
    at_server.recovery().unwrap().amplification_blocked_round_trips
}

/// One connection of `client` to `server` at `address` for the server name `name`, with an
/// exchange: the time of its handshake at the client, and the round trips that the server waited
/// under the amplification limit. The server sends its token after the handshake, and the reply
/// of the exchange comes after it, so the client then has the token for its next connection.
async fn repeat(
    client: &Endpoint,
    (server, address): (&Endpoint, SocketAddr),
    config: &ClientConfig,
    name: &str,
) -> (Duration, u64) {
    let core = core(client, address, config, name);
    let timed = async {
        let start = Instant::now();
        (client.connect(core).await, start.elapsed())
    };
    let ((at_client, took), at_server) = tokio::time::timeout(PATIENCE, async { join!(timed, server.accept()).await })
        .await
        .unwrap();
    let (at_client, at_server) = (at_client.unwrap(), at_server.unwrap());
    echo(&at_client, &at_server, b"ping", 4).await;
    (took, waited(&at_server))
}

/// A server behind a relay that puts each client Initial in `initials`. The server sees the
/// address of the relay for each client.
struct Watched {
    server: Endpoint,
    address: SocketAddr,
    initials: Initials,
    relay: tokio::task::JoinHandle<()>,
}

impl Watched {
    fn new(config: &ServerConfig) -> Self {
        let server = server(config, Limits::DEFAULT);
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        let initials = Initials::default();
        let none = usize::MAX..=usize::MAX;
        let relay = tokio::spawn(relay(
            socket,
            server.local_addr(),
            none,
            0,
            usize::MAX,
            Some(initials.clone()),
        ));
        Self {
            server,
            address,
            initials,
            relay,
        }
    }

    /// The server and the address of its relay.
    const fn at(&self) -> (&Endpoint, SocketAddr) {
        (&self.server, self.address)
    }

    /// The token of the last client Initial: the token of the last connection.
    fn token(&self) -> Vec<u8> {
        self.initials
            .lock()
            .unwrap()
            .last()
            .expect("a client Initial")
            .1
            .clone()
    }
}

impl Drop for Watched {
    fn drop(&mut self) {
        self.relay.abort();
    }
}

/// Closes each endpoint of `endpoints`, and checks that each close succeeds.
async fn close_each(endpoints: &[&Endpoint]) {
    for endpoint in endpoints {
        endpoint.close(0).await.unwrap();
    }
}

#[test]
fn a_repeat_connection_to_a_server_name_starts_validated_with_no_code_of_the_caller() {
    on_each_runtime(|| async {
        // An ML-DSA-65 leaf has more bytes than three times the ClientHello, so a server with no
        // proof of the address of its client waits for one.
        let (client_config, server_config) = configs_for(MLDSA65_LEAF);
        let (watched, client) = (Watched::new(&server_config), client());
        repeat(&client, watched.at(), &client_config, NAME).await;
        assert!(watched.token().is_empty(), "the first connection has no token");
        let (_, again) = repeat(&client, watched.at(), &client_config, NAME).await;
        assert!(
            !watched.token().is_empty(),
            "the endpoint gave the token of the first connection"
        );
        assert_eq!(again, 0, "the token is the proof of the address");
        close_each(&[&client, &watched.server]).await;
    });
}

#[test]
fn the_token_of_a_server_name_goes_to_one_connection_only() {
    // A token in the Initial packets of two connections links them for each observer of the path
    // (RFC 9000, section 8.1.3). The server refuses the second use, so only the packets show it.
    // On one thread, the driver does not run between the first polls of the two connects, so no
    // new token arrives between them.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (config, server_config) = configs();
        let (watched, client) = (Watched::new(&server_config), client());
        repeat(&client, watched.at(), &config, NAME).await;
        let (first, second) = (
            core(&client, watched.address, &config, NAME),
            core(&client, watched.address, &config, NAME),
        );
        let server = &watched.server;
        let (first, second, one, other) = tokio::time::timeout(PATIENCE, async {
            join!(
                client.connect(first),
                client.connect(second),
                server.accept(),
                server.accept()
            )
            .await
        })
        .await
        .unwrap();
        let mut tokened: Vec<Vec<u8>> = watched
            .initials
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, token)| !token.is_empty())
            .map(|(scid, _)| scid.clone())
            .collect();
        tokened.sort();
        tokened.dedup();
        assert_eq!(tokened.len(), 1, "the connections that sent a token");
        drop((first.unwrap(), second.unwrap(), one.unwrap(), other.unwrap()));
        close_each(&[&client, server]).await;
    });
}

#[test]
fn a_client_at_its_limit_of_server_names_drops_the_token_of_the_oldest_name() {
    on_each_runtime(|| async {
        let (config, server_config) = configs();
        let (rotated_config, rotated_server_config) = configs_for(ROTATED);
        let (watched, rotated) = (
            Watched::new(&server_config),
            server(&rotated_server_config, Limits::DEFAULT),
        );
        let client = client();
        client.keep_tokens(1).unwrap();
        repeat(&client, watched.at(), &config, NAME).await;
        let rotated_at = (&rotated, rotated.local_addr());
        repeat(&client, rotated_at, &rotated_config, ROTATED_NAME).await;
        repeat(&client, watched.at(), &config, NAME).await;
        assert!(watched.token().is_empty(), "the token of the older name left");
        close_each(&[&client, &watched.server, &rotated]).await;
    });
}

#[test]
fn a_client_whose_budget_has_no_room_keeps_no_token_and_still_connects() {
    // The pool of receive regions belongs to the thread that made it, so on one thread the first
    // connection makes the only pool, and no later receive needs the budget.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (config, server_config) = configs();
        let (rotated_config, rotated_server_config) = configs_for(ROTATED);
        let (watched, rotated) = (
            Watched::new(&server_config),
            server(&rotated_server_config, Limits::DEFAULT),
        );
        let budget = budget();
        let pools = Pools::new(
            &budget,
            NonZeroU32::new(8).unwrap(),
            Layout::array::<u8>(64 * 1024).unwrap(),
        );
        let client = Endpoint::client(UdpSocket::bind("127.0.0.1:0").unwrap(), pools).unwrap();
        repeat(&client, (&rotated, rotated.local_addr()), &rotated_config, ROTATED_NAME).await;
        let full = budget.reserve(budget.available()).unwrap();
        repeat(&client, watched.at(), &config, NAME).await;
        drop(full);
        repeat(&client, watched.at(), &config, NAME).await;
        assert!(
            watched.token().is_empty(),
            "a token that the budget refused is not kept"
        );
        close_each(&[&client, &watched.server, &rotated]).await;
    });
}

#[test]
fn one_server_endpoint_on_an_ipv4_and_an_ipv6_socket_serves_a_client_of_each_family() {
    on_each_runtime(|| async {
        let (config, server_config) = configs();
        let server = server(&server_config, Limits::DEFAULT);
        let ipv6 = UdpSocket::bind("[::1]:0").unwrap();
        let ipv6_address = ipv6.local_addr().unwrap();
        server.add_socket(ipv6).unwrap();
        for (local, address) in [("127.0.0.1:0", server.local_addr()), ("[::1]:0", ipv6_address)] {
            let client = Endpoint::client(UdpSocket::bind(local).unwrap(), pools()).unwrap();
            let (at_client, at_server) = connect(&client, &server, address, &config, Limits::DEFAULT).await;
            echo(&at_client, &at_server, b"ping", 4).await;
            assert_eq!(at_server.path().unwrap().local, address);
            drop((at_client, at_server));
            client.close(0).await.unwrap();
        }
        server.close(0).await.unwrap();
    });
}

#[test]
fn a_client_moves_to_a_preferred_address_on_a_second_socket_and_the_server_sends_from_it() {
    on_each_runtime(|| async {
        let (config, server_config) = configs();
        let (first, second) = (
            UdpSocket::bind("127.0.0.1:0").unwrap(),
            UdpSocket::bind("127.0.0.1:0").unwrap(),
        );
        let preferred = SocketAddrV4::new(Ipv4Addr::LOCALHOST, second.local_addr().unwrap().port());
        let mut listener = listener(&server_config, Limits::DEFAULT);
        listener.prefer(Some(preferred), None).unwrap();
        let server = Endpoint::server(first, listener, pools()).unwrap();
        server.add_socket(second).unwrap();
        let client = client();
        let (at_client, at_server) = connect(&client, &server, server.local_addr(), &config, Limits::DEFAULT).await;
        // The client validates the preferred address and moves there. The server then validates
        // the path from that address, which only a datagram from its socket can do.
        let preferred = SocketAddr::V4(preferred);
        tokio::time::timeout(PATIENCE, async {
            while at_server.path().unwrap().local != preferred {
                echo(&at_client, &at_server, b"ping", 4).await;
            }
        })
        .await
        .expect("the server moves to its preferred address");
        assert_eq!(at_client.path().unwrap().peer, preferred);
        echo(&at_client, &at_server, b"get", 64 * 1024).await;
        drop((at_client, at_server));
        let (client, server) = join!(client.close(0), server.close(0)).await;
        assert_eq!((client, server), (Ok(()), Ok(())));
    });
}

/// The median of `samples` and its distribution-free 95% interval, in microseconds.
fn median(samples: &mut [f64]) -> (f64, f64, f64) {
    samples.sort_by(f64::total_cmp);
    let half = samples.len() / 2;
    // The ranks of the binomial interval of the median: half the count, and 0.98 of its root on
    // each side. The whole root is not smaller.
    let spread = samples.len().isqrt();
    (
        samples[half],
        samples[half.saturating_sub(spread)],
        samples[(half + spread).min(samples.len() - 1)],
    )
}

/// The measurement of N314: the handshake time of a client on loopback, with a classical chain
/// and with ML-DSA-65 chains, cold and with a NEW_TOKEN. Run it on a quiet host:
/// `cargo test --locked -p rsnetwork-tokio --all-features --profile bench --test quic -- --ignored
/// --exact handshake_times_on_loopback --nocapture`.
#[test]
#[ignore = "a measurement, with the bench profile on a quiet host"]
fn handshake_times_on_loopback() {
    const ROUNDS: usize = 400;
    let chains = [
        ("ECDSA P-256", CLASSICAL),
        ("ML-DSA-65 leaf", MLDSA65_LEAF),
        ("ML-DSA-65 leaf and intermediate", MLDSA65_CHAIN),
    ];
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        // The first client keeps no token. The second one gives each connection the token of the
        // connection before it to the same server, from its first round on.
        let (cold_client, client) = (client(), client());
        cold_client.keep_tokens(0).unwrap();
        let ends = chains.map(|(_, chain)| {
            let (client_config, server_config) = configs_for(chain);
            (client_config, server(&server_config, Limits::DEFAULT))
        });
        for (config, server) in &ends {
            repeat(&client, (server, server.local_addr()), config, NAME).await;
        }
        // Each round takes each chain cold and then with a token, so a change of the host between
        // two rounds changes each row in the same way.
        let mut times: [[Vec<f64>; 2]; 3] = Default::default();
        let mut waits = [[0; 2]; 3];
        for _ in 0..ROUNDS {
            for (chain, (config, server)) in ends.iter().enumerate() {
                for (mode, client) in [&cold_client, &client].into_iter().enumerate() {
                    let (took, waited) = repeat(client, (server, server.local_addr()), config, NAME).await;
                    times[chain][mode].push(took.as_secs_f64() * 1e6);
                    waits[chain][mode] += waited;
                }
            }
        }
        println!("handshake at the client, microseconds: median [95% interval], {ROUNDS} rounds");
        for (chain, (name, _)) in chains.iter().enumerate() {
            for (mode, label) in ["cold", "with a NEW_TOKEN"].iter().enumerate() {
                // The added time pairs each handshake with the classical one of its round.
                let mut added: Vec<f64> = times[chain][mode]
                    .iter()
                    .zip(&times[0][mode])
                    .map(|(this, classical)| this - classical)
                    .collect();
                let (middle, low, high) = median(&mut times[chain][mode].clone());
                let (more, more_low, more_high) = median(&mut added);
                println!(
                    "{name}, {label}: {middle:.0} [{low:.0}, {high:.0}]; added to ECDSA P-256: {more:.0} [{more_low:.0}, {more_high:.0}]; round trips blocked for each handshake: {:.2}",
                    waits[chain][mode] as f64 / ROUNDS as f64
                );
            }
        }
        for (_, server) in &ends {
            server.close(0).await.unwrap();
        }
        close_each(&[&cold_client, &client]).await;
    });
}

/// The source connection ID and the token of each client Initial packet that a relay saw.
type Initials = Arc<Mutex<Vec<(Vec<u8>, Vec<u8>)>>>;

/// The source connection ID and the token of a client Initial packet of version 1 at the start of
/// `datagram` (RFC 9000, section 17.2.2), or `None` for another packet.
fn initial(datagram: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let (&first, rest) = datagram.split_first()?;
    // The long header form and the type Initial.
    if first & 0xb0 != 0x80 {
        return None;
    }
    let rest = rest.strip_prefix(&[0, 0, 0, 1])?;
    let (&dcid, rest) = rest.split_first()?;
    let (&scid, rest) = rest.get(usize::from(dcid)..)?.split_first()?;
    let (scid, rest) = rest.split_at_checked(usize::from(scid))?;
    // The token length is a variable-length integer (RFC 9000, section 16).
    let (length, rest) = rest.split_at_checked(1 << (rest.first()? >> 6))?;
    let length = length.iter().fold(0, |value, &byte| value << 8 | u64::from(byte)) & (u64::MAX >> 2);
    let token = rest.get(..usize::try_from(length).ok()?)?;
    Some((scid.to_vec(), token.to_vec()))
}

/// A relay between the client and the server: it drops the datagrams `lost` of the client and
/// the datagram `drop` of the server, counted from 1, and marks each ECN-capable datagram of the
/// server from `mark` on with CE. It puts each client Initial in `initials`.
async fn relay(
    socket: UdpSocket,
    server: SocketAddr,
    lost: RangeInclusive<usize>,
    drop: usize,
    mark: usize,
    initials: Option<Initials>,
) {
    let local = socket.local_addr().unwrap();
    let mut udp = Udp::new(socket).unwrap();
    let (mut client, mut up, mut down) = (None, 0, 0);
    loop {
        let mut region = WriteLoan::new(Vec::with_capacity(64 * 1024));
        let Ok(Arrival::Received(received)) = udp.recv(&mut region).await else {
            continue;
        };
        let from = received.endpoint.peer;
        let (to, ecn) = if from == server {
            down += 1;
            if down == drop {
                continue;
            }
            let ecn = received.endpoint.ecn;
            let marked = down >= mark && matches!(ecn, Ecn::Ect0 | Ecn::Ect1);
            (client, if marked { Ecn::Ce } else { ecn })
        } else {
            client = Some(from);
            up += 1;
            if let Some(initials) = &initials {
                let size = received.endpoint.segment.map_or(usize::MAX, NonZeroUsize::get);
                let seen = region.filled().chunks(size).filter_map(initial);
                initials.lock().unwrap().extend(seen);
            }
            if lost.contains(&up) {
                continue;
            }
            (Some(server), received.endpoint.ecn)
        };
        let Some(to) = to else { continue };
        let addresses = Addresses {
            local,
            peer: to,
            ecn,
            segment: received.endpoint.segment,
        };
        let mut batch = Batch::new(region.filled(), addresses).unwrap();
        while !batch.remaining().is_empty() {
            udp.send(&mut batch).await.unwrap();
        }
    }
}

#[test]
fn statistics_count_the_traffic_the_losses_and_the_ce_marks_of_the_path() {
    on_each_runtime(|| async {
        let (client_config, server_config) = configs();
        let server = server(&server_config, Limits::DEFAULT);
        let relay_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let relay_address = relay_socket.local_addr().unwrap();
        // No datagram of the client has the number of this range.
        let none = usize::MAX..=usize::MAX;
        let relay = tokio::spawn(relay(relay_socket, server.local_addr(), none, 20, 30, None));
        let client = client();
        let (at_client, at_server) = connect(&client, &server, relay_address, &client_config, Limits::DEFAULT).await;
        let before = at_server.traffic().unwrap();
        // The server sends 512 KiB: the relay drops one datagram, and marks the later ones.
        echo(&at_client, &at_server, b"get", 512 * 1024).await;
        let (traffic, recovery) = (at_server.traffic().unwrap(), at_server.recovery().unwrap());
        assert!(traffic.sent_bytes >= before.sent_bytes + 512 * 1024, "{traffic:?}");
        assert!(traffic.received_datagrams > before.received_datagrams, "{traffic:?}");
        assert!(recovery.packets_lost >= 1, "{recovery:?}");
        assert!(recovery.ecn_counts.ce >= 1, "{recovery:?}");
        assert!(recovery.smoothed_rtt.is_some(), "{recovery:?}");
        assert!(at_client.traffic().unwrap().received_bytes >= 512 * 1024);
        relay.abort();
        let ends = Ends {
            server,
            client,
            at_client,
            at_server,
        };
        ends.close().await;
    });
}

#[test]
fn a_client_whose_probes_get_no_answer_sends_the_next_probe_at_each_timeout() {
    on_each_runtime(|| async {
        let (client_config, server_config) = configs();
        let server = server(&server_config, Limits::DEFAULT);
        let relay_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let relay_address = relay_socket.local_addr().unwrap();
        // The relay drops the second datagram of the client, which has the rest of its
        // ClientHello, and its next five datagrams, as the amplification case of the QUIC interop
        // runner does. So no datagram arrives between two probes: only the probe timer of the
        // client sends the next one.
        let relay = tokio::spawn(relay(relay_socket, server.local_addr(), 2..=7, 0, usize::MAX, None));
        let client = client();
        let (at_client, at_server) = connect(&client, &server, relay_address, &client_config, Limits::DEFAULT).await;
        let sent = at_client.traffic().unwrap().sent_datagrams;
        assert!(sent >= 8, "the client sent {sent} datagrams");
        relay.abort();
        let ends = Ends {
            server,
            client,
            at_client,
            at_server,
        };
        ends.close().await;
    });
}

#[test]
fn a_keep_alive_holds_an_idle_connection_open_past_its_idle_timeout() {
    on_each_runtime(|| async {
        let idle = Limits {
            idle_timeout: Some(Duration::from_millis(300)),
            ..Limits::DEFAULT
        };
        let (client_config, server_config) = configs();
        let server = server(&server_config, idle);
        let client = client();
        let address = server.local_addr();
        let (kept, kept_at_server) = connect(&client, &server, address, &client_config, idle).await;
        let (idle_one, idle_at_server) = connect(&client, &server, address, &client_config, idle).await;
        kept.keep_alive(Some(Duration::from_millis(100))).unwrap();
        tokio::time::sleep(Duration::from_millis(1200)).await;
        // With no keep-alive, the idle timeout ends the connection.
        let ended = tokio::time::timeout(PATIENCE, idle_one.closed()).await.unwrap();
        assert_eq!(ended.map_err(|error| error.kind()), Err(Kind::Deadline));
        // With it, the connection is still open, and carries a stream.
        echo(&kept, &kept_at_server, b"still here", 3).await;
        drop((kept, kept_at_server, idle_one, idle_at_server));
        assert_eq!(join!(client.close(0), server.close(0)).await, (Ok(()), Ok(())));
    });
}

#[test]
fn a_rebind_moves_the_endpoint_to_a_new_socket_and_the_connection_goes_on_after_its_path_validation() {
    on_each_runtime(|| async {
        let ends = ends(Limits::DEFAULT, Limits::DEFAULT).await;
        echo(&ends.at_client, &ends.at_server, b"before", 3).await;
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let moved = socket.local_addr().unwrap();
        ends.client.rebind(socket).unwrap();
        assert_eq!(ends.client.local_addr(), moved);
        // The reply is many times the bytes of the request: the server sends it only after it
        // validated the new address (RFC 9000, section 8).
        echo(&ends.at_client, &ends.at_server, b"after", 256 * 1024).await;
        assert_eq!(ends.at_client.path().unwrap().local, moved);
        assert_eq!(ends.at_server.path().unwrap().peer, moved);
        ends.close().await;
    });
}

#[test]
fn a_rebind_with_no_spare_connection_id_refuses_and_changes_nothing_until_one_arrives() {
    on_each_runtime(|| async {
        // With the smallest limit, the client has one spare ID of the server.
        let two_ids = Limits {
            connection_ids_max: 2,
            ..Limits::DEFAULT
        };
        let ends = ends(two_ids, Limits::DEFAULT).await;
        echo(&ends.at_client, &ends.at_server, b"before", 3).await;
        let first = UdpSocket::bind("127.0.0.1:0").unwrap();
        let first_address = first.local_addr().unwrap();
        ends.client.rebind(first).unwrap();
        // The ID of the path that the client left waits for the validation of the new path.
        let refused = ends.client.rebind(UdpSocket::bind("127.0.0.1:0").unwrap()).unwrap_err();
        assert_eq!(refused.kind(), Kind::Overload);
        assert_eq!(ends.client.local_addr(), first_address);
        // After the validation, the client retires that ID, and the server gives a new one.
        tokio::time::timeout(PATIENCE, ends.at_client.spare_id())
            .await
            .unwrap()
            .unwrap();
        let second = UdpSocket::bind("127.0.0.1:0").unwrap();
        let second_address = second.local_addr().unwrap();
        ends.client.rebind(second).unwrap();
        echo(&ends.at_client, &ends.at_server, b"after", 3).await;
        assert_eq!(ends.at_server.path().unwrap().peer, second_address);
        ends.close().await;
    });
}

/// Writes each byte of `bytes` through the write trait of Tokio, and then its end.
async fn write_all(send: &mut SendStream, mut bytes: &[u8]) -> io::Result<()> {
    use tokio::io::AsyncWrite;
    while !bytes.is_empty() {
        let written = poll_fn(|cx| Pin::new(&mut *send).poll_write(cx, bytes)).await?;
        bytes = &bytes[written..];
    }
    poll_fn(|cx| Pin::new(&mut *send).poll_shutdown(cx)).await
}

/// Reads `recv` to its end through the read trait of Tokio.
async fn read_to_end(recv: &mut RecvStream) -> io::Result<Vec<u8>> {
    use tokio::io::{AsyncRead, ReadBuf};
    let (mut all, mut chunk) = (Vec::new(), [0; 1000]);
    loop {
        let mut buf = ReadBuf::new(&mut chunk);
        poll_fn(|cx| Pin::new(&mut *recv).poll_read(cx, &mut buf)).await?;
        if buf.filled().is_empty() {
            return Ok(all);
        }
        all.extend_from_slice(buf.filled());
    }
}

#[test]
fn the_read_and_write_traits_of_tokio_move_a_stream_and_read_a_reset_as_an_error_never_as_its_end() {
    on_each_runtime(|| async {
        let ends = ends(Limits::DEFAULT, Limits::DEFAULT).await;
        let bytes: Vec<u8> = (0..200_000_usize).map(|at| u8::try_from(at % 251).unwrap()).collect();
        let (mut send, _recv) = ends.at_client.open_bi().await.unwrap();
        let (written, read) = join!(write_all(&mut send, &bytes), async {
            let (_answer, mut recv) = ends.at_server.accept_bi().await.unwrap();
            read_to_end(&mut recv).await
        })
        .await;
        written.unwrap();
        assert!(read.unwrap() == bytes);
        // A reset reads as an error with its kind, not as the end of the stream.
        let mut send = ends.at_client.open_uni().await.unwrap();
        send.write(&Lease::from(b"part".to_vec())).await.unwrap();
        send.reset(5).unwrap();
        let mut recv = ends.at_server.accept_uni().await.unwrap();
        let read = tokio::time::timeout(PATIENCE, read_to_end(&mut recv)).await.unwrap();
        assert_eq!(read.unwrap_err().kind(), io::ErrorKind::ConnectionReset);
        ends.close().await;
    });
}

#[cfg(feature = "futures-io")]
#[test]
fn the_read_and_write_traits_of_futures_io_move_a_stream_and_read_a_reset_as_an_error() {
    use futures_io::{AsyncRead, AsyncWrite};
    on_each_runtime(|| async {
        let ends = ends(Limits::DEFAULT, Limits::DEFAULT).await;
        let mut send = ends.at_client.open_uni().await.unwrap();
        let written = poll_fn(|cx| Pin::new(&mut send).poll_write(cx, b"traits"))
            .await
            .unwrap();
        assert_eq!(written, 6);
        poll_fn(|cx| Pin::new(&mut send).poll_close(cx)).await.unwrap();
        let mut recv = ends.at_server.accept_uni().await.unwrap();
        let mut chunk = [0; 16];
        let mut all = Vec::new();
        loop {
            let read = poll_fn(|cx| Pin::new(&mut recv).poll_read(cx, &mut chunk))
                .await
                .unwrap();
            if read == 0 {
                break;
            }
            all.extend_from_slice(&chunk[..read]);
        }
        assert_eq!(all, b"traits");
        let mut send = ends.at_client.open_uni().await.unwrap();
        send.write(&Lease::from(b"part".to_vec())).await.unwrap();
        send.reset(5).unwrap();
        let mut recv = ends.at_server.accept_uni().await.unwrap();
        let read = loop {
            match poll_fn(|cx| Pin::new(&mut recv).poll_read(cx, &mut chunk)).await {
                Ok(0) => break Ok(0),
                Ok(_) => {}
                Err(error) => break Err(error),
            }
        };
        assert_eq!(read.unwrap_err().kind(), io::ErrorKind::ConnectionReset);
        ends.close().await;
    });
}
