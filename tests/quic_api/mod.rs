//! The cases of the raw QUIC API (N313) through the public calls of a binding only: endpoints on
//! UDP sockets of loopback, and connections between them. The root of a test binary implements
//! [`Binding`] for its binding, and runs each case on each runtime of the binding. A case uses the
//! calls of `rsnetwork::bind::quic`, which each binding gives.

use core::future::join;
use core::net::SocketAddr;
use core::num::NonZeroUsize;
use core::ops::{Deref, RangeInclusive};
use core::pin::pin;
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::io;
use std::net::UdpSocket;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use rsnetwork::bind::quic::{Connection, Endpoint, Outgoing, RecvStream, Socket};
use rsnetwork::body::{Collect, Outcome};
use rsnetwork::buffer::{Lease, WriteLoan};
use rsnetwork::drive::{Ecn, Endpoint as Addresses, Error, Kind};
use rsnetwork::host::udp::{Arrival, Udp};
use rsnetwork::quic::packet::{Header, Kind as PacketKind, ProtectionVersion};
use rsnetwork::quic::{self, EndpointKeys, EndpointLimits, Limits, PeerClose, REDEEMED_BYTES_DEFAULT};
use rsnetwork::time::Instant;
use rsnetwork::tls::{self, ClientConfig, ClientOptions, Resumption, ServerConfig, ServerOptions, Trust};

use crate::support::{At, CA, SERVER, VALID, budget, certificate, issued, until_a_wait};

pub(crate) mod attached;

/// The application protocol of the cases.
pub(crate) const ALPN: &[u8] = b"echo";

/// The server name of the certificates of the server.
pub(crate) const NAME: &str = "server.test";

/// The certificates of a server: the root that its client trusts, the leaf with its key, and the
/// certificates that the server sends after the leaf.
pub(crate) type Chain = (&'static [u8], (&'static [u8], &'static [u8]), &'static [&'static [u8]]);

/// The ECDSA P-256 chain of the TLS fixtures.
pub(crate) const CLASSICAL: Chain = (CA, SERVER, &[]);

/// What a case needs of a binding: its endpoints and TCP streams on loopback, and its time.
pub(crate) trait Binding: Sized {
    type Socket: Socket;
    /// An endpoint of the binding, with the calls of the endpoint of the core.
    type Endpoint: Deref<Target = Endpoint<Self::Socket>>;
    /// Whether the streams of [`tcp`](Self::tcp) have zero-copy sends.
    fn zero_copy() -> bool {
        false
    }

    /// A server endpoint with `listener` on a UDP socket of `127.0.0.1`.
    async fn server(listener: quic::Endpoint) -> Self::Endpoint;
    /// A client endpoint on a UDP socket of `127.0.0.1`.
    async fn client() -> Self::Endpoint;
    /// A bound socket that the client can switch to without waiting.
    type Bound;
    async fn bind() -> Self::Bound;
    fn rebind(client: &Self::Endpoint, socket: Self::Bound) -> Result<SocketAddr, Error>;
    /// Closes `endpoint` with the code 0, and joins its driver.
    async fn close(endpoint: &Self::Endpoint) -> Result<(), Error>;
    /// A TCP connection of this host: the end that connected, and the end that accepted.
    async fn tcp() -> [attached::Tcp<Self>; 2];
    async fn sleep(duration: Duration);
    /// The output of `future`, which must come before the patience of the support.
    async fn within<F: Future>(future: F) -> F::Output;
    /// The time now, on the clock of the connections of the binding.
    fn now() -> Instant;
}

pub(crate) fn configs() -> (ClientConfig, ServerConfig) {
    configs_for(CLASSICAL)
}

pub(crate) fn configs_for(chain: Chain) -> (ClientConfig, ServerConfig) {
    configs_with(chain, Resumption::Off)
}

/// The configurations of a client and a server with the certificates of a chain, each with
/// `resumption`.
fn configs_with((root, leaf, rest): Chain, resumption: Resumption) -> (ClientConfig, ServerConfig) {
    let client = ClientConfig::new(ClientOptions {
        resumption,
        clock: Arc::new(At(VALID)),
        ..ClientOptions::new(Trust::Roots(&[certificate(root)]), &[ALPN], &budget())
    })
    .unwrap();
    let server = ServerConfig::new(ServerOptions {
        resumption,
        clock: Arc::new(At(VALID)),
        ..ServerOptions::new(issued(leaf, rest), &[ALPN], &budget())
    })
    .unwrap();
    (client, server)
}

/// A listener whose connections have `limits`.
pub(crate) fn listener(config: &ServerConfig, limits: Limits) -> quic::Endpoint {
    listener_with(config, limits, EndpointLimits::default())
}

fn listener_with(config: &ServerConfig, limits: Limits, admission: EndpointLimits) -> quic::Endpoint {
    let keys = Arc::new(EndpointKeys::generate(config, 1, REDEEMED_BYTES_DEFAULT).unwrap());
    quic::Endpoint::new(config, keys, 0, admission, limits, &budget()).unwrap()
}

/// The output of the first poll of `future`, or `None` when it waits.
fn ready<F: Future>(future: F) -> Option<F::Output> {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    }
}

/// Connects `client` to the server at `address`, which `server` accepts, with the client limits
/// `limits`. Gives the connection at the client and at the server.
pub(crate) async fn connect<B: Binding>(
    client: &B::Endpoint,
    server: &B::Endpoint,
    address: SocketAddr,
    config: &ClientConfig,
    limits: Limits,
) -> (Connection<B::Socket>, Connection<B::Socket>) {
    let path = client.path(address).unwrap();
    let core = quic::Connection::client(config, NAME, path, limits, &budget(), B::now()).unwrap();
    let (at_client, at_server) = B::within(join!(client.connect(core), server.accept())).await;
    (at_client.unwrap(), at_server.unwrap())
}

/// The two endpoints, and one connection between them.
pub(crate) struct Ends<B: Binding> {
    pub(crate) server: B::Endpoint,
    pub(crate) client: B::Endpoint,
    pub(crate) at_client: Connection<B::Socket>,
    pub(crate) at_server: Connection<B::Socket>,
}

/// The ends of one connection with the limits `client_limits` and `server_limits`.
pub(crate) async fn ends<B: Binding>(client_limits: Limits, server_limits: Limits) -> Ends<B> {
    let (client_config, server_config) = configs();
    let server = B::server(listener(&server_config, server_limits)).await;
    let client = B::client().await;
    let (at_client, at_server) =
        connect::<B>(&client, &server, server.local_addr(), &client_config, client_limits).await;
    Ends {
        server,
        client,
        at_client,
        at_server,
    }
}

impl<B: Binding> Ends<B> {
    /// Closes both endpoints, and joins their drivers.
    pub(crate) async fn close(self) {
        drop((self.at_client, self.at_server));
        let closed = join!(B::close(&self.client), B::close(&self.server)).await;
        assert_eq!(closed, (Ok(()), Ok(())));
    }
}

/// Collects the rest of `stream` into a region of `max` bytes.
pub(crate) async fn collect<B: Binding>(stream: &mut RecvStream<B::Socket>, max: usize) -> (Vec<u8>, Collect) {
    let mut region = WriteLoan::new(Vec::with_capacity(max));
    let collected = B::within(stream.collect(&mut region)).await.unwrap();
    (region.into_inner(), collected)
}

/// Sends `bytes` on a new bidirectional stream of `from`, accepts it on `to`, echoes `reply`
/// bytes back, and checks both complete streams.
pub(crate) async fn echo<B: Binding>(
    from: &Connection<B::Socket>,
    to: &Connection<B::Socket>,
    bytes: &[u8],
    reply: usize,
) {
    let (mut send, mut recv) = from.open_bi().await.unwrap();
    send.write(&Lease::from(bytes.to_vec())).await.unwrap();
    send.finish().await.unwrap();
    let (mut answer, mut request) = B::within(to.accept_bi()).await.unwrap();
    let (received, collected) = collect::<B>(&mut request, bytes.len()).await;
    assert!(matches!(collected, Collect::Complete(None)), "{collected:?}");
    assert_eq!(received, bytes);
    let replied: Vec<u8> = (0..reply).map(|at| u8::try_from(at % 251).unwrap()).collect();
    answer.write(&Lease::from(replied.clone())).await.unwrap();
    answer.finish().await.unwrap();
    let (received, collected) = collect::<B>(&mut recv, reply).await;
    assert!(matches!(collected, Collect::Complete(None)), "{collected:?}");
    assert_eq!(received, replied);
}

/// The source connection ID and the token of each client Initial packet that a relay saw.
pub(crate) type Initials = Arc<Mutex<Vec<(Vec<u8>, Vec<u8>)>>>;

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

/// Whether `datagram` of a client has a Handshake or a 1-RTT packet, which the client sends only
/// after the first answer of the server.
fn answers(mut datagram: &[u8]) -> bool {
    while let Ok(header) = Header::parse(ProtectionVersion::V1, datagram, 0) {
        if let Header::Protected {
            kind: PacketKind::Handshake | PacketKind::OneRtt,
            ..
        } = header
        {
            return true;
        }
        datagram = &datagram[header.end()..];
    }
    false
}

/// What a relay does to the datagrams that it moves.
#[derive(Clone, Debug)]
pub(crate) struct Faults {
    /// The datagrams of the client that the relay drops, counted from 1.
    pub(crate) lost: RangeInclusive<usize>,
    /// The datagram of the server that the relay drops, counted from 1, or 0 for none.
    pub(crate) drop: usize,
    /// The relay marks each ECN-capable datagram of the server from this one on with CE.
    pub(crate) mark: usize,
    /// The relay puts each client Initial here.
    pub(crate) initials: Option<Initials>,
    /// While it is true, the server gets only the first flight of the client: its handshake waits.
    pub(crate) hold: Arc<AtomicBool>,
}

impl Default for Faults {
    fn default() -> Self {
        Self {
            lost: usize::MAX..=usize::MAX,
            drop: 0,
            mark: usize::MAX,
            initials: None,
            hold: Arc::default(),
        }
    }
}

/// A relay between a client and a server, on a thread of its own with a caller-driven socket, so
/// it runs beside each runtime. It stops at its drop.
pub(crate) struct Relay {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Relay {
    /// A relay to the server at `server`, which applies `faults`.
    pub(crate) fn start(server: SocketAddr, faults: Faults) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let thread = std::thread::spawn(move || relay(&socket, server, &faults, &stopped));
        Self {
            address,
            stop,
            thread: Some(thread),
        }
    }

    /// The address of the relay, which a client connects to.
    pub(crate) const fn address(&self) -> SocketAddr {
        self.address
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ended = thread.join();
        }
    }
}

fn relay(socket: &UdpSocket, server: SocketAddr, faults: &Faults, stop: &AtomicBool) {
    let mut udp = Udp::new(socket).unwrap();
    let local = udp.local_addr();
    let (mut client, mut up, mut down) = (None, 0, 0);
    while !stop.load(Ordering::Relaxed) {
        let mut region = WriteLoan::new(Vec::with_capacity(64 * 1024));
        let received = match udp.recv(socket, &mut region) {
            Ok(Arrival::Received(received)) => received,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_micros(100));
                continue;
            }
            _ => continue,
        };
        let from = received.endpoint.peer;
        let (to, ecn) = if from == server {
            down += 1;
            if down == faults.drop {
                continue;
            }
            let ecn = received.endpoint.ecn;
            let marked = down >= faults.mark && matches!(ecn, Ecn::Ect0 | Ecn::Ect1);
            (client, if marked { Ecn::Ce } else { ecn })
        } else {
            client = Some(from);
            up += 1;
            let size = received.endpoint.segment.map_or(usize::MAX, NonZeroUsize::get);
            let mut datagrams = region.filled().chunks(size);
            if let Some(initials) = &faults.initials {
                initials.lock().unwrap().extend(datagrams.clone().filter_map(initial));
            }
            if faults.lost.contains(&up) || faults.hold.load(Ordering::Relaxed) && datagrams.any(answers) {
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
        let mut out = Outgoing::new(region.into_inner(), addresses).unwrap();
        while !out.is_empty() && !stop.load(Ordering::Relaxed) {
            match out.send_with(|batch| udp.send(socket, batch)) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => std::thread::yield_now(),
                sent => {
                    sent.unwrap();
                }
            }
        }
    }
}

pub(crate) async fn streams_open_and_accept_in_each_direction_and_each_end_of_a_stream_is_distinct<B: Binding>() {
    let ends = ends::<B>(Limits::DEFAULT, Limits::DEFAULT).await;
    // A complete request and reply on a bidirectional stream of each end.
    echo::<B>(&ends.at_client, &ends.at_server, b"ping", 5).await;
    echo::<B>(&ends.at_server, &ends.at_client, b"pong", 7).await;
    // A complete unidirectional stream.
    let mut send = ends.at_client.open_uni().await.unwrap();
    send.write(&Lease::from(b"one way".to_vec())).await.unwrap();
    send.finish().await.unwrap();
    let mut recv = ends.at_server.accept_uni().await.unwrap();
    let (received, collected) = collect::<B>(&mut recv, 64).await;
    assert!(matches!(collected, Collect::Complete(None)) && received == b"one way");

    // A reset with a code: the peer reads the reset and its code, never a complete stream.
    let (mut send, _recv) = ends.at_client.open_bi().await.unwrap();
    send.write(&Lease::from(b"part".to_vec())).await.unwrap();
    send.reset(7).unwrap();
    let (_answer, mut request) = ends.at_server.accept_bi().await.unwrap();
    let (_, collected) = collect::<B>(&mut request, 64).await;
    assert!(
        matches!(collected, Collect::Interrupted(Outcome::Reset(Some(7)))),
        "{collected:?}"
    );

    // A send half that drops before its end resets with the code 0, so the cut is no end.
    let mut send = ends.at_client.open_uni().await.unwrap();
    send.write(&Lease::from(b"cut".to_vec())).await.unwrap();
    drop(send);
    let mut recv = ends.at_server.accept_uni().await.unwrap();
    let (_, collected) = collect::<B>(&mut recv, 64).await;
    assert!(
        matches!(collected, Collect::Interrupted(Outcome::Reset(Some(0)))),
        "{collected:?}"
    );

    // A stop with a code: the next writes refuse, and the writer reads the code.
    let (mut send, _recv) = ends.at_client.open_bi().await.unwrap();
    send.write(&Lease::from(b"x".to_vec())).await.unwrap();
    let (_answer, mut request) = ends.at_server.accept_bi().await.unwrap();
    request.stop(9).unwrap();
    let refused = B::within(async {
        loop {
            if let Err(error) = send.write(&Lease::from(b"y".to_vec())).await {
                return error;
            }
            B::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert_eq!((refused.kind(), send.stopped()), (Kind::Cancelled, Some(9)));
    ends.close().await;
}

pub(crate) async fn unreliable_datagrams_go_each_way_when_both_ends_take_them_and_else_refuse<B: Binding>() {
    let limits = Limits {
        unreliable_bytes_max: Some(64 * 1024),
        ..Limits::DEFAULT
    };
    let ends = ends::<B>(limits, limits).await;
    ends.at_client.send_datagram(&Lease::from(b"up".to_vec())).unwrap();
    let up = B::within(ends.at_server.read_datagram()).await.unwrap();
    ends.at_server.send_datagram(&Lease::from(b"down".to_vec())).unwrap();
    let down = B::within(ends.at_client.read_datagram()).await.unwrap();
    assert_eq!((up.as_ref(), down.as_ref()), (&b"up"[..], &b"down"[..]));
    ends.close().await;

    // With no unreliable datagrams at the server, the client cannot send one.
    let ends = self::ends::<B>(limits, Limits::DEFAULT).await;
    let refused = ends.at_client.send_datagram(&Lease::from(b"up".to_vec())).unwrap_err();
    assert_eq!(refused.kind(), Kind::Unsupported);
    ends.close().await;
}

pub(crate) async fn a_close_with_a_code_reaches_the_peer_and_each_later_call_refuses<B: Binding>() {
    let ends = ends::<B>(Limits::DEFAULT, Limits::DEFAULT).await;
    ends.at_client.close(42).unwrap();
    let closed = B::within(ends.at_server.closed()).await;
    assert_eq!(closed, Ok(()));
    assert_eq!(ends.at_server.peer_close(), Some(PeerClose::Application(42)));
    // The end that closed has no close of its peer, and each of its calls refuses.
    let closed = B::within(ends.at_client.closed()).await;
    assert_eq!((closed, ends.at_client.peer_close()), (Ok(()), None));
    ends.at_client.open_bi().await.unwrap_err();
    ends.at_server.accept_bi().await.unwrap_err();
    ends.close().await;
}

/// The wrong implementation that this case catches: a read that refuses after its connection left, so a slow
/// reader loses bytes that arrived.
pub(crate) async fn a_read_after_the_connection_left_gives_each_byte_that_arrived<B: Binding>() {
    let limits = Limits {
        unreliable_bytes_max: Some(64 * 1024),
        ..Limits::DEFAULT
    };
    let ends = ends::<B>(limits, limits).await;
    let mut whole = ends.at_client.open_uni().await.unwrap();
    whole.write(&Lease::from(b"whole".to_vec())).await.unwrap();
    whole.finish().await.unwrap();
    let mut cut = ends.at_client.open_uni().await.unwrap();
    cut.write(&Lease::from(b"cut".to_vec())).await.unwrap();
    ends.at_client
        .send_datagram(&Lease::from(b"datagram".to_vec()))
        .unwrap();
    // After the reply, each packet of these bytes is out, and its acknowledgement shows that it arrived.
    echo::<B>(&ends.at_client, &ends.at_server, b"ping", 1).await;
    B::within(async {
        while ends.at_client.recovery().unwrap().bytes_in_flight > 0 {
            B::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
    let closed = join!(B::close(&ends.client), B::close(&ends.server)).await;
    assert_eq!(closed, (Ok(()), Ok(())));

    let mut recv = ends.at_server.accept_uni().await.unwrap();
    let (received, collected) = collect::<B>(&mut recv, 64).await;
    assert!(
        matches!(collected, Collect::Complete(None)) && received == b"whole",
        "{collected:?}"
    );
    let mut recv = ends.at_server.accept_uni().await.unwrap();
    let (received, collected) = collect::<B>(&mut recv, 64).await;
    assert!(
        matches!(collected, Collect::Interrupted(Outcome::Reset(None))) && received == b"cut",
        "{collected:?}"
    );
    assert_eq!(ends.at_server.read_datagram().await.unwrap().as_ref(), b"datagram");
    ends.at_server.read_datagram().await.unwrap_err();
}

pub(crate) async fn the_negotiated_evidence_names_the_group_the_protocol_and_the_authentication_of_the_server<
    B: Binding,
>() {
    let ends = ends::<B>(Limits::DEFAULT, Limits::DEFAULT).await;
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
}

pub(crate) async fn statistics_count_the_traffic_the_losses_and_the_ce_marks_of_the_path<B: Binding>() {
    // Windows refuses a send with a CE mark.
    let marks = cfg!(not(windows));
    let (client_config, server_config) = configs();
    let server = B::server(listener(&server_config, Limits::DEFAULT)).await;
    let relay = Relay::start(
        server.local_addr(),
        Faults {
            drop: 20,
            mark: if marks { 30 } else { usize::MAX },
            ..Faults::default()
        },
    );
    let client = B::client().await;
    let (at_client, at_server) = connect::<B>(&client, &server, relay.address(), &client_config, Limits::DEFAULT).await;
    let before = at_server.traffic().unwrap();
    // The server sends 512 KiB: the relay drops one datagram, and marks later ones.
    echo::<B>(&at_client, &at_server, b"get", 512 * 1024).await;
    let (traffic, recovery) = (at_server.traffic().unwrap(), at_server.recovery().unwrap());
    assert!(traffic.sent_bytes >= before.sent_bytes + 512 * 1024, "{traffic:?}");
    assert!(traffic.received_datagrams > before.received_datagrams, "{traffic:?}");
    assert!(recovery.packets_lost >= 1, "{recovery:?}");
    assert_eq!(recovery.ecn_counts.ce >= 1, marks, "{recovery:?}");
    assert!(recovery.smoothed_rtt.is_some(), "{recovery:?}");
    assert!(at_client.traffic().unwrap().received_bytes >= 512 * 1024);
    drop(relay);
    let ends = Ends::<B> {
        server,
        client,
        at_client,
        at_server,
    };
    ends.close().await;
}

pub(crate) async fn a_keep_alive_holds_an_idle_connection_open_past_its_idle_timeout<B: Binding>() {
    let idle = Limits {
        idle_timeout: Some(Duration::from_millis(300)),
        ..Limits::DEFAULT
    };
    let (client_config, server_config) = configs();
    let server = B::server(listener(&server_config, idle)).await;
    let client = B::client().await;
    let address = server.local_addr();
    let (kept, kept_at_server) = connect::<B>(&client, &server, address, &client_config, idle).await;
    let (idle_one, idle_at_server) = connect::<B>(&client, &server, address, &client_config, idle).await;
    kept.keep_alive(Some(Duration::from_millis(100))).unwrap();
    B::sleep(Duration::from_millis(1200)).await;
    // With no keep-alive, the idle timeout ends the connection.
    let ended = B::within(idle_one.closed()).await;
    assert_eq!(ended.map_err(|error| error.kind()), Err(Kind::Deadline));
    // With it, the connection is still open, and carries a stream.
    echo::<B>(&kept, &kept_at_server, b"still here", 3).await;
    drop((kept, kept_at_server, idle_one, idle_at_server));
    assert_eq!(join!(B::close(&client), B::close(&server)).await, (Ok(()), Ok(())));
}

/// The deadline of one connection hides no earlier deadline of another one.
pub(crate) async fn each_connection_of_an_endpoint_ends_at_its_own_idle_timeout<B: Binding>() {
    let (client_config, server_config) = configs();
    let server = B::server(listener(&server_config, Limits::DEFAULT)).await;
    let client = B::client().await;
    let mut connections = Vec::new();
    for idle_ms in [60_000, 500, 200, 600, 300, 550, 400, 250] {
        let limits = Limits {
            idle_timeout: Some(Duration::from_millis(idle_ms)),
            ..Limits::DEFAULT
        };
        connections.push(connect::<B>(&client, &server, server.local_addr(), &client_config, limits).await);
    }
    for (at_client, at_server) in &connections[1..] {
        let ended = B::within(join!(at_client.closed(), at_server.closed())).await;
        assert_eq!(ended.0.map_err(|error| error.kind()), Err(Kind::Deadline));
        assert_eq!(ended.1.map_err(|error| error.kind()), Err(Kind::Deadline));
    }
    echo::<B>(&connections[0].0, &connections[0].1, b"still here", 3).await;
    drop(connections);
    assert_eq!(join!(B::close(&client), B::close(&server)).await, (Ok(()), Ok(())));
}

/// Empty connection IDs name no connection, so the address of the server does.
pub(crate) async fn a_client_with_empty_connection_ids_has_one_connection_to_each_of_its_servers<B: Binding>() {
    let (client_config, server_config) = configs();
    let limits = Limits {
        cid_bytes: 0,
        ..Limits::DEFAULT
    };
    let client = B::client().await;
    let mut held = Vec::new();
    for _ in 0..2 {
        let server = B::server(listener(&server_config, Limits::DEFAULT)).await;
        let ends = connect::<B>(&client, &server, server.local_addr(), &client_config, limits).await;
        held.push((server, ends));
    }
    for (server, (at_client, at_server)) in &held {
        echo::<B>(at_client, at_server, b"by address", 3).await;
        let path = client.path(server.local_addr()).unwrap();
        let second = quic::Connection::client(&client_config, NAME, path, limits, &budget(), B::now()).unwrap();
        let refused = client.connect_early(second).map(drop);
        assert_eq!(refused.map_err(|error| error.kind()), Err(Kind::Misuse));
    }
    for (server, ends) in held {
        drop(ends);
        assert_eq!(B::close(&server).await, Ok(()));
    }
    assert_eq!(B::close(&client).await, Ok(()));
}

/// The budget of the client pays for the packets of the handshake, and for no call of rustls, until
/// another owner releases its units.
pub(crate) async fn a_handshake_that_meets_a_full_budget_completes_after_a_release<B: Binding>() {
    let (client_config, server_config) = configs();
    let server = B::server(listener(&server_config, Limits::DEFAULT)).await;
    let client = B::client().await;
    let memory = budget();
    let path = client.path(server.local_addr()).unwrap();
    let core = quic::Connection::client(&client_config, NAME, path, Limits::DEFAULT, &memory, B::now()).unwrap();
    let held = memory.reserve(memory.available() - 64 * 1024).unwrap();
    let release = std::thread::spawn(move || {
        until_a_wait(&memory);
        drop(held);
    });
    let (at_client, at_server) = B::within(join!(client.connect(core), server.accept())).await;
    echo::<B>(at_client.as_ref().unwrap(), at_server.as_ref().unwrap(), b"after", 3).await;
    release.join().unwrap();
    drop((at_client, at_server));
    assert_eq!(join!(B::close(&client), B::close(&server)).await, (Ok(()), Ok(())));
}

pub(crate) async fn a_rebind_moves_the_endpoint_to_a_new_socket_and_the_connection_goes_on_after_its_path_validation<
    B: Binding,
>() {
    let ends = ends::<B>(Limits::DEFAULT, Limits::DEFAULT).await;
    echo::<B>(&ends.at_client, &ends.at_server, b"before", 3).await;
    let moved = B::rebind(&ends.client, B::bind().await).unwrap();
    assert_eq!(ends.client.local_addr(), moved);
    // The reply is many times the bytes of the request: the server sends it only after it
    // validated the new address (RFC 9000, section 8).
    echo::<B>(&ends.at_client, &ends.at_server, b"after", 256 * 1024).await;
    assert_eq!(ends.at_client.path().unwrap().local, moved);
    assert_eq!(ends.at_server.path().unwrap().peer, moved);
    ends.close().await;
}

pub(crate) async fn a_rebind_with_no_spare_connection_id_refuses_and_changes_nothing_until_one_arrives<B: Binding>() {
    // With the smallest limit, the client has one spare ID of the server.
    let two_ids = Limits {
        connection_ids_max: 2,
        ..Limits::DEFAULT
    };
    let ends = ends::<B>(two_ids, Limits::DEFAULT).await;
    echo::<B>(&ends.at_client, &ends.at_server, b"before", 3).await;
    // Reserve both ports while the original socket still owns its port.
    let first = B::bind().await;
    let next = B::bind().await;
    // The callback holds the server state. It cannot validate the new path between client calls.
    let (moved, refused) = ends
        .at_server
        .negotiated(|_| (B::rebind(&ends.client, first), B::rebind(&ends.client, next)))
        .unwrap();
    assert_eq!(refused.unwrap_err().kind(), Kind::Overload);
    assert_eq!(ends.client.local_addr(), moved.unwrap());
    // After the validation, the client retires that ID, and the server gives a new one.
    B::within(ends.at_client.spare_id()).await.unwrap();
    let second = B::rebind(&ends.client, B::bind().await).unwrap();
    echo::<B>(&ends.at_client, &ends.at_server, b"after", 3).await;
    assert_eq!(ends.at_server.path().unwrap().peer, second);
    ends.close().await;
}

pub(crate) async fn a_marked_stream_of_a_resumed_client_carries_early_data_and_no_other_stream_does<B: Binding>() {
    let (client_config, server_config) = configs_with(CLASSICAL, Resumption::Process(NonZeroUsize::new(8).unwrap()));
    let admission = EndpointLimits {
        early_bytes_max: 1 << 16,
        ..EndpointLimits::default()
    };
    let server = B::server(listener_with(&server_config, Limits::DEFAULT, admission)).await;
    let client = B::client().await;
    let start = |address| {
        let path = client.path(address).unwrap();
        quic::Connection::client(&client_config, NAME, path, Limits::DEFAULT, &budget(), B::now()).unwrap()
    };
    // With no session, a marked stream waits for the handshake.
    let first = client.connect_early(start(server.local_addr())).unwrap();
    let (mut send, _reply) = B::within(first.open_early_bi()).await.unwrap();
    B::within(first.established()).await.unwrap();
    send.write(&Lease::from(b"first".to_vec())).await.unwrap();
    let at_server = B::within(server.accept()).await.unwrap();
    let (_answer, request) = B::within(at_server.accept_bi()).await.unwrap();
    assert!(!request.is_early());
    // The session tickets arrive before the bytes of this reply.
    echo::<B>(&first, &at_server, b"ping", 5).await;

    // The server gets no packet of the client after the first flight.
    let faults = Faults {
        hold: Arc::new(AtomicBool::new(true)),
        ..Faults::default()
    };
    let hold = Arc::clone(&faults.hold);
    let relay = Relay::start(server.local_addr(), faults);
    // The callback holds the state of the server, so no answer comes before the request is queued.
    let core = start(relay.address());
    let (resumed, mut recv) = at_server
        .negotiated(|_| {
            let resumed = client.connect_early(core).unwrap();
            let (mut send, recv) = ready(resumed.open_early_bi()).unwrap().unwrap();
            ready(send.write(&Lease::from(b"early".to_vec()))).unwrap().unwrap();
            ready(send.finish()).unwrap().unwrap();
            assert!(ready(resumed.open_bi()).is_none(), "a stream with no mark waits");
            (resumed, recv)
        })
        .unwrap();
    let at_server = B::within(server.accept()).await.unwrap();
    let (mut answer, mut request) = B::within(at_server.accept_bi()).await.unwrap();
    let (received, collected) = collect::<B>(&mut request, 64).await;
    assert!(matches!(collected, Collect::Complete(None)) && received == b"early");
    assert!(request.is_early());
    // The answer comes in the first round trip, before the server completes the handshake.
    answer.write(&Lease::from(b"answer".to_vec())).await.unwrap();
    answer.finish().await.unwrap();
    let (received, collected) = collect::<B>(&mut recv, 64).await;
    assert!(matches!(collected, Collect::Complete(None)) && received == b"answer");
    assert!(ready(at_server.established()).is_none());
    hold.store(false, Ordering::Relaxed);
    B::within(at_server.established()).await.unwrap();
    drop((first, resumed, at_server));
    assert_eq!(join!(B::close(&client), B::close(&server)).await, (Ok(()), Ok(())));
}

/// The cases of this module, one test each, which run `$run` with each case of the binding `$binding`.
macro_rules! cases {
    ($binding:ty, $run:path) => {
        #[test]
        fn streams_open_and_accept_in_each_direction_and_each_end_of_a_stream_is_distinct() {
            $run(quic_api::streams_open_and_accept_in_each_direction_and_each_end_of_a_stream_is_distinct::<$binding>);
        }
        #[test]
        fn unreliable_datagrams_go_each_way_when_both_ends_take_them_and_else_refuse() {
            $run(quic_api::unreliable_datagrams_go_each_way_when_both_ends_take_them_and_else_refuse::<$binding>);
        }
        #[test]
        fn a_close_with_a_code_reaches_the_peer_and_each_later_call_refuses() {
            $run(quic_api::a_close_with_a_code_reaches_the_peer_and_each_later_call_refuses::<$binding>);
        }
        #[test]
        fn a_read_after_the_connection_left_gives_each_byte_that_arrived() {
            $run(quic_api::a_read_after_the_connection_left_gives_each_byte_that_arrived::<$binding>);
        }
        #[test]
        fn the_negotiated_evidence_names_the_group_the_protocol_and_the_authentication_of_the_server() {
            $run(quic_api::the_negotiated_evidence_names_the_group_the_protocol_and_the_authentication_of_the_server::<$binding>);
        }
        #[test]
        fn statistics_count_the_traffic_the_losses_and_the_ce_marks_of_the_path() {
            $run(quic_api::statistics_count_the_traffic_the_losses_and_the_ce_marks_of_the_path::<$binding>);
        }
        #[test]
        fn a_keep_alive_holds_an_idle_connection_open_past_its_idle_timeout() {
            $run(quic_api::a_keep_alive_holds_an_idle_connection_open_past_its_idle_timeout::<$binding>);
        }
        #[test]
        fn each_connection_of_an_endpoint_ends_at_its_own_idle_timeout() {
            $run(quic_api::each_connection_of_an_endpoint_ends_at_its_own_idle_timeout::<$binding>);
        }
        #[test]
        fn a_client_with_empty_connection_ids_has_one_connection_to_each_of_its_servers() {
            $run(quic_api::a_client_with_empty_connection_ids_has_one_connection_to_each_of_its_servers::<$binding>);
        }
        #[test]
        fn a_handshake_that_meets_a_full_budget_completes_after_a_release() {
            $run(quic_api::a_handshake_that_meets_a_full_budget_completes_after_a_release::<$binding>);
        }

        #[test]
        fn a_rebind_moves_the_endpoint_to_a_new_socket_and_the_connection_goes_on_after_its_path_validation() {
            $run(quic_api::a_rebind_moves_the_endpoint_to_a_new_socket_and_the_connection_goes_on_after_its_path_validation::<$binding>);
        }
        #[test]
        fn a_rebind_with_no_spare_connection_id_refuses_and_changes_nothing_until_one_arrives() {
            $run(quic_api::a_rebind_with_no_spare_connection_id_refuses_and_changes_nothing_until_one_arrives::<$binding>);
        }
        #[test]
        fn a_marked_stream_of_a_resumed_client_carries_early_data_and_no_other_stream_does() {
            $run(quic_api::a_marked_stream_of_a_resumed_client_carries_early_data_and_no_other_stream_does::<$binding>);
        }
        #[test]
        fn a_channel_completes_when_the_peer_read_each_byte_and_then_carries_the_reply() {
            $run(quic_api::attached::a_channel_completes_when_the_peer_read_each_byte_and_then_carries_the_reply::<$binding>);
        }
        #[test]
        fn an_accept_waits_for_the_tcp_stream_of_its_channel_and_learns_an_early_end() {
            $run(quic_api::attached::an_accept_waits_for_the_tcp_stream_of_its_channel_and_learns_an_early_end::<$binding>);
        }
        #[test]
        fn an_early_end_reaches_the_peer_that_waits_with_its_cause() {
            $run(quic_api::attached::an_early_end_reaches_the_peer_that_waits_with_its_cause::<$binding>);
        }
        #[test]
        fn a_tcp_stream_that_proves_no_channel_of_the_endpoint_is_refused_and_its_opener_learns_it() {
            $run(quic_api::attached::a_tcp_stream_that_proves_no_channel_of_the_endpoint_is_refused_and_its_opener_learns_it::<$binding>);
        }
    };
}
pub(crate) use cases;
