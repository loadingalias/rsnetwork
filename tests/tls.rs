//! TLS 1.3 between an HTTP/1.1 client engine and an HTTP/1.1 server engine on the caller-driven
//! host: the negotiated group, the copies of each receive form, trust failures, mTLS, rotation,
//! resumption, and the end of input. An unmodified rustls server is the independent peer of the
//! record layer of the core: its suites, KeyUpdates, session tickets, and refused records. The
//! certificates come from `tls/generate.sh`.
#![cfg(feature = "os-entropy")]

use core::alloc::Layout;
use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use std::assert_matches;
use std::borrow::Cow;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use rscrypto::aead::Nonce96;
use rscrypto::aead::expert::AeadWithNonce as _;
use rscrypto::{Aes128Gcm, Aes128GcmKey};
use rscrypto_rustls::cipher_suite::{
    TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256,
};
use rustls::client::{ClientHandshake, ClientSessionKey, ClientSessionStore, Tls12Session, Tls13Session};
use rustls::crypto::cipher::OutboundPlain;
use rustls::crypto::kx::NamedGroup;
use rustls::crypto::{CryptoProvider, Identity as Chain};
use rustls::pki_types::ServerName;
use rustls::{
    ConnectionTrafficSecrets, ExtractedSecrets, HandshakeKind, RootCertStore, ServerSide, Tcp, Tls13CipherSuite,
    VecInput,
};

use rsnetwork::buffer::{Backing, Buffer as _, Lease, Pool, WriteLoan};
use rsnetwork::capacity::Budget;
use rsnetwork::drive::{Error, Inbound, Kind, Outbound, Received, TurnLimits};
use rsnetwork::h1::{Client, ClientEvent, Framing, Server, ServerEvent};
use rsnetwork::host::{Connection, Engine, Io as _, Wait};
use rsnetwork::time::Instant;
use rsnetwork::tls::{
    Authentication, ChaCha20Rng, CipherSuite, ClassicalSelection, ClientConfig, ClientOptions, Closure, Copies,
    Entropy, Group, Handshake, Identity, KeyExchangeProfile, Limits, PrivateKeyDer, Profile, RECORD_BYTES_MAX,
    Resumption, ServerConfig, ServerOptions, Tls, Trust,
};
use rsnetwork::value::{Authority, Field, Method, Status, Target};

#[expect(dead_code, reason = "each test file uses some of the fixtures")]
mod fixtures;
#[cfg(any(target_os = "macos", target_os = "windows"))]
#[path = "tls/host_trust.rs"]
mod host_trust;
#[path = "fixtures/suites.rs"]
mod suites;
use fixtures::tls::{
    At, CA, CLIENT, END, MLDSA_CA, MLDSA_INTERMEDIATE, MLDSA44, MLDSA65, MLDSA87, Moving, OTHER_CA, ROTATED, SERVER,
    TLS, VALID, certificate, identity, issued,
};
use fixtures::{ENDPOINT, HEAD, TURN, clock, own_regions, queues};

/// 2037-01-01, after the validity of each test certificate.
const EXPIRED: u64 = 2_114_380_800;

const BODY: &[u8] = b"hello over tls";

const SESSIONS: Resumption = Resumption::Process(NonZeroUsize::new(8).unwrap());

fn server_config(client_roots: Option<&[u8]>, resumption: Resumption) -> ServerConfig {
    profile_server(Profile::default(), client_roots, resumption).unwrap()
}

fn profile_server(
    profile: Profile<'_>,
    client_roots: Option<&[u8]>,
    resumption: Resumption,
) -> Result<ServerConfig, Error> {
    let client_roots = client_roots.map(|root| [certificate(root)]);
    ServerConfig::new(ServerOptions {
        profile,
        client_roots: client_roots.as_ref().map(|roots| &roots[..]),
        resumption,
        clock: Arc::new(At(VALID)),
        ..ServerOptions::new(identity(SERVER), &[b"http/1.1"], &budget())
    })
}

/// A server whose identities `server.test` and `rotated.test` are its only ones.
fn named_server(resumption: Resumption, budget: &Budget) -> ServerConfig {
    let server = ServerConfig::for_name(
        "server.test",
        ServerOptions {
            resumption,
            clock: Arc::new(At(VALID)),
            ..ServerOptions::new(identity(SERVER), &[b"http/1.1"], budget)
        },
    )
    .unwrap();
    server.insert_name("Rotated.Test.", identity(ROTATED)).unwrap();
    server
}

fn client_config(root: &[u8], identity: Option<Identity>, now: u64, resumption: Resumption) -> ClientConfig {
    client_trust(Trust::Roots(&[certificate(root)]), identity, now, resumption)
}

fn client_trust(trust: Trust<'_>, identity: Option<Identity>, now: u64, resumption: Resumption) -> ClientConfig {
    ClientConfig::new(ClientOptions {
        identity,
        resumption,
        clock: Arc::new(At(now)),
        ..ClientOptions::new(trust, &[b"h2", b"http/1.1"], &budget())
    })
    .unwrap()
}

fn now() -> Option<Instant> {
    Some(Instant::new(clock(), 0))
}

fn budget() -> Budget {
    Budget::new(NonZeroU64::new(1 << 22).unwrap())
}

/// How the transport gives each received region to a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Receive {
    /// Into the tail of the input region that the connection lends.
    Lent,
    /// In a region of the host, as a kernel-selected receive gives it.
    Host,
    /// In a read-only region, through the inbound queue.
    Queued,
}

/// A client and a server connection, each with its own budget, and the transport between them.
struct Pair {
    client: Connection<Tls<Client>>,
    server: Connection<Tls<Server>>,
    server_budget: Budget,
    /// How each end receives.
    receive: Receive,
    /// The number of received regions that each output reaches the peer in, one in each round.
    parts: usize,
    /// The received regions that wait for their round, toward the client and toward the server.
    to_client: VecDeque<Vec<u8>>,
    to_server: VecDeque<Vec<u8>>,
    /// Each received region, in the order of the transport.
    transcript: Vec<u8>,
    /// The response body that the client received, and whether the response ended.
    body: Vec<u8>,
    ended: bool,
}

/// A client connection to the server `name`, with its own budget.
fn client(config: &ClientConfig, name: &str, limits: Limits) -> Connection<Tls<Client>> {
    client_with_queue(config, name, limits, 16)
}

/// A client connection whose engine takes at most `places` plaintext regions at a time.
fn client_with_queue(config: &ClientConfig, name: &str, limits: Limits, places: usize) -> Connection<Tls<Client>> {
    let budget = budget();
    let inbound = Inbound::new(NonZeroUsize::new(places).unwrap(), &budget).unwrap();
    let outbound = Outbound::new(NonZeroUsize::new(16).unwrap(), &budget).unwrap();
    let engine = Client::new(HEAD, fixtures::BODY, TURN, &outbound, &budget).unwrap();
    let tls = Tls::client(config, name, engine, (inbound, outbound), limits, &budget).unwrap();
    let (inbound, outbound) = queues(&budget);
    Connection::new(tls, inbound, outbound, Some(clock())).unwrap()
}

/// Queues a GET request with `fields` on `client`.
fn request(client: &mut Connection<Tls<Client>>, fields: &[Field<'_>]) {
    let (tls, _) = client.parts();
    let (client, outbound) = tls.parts();
    client
        .request(
            outbound,
            Method::GET,
            Target::new(b"/").unwrap(),
            Authority::new(b"server.test").unwrap(),
            fields,
            Framing::Length(0),
            Backing::from(Vec::with_capacity(256)),
        )
        .unwrap();
    client.finish(outbound).unwrap();
}

impl Pair {
    fn new(client_config: &ClientConfig, name: &str, server: &ServerConfig) -> Self {
        let server_budget = budget();
        let client = client(client_config, name, TLS);
        let (inbound, outbound) = queues(&server_budget);
        let engine = Server::new(HEAD, fixtures::BODY, TURN, &outbound, &server_budget).unwrap();
        let tls = Tls::server(server, engine, (inbound, outbound), TLS, &server_budget).unwrap();
        let (inbound, outbound) = queues(&server_budget);
        let server = Connection::new(tls, inbound, outbound, Some(clock())).unwrap();
        Self {
            client,
            server,
            server_budget,
            receive: Receive::Lent,
            parts: 1,
            to_client: VecDeque::new(),
            to_server: VecDeque::new(),
            transcript: Vec::new(),
            body: Vec::new(),
            ended: false,
        }
    }

    /// Queues a GET request with `fields` on the client.
    fn request(&mut self, fields: &[Field<'_>]) {
        request(&mut self.client, fields);
    }

    /// Drives both ends and moves their output, one received region in each direction in each
    /// round, until no byte moves.
    fn run(&mut self) {
        for _ in 0..1024 {
            drive(&mut self.server, answer);
            self.drive_client();
            take(&mut self.server, &mut self.to_client, self.parts);
            take(&mut self.client, &mut self.to_server, self.parts);
            let moved = [
                self.to_client.pop_front().map(|part| {
                    self.transcript.extend_from_slice(&part);
                    give(&mut self.client, &part, self.receive);
                }),
                self.to_server.pop_front().map(|part| {
                    self.transcript.extend_from_slice(&part);
                    give(&mut self.server, &part, self.receive);
                }),
            ];
            if moved == [None, None] {
                return;
            }
        }
        panic!("the connections still move bytes after 1024 rounds");
    }

    /// Drives the client until it waits, and keeps the body and the end of its response.
    fn drive_client(&mut self) {
        let (body, ended) = (&mut self.body, &mut self.ended);
        drive(&mut self.client, |_, event| match event {
            ClientEvent::Data(data) => body.extend_from_slice(data.bytes()),
            ClientEvent::End(_) => *ended = true,
            _ => {}
        });
    }

    /// Sends a GET request to the server, and gives the ciphertext of its response, which the
    /// client has not received, and the offset of the body in it. The response is one record.
    fn response(&mut self) -> (Vec<u8>, usize) {
        self.body.clear();
        self.ended = false;
        self.request(&[]);
        drive(&mut self.client, |_, _| {});
        let mut to_server = VecDeque::new();
        take(&mut self.client, &mut to_server, 1);
        for part in to_server {
            give(&mut self.server, &part, Receive::Lent);
        }
        drive(&mut self.server, answer);
        let mut to_client = VecDeque::new();
        take(&mut self.server, &mut to_client, 1);
        let response: Vec<u8> = to_client.into_iter().flatten().collect();
        // The header of a record of application data. Its content type and its tag follow the body.
        let [high, low] = u16::try_from(response.len() - 5).unwrap().to_be_bytes();
        assert_eq!(response[..5], [23, 3, 3, high, low]);
        let body = response.len() - 16 - 1 - BODY.len();
        (response, body)
    }

    fn client_error(&self) -> Option<Error> {
        match self.client.wait() {
            Wait::Ended(Err(error)) => Some(error),
            _ => None,
        }
    }

    fn server_error(&self) -> Option<Error> {
        match self.server.wait() {
            Wait::Ended(Err(error)) => Some(error),
            _ => None,
        }
    }
}

/// Answers each request with `BODY`.
fn answer(server: &mut Connection<Tls<Server>>, event: ServerEvent) {
    if let ServerEvent::Request(_) = event {
        let (tls, _) = server.parts();
        let (server, outbound) = tls.parts();
        let head = Backing::from(Vec::with_capacity(256));
        let length = Framing::Length(BODY.len() as u64);
        server.respond(outbound, Status::OK, &[], length, head).unwrap();
        server.send(outbound, &Lease::from(BODY.to_vec())).unwrap();
        server.finish(outbound).unwrap();
    }
}

/// Drives `connection` until it waits, and gives each event to `on`.
fn drive<E: Engine>(connection: &mut Connection<E>, mut on: impl FnMut(&mut Connection<E>, E::Event)) {
    for _ in 0..1024 {
        match connection.drive(now()).unwrap() {
            Some(event) => on(connection, event),
            None if connection.wait() != Wait::Now => return,
            None => {}
        }
    }
    panic!("the connection did not wait after 1024 drives");
}

/// Takes each output of `from` in `parts` received regions for its peer, and acknowledges it.
fn take<A: Engine>(from: &mut Connection<A>, to: &mut VecDeque<Vec<u8>>, parts: usize) {
    while let Some(output) = from.output(&mut own_regions()) {
        let bytes = output.region.bytes();
        to.extend(bytes.chunks(bytes.len().div_ceil(parts)).map(<[u8]>::to_vec));
        from.ack(output.id, bytes.len()).unwrap();
    }
}

/// Gives `bytes` to `to` as one received region of the form `receive`.
fn give<B: Engine>(to: &mut Connection<B>, mut bytes: &[u8], receive: Receive) {
    match receive {
        Receive::Lent => {
            while !bytes.is_empty() {
                let region = to.region(&mut own_regions()).unwrap().unwrap_or_else(|| {
                    // A full region first gives its complete records to the engine.
                    drive(to, |_, _| panic!("the helper gives no event to the test"));
                    to.region(&mut own_regions()).unwrap().unwrap()
                });
                let mut loan = WriteLoan::new(region);
                let added = loan.fill_from(bytes);
                to.received(loan.into_inner(), ENDPOINT, 1 << 20).unwrap();
                bytes = &bytes[added..];
            }
        }
        Receive::Host => to.received(Backing::from(bytes.to_vec()), ENDPOINT, 1 << 20).unwrap(),
        Receive::Queued => to
            .receive(Received {
                region: Lease::from(bytes.to_vec()),
                endpoint: ENDPOINT,
                capacity: 1 << 20,
            })
            .unwrap(),
    }
}

fn copies(pair: &mut Pair) -> (Copies, Copies) {
    (pair.client.parts().0.copies(), pair.server.parts().0.copies())
}

#[test]
fn a_request_negotiates_x25519mlkem768_with_no_copy_but_encryption_and_leaves_no_region_when_idle() {
    let (client, server) = (
        client_config(CA, None, VALID, Resumption::Off),
        server_config(None, Resumption::Off),
    );
    let mut pair = Pair::new(&client, "server.test", &server);
    // After the handshake, the server is idle: it keeps the state of its kernel connection.
    pair.run();
    let server_idle = pair.server_budget.available();
    pair.request(&[]);
    pair.run();
    assert_eq!((pair.client_error(), pair.server_error()), (None, None));
    assert_eq!(pair.body, BODY);
    assert!(pair.ended);
    for negotiated in [pair.client.parts().0.negotiated(), pair.server.parts().0.negotiated()] {
        let negotiated = negotiated.unwrap();
        assert_eq!(negotiated.group, Group::X25519_MLKEM768);
        assert_eq!(negotiated.protocol, Some(&b"http/1.1"[..]));
        assert_eq!(negotiated.handshake, Handshake::Full);
    }
    // Decryption in place copies nothing: only encryption writes each sent byte once.
    let (client_copies, server_copies) = copies(&mut pair);
    for copies in [client_copies, server_copies] {
        assert_eq!(Copies { encrypted: 0, ..copies }, Copies::default());
        assert!(copies.encrypted > 0);
    }
    // The idle server holds no input region and no output: its budget is back where it was
    // before the request.
    assert_eq!(pair.server_budget.available(), server_idle);
}

#[test]
fn a_response_sealed_into_a_pool_slot_of_the_host_is_at_its_address_with_no_copy_but_encryption() {
    let (client, server) = (
        client_config(CA, None, VALID, Resumption::Off),
        server_config(None, Resumption::Off),
    );
    let mut pair = Pair::new(&client, "server.test", &server);
    pair.run();
    // A pool of the host on the budget of the server, with one slot of 4 KiB. The slot goes back
    // to the pool when its backing drops, so the output takes it at this address.
    let mut pool = Pool::new(&pair.server_budget, NonZeroU32::MIN, Layout::array::<u8>(4096).unwrap()).unwrap();
    let address = pool.acquire().unwrap().as_ptr().addr();
    pair.request(&[]);
    drive(&mut pair.client, |_, _| {});
    take(&mut pair.client, &mut pair.to_server, 1);
    while let Some(part) = pair.to_server.pop_front() {
        give(&mut pair.server, &part, Receive::Lent);
    }
    drive(&mut pair.server, answer);
    let output = pair.server.output(&mut pool).unwrap();
    assert_eq!(
        output.region.bytes().as_ptr().addr(),
        address,
        "the records are in the slot"
    );
    assert!(
        pair.server.output(&mut pool).is_none(),
        "the slot holds the whole response"
    );
    pair.to_client.push_back(output.region.bytes().to_vec());
    pair.server.ack(output.id, output.region.initialized()).unwrap();
    drop(output);
    pair.run();
    assert_eq!((pair.client_error(), pair.server_error()), (None, None));
    assert_eq!(pair.body, BODY);
    let (_, copies) = copies(&mut pair);
    assert_eq!(Copies { encrypted: 0, ..copies }, Copies::default());
    assert!(copies.encrypted > 0);

    // With no free slot, the engine seals into its own output.
    let held = pool.acquire().unwrap();
    pair.body.clear();
    pair.request(&[]);
    drive(&mut pair.client, |_, _| {});
    take(&mut pair.client, &mut pair.to_server, 1);
    while let Some(part) = pair.to_server.pop_front() {
        give(&mut pair.server, &part, Receive::Lent);
    }
    drive(&mut pair.server, answer);
    let output = pair.server.output(&mut pool).unwrap();
    assert_ne!(output.region.bytes().as_ptr().addr(), address);
    drop(held);
}

#[test]
fn a_record_split_across_two_regions_opens_in_place_with_no_copy() {
    let (client, server) = (
        client_config(CA, None, VALID, Resumption::Off),
        server_config(None, Resumption::Off),
    );
    for receive in [Receive::Lent, Receive::Host] {
        let mut pair = Pair::new(&client, "server.test", &server);
        pair.request(&[]);
        pair.run();
        for seam in 0..5 {
            let (response, body) = pair.response();
            // In the header, the head, and the body, before the content type, and in the tag.
            let seam = [2, body - 10, body + 4, body + BODY.len(), response.len() - 3][seam];
            let (first, second) = response.split_at(seam);
            give(&mut pair.client, first, receive);
            pair.drive_client();
            give(&mut pair.client, second, receive);
            pair.drive_client();
            let delivered = (pair.client_error(), &pair.body[..], pair.ended);
            assert_eq!(
                delivered,
                (None, BODY, true),
                "{receive:?}, the seam at {seam} of {}",
                response.len()
            );
        }
        // Each received byte opened where it arrived: only encryption copied.
        let copied = Copies {
            encrypted: 0,
            ..copies(&mut pair).0
        };
        assert_eq!(copied, Copies::default(), "{receive:?}");
    }
}

#[test]
fn a_record_with_a_wrong_tag_in_two_regions_ends_the_connection_and_gives_no_byte_of_it() {
    let mut pair = Pair::new(
        &client_config(CA, None, VALID, Resumption::Off),
        "server.test",
        &server_config(None, Resumption::Off),
    );
    pair.request(&[]);
    pair.run();
    let (mut response, body) = pair.response();
    *response.last_mut().unwrap() ^= 1;
    // The first 4 bytes of the body are in the first region, and the client drives between the
    // regions.
    let (first, second) = response.split_at(body + 4);
    give(&mut pair.client, first, Receive::Host);
    pair.drive_client();
    give(&mut pair.client, second, Receive::Host);
    pair.drive_client();
    let error = pair.client_error().unwrap();
    assert_eq!(
        (error.kind(), error.reason()),
        (Kind::Malformed, "a TLS record failed its authentication")
    );
    assert_eq!(pair.body, b"");
}

#[test]
fn a_record_in_two_regions_reaches_an_engine_that_takes_one_region_at_a_time() {
    let (client, server) = (
        client_config(CA, None, VALID, Resumption::Off),
        server_config(None, Resumption::Off),
    );
    let mut pair = Pair::new(&client, "server.test", &server);
    pair.client = client_with_queue(&client, "server.test", TLS, 1);
    pair.request(&[]);
    pair.run();
    let (response, body) = pair.response();
    // The body is in both regions, so its plaintext reaches the engine as two regions.
    let (first, second) = response.split_at(body + 4);
    give(&mut pair.client, first, Receive::Host);
    pair.drive_client();
    give(&mut pair.client, second, Receive::Host);
    pair.drive_client();
    assert_eq!((pair.client_error(), &pair.body[..], pair.ended), (None, BODY, true));
}

/// Public test certificates and CRLs supplied with rscrypto-rustls 0.2.0. Both leaf certificates use the same test key.
#[test]
fn caller_supplied_crls_admit_the_current_certificate_and_refuse_the_revoked_certificate() {
    use rsnetwork::tls::CertificateRevocationListDer;

    let config = ClientConfig::with_crls(
        ClientOptions {
            clock: Arc::new(At(VALID)),
            ..ClientOptions::new(
                Trust::Roots(&[certificate(include_bytes!("tls/crl/crl-root.der"))]),
                &[b"http/1.1"],
                &budget(),
            )
        },
        [
            CertificateRevocationListDer::from(&include_bytes!("tls/crl/crl-root.crl.der")[..]),
            CertificateRevocationListDer::from(&include_bytes!("tls/crl/crl-intermediate.crl.der")[..]),
        ],
    )
    .unwrap();
    for (leaf, expected) in [
        (&include_bytes!("tls/crl/crl-leaf.der")[..], None),
        (
            &include_bytes!("tls/crl/crl-revoked-leaf.der")[..],
            Some("the peer certificate was revoked"),
        ),
    ] {
        let mut server_identity = identity((leaf, include_bytes!("tls/crl/crl-leaf-key.der")));
        server_identity
            .chain
            .push(certificate(include_bytes!("tls/crl/crl-intermediate.der")));
        let server = ServerConfig::new(ServerOptions {
            clock: Arc::new(At(VALID)),
            ..ServerOptions::new(server_identity, &[b"http/1.1"], &budget())
        })
        .unwrap();
        let mut pair = Pair::new(&config, "localhost", &server);
        pair.run();
        assert_eq!(
            pair.client_error().map(|e| (e.kind(), e.reason())),
            expected.map(|reason| (Kind::Trust, reason))
        );
        assert_eq!(pair.client.parts().0.negotiated().is_some(), expected.is_none());
    }
}

#[test]
fn an_expired_wrong_name_or_unknown_root_certificate_refuses_with_a_trust_error() {
    let server = server_config(None, Resumption::Off);
    let cases = [
        (
            client_config(CA, None, EXPIRED, Resumption::Off),
            "server.test",
            "the peer certificate expired",
        ),
        (
            client_config(CA, None, VALID, Resumption::Off),
            "other.test",
            "the peer certificate is not valid for its name",
        ),
        (
            client_config(OTHER_CA, None, VALID, Resumption::Off),
            "server.test",
            "the peer certificate chain reaches no trusted root",
        ),
    ];
    for (client, name, reason) in cases {
        let mut pair = Pair::new(&client, name, &server);
        pair.run();
        let error = pair.client_error().unwrap();
        assert_eq!((error.kind(), error.reason()), (Kind::Trust, reason));
        assert_eq!(pair.client.parts().0.negotiated(), None);
    }
}

#[test]
fn each_ml_dsa_certificate_of_the_server_names_its_own_parameter_set() {
    let client = client_config(MLDSA_CA, None, VALID, Resumption::Off);
    for (leaf, authentication) in [
        (MLDSA44, Authentication::MlDsa44),
        (MLDSA65, Authentication::MlDsa65),
        (MLDSA87, Authentication::MlDsa87),
    ] {
        let server = ServerConfig::new(ServerOptions {
            clock: Arc::new(At(VALID)),
            ..ServerOptions::new(issued(leaf, &[MLDSA_INTERMEDIATE]), &[b"http/1.1"], &budget())
        })
        .unwrap();
        let mut pair = Pair::new(&client, "server.test", &server);
        pair.run();
        let evidence = pair.client.parts().0.negotiated().expect("the handshake completed");
        assert_eq!(
            evidence.peer,
            Some(rsnetwork::tls::Peer {
                certificate: leaf.0,
                authentication,
                trust: rsnetwork::tls::Verifier::Roots,
            })
        );
    }
}

#[test]
fn a_server_that_requires_a_client_certificate_accepts_its_chain_and_refuses_a_client_with_none() {
    let server = server_config(Some(CA), Resumption::Off);
    let mut pair = Pair::new(
        &client_config(CA, Some(identity(CLIENT)), VALID, Resumption::Off),
        "server.test",
        &server,
    );
    pair.request(&[]);
    pair.run();
    assert_eq!((pair.client_error(), pair.server_error()), (None, None));
    assert_eq!(pair.body, BODY);

    let mut pair = Pair::new(&client_config(CA, None, VALID, Resumption::Off), "server.test", &server);
    pair.request(&[]);
    pair.run();
    let error = pair.server_error().unwrap();
    assert_eq!(error.kind(), Kind::Trust);
    assert!(pair.body.is_empty());
}

#[test]
fn a_rotated_identity_serves_each_later_handshake_and_a_mismatched_key_keeps_the_old_one() {
    let server = server_config(None, Resumption::Off);
    let client = client_config(CA, None, VALID, Resumption::Off);
    let handshake = |name: &str| {
        let mut pair = Pair::new(&client, name, &server);
        pair.run();
        pair.client_error()
    };
    assert_eq!(handshake("rotated.test").map(|error| error.kind()), Some(Kind::Trust));

    let error = server.rotate(identity((ROTATED.0, SERVER.1))).unwrap_err();
    assert_eq!(error.reason(), "the private key does not match the certificate");
    assert_eq!(handshake("server.test"), None);

    server.rotate(identity(ROTATED)).unwrap();
    assert_eq!(handshake("rotated.test"), None);
    assert_eq!(handshake("server.test").map(|error| error.kind()), Some(Kind::Trust));
}

#[test]
fn each_server_name_shows_its_own_identity_and_its_change_leaves_the_others_and_each_open_connection() {
    let server = named_server(Resumption::Off, &budget());
    let roots = [certificate(CA), certificate(MLDSA_CA)];
    let client = client_trust(Trust::Roots(&roots), None, VALID, Resumption::Off);
    // The certificate that the client got for `name`, or the errors of the client and of the server.
    let shown = |name: &str| {
        let mut pair = Pair::new(&client, name, &server);
        pair.run();
        let errors = [pair.client_error(), pair.server_error()].map(|error| error.map(|e| (e.kind(), e.reason())));
        match pair.client.parts().0.negotiated() {
            None => Err(errors),
            Some(facts) => {
                assert_eq!(pair.server.parts().0.negotiated().unwrap().server_name, Some(name));
                Ok(facts.peer.unwrap().certificate.to_vec())
            }
        }
    };
    let refused = Err([
        Some((Kind::Unsupported, "the peer has no identity for the server name")),
        Some((
            Kind::Unsupported,
            "the server has no identity for the name that the client asked for",
        )),
    ]);
    let mut open = Pair::new(&client, "server.test", &server);
    open.run();
    assert_eq!(shown("server.test"), Ok(SERVER.0.to_vec()));
    assert_eq!(shown("rotated.test"), Ok(ROTATED.0.to_vec()));

    // The host selected no default identity, and a rotation does not select one.
    assert_eq!(server.rotate(identity(SERVER)).unwrap_err().kind(), Kind::Misuse);
    // The last client connects to an IP address, so it asks for no name.
    for unknown in ["other.test", "sub.server.test", "127.0.0.1"] {
        assert_eq!(shown(unknown), refused, "{unknown}");
    }

    let replacement = issued(MLDSA44, &[MLDSA_INTERMEDIATE]);
    server.insert_name("server.test", replacement).unwrap();
    assert_eq!(shown("server.test"), Ok(MLDSA44.0.to_vec()));
    assert_eq!(shown("rotated.test"), Ok(ROTATED.0.to_vec()));

    assert!(server.remove_name("SERVER.test"));
    assert!(!server.remove_name("server.test"));
    assert_eq!(shown("server.test"), refused);
    assert_eq!(shown("rotated.test"), Ok(ROTATED.0.to_vec()));

    open.request(&[]);
    open.run();
    assert_eq!((open.client_error(), &open.body[..]), (None, BODY));
}

#[test]
fn a_name_with_no_identity_gets_the_default_identity_that_the_host_selected() {
    let server = server_config(None, Resumption::Off);
    let client = client_config(CA, None, VALID, Resumption::Off);
    server.insert_name("rotated.test", identity(ROTATED)).unwrap();
    for name in ["server.test", "rotated.test"] {
        let mut pair = Pair::new(&client, name, &server);
        pair.run();
        assert_eq!(pair.client_error(), None, "{name}");
    }
}

#[test]
fn the_budget_limits_the_server_names_and_a_replaced_or_removed_name_gives_its_charge_back() {
    let budget = budget();
    let server = named_server(Resumption::Off, &budget);
    let two = budget.bound() - budget.available();
    // The rest pays for two identities.
    let _held = budget.reserve(budget.available() - two).unwrap();
    for _ in 0..3 {
        server.insert_name("server.test", identity(SERVER)).unwrap();
    }
    let refusal = |name| {
        server
            .insert_name(name, identity(SERVER))
            .map_err(|error| (error.kind(), error.reason()))
    };
    assert_eq!(["a.test", "b.test"].map(refusal), [Ok(()); 2]);
    let overload = (Kind::Overload, "the budget refused the identity of a server name");
    assert_eq!(refusal("c.test"), Err(overload));
    assert!(server.remove_name("a.test"));
    assert_eq!(refusal("c.test"), Ok(()));
}

/// The tickets of a rustls client, which offers its newest one to each server name.
#[derive(Debug, Default)]
struct Tickets(Mutex<Vec<Tls13Session>>);

impl ClientSessionStore for Tickets {
    fn set_kx_hint(&self, _: ClientSessionKey<'static>, _: NamedGroup) {}

    fn kx_hint(&self, _: &ClientSessionKey<'_>) -> Option<NamedGroup> {
        None
    }

    fn set_tls12_session(&self, _: ClientSessionKey<'static>, _: Tls12Session) {}

    fn tls12_session(&self, _: &ClientSessionKey<'_>) -> Option<Tls12Session> {
        None
    }

    fn remove_tls12_session(&self, _: &ClientSessionKey<'static>) {}

    fn insert_tls13_ticket(&self, _: ClientSessionKey<'static>, ticket: Tls13Session) {
        self.0.lock().unwrap().push(ticket);
    }

    fn take_tls13_ticket(&self, _: &ClientSessionKey<'static>) -> Option<Tls13Session> {
        self.0.lock().unwrap().pop()
    }
}

/// The handshake of an unmodified rustls client with `server` for `name`. The client reads the tickets.
fn rustls_client(config: &Arc<rustls::ClientConfig>, name: &str, server: &ServerConfig) -> Option<HandshakeKind> {
    let mut server = Pair::new(&client_config(CA, None, VALID, Resumption::Off), name, server).server;
    let (mut input, mut output) = (VecInput::default(), Vec::new());
    let name = ServerName::try_from(name.to_owned()).unwrap();
    let mut state = ClientHandshake::NeedsInput(config.connect(name).start_handshake(&mut output).unwrap());
    for _ in 0..16 {
        give(&mut server, &core::mem::take(&mut output), Receive::Lent);
        drive(&mut server, answer);
        let mut received = VecDeque::new();
        take(&mut server, &mut received, 1);
        for part in received {
            input.read(&mut &part[..]).unwrap();
        }
        state = match state {
            ClientHandshake::NeedsInput(needs) => needs.process(&mut input, &mut output).unwrap(),
            ClientHandshake::VerifyServerIdentity(check) => check.with_config(&mut output).unwrap(),
            ClientHandshake::Complete(mut connection) => {
                assert!(connection.read_tls(&mut input, &mut output).next_payload().is_none());
                ClientHandshake::Complete(connection)
            }
            _ => panic!("the client has an unknown state"),
        };
    }
    let ClientHandshake::Complete(connection) = state else {
        panic!("the handshake did not complete");
    };
    connection.handshake_kind()
}

#[test]
fn a_session_of_one_server_name_does_not_resume_for_another() {
    let server = named_server(SESSIONS, &budget());
    let mut roots = RootCertStore::empty();
    roots.add(certificate(CA)).unwrap();
    let provider = Arc::new(rscrypto_rustls::default_provider());
    let mut config = rustls::ClientConfig::builder_with_details(provider, Arc::new(At(VALID)))
        .with_root_certificates(roots)
        .with_no_client_auth()
        .unwrap();
    config.resumption = rustls::client::Resumption::store(Arc::new(Tickets::default()));
    let config = Arc::new(config);
    let kinds = ["server.test", "server.test", "rotated.test"].map(|name| rustls_client(&config, name, &server));
    let (full, resumed) = (Some(HandshakeKind::Full), Some(HandshakeKind::Resumed));
    assert_eq!(kinds, [full, resumed, full]);
}

#[test]
fn a_second_connection_of_the_same_process_resumes_its_session() {
    let (client, server) = (client_config(CA, None, VALID, SESSIONS), server_config(None, SESSIONS));
    assert_eq!((client.resumption(), server.resumption()), (SESSIONS, SESSIONS));
    let mut kinds = Vec::new();
    for _ in 0..2 {
        let mut pair = Pair::new(&client, "server.test", &server);
        pair.request(&[]);
        pair.run();
        assert_eq!(pair.body, BODY);
        kinds.push(pair.client.parts().0.negotiated().unwrap().handshake);
    }
    assert_eq!(kinds, [Handshake::Full, Handshake::Resumed]);
}

/// Connects one time before `end` and resumes that session. Then it moves `clock` after `end`, and gives
/// the next connection.
fn connect_after(end: u64, clock: &Moving, client: &ClientConfig, server: &ServerConfig) -> Pair {
    let connect = || {
        let mut pair = Pair::new(client, "server.test", server);
        pair.run();
        pair
    };
    for handshake in [Handshake::Full, Handshake::Resumed] {
        let evidence = connect().client.parts().0.negotiated().map(|facts| facts.handshake);
        assert_eq!(evidence, Some(handshake));
    }
    clock.set(end + 1);
    connect()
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
            ..ClientOptions::new(Trust::Roots(&roots), &[b"http/1.1"], &budget())
        });
        let server = ServerConfig::new(ServerOptions {
            client_roots: Some(&roots),
            resumption: SESSIONS,
            clock: clocks[1].clone(),
            ..ServerOptions::new(identity(SERVER), &[b"http/1.1"], &budget())
        });
        let pair = connect_after(END, &clocks[late], &client.unwrap(), &server.unwrap());
        assert_eq!(
            [pair.client_error(), pair.server_error()][late],
            Some(Error::new(Kind::Trust, "the peer certificate expired"))
        );
    }
}

#[test]
fn a_session_ticket_in_two_regions_of_the_host_joins_and_resumes_the_next_connection() {
    let (client, server) = (client_config(CA, None, VALID, SESSIONS), server_config(None, SESSIONS));
    let mut first = Pair::new(&client, "server.test", &server);
    // Each output reaches the client in two regions of the host, so a ticket record is in both.
    first.receive = Receive::Host;
    first.parts = 2;
    first.request(&[]);
    first.run();
    assert_eq!(first.body, BODY);
    assert!(
        copies(&mut first).0.handshake > 0,
        "no ticket record was in two regions"
    );
    let mut second = Pair::new(&client, "server.test", &server);
    second.request(&[]);
    second.run();
    assert_eq!(
        second.client.parts().0.negotiated().unwrap().handshake,
        Handshake::Resumed
    );
}

#[test]
fn the_end_of_input_tells_a_close_notify_from_a_transport_end_without_one() {
    let (client, server) = (
        client_config(CA, None, VALID, Resumption::Off),
        server_config(None, Resumption::Off),
    );
    // The server closes after its response, and sends close_notify.
    let mut pair = Pair::new(&client, "server.test", &server);
    pair.receive = Receive::Queued;
    pair.request(&[Field::new(b"connection", b"close").unwrap()]);
    pair.run();
    assert_eq!(pair.body, BODY);
    assert_eq!(pair.client.parts().0.closure(), Some(Closure::Notified));
    // Each received byte came in a read-only region, so decryption needed a writable copy.
    assert!(pair.client.parts().0.copies().received > 0);

    // The transport ends with no close_notify.
    let mut pair = Pair::new(&client, "server.test", &server);
    pair.request(&[]);
    pair.run();
    pair.client.end_input();
    pair.run();
    assert_eq!(pair.client.parts().0.closure(), Some(Closure::Unnotified));

    // The transport ends inside a record: the input cannot complete, so the connection ends.
    let mut pair = Pair::new(&client, "server.test", &server);
    pair.request(&[]);
    pair.run();
    pair.request(&[]);
    drive(&mut pair.client, |_, _| {});
    let mut request = VecDeque::new();
    take(&mut pair.client, &mut request, 1);
    give(&mut pair.server, &request[0], Receive::Lent);
    drive(&mut pair.server, |server, event| {
        if let ServerEvent::Request(_) = event {
            let (tls, _) = server.parts();
            let (server, outbound) = tls.parts();
            let head = Backing::from(Vec::with_capacity(256));
            server
                .respond(outbound, Status::new(204).unwrap(), &[], Framing::Length(0), head)
                .unwrap();
            server.finish(outbound).unwrap();
        }
    });
    let output = pair.server.output(&mut own_regions()).unwrap();
    let bytes = output.region.bytes();
    give(&mut pair.client, &bytes[..bytes.len() / 2], Receive::Lent);
    pair.client.end_input();
    drive(&mut pair.client, |_, _| {});
    let error = pair.client_error().unwrap();
    assert_eq!(
        (error.kind(), error.reason()),
        (Kind::Partial, "the transport ended inside a TLS record")
    );
}

/// The server sends its flight and closes its transport. A turn of the client reads one record.
#[test]
fn the_end_of_the_transport_waits_for_the_records_that_a_turn_limit_left() {
    let config = client_config(CA, None, VALID, Resumption::Off);
    let mut pair = Pair::new(&config, "server.test", &server_config(None, Resumption::Off));
    let one = TurnLimits { frames: 1, ..TURN };
    pair.client = client(&config, "server.test", Limits { turn: one, ..TLS });
    drive(&mut pair.client, |_, _| {});
    let mut hello = VecDeque::new();
    take(&mut pair.client, &mut hello, 1);
    for part in hello {
        give(&mut pair.server, &part, Receive::Lent);
    }
    drive(&mut pair.server, |_, _| {});
    let mut flight = VecDeque::new();
    take(&mut pair.server, &mut flight, 1);
    for part in flight {
        give(&mut pair.client, &part, Receive::Lent);
    }
    pair.client.end_input();
    drive(&mut pair.client, |_, _| {});
    assert_eq!(pair.client_error(), None);
    assert_eq!(pair.client.parts().0.closure(), Some(Closure::Unnotified));
}

/// The contract of `Io::reset`: output that waits can never go, so the release does not wait for
/// it. A host has no event to wait for after a reset, so it drives only while the connection has
/// work.
#[test]
fn a_connection_releases_after_a_reset_with_no_wait_for_its_close_notify() {
    let (client, server) = (
        client_config(CA, None, VALID, Resumption::Off),
        server_config(None, Resumption::Off),
    );
    let mut pair = Pair::new(&client, "server.test", &server);
    pair.request(&[]);
    pair.run();
    // The server answers a request that closes the connection, and ends.
    pair.request(&[Field::new(b"connection", b"close").unwrap()]);
    drive(&mut pair.client, |_, _| {});
    let mut request = VecDeque::new();
    take(&mut pair.client, &mut request, 1);
    give(&mut pair.server, &request[0], Receive::Lent);
    drive(&mut pair.server, answer);
    assert!(pair.server.release().is_none(), "the response and close_notify wait");
    // The peer resets before the first turn after the close.
    pair.server.reset();
    drive(&mut pair.server, |_, _| {});
    assert!(pair.server.release().is_some());

    // The peer resets a connection that did not end: a client whose response did not come, and an
    // idle server.
    let mut pair = Pair::new(&client, "server.test", &server);
    pair.request(&[]);
    pair.run();
    pair.request(&[]);
    pair.client.reset();
    drive(&mut pair.client, |_, _| {});
    assert!(pair.client.release().is_some());
    pair.server.reset();
    drive(&mut pair.server, |_, _| {});
    assert!(pair.server.release().is_some());
}

/// A pool uses a connection for a second name only when its certificate is valid for that name
/// (`client::pool::Pool::coalesce`). The certificate of the server has the one name `server.test`.
#[test]
fn the_certificate_of_a_peer_covers_only_its_own_names() {
    let (client, server) = (
        client_config(CA, None, VALID, Resumption::Off),
        server_config(None, Resumption::Off),
    );
    let mut pair = Pair::new(&client, "server.test", &server);
    pair.request(&[]);
    pair.run();
    let peer = pair.client.parts().0.negotiated().unwrap().peer.unwrap();
    assert!(peer.covers("server.test") && peer.covers("SERVER.test"));
    for name in ["other.test", "test", "a.server.test", "192.0.2.1", "not a name"] {
        assert!(!peer.covers(name), "{name}");
    }
}

#[test]
fn a_certificate_chain_larger_than_one_record_completes_when_it_arrives_in_parts() {
    // Unused copies of the root make the Certificate message span two records.
    let identity = issued(SERVER, &[CA; 45]);
    assert!(
        identity
            .chain
            .iter()
            .map(|certificate| certificate.len())
            .sum::<usize>()
            > 1 << 14
    );
    let server = ServerConfig::new(ServerOptions {
        clock: Arc::new(At(VALID)),
        ..ServerOptions::new(identity, &[b"http/1.1"], &budget())
    })
    .unwrap();
    let client = client_config(CA, None, VALID, Resumption::Off);
    let mut pair = Pair::new(&client, "server.test", &server);
    // In parts of about 1 KiB, a received region ends after the first record of the message and
    // before its last: rustls keeps the complete record until the rest comes.
    pair.parts = 20;
    pair.request(&[]);
    pair.run();
    assert_eq!((pair.client_error(), pair.server_error()), (None, None));
    assert_eq!(pair.body, BODY);
}

fn profile_client(profile: Profile<'_>, entropy: Entropy, resumption: Resumption) -> Result<ClientConfig, Error> {
    ClientConfig::new(ClientOptions {
        profile,
        resumption,
        clock: Arc::new(At(VALID)),
        entropy,
        ..ClientOptions::new(Trust::Roots(&[certificate(CA)]), &[b"http/1.1"], &budget())
    })
}

#[test]
fn tls_negotiates_only_a_shared_cipher_suite_in_policy_order() {
    for (client, server, expected) in suites::cases() {
        let client = profile_client(client, Entropy::System, Resumption::Off).unwrap();
        let server = profile_server(server, None, Resumption::Off).unwrap();
        let mut pair = Pair::new(&client, "server.test", &server);
        pair.request(&[]);
        pair.run();
        if expected.is_none() {
            assert_eq!(pair.server_error().unwrap().kind(), Kind::Unsupported);
            assert_eq!(pair.client_error().unwrap().kind(), Kind::Unsupported);
            assert!(pair.body.is_empty());
        } else {
            assert_eq!(pair.body, BODY);
        }
        assert_eq!(
            pair.client.parts().0.negotiated().map(|facts| facts.cipher_suite),
            expected
        );
        assert_eq!(
            pair.server.parts().0.negotiated().map(|facts| facts.cipher_suite),
            expected
        );
    }
}

#[test]
fn neither_end_accepts_an_empty_cipher_suite_list_or_a_repeated_suite() {
    const AES: CipherSuite = CipherSuite::AES_128_GCM_SHA256;
    for order in [&[][..], &[AES, CipherSuite::CHACHA20_POLY1305_SHA256, AES]] {
        let profile = Profile {
            cipher_suites: Some(order),
            ..Profile::default()
        };
        assert_eq!(
            profile_client(profile, Entropy::System, Resumption::Off)
                .unwrap_err()
                .kind(),
            Kind::Misuse
        );
        assert_eq!(
            profile_server(profile, None, Resumption::Off).unwrap_err().kind(),
            Kind::Misuse
        );
    }
}

#[test]
fn the_client_hello_advertises_only_the_groups_and_cipher_suites_of_its_profile_in_order() {
    use rustls::crypto::CipherSuite as Id;
    use rustls::server::ServerHandshake;
    let default = [
        Id::TLS13_AES_256_GCM_SHA384,
        Id::TLS13_AES_128_GCM_SHA256,
        Id::TLS13_CHACHA20_POLY1305_SHA256,
    ];
    let order = [CipherSuite::CHACHA20_POLY1305_SHA256, CipherSuite::AES_128_GCM_SHA256];
    let restricted = [Id::TLS13_CHACHA20_POLY1305_SHA256, Id::TLS13_AES_128_GCM_SHA256];
    for (key_exchange, cipher_suites, groups, suites) in [
        (
            KeyExchangeProfile::Default,
            None,
            &[NamedGroup::X25519MLKEM768, NamedGroup::X25519, NamedGroup::secp256r1][..],
            &default[..],
        ),
        (
            KeyExchangeProfile::Strict,
            Some(&order[..]),
            &[NamedGroup::X25519MLKEM768][..],
            &restricted[..],
        ),
        (
            KeyExchangeProfile::Classical,
            None,
            &[NamedGroup::X25519][..],
            &default[..],
        ),
    ] {
        let profile = Profile {
            key_exchange,
            cipher_suites,
        };
        let config = profile_client(profile, Entropy::System, Resumption::Off).unwrap();
        let mut connection = client(&config, "server.test", TLS);
        drive(&mut connection, |_, _| {});
        let mut input = VecInput::default();
        while let Some(output) = connection.output(&mut own_regions()) {
            let mut bytes = output.region.bytes();
            while !bytes.is_empty() {
                input.read(&mut bytes).unwrap();
            }
            connection.ack(output.id, output.region.initialized()).unwrap();
        }
        let ServerHandshake::Accepted(hello) = ServerHandshake::start().process(&mut input, &mut Vec::new()).unwrap()
        else {
            panic!("the server must receive a complete ClientHello");
        };
        assert_eq!(hello.client_hello().named_groups(), Some(groups));
        assert_eq!(hello.client_hello().cipher_suites(), suites);
    }
}

#[test]
fn a_seeded_run_replays_each_byte_of_its_handshake_and_request() {
    let run = |seed: u8, key_exchange, expected| {
        let root = ChaCha20Rng::from_seed([seed; ChaCha20Rng::SEED_SIZE]);
        let profile = Profile {
            key_exchange,
            cipher_suites: Some(&[CipherSuite::AES_128_GCM_SHA256]),
        };
        let client = profile_client(profile, Entropy::Seeded(root.child(b"client\0\0", 0)), Resumption::Off).unwrap();
        let server = ServerConfig::new(ServerOptions {
            profile,
            clock: Arc::new(At(VALID)),
            entropy: Entropy::Seeded(root.child(b"server\0\0", 0)),
            ..ServerOptions::new(identity(SERVER), &[b"http/1.1"], &budget())
        })
        .unwrap();
        let mut pair = Pair::new(&client, "server.test", &server);
        pair.request(&[]);
        pair.run();
        assert_eq!(pair.body, BODY);
        let facts = pair.client.parts().0.negotiated().unwrap();
        assert_eq!(facts.cipher_suite, CipherSuite::AES_128_GCM_SHA256);
        assert_eq!((facts.group, facts.classical_selection), expected);
        pair.transcript
    };
    for (profile, expected) in [
        (KeyExchangeProfile::Default, (Group::X25519_MLKEM768, None)),
        (KeyExchangeProfile::Strict, (Group::X25519_MLKEM768, None)),
        (
            KeyExchangeProfile::Classical,
            (Group::X25519, Some(ClassicalSelection::ExplicitProfile)),
        ),
    ] {
        let first = run(1, profile, expected);
        assert_eq!(first, run(1, profile, expected));
        assert_ne!(first, run(2, profile, expected));
    }
}

/// The three suites of the provider.
const SUITES: [&Tls13CipherSuite; 3] = [
    TLS13_AES_128_GCM_SHA256,
    TLS13_AES_256_GCM_SHA384,
    TLS13_CHACHA20_POLY1305_SHA256,
];

const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 14\r\n\r\nhello over tls";

/// The configuration of an unmodified rustls server with one suite of the provider, records of at
/// most `fragment` bytes, and the extraction of its keys, so that a test can seal and open records
/// as the peer.
fn peer_config(suite: &'static Tls13CipherSuite, fragment: Option<usize>) -> Arc<rustls::ServerConfig> {
    let provider = CryptoProvider {
        tls13_cipher_suites: Cow::Owned(vec![suite]),
        ..rscrypto_rustls::default_provider()
    };
    peer_with(provider, fragment, 0)
}

/// The peer sends `roots` copies of its root after its certificate.
fn peer_with(provider: CryptoProvider, fragment: Option<usize>, roots: usize) -> Arc<rustls::ServerConfig> {
    let mut chain = vec![certificate(SERVER.0)];
    chain.extend((0..roots).map(|_| certificate(CA)));
    let chain = Arc::new(Chain::from_cert_chain(chain).unwrap());
    let key = PrivateKeyDer::try_from(SERVER.1.to_vec()).unwrap();
    let mut config = rustls::ServerConfig::builder_with_details(Arc::new(provider), Arc::new(At(VALID)))
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();
    config.max_fragment_size = fragment;
    config.enable_secret_extraction = true;
    Arc::new(config)
}

/// An unmodified rustls server: the independent peer of a client engine.
struct Peer {
    connection: rustls::Connection<ServerSide, Tcp>,
    input: VecInput,
    /// The application data that the peer received.
    data: Vec<u8>,
}

impl Peer {
    fn new(config: &Arc<rustls::ServerConfig>) -> Self {
        Self {
            connection: rustls::Connection::<ServerSide, Tcp>::new(Arc::clone(config)).unwrap(),
            input: VecInput::default(),
            data: Vec::new(),
        }
    }

    /// Reads the bytes of the client, and gives the bytes of the answer.
    fn receive(&mut self, mut bytes: &[u8]) -> Vec<u8> {
        while !bytes.is_empty() {
            self.input.read(&mut bytes).unwrap();
        }
        let mut answer = Vec::new();
        let mut handler = self.connection.read_tls(&mut self.input, &mut answer);
        while let Some(payload) = handler.next_payload() {
            self.data.extend_from_slice(payload.unwrap().bytes());
        }
        drop(handler);
        answer
    }

    fn send(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let mut records = Vec::new();
        self.connection
            .write(OutboundPlain::Single(plaintext), &mut records)
            .unwrap();
        records
    }

    /// A KeyUpdate of the peer that asks the client for one.
    fn update(&mut self) -> Vec<u8> {
        let mut records = Vec::new();
        self.connection.refresh_traffic_keys(&mut records).unwrap();
        records
    }

    /// The keys of the peer and their sequence numbers.
    fn keys(self) -> ExtractedSecrets {
        self.connection.dangerous_extract_secrets().unwrap()
    }
}

/// Moves bytes between `client` and `peer` until the client sends nothing, and adds the
/// response body that the client receives to `body`.
fn exchange(client: &mut Connection<Tls<Client>>, peer: &mut Peer, body: &mut Vec<u8>) {
    for _ in 0..1024 {
        drive(client, |_, event| {
            if let ClientEvent::Data(data) = event {
                body.extend_from_slice(data.bytes());
            }
        });
        let mut sent = VecDeque::new();
        take(client, &mut sent, 1);
        if sent.is_empty() {
            return;
        }
        for part in sent {
            let answer = peer.receive(&part);
            if !answer.is_empty() {
                give(client, &answer, Receive::Lent);
            }
        }
    }
    panic!("the client still sends after 1024 rounds");
}

/// One request of `client` and the response of `peer`.
fn round(client: &mut Connection<Tls<Client>>, peer: &mut Peer, body: &mut Vec<u8>) {
    request(client, &[]);
    exchange(client, peer, body);
    let response = peer.send(RESPONSE);
    give(client, &response, Receive::Lent);
    exchange(client, peer, body);
}

#[test]
fn a_p256_only_server_can_request_a_share_on_both_full_and_resumed_handshakes() {
    let server = peer_with(
        CryptoProvider {
            kx_groups: Cow::Owned(vec![rscrypto_rustls::kx_group::SECP256R1]),
            ..rscrypto_rustls::default_provider()
        },
        None,
        0,
    );
    let entropy = Entropy::Seeded(ChaCha20Rng::from_seed([1; ChaCha20Rng::SEED_SIZE]));
    let config = profile_client(Profile::default(), entropy, SESSIONS).unwrap();
    for handshake in [Handshake::Retried, Handshake::ResumedWithRetry] {
        let mut peer = Peer::new(&server);
        let mut client = client(&config, "server.test", TLS);
        let mut body = Vec::new();
        round(&mut client, &mut peer, &mut body);
        assert_eq!(body, BODY);
        let facts = client.parts().0.negotiated().unwrap();
        assert_eq!(
            (facts.group, facts.classical_selection, facts.handshake),
            (Group::SECP256R1, Some(ClassicalSelection::PeerSelected), handshake)
        );
    }
}

#[test]
fn a_certificate_chain_that_fills_its_input_region_moves_to_a_new_one_and_a_larger_one_refuses() {
    let config = client_config(CA, None, VALID, Resumption::Off);
    let limits = Limits {
        input_bytes: RECORD_BYTES_MAX,
        ..TLS
    };
    // The client receives the flight of the peer in records and regions of 1 KiB.
    let receive = |roots, receive| {
        let mut peer = Peer::new(&peer_with(rscrypto_rustls::default_provider(), Some(1024), roots));
        let mut client = client(&config, "server.test", limits);
        drive(&mut client, |_, _| {});
        let mut hello = VecDeque::new();
        take(&mut client, &mut hello, 1);
        for part in peer.receive(&hello[0]).chunks(1024) {
            if matches!(client.wait(), Wait::Ended(_)) {
                break;
            }
            give(&mut client, part, receive);
            drive(&mut client, |_, _| {});
        }
        client
    };
    // The message is smaller than a region, but it does not fit after the ServerHello. So the
    // region is full while rustls keeps the complete records of a part of the message.
    for form in [Receive::Lent, Receive::Host, Receive::Queued] {
        assert!(receive(39, form).parts().0.negotiated().is_some(), "{form:?}");
    }
    let refused = receive(60, Receive::Host).wait();
    assert_matches!(refused, Wait::Ended(Err(error)) if error.kind() == Kind::Overload);
}

#[test]
fn a_key_update_that_the_peer_asks_for_changes_both_keys_over_each_suite() {
    let config = client_config(CA, None, VALID, Resumption::Off);
    for suite in SUITES {
        let mut peer = Peer::new(&peer_config(suite, None));
        let mut client = client(&config, "server.test", TLS);
        let mut body = Vec::new();
        exchange(&mut client, &mut peer, &mut body);
        round(&mut client, &mut peer, &mut body);
        // The peer changes its key and asks for a KeyUpdate. The client answers with its own.
        let update = peer.update();
        give(&mut client, &update, Receive::Lent);
        exchange(&mut client, &mut peer, &mut body);
        // The next response opens with the new key of the peer.
        round(&mut client, &mut peer, &mut body);
        assert_eq!(
            client.wait(),
            Wait::Until {
                blocked: rsnetwork::drive::Blocked::Input,
                deadline: None
            }
        );
        assert_eq!(body, [BODY, BODY].concat(), "{:?}", suite.common.suite);
        assert_eq!(peer.data.windows(6).filter(|bytes| bytes == b"GET / ").count(), 2);
        // The second request is the first record under the new key of the client.
        assert_eq!(peer.keys().rx.0, 1, "{:?}", suite.common.suite);
    }
}

#[test]
fn a_record_of_the_peer_in_two_regions_of_the_host_opens_in_place_over_each_suite() {
    let config = client_config(CA, None, VALID, Resumption::Off);
    for suite in SUITES {
        let mut peer = Peer::new(&peer_config(suite, None));
        let mut client = client(&config, "server.test", TLS);
        let mut body = Vec::new();
        exchange(&mut client, &mut peer, &mut body);
        request(&mut client, &[]);
        exchange(&mut client, &mut peer, &mut body);
        // The response is one record, and each region holds a half of it.
        let response = peer.send(RESPONSE);
        let (first, second) = response.split_at(response.len() / 2);
        give(&mut client, first, Receive::Host);
        exchange(&mut client, &mut peer, &mut body);
        give(&mut client, second, Receive::Host);
        exchange(&mut client, &mut peer, &mut body);
        assert_eq!(body, BODY, "{:?}", suite.common.suite);
        let copied = Copies {
            encrypted: 0,
            ..client.parts().0.copies()
        };
        assert_eq!(copied, Copies::default(), "{:?}", suite.common.suite);
    }
}

#[test]
fn a_key_at_its_record_limit_sends_a_key_update_and_the_connection_keeps_working() {
    let mut peer = Peer::new(&peer_config(TLS13_AES_128_GCM_SHA256, None));
    let limits = Limits {
        key_records_max: 2,
        ..TLS
    };
    let mut client = client(&client_config(CA, None, VALID, Resumption::Off), "server.test", limits);
    let mut body = Vec::new();
    exchange(&mut client, &mut peer, &mut body);
    for _ in 0..3 {
        round(&mut client, &mut peer, &mut body);
    }
    assert_eq!(body, [BODY, BODY, BODY].concat());
    // Each key seals one request and then its KeyUpdate. So the third request is the first record
    // under its key, where one key for each request would make it the third.
    assert_eq!(peer.keys().rx.0, 1);
}

#[test]
fn a_session_ticket_in_several_records_joins_and_resumes_the_next_connection() {
    // Records of at most 64 bytes split each handshake message, also each session ticket.
    let config = peer_config(TLS13_AES_128_GCM_SHA256, Some(64));
    let client_config = client_config(CA, None, VALID, SESSIONS);
    let mut kinds = Vec::new();
    for _ in 0..2 {
        let mut peer = Peer::new(&config);
        let mut client = client(&client_config, "server.test", TLS);
        let mut body = Vec::new();
        exchange(&mut client, &mut peer, &mut body);
        round(&mut client, &mut peer, &mut body);
        assert_eq!(body, BODY);
        let tls = client.parts().0;
        let facts = tls.negotiated().unwrap();
        assert_eq!(facts.cipher_suite.to_string(), "TLS_AES_128_GCM_SHA256");
        kinds.push(facts.handshake);
        assert!(tls.copies().handshake > 0);
    }
    assert_eq!(kinds, [Handshake::Full, Handshake::Resumed]);
}

/// The AES-128-GCM key of one direction of the peer, and the sequence number of its next record:
/// an opener and sealer of the test, with no code of the crate.
struct Keys {
    cipher: Aes128Gcm,
    iv: [u8; 12],
    seq: u64,
}

impl Keys {
    fn new((seq, secrets): &(u64, ConnectionTrafficSecrets)) -> Self {
        let ConnectionTrafficSecrets::Aes128Gcm { key, iv } = secrets else {
            panic!("the peer has one suite");
        };
        Self {
            cipher: Aes128Gcm::new(&Aes128GcmKey::from_bytes(key.as_ref().try_into().unwrap())),
            iv: iv.as_ref().try_into().unwrap(),
            seq: *seq,
        }
    }

    fn nonce(&mut self) -> Nonce96 {
        let mut nonce = self.iv;
        for (byte, seq) in nonce[4..].iter_mut().zip(self.seq.to_be_bytes()) {
            *byte ^= seq;
        }
        self.seq += 1;
        Nonce96::from_bytes(nonce)
    }

    /// A protected record of the inner content type `kind` (RFC 8446, section 5.2).
    fn seal(&mut self, kind: u8, content: &[u8]) -> Vec<u8> {
        let mut inner = [content, &[kind]].concat();
        let [high, low] = u16::try_from(inner.len() + 16).unwrap().to_be_bytes();
        let header = [23, 3, 3, high, low];
        let nonce = self.nonce();
        let tag = self.cipher.encrypt_in_place(&nonce, &header, &mut inner).unwrap();
        [&header[..], &inner, tag.as_ref()].concat()
    }

    /// The inner plaintext of one protected record: its content and its type.
    fn open(&mut self, record: &[u8]) -> Vec<u8> {
        let (header, rest) = record.split_at(5);
        let (text, tag) = rest.split_at(rest.len() - 16);
        let mut text = text.to_vec();
        let nonce = self.nonce();
        let tag = Aes128Gcm::tag_from_slice(tag).unwrap();
        self.cipher.decrypt_in_place(&nonce, header, &mut text, &tag).unwrap();
        text
    }
}

/// Makes a record that the protocol refuses, with the keys of the peer.
type Bad = fn(&mut Keys) -> Vec<u8>;

#[test]
fn a_long_record_a_wrong_tag_or_an_unknown_content_type_ends_with_malformed_and_its_alert() {
    let config = client_config(CA, None, VALID, Resumption::Off);
    let cases: [(Bad, &str, u8); 3] = [
        // 2^14 + 257 bytes after the header: one more than the protocol allows.
        (
            |_| vec![23, 3, 3, 0x41, 0x01],
            "a TLS record is longer than the protocol allows",
            22,
        ),
        (
            |keys| {
                let mut record = keys.seal(23, b"data");
                *record.last_mut().unwrap() ^= 1;
                record
            },
            "a TLS record failed its authentication",
            20,
        ),
        (
            |keys| keys.seal(0x63, b"data"),
            "a TLS record has an unknown content type",
            10,
        ),
    ];
    for (record, reason, alert) in cases {
        let mut peer = Peer::new(&peer_config(TLS13_AES_128_GCM_SHA256, None));
        let mut client = client(&config, "server.test", TLS);
        exchange(&mut client, &mut peer, &mut Vec::new());
        let secrets = peer.keys();
        let (mut tx, mut rx) = (Keys::new(&secrets.tx), Keys::new(&secrets.rx));
        give(&mut client, &record(&mut tx), Receive::Lent);
        drive(&mut client, |_, _| {});
        let Wait::Ended(Err(error)) = client.wait() else {
            panic!("the client did not end: {:?}", client.wait());
        };
        assert_eq!((error.kind(), error.reason()), (Kind::Malformed, reason));
        let mut sent = VecDeque::new();
        take(&mut client, &mut sent, 1);
        let sent: Vec<u8> = sent.into_iter().flatten().collect();
        // A fatal alert, and then the alert content type.
        assert_eq!(rx.open(&sent), [2, alert, 21], "{reason}");
    }
}
