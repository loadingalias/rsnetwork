//! The exporter of an established TLS connection (N501), on the public API only. An integration
//! binds a proof of possession to one connection and one authentication instance, as a native
//! session profile does: the client derives the proof and sends it over the connection, and the
//! server derives the proof that it expects on its own end. The test is the binding of both ends.
#![cfg(feature = "os-entropy")]

#[expect(dead_code, reason = "the exporter case uses only a QUIC pair after its handshake")]
mod quic_path;

/// The datagrams of the QUIC pair move in memory.
type Net = quic_path::Memory;

use core::alloc::Layout;
use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use core::time::Duration;
use std::assert_matches;
use std::sync::Arc;

use rsnetwork::body::{Outcome, Part};
use rsnetwork::buffer::{Buffer as _, Lease, Pool};
use rsnetwork::capacity::Budget;
use rsnetwork::client::{self, Http1};
use rsnetwork::drive::{Ecn, Endpoint, Kind, Received, TurnLimits};
use rsnetwork::h1::{self, BodyLimits};
use rsnetwork::h2;
use rsnetwork::host::Io as _;
use rsnetwork::time::{ClockDomain, Instant, Suspend};
use rsnetwork::tls::{
    CertificateDer, ClientConfig, ClientOptions, Closure, EXPORT_CONTEXT_MAX, EXPORT_LABEL_MAX, EXPORT_OUTPUT_MAX,
    Entropy, ExportError, Handshake, Identity, Limits, PrivateKeyDer, RESERVED_LABEL_PREFIX, Resumption, ServerConfig,
    ServerOptions, Stream, StreamLimits, TimeProvider, UnixTime,
};

const CA: &[u8] = include_bytes!("tls/ca.der");
const SERVER: (&[u8], &[u8]) = (include_bytes!("tls/server.der"), include_bytes!("tls/server.key.der"));

/// 2027-01-01, inside the validity of each test certificate.
const VALID: u64 = 1_798_761_600;

const LIMITS: StreamLimits = StreamLimits {
    tls: Limits {
        input_bytes: 32 * 1024,
        key_records_max: u64::MAX,
        turn: TurnLimits {
            bytes: 1 << 20,
            frames: 1 << 10,
            visits: 1 << 12,
        },
    },
    queue: NonZeroUsize::new(16).unwrap(),
    handshake_timeout: Some(Duration::from_secs(5)),
};

const ENDPOINT: Endpoint = Endpoint {
    peer: core::net::SocketAddr::new(core::net::IpAddr::V4(core::net::Ipv4Addr::LOCALHOST), 50_000),
    local: core::net::SocketAddr::new(core::net::IpAddr::V4(core::net::Ipv4Addr::LOCALHOST), 5432),
    ecn: Ecn::NotEct,
    segment: None,
};

/// The label of the proofs of possession of this integration.
const LABEL: &[u8] = b"EXPERIMENTAL-example-possession";

/// A proof of possession: 32 bytes of exporter material.
type Proof = [u8; 32];

/// A wall clock that stays at one time.
#[derive(Debug)]
struct At(u64);

impl TimeProvider for At {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::from_secs(self.0)))
    }
}

fn clock() -> ClockDomain {
    ClockDomain::new(1, Suspend::Pauses)
}

fn now() -> Instant {
    Instant::new(clock(), 0)
}

fn budget() -> Budget {
    Budget::new(NonZeroU64::new(1 << 24).unwrap())
}

/// The configurations of a client and of a server, with `resumption`.
fn configs(resumption: Resumption) -> (ClientConfig, ServerConfig) {
    let roots = [CertificateDer::from(CA.to_vec())];
    let client = ClientConfig::new(ClientOptions {
        roots: &roots,
        identity: None,
        protocols: &[b"example"],
        resumption,
        budget: &budget(),
        clock: Arc::new(At(VALID)),
        entropy: Entropy::System,
    })
    .unwrap();
    let (chain, key) = SERVER;
    let server = ServerConfig::new(ServerOptions {
        identity: Identity {
            chain: vec![CertificateDer::from(chain.to_vec())],
            key: PrivateKeyDer::try_from(key.to_vec()).unwrap(),
        },
        client_roots: None,
        protocols: &[b"example"],
        resumption,
        budget: &budget(),
        clock: Arc::new(At(VALID)),
        entropy: Entropy::System,
    })
    .unwrap();
    (client, server)
}

/// A connection from `client` to `server`, after its handshake.
fn connect((client, server): &(ClientConfig, ServerConfig)) -> (Stream, Stream) {
    let mut pair = (
        Stream::connect(client, "server.test", LIMITS, clock(), &budget()).unwrap(),
        Stream::accept(server, LIMITS, clock(), &budget()).unwrap(),
    );
    run(&mut pair);
    assert!(pair.0.negotiated().is_some(), "the handshake completed");
    pair
}

/// The transport accepts each output of `from`, and gives it to `to`. Gives whether a byte moved.
fn carry(from: &mut Stream, to: &mut Stream) -> bool {
    let mut moved = false;
    while let Some(output) = from.output(&mut own_regions()) {
        let received = Received {
            region: Lease::from(output.region.bytes().to_vec()),
            endpoint: ENDPOINT,
            capacity: 1 << 20,
        };
        assert!(to.receive(received).is_ok(), "the stream takes the bytes");
        from.ack(output.id, output.region.initialized()).unwrap();
        moved = true;
    }
    moved
}

/// Drives both ends and moves their bytes until no byte moves.
fn run((client, server): &mut (Stream, Stream)) {
    for _ in 0..16 {
        client.drive(now()).unwrap();
        server.drive(now()).unwrap();
        if !carry(client, server) & !carry(server, client) {
            return;
        }
    }
    panic!("the transport still moves bytes after 16 rounds");
}

/// The context of one authentication instance, which the verifier names: its purpose and its
/// number. Each instance is fresh.
fn context(purpose: &[u8], instance: u64) -> Vec<u8> {
    [purpose, b" ", &instance.to_be_bytes()].concat()
}

/// The proof of possession of `stream` for `context`.
fn prove(stream: &Stream, context: &[u8]) -> Proof {
    let mut proof = [0; 32];
    stream.export(LABEL, context, &mut proof).unwrap();
    proof
}

/// The client sends `proof` over the connection, and the server reads it.
fn send(pair: &mut (Stream, Stream), proof: Proof) -> Vec<u8> {
    pair.0.write(&Lease::from(proof.to_vec()), now()).unwrap();
    run(pair);
    let mut received = Vec::new();
    while let Some(Part::Data(data)) = pair.1.next(now()).unwrap() {
        received.extend_from_slice(data.bytes());
    }
    received
}

/// A pool whose one slot holds no TLS record, so a TLS connection uses input regions and output
/// of its own.
fn own_regions() -> Pool {
    Pool::new(
        &Budget::new(NonZeroU64::new(1 << 10).unwrap()),
        NonZeroU32::MIN,
        Layout::new::<u8>(),
    )
    .unwrap()
}

#[test]
fn a_proof_binds_one_connection_and_one_authentication_instance() {
    let configs = configs(Resumption::Off);
    let mut first = connect(&configs);
    let initial = context(b"initial", 1);
    let proof = prove(&first.0, &initial);
    // The server derives the proof that it expects on its own end of the same connection.
    let received = send(&mut first, proof);
    assert_eq!(received, prove(&first.1, &initial));
    // A proof does not verify for another context, or for the renewal of the instance.
    assert_ne!(received, prove(&first.1, &context(b"other audience", 1)));
    assert_ne!(received, prove(&first.1, &context(b"renewal", 2)));
    // A second connection between the same client and the same server expects other bytes.
    let second = connect(&configs);
    assert_ne!(received, prove(&second.1, &initial));
    assert_eq!(prove(&second.0, &initial), prove(&second.1, &initial));
}

/// A proof binds its transport too (N514). A QUIC connection and a TLS connection over TCP
/// between the same client and server expect other bytes, so a proof of one does not verify on
/// the other one.
#[test]
fn a_proof_of_a_tls_connection_does_not_verify_on_a_quic_connection() {
    let tls = connect(&configs(Resumption::Off));
    let quic = quic_path::Pair::with(quic_path::Setup::default());
    let initial = context(b"initial", 1);
    let mut expected = [0; 32];
    quic.server.export(LABEL, &initial, &mut expected).unwrap();
    let mut proof = [0; 32];
    quic.client.export(LABEL, &initial, &mut proof).unwrap();
    assert_eq!(proof, expected, "both ends of the QUIC connection");
    assert_ne!(prove(&tls.0, &initial), expected);
}

#[test]
fn a_resumed_connection_derives_from_its_own_regular_exporter() {
    let configs = configs(Resumption::Process(NonZeroUsize::new(4).unwrap()));
    let full = connect(&configs);
    let resumed = connect(&configs);
    assert_eq!(resumed.0.negotiated().unwrap().handshake, Handshake::Resumed);
    // 0-RTT is off, so the early exporter has no secret: both ends derive from the regular one.
    let initial = context(b"initial", 1);
    assert_eq!(prove(&resumed.0, &initial), prove(&resumed.1, &initial));
    assert_ne!(prove(&resumed.1, &initial), prove(&full.1, &initial));
}

#[test]
fn each_argument_outside_its_limit_refuses_with_its_name_and_leaves_zeros() {
    let (client, server) = connect(&configs(Resumption::Off));
    let long = vec![b'x'; EXPORT_LABEL_MAX + 1];
    let reserved = [RESERVED_LABEL_PREFIX, b"channel"].concat();
    let context = vec![0; EXPORT_CONTEXT_MAX + 1];
    let mut output = [0xff; 32];
    for (label, context, error) in [
        (&b""[..], &b""[..], ExportError::Label),
        (&long, b"", ExportError::Label),
        (&reserved, b"", ExportError::Label),
        (LABEL, &context, ExportError::Context),
    ] {
        assert_eq!(client.export(label, context, &mut output), Err(error));
        assert_eq!(output, [0; 32], "a refusal leaves no material");
    }
    assert_eq!(client.export(LABEL, b"", &mut []), Err(ExportError::Length));
    let mut longest = vec![0; EXPORT_OUTPUT_MAX + 1];
    assert_eq!(client.export(LABEL, b"", &mut longest), Err(ExportError::Length));
    // The limits themselves are inside the profile, and both ends agree at them.
    let label = vec![b'x'; EXPORT_LABEL_MAX];
    let context = vec![0; EXPORT_CONTEXT_MAX];
    let (mut near, mut far) = (vec![0; EXPORT_OUTPUT_MAX], vec![0; EXPORT_OUTPUT_MAX]);
    client.export(&label, &context, &mut near).unwrap();
    server.export(&label, &context, &mut far).unwrap();
    assert_eq!(near, far);
}

/// A client sends its proof and closes: the server reads the proof and then the `close_notify`.
/// The server did not close, and it can still answer on the connection, so it derives the proof
/// that it expects after that clean end. After an end with no `close_notify`, no byte can go on
/// the connection, and the derivation refuses. After its own close, the server refuses too.
#[test]
fn a_derivation_goes_on_after_the_clean_end_of_the_peer_and_refuses_after_a_cut() {
    let configs = configs(Resumption::Off);
    let initial = context(b"initial", 1);
    let mut output = [0; 32];

    let mut pair = connect(&configs);
    let proof = prove(&pair.0, &initial);
    pair.0.write(&Lease::from(proof.to_vec()), now()).unwrap();
    pair.0.close(now()).unwrap();
    run(&mut pair);
    let mut received = Vec::new();
    let end = loop {
        match pair.1.next(now()).unwrap() {
            Some(Part::Data(data)) => received.extend_from_slice(data.bytes()),
            other => break other,
        }
    };
    assert_matches!(end, Some(Part::End(Outcome::Complete(None))));
    assert_eq!(pair.1.closure(), Some(Closure::Notified));
    assert_eq!(
        received,
        prove(&pair.1, &initial),
        "the server verifies after the clean end"
    );
    pair.1.close(now()).unwrap();
    assert_eq!(pair.1.export(LABEL, b"", &mut output), Err(ExportError::Closed));

    // The transport ends with no `close_notify`.
    let mut cut = connect(&configs);
    cut.1.end_input();
    cut.1.drive(now()).unwrap();
    assert_eq!(cut.1.closure(), Some(Closure::Unnotified));
    assert_eq!(cut.1.export(LABEL, b"", &mut output), Err(ExportError::Closed));
}

/// The check of rsauthnz A407 (EXPORT-AFTER-CLOSE). A client derives its proof, sends it, and ends
/// only its own bytes with `close_notify`: it still reads. The server reads the proof to that
/// clean end, derives the proof that it expects, and sends its reply on the same connection.
/// The client reads the reply to the clean end of the server. An end that ended its bytes sends
/// no more, so it writes and derives no more.
#[test]
fn a_client_ends_its_bytes_and_reads_the_reply_of_a_server_that_derives_after_that_end() {
    let initial = context(b"initial", 1);
    let mut output = [0; 32];
    let mut pair = connect(&configs(Resumption::Off));
    let reference = prove(&pair.0, &initial);
    pair.0.write(&Lease::from(reference.to_vec()), now()).unwrap();
    pair.0.finish(now()).unwrap();
    assert_eq!(
        pair.0.write(&Lease::from(vec![0]), now()).unwrap_err().kind(),
        Kind::Misuse
    );
    assert_eq!(pair.0.export(LABEL, &initial, &mut output), Err(ExportError::Closed));
    run(&mut pair);

    // Each byte of `from` until its end, and the outcome of that end.
    fn read(from: &mut Stream) -> (Vec<u8>, Option<Part>) {
        let mut bytes = Vec::new();
        loop {
            match from.next(now()).unwrap() {
                Some(Part::Data(data)) => bytes.extend_from_slice(data.bytes()),
                end => return (bytes, end),
            }
        }
    }
    let (proof, end) = read(&mut pair.1);
    assert_matches!(end, Some(Part::End(Outcome::Complete(None))));
    assert_eq!(
        proof,
        prove(&pair.1, &initial),
        "the server derives after the end of the client"
    );
    pair.1.write(&Lease::from(b"accepted".to_vec()), now()).unwrap();
    pair.1.close(now()).unwrap();
    run(&mut pair);

    let (reply, end) = read(&mut pair.0);
    assert_eq!(reply, b"accepted");
    assert_matches!(end, Some(Part::End(Outcome::Complete(None))));
    // The close of the client sends no second `close_notify`, and both ends release with no error.
    pair.0.close(now()).unwrap();
    assert!(pair.0.output(&mut own_regions()).is_none(), "one close_notify");
    run(&mut pair);
    assert_eq!((pair.0.release(), pair.1.release()), (Some(Ok(())), Some(Ok(()))));
}

#[test]
fn a_derivation_refuses_before_the_handshake_after_the_end_and_with_no_tls() {
    let (client, server) = configs(Resumption::Off);
    let mut output = [0; 32];
    let early = Stream::connect(&client, "server.test", LIMITS, clock(), &budget()).unwrap();
    assert_eq!(early.export(LABEL, b"", &mut output), Err(ExportError::Handshake));

    // A close of this end, and a reset of the transport.
    let mut pair = connect(&(client, server));
    pair.0.close(now()).unwrap();
    assert_eq!(pair.0.export(LABEL, b"", &mut output), Err(ExportError::Closed));
    pair.1.reset();
    assert_eq!(pair.1.export(LABEL, b"", &mut output), Err(ExportError::Closed));

    // An HTTP connection over TCP has no TLS.
    let limits = client::Limits {
        head: h1::Limits {
            head_bytes: 1024,
            fields: 16,
            name_bytes: 64,
            value_bytes: 256,
        },
        h2: h2::Limits {
            settings: h2::Settings::INITIAL,
            work: 64 * 1024,
            encoder_table_bytes: 4096,
            connection_window: 1 << 20,
        },
        body: BodyLimits {
            body_bytes: 1 << 20,
            drain_bytes: 64,
            extension_bytes: 64,
            trailer_bytes: 256,
            trailer_fields: 4,
        },
        turn: LIMITS.tls.turn,
        queue: LIMITS.queue,
    };
    let plain = Http1::plain(limits, clock(), &budget()).unwrap();
    assert_matches!(plain.export(LABEL, b"", &mut output), Err(ExportError::Unavailable));
}
