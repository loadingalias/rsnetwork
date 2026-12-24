//! The default trust profile: the anchors of the operating system, read as data, verify a public
//! certificate chain with no network request. `trust/` holds one recorded TLS 1.3 handshake with a
//! public server. The client draws from one seed, so its ClientHello is the recorded one, and the
//! recorded server flight completes its handshake offline. `trust/run.sh` runs these tests on Linux
//! in a network namespace with no interface, and again after the host distrusts the root.
#![cfg(feature = "os-entropy")]

use core::net::{IpAddr, Ipv4Addr, SocketAddr};
use core::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rsnetwork::buffer::{Backing, Buffer as _};
use rsnetwork::drive::{Ecn, Endpoint, Inbound, Kind, Outbound, TurnLimits};
use rsnetwork::h1::{BodyLimits, Client, Limits as HeadLimits};
use rsnetwork::host::{Connection, Io as _, Wait};
use rsnetwork::tls::{
    Anchors, CertificateDer, ChaCha20Rng, ClientConfig, ClientOptions, Entropy, Limits, PemObject as _, Resumption,
    Source, Tls, Trust, Verifier,
};

#[expect(dead_code, reason = "each test file uses some of the fixtures")]
mod fixtures;
use fixtures::{At, budget, clock, own_regions};

/// The server of the recorded handshake.
const NAME: &str = "crates.io";
/// The seed of the client of the recorded handshake.
const SEED: [u8; ChaCha20Rng::SEED_SIZE] = [0x6e; ChaCha20Rng::SEED_SIZE];
/// The time of the recording, inside the validity of the recorded chain.
const RECORDED: u64 = 1_797_224_167;
const CLIENT_HELLO: &[u8] = include_bytes!("trust/client-hello.bin");
const SERVER_FLIGHT: &[u8] = include_bytes!("trust/server-flight.bin");
/// The root of the recorded chain: GlobalSign Root CA - R3, SHA-256
/// `cbb522d7b7f127ad6a0113865bdf1cd4102e7d0759af635a7cf4720dc963c53b`.
const ROOT: &[u8] = include_bytes!("trust/root.pem");
/// A test root that signs no certificate of the recorded chain: `tls/ca.der`.
const TEST_CA: &[u8] = include_bytes!("trust/test-ca.pem");

const TURN: TurnLimits = TurnLimits {
    bytes: 1 << 20,
    frames: 1 << 10,
    visits: 1 << 12,
};

const ENDPOINT: Endpoint = Endpoint {
    peer: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 443),
    local: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)), 50_000),
    ecn: Ecn::NotEct,
    segment: None,
};

/// A client of `NAME` that draws from `SEED`, at the time `now`.
fn client(trust: Trust<'_>, now: u64) -> Connection<Tls<Client>> {
    let budget = budget();
    let config = ClientConfig::new(ClientOptions {
        profile: Default::default(),
        trust,
        identity: None,
        protocols: &[b"http/1.1"],
        resumption: Resumption::Off,
        budget: &budget,
        clock: Arc::new(At(now)),
        entropy: Entropy::Seeded(ChaCha20Rng::from_seed(SEED)),
        diagnostics: Default::default(),
    })
    .unwrap();
    let queue = NonZeroUsize::new(16).unwrap();
    let queues = || {
        (
            Inbound::new(queue, &budget).unwrap(),
            Outbound::new(queue, &budget).unwrap(),
        )
    };
    let head = HeadLimits {
        head_bytes: 1024,
        fields: 16,
        name_bytes: 64,
        value_bytes: 256,
    };
    let body = BodyLimits {
        body_bytes: 1024,
        drain_bytes: 1024,
        extension_bytes: 64,
        trailer_bytes: 256,
        trailer_fields: 4,
    };
    let (inbound, outbound) = queues();
    let engine = Client::new(head, body, TURN, &outbound, &budget).unwrap();
    let limits = Limits {
        input_bytes: 32 * 1024,
        key_records_max: u64::MAX,
        turn: TURN,
    };
    let tls = Tls::client(&config, NAME, engine, (inbound, outbound), limits, &budget).unwrap();
    let (inbound, outbound) = queues();
    Connection::new(tls, inbound, outbound, Some(clock())).unwrap()
}

/// Drives `client` until it waits, and gives the bytes that it sends.
fn sent(client: &mut Connection<Tls<Client>>) -> Vec<u8> {
    let now = Some(rsnetwork::time::Instant::new(clock(), 0));
    for _ in 0..64 {
        if client.drive(now).unwrap().is_none() && client.wait() != Wait::Now {
            break;
        }
    }
    let mut bytes = Vec::new();
    while let Some(output) = client.output(&mut own_regions()) {
        bytes.extend_from_slice(output.region.bytes());
        client.ack(output.id, output.region.bytes().len()).unwrap();
    }
    bytes
}

/// Replays the recorded handshake under `trust`: the source of the anchors that verified the
/// chain (`None` for the roots of the configuration), or the kind and the reason of the refusal. No
/// profile here is host trust, and no failure selects it.
fn replay(trust: Trust<'_>) -> Result<Option<Source>, (Kind, &'static str)> {
    let mut client = client(trust, RECORDED);
    assert_eq!(
        sent(&mut client),
        CLIENT_HELLO,
        "the ClientHello changed, so the recorded flight does not answer it: run `record_a_public_handshake`"
    );
    client
        .received(Backing::from(SERVER_FLIGHT.to_vec()), ENDPOINT, 1 << 20)
        .unwrap();
    sent(&mut client);
    if let Wait::Ended(Err(error)) = client.wait() {
        return Err((error.kind(), error.reason()));
    }
    let negotiated = client.parts().0.negotiated().expect("the handshake completed");
    Ok(match negotiated.peer.expect("the server authenticated").trust {
        Verifier::Roots => None,
        Verifier::System(source) => Some(source.clone()),
        Verifier::Host(service) => panic!("{service:?} verified a chain that it was not selected for"),
    })
}

/// Sets the trust variables of OpenSSL for this test process.
#[expect(
    unsafe_code,
    reason = "nextest runs each test in a process of its own, and no other thread of it reads the environment"
)]
fn environment(file: Option<&Path>, directory: Option<&Path>) {
    for (name, value) in [("SSL_CERT_FILE", file), ("SSL_CERT_DIR", directory)] {
        // SAFETY: the reason of the `expect` above.
        unsafe {
            match value {
                Some(value) => std::env::set_var(name, value),
                None => std::env::remove_var(name),
            }
        }
    }
}

/// The certificate of a PEM fixture.
fn certificate(pem: &[u8]) -> CertificateDer<'static> {
    CertificateDer::from_pem_slice(pem).unwrap()
}

/// Two roots in a directory that only this test owns.
fn certificates(root: &str) -> impl core::ops::Deref<Target = PathBuf> {
    let base = Path::new(env!("CARGO_TARGET_TMPDIR"));
    std::fs::create_dir_all(base).unwrap();
    let path = base.join(format!("trust-{}", std::process::id()));
    std::fs::create_dir(&path).unwrap();
    let directory = core::mem::DropGuard::new(path, |path| std::fs::remove_dir_all(path).unwrap());
    std::fs::write(directory.join(root), ROOT).unwrap();
    std::fs::write(directory.join("test.pem"), TEST_CA).unwrap();
    directory
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
#[test]
#[cfg_attr(target_os = "windows", ignore = "the recorded root must be in the local ROOT store")]
fn the_system_anchors_verify_a_recorded_public_chain() {
    environment(None, None);
    let anchors = Anchors::system().unwrap();
    let source = replay(Trust::System(&anchors)).unwrap();
    #[cfg(target_os = "linux")]
    std::assert_matches!(source, Some(Source::Bundle(_)));
    #[cfg(target_os = "macos")]
    assert_eq!(source, Some(Source::MacOS));
    #[cfg(target_os = "windows")]
    assert_eq!(source, Some(Source::Windows));
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
#[test]
#[ignore = "needs a system trust store that distrusts the root of the recording"]
fn a_distrusted_system_root_verifies_no_chain() {
    environment(None, None);
    let anchors = Anchors::system().unwrap();
    assert_eq!(
        replay(Trust::System(&anchors)),
        Err((Kind::Trust, "the peer certificate chain reaches no trusted root"))
    );
}

#[test]
fn explicit_roots_replace_the_anchors_of_the_system() {
    assert_eq!(replay(Trust::Roots(&[certificate(ROOT)])), Ok(None));
    assert_eq!(
        replay(Trust::Roots(&[certificate(TEST_CA)])),
        Err((Kind::Trust, "the peer certificate chain reaches no trusted root"))
    );
}

#[test]
fn ssl_cert_file_replaces_the_anchors_of_the_system_with_no_fallback() {
    let directory = certificates("root.pem");
    let path = directory.join("root.pem");
    environment(Some(&path), None);
    let anchors = Anchors::system().unwrap();
    let source = Source::Environment {
        file: Some(path),
        directories: Vec::new(),
    };
    assert_eq!((anchors.source(), anchors.count()), (&source, 1));
    assert_eq!(replay(Trust::System(&anchors)), Ok(Some(source)));

    // The bundle of the distribution holds the recorded root, but a chain to it now refuses.
    environment(Some(&directory.join("test.pem")), None);
    let anchors = Anchors::system().unwrap();
    assert_eq!(
        replay(Trust::System(&anchors)),
        Err((Kind::Trust, "the peer certificate chain reaches no trusted root"))
    );
}

#[test]
fn ssl_cert_dir_gives_the_files_with_hashed_names() {
    // OpenSSL finds the root by its hash and skips test.pem.
    let directory = certificates("062cdee6.0");
    environment(None, Some(&directory));
    let anchors = Anchors::system().unwrap();
    assert_eq!(anchors.count(), 1);
    assert_eq!(
        replay(Trust::System(&anchors)),
        Ok(Some(Source::Environment {
            file: None,
            directories: vec![directory.to_path_buf()]
        }))
    );
}

#[cfg(unix)]
#[test]
fn a_trust_file_with_no_end_stops_at_its_bound() {
    environment(Some(Path::new("/dev/zero")), None);
    assert_eq!(Anchors::system().unwrap_err().kind(), Kind::Overload);
}

/// Records the handshake of `trust/` again, from the network. Run it when the ClientHello of
/// rustls changes: with `SSL_CERT_FILE` set to a bundle that holds the root of the server, run
/// `cargo xtask test -E 'test(record_a_public_handshake)' --run-ignored only`, and set `RECORDED`
/// to the time that it prints.
#[test]
#[ignore = "records the fixture from the network"]
fn record_a_public_handshake() {
    use std::io::{Read as _, Write as _};

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let anchors = Anchors::system().unwrap();
    let mut client = client(Trust::System(&anchors), now);
    let mut socket = std::net::TcpStream::connect((NAME, 443)).unwrap();
    socket
        .set_read_timeout(Some(core::time::Duration::from_secs(10)))
        .unwrap();
    let hello = sent(&mut client);
    socket.write_all(&hello).unwrap();
    let mut flight = Vec::new();
    while client.parts().0.negotiated().is_none() {
        if let Wait::Ended(end) = client.wait() {
            panic!("the handshake ended: {end:?}");
        }
        let mut part = [0; 16 * 1024];
        let read = socket.read(&mut part).unwrap();
        assert_ne!(read, 0, "the server closed the connection");
        flight.extend_from_slice(&part[..read]);
        client
            .received(Backing::from(part[..read].to_vec()), ENDPOINT, 1 << 20)
            .unwrap();
        sent(&mut client);
    }
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/trust");
    std::fs::write(directory.join("client-hello.bin"), hello).unwrap();
    std::fs::write(directory.join("server-flight.bin"), flight).unwrap();
    println!("RECORDED = {now}");
}
