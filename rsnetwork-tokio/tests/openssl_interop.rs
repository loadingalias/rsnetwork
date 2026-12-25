//! Qualifies the TLS key-exchange profiles and Encrypted Client Hello against an independent OpenSSL
//! peer.
#![cfg(test)]

#[expect(dead_code, reason = "this peer uses only the TLS fixtures")]
mod support;

use core::mem::DropGuard;
use core::net::SocketAddr;
use core::num::NonZeroUsize;
use core::time::Duration;
use std::io::{BufRead as _, BufReader, Read as _};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Instant;

use rsnetwork::drive::{Error, Kind};
use rsnetwork::tls::{
    self, Authentication, ClassicalSelection, ClientConfig, EchConfigListBytes, Group, Handshake, KeyExchangeProfile,
    PemObject as _, StreamLimits,
};
use rsnetwork_tokio::{Clock, tls::Stream};
use support::PATIENCE;
use tokio::net::TcpStream;

const LIMITS: StreamLimits = StreamLimits {
    tls: support::TLS,
    queue: NonZeroUsize::new(16).unwrap(),
    handshake_timeout: Some(PATIENCE),
};

fn openssl(command: &str) -> Command {
    let mut peer = Command::new("openssl");
    peer.current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/tls"))
        .arg(command)
        .stdin(Stdio::null());
    peer
}

type Peer = DropGuard<Child, fn(Child)>;

fn start(command: &mut Command) -> Peer {
    DropGuard::new(command.spawn().unwrap(), |mut child| {
        drop(child.kill());
        drop(child.wait());
    })
}

fn finished(peer: &mut Child) {
    let end = Instant::now() + PATIENCE;
    loop {
        if let Some(status) = peer.try_wait().unwrap() {
            assert!(status.success(), "OpenSSL exited with {status}");
            return;
        }
        assert!(Instant::now() < end, "OpenSSL did not exit");
        thread::sleep(Duration::from_millis(10));
    }
}

/// Let OpenSSL bind an ephemeral port. A readiness connection would consume one of its handshakes.
/// The server takes the options `more` too.
fn server(groups: &str, connections: &str, more: &[&str]) -> (Peer, SocketAddr) {
    let mut peer = start(
        openssl("s_server")
            .args([
                "-accept",
                "127.0.0.1:0",
                "-cert",
                "server.der",
                "-key",
                "server.key.der",
                "-tls1_3",
                "-serverpref",
                "-groups",
                groups,
                "-naccept",
                connections,
                "-www",
            ])
            .args(more)
            .stdout(Stdio::piped()),
    );
    let stdout = peer.stdout.take().unwrap();
    let (ready, wait) = mpsc::sync_channel(1);
    let reader = thread::spawn(move || {
        let mut pipe = BufReader::new(stdout);
        let address = (&mut pipe)
            .take(4096)
            .lines()
            .map_while(Result::ok)
            .find_map(|line| line.strip_prefix("ACCEPT ")?.parse::<SocketAddr>().ok());
        drop(ready.send((address, pipe.into_inner())));
    });
    let (address, stdout) = wait
        .recv_timeout(PATIENCE)
        .expect("OpenSSL must report its listening address");
    reader.join().unwrap();
    peer.stdout = Some(stdout);
    (peer, address.expect("an OpenSSL ACCEPT line"))
}

/// The key exchange of a connection, and whether the server accepted Encrypted Client Hello.
type Facts = ((Group, Option<ClassicalSelection>, Handshake), bool);

fn client(profile: KeyExchangeProfile) -> ClientConfig {
    support::client_with(&[b"http/1.1"], profile)
}

async fn connect(address: SocketAddr, config: &ClientConfig) -> Result<Facts, Error> {
    let memory = support::budget();
    let core = tls::Stream::connect(config, "server.test", LIMITS, Clock.domain(), &memory)?;
    let tcp = TcpStream::connect(address).await.unwrap();
    let mut stream = Stream::new(core, tcp, support::pools(&memory)).unwrap();
    let facts = stream.handshake().await?;
    assert_eq!(facts.peer.unwrap().authentication, Authentication::EcdsaP256);
    let result = (
        (facts.group, facts.classical_selection, facts.handshake),
        facts.ech_accepted,
    );
    stream.close().await?;
    Ok(result)
}

async fn accept(groups: &str) -> (Group, Option<ClassicalSelection>, Handshake) {
    let (listener, address) = support::listener().await;
    let mut peer = start(
        openssl("s_client")
            .args([
                "-connect",
                &address.to_string(),
                "-tls1_3",
                "-groups",
                groups,
                "-servername",
                "server.test",
                "-verify_hostname",
                "server.test",
                "-verify_return_error",
                "-CAstore",
                "ca.der",
                "-no-CAfile",
                "-no-CApath",
                "-attime",
                "1798761600",
                "-brief",
            ])
            .stdout(Stdio::null()),
    );
    let (tcp, _) = tokio::time::timeout(PATIENCE, listener.accept())
        .await
        .unwrap()
        .unwrap();
    let memory = support::budget();
    let core = tls::Stream::accept(&support::server_config(), LIMITS, Clock.domain(), &memory).unwrap();
    let mut stream = Stream::new(core, tcp, support::pools(&memory)).unwrap();
    let facts = stream.handshake().await.unwrap();
    let result = (facts.group, facts.classical_selection, facts.handshake);
    stream.close().await.unwrap();
    finished(&mut peer);
    result
}

/// The key exchange of a default client with a server that has P-256 only.
const RETRIED: (Group, Option<ClassicalSelection>, Handshake) = (
    Group::SECP256R1,
    Some(ClassicalSelection::PeerSelected),
    Handshake::Retried,
);

#[test]
#[ignore = "run separately on the Ubuntu 26.04 OpenSSL interop host"]
fn openssl_selects_classical_from_a_hybrid_offer_and_retries_for_the_missing_hybrid_share() {
    use KeyExchangeProfile::{Classical, Default, Strict};
    let version = openssl("version").output().unwrap();
    assert!(version.status.success());
    println!("{}", core::str::from_utf8(&version.stdout).unwrap().trim_end());
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            // Each slash starts a lower preference group in OpenSSL. Both groups stay enabled.
            let (mut peer, address) = server("X25519/X25519MLKEM768", "3", &[]);
            for (profile, group, selection) in [
                (Strict, Group::X25519_MLKEM768, None),
                (Default, Group::X25519, Some(ClassicalSelection::PeerSelected)),
                (Classical, Group::X25519, Some(ClassicalSelection::ExplicitProfile)),
            ] {
                assert_eq!(
                    connect(address, &client(profile)).await.unwrap(),
                    ((group, selection, Handshake::Full), false)
                );
            }
            finished(&mut peer);

            let (mut peer, address) = server("X25519", "1", &[]);
            let refused = connect(address, &client(Strict)).await;
            assert_eq!(refused.unwrap_err().kind(), Kind::Unsupported);
            finished(&mut peer);

            let (mut peer, address) = server("P-256", "3", &[]);
            assert_eq!(connect(address, &client(Default)).await.unwrap(), (RETRIED, false));
            for profile in [Strict, Classical] {
                let refused = connect(address, &client(profile)).await;
                assert_eq!(refused.unwrap_err().kind(), Kind::Unsupported);
            }
            finished(&mut peer);

            // OpenSSL initially sends only the starred share. The server still prefers hybrid.
            assert_eq!(
                accept("X25519MLKEM768:*X25519").await,
                (Group::X25519_MLKEM768, None, Handshake::Retried)
            );
            assert_eq!(
                accept("P-256").await,
                (
                    Group::SECP256R1,
                    Some(ClassicalSelection::NoHybridOffer),
                    Handshake::Full
                )
            );
        });
}

/// A new ECH key of OpenSSL in the file `<name>.pem`, and the list with its configuration, whose
/// public name is `public_name`.
fn ech_key(name: &str, public_name: &str) -> (String, EchConfigListBytes<'static>) {
    let file = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}.pem"));
    let file = file.to_str().unwrap().to_owned();
    let made = openssl("ech")
        .args(["-public_name", public_name, "-out", &file])
        .status();
    assert!(made.unwrap().success());
    let list = EchConfigListBytes::from_pem_file(&file).unwrap();
    (file, list)
}

#[test]
#[ignore = "run separately with OpenSSL 4 or later"]
fn openssl_accepts_an_ech_offer_and_a_rejected_offer_gets_one_retry_with_the_answer_of_the_server() {
    const HYBRID: (Group, Option<ClassicalSelection>, Handshake) = (Group::X25519_MLKEM768, None, Handshake::Full);
    let (old_key, old) = ech_key("ech-old", "server.test");
    let (new_key, _) = ech_key("ech-new", "server.test");
    let (_, unproven) = ech_key("ech-unproven", "other.test");
    let [old, unproven] = [old, unproven].map(|list| client(KeyExchangeProfile::Default).with_ech(list).unwrap());
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let (mut peer, address) = server("P-256", "1", &["-ech_key", &old_key]);
            assert_eq!(connect(address, &old).await.unwrap(), (RETRIED, true));
            finished(&mut peer);

            // The answer of this server also holds configurations that no client knows.
            let new = ["-ech_key", &new_key, "-ech_greaseretries"];
            let (mut peer, address) = server("X25519MLKEM768", "3", &new);
            assert_eq!(connect(address, &old).await.unwrap_err().kind(), Kind::Trust);
            let retry = old.ech_retry().expect("the configuration of the second key");
            assert_eq!(connect(address, &retry).await.unwrap(), (HYBRID, true));
            // The certificate is not valid for this public name, so the answer has no effect.
            assert_eq!(connect(address, &unproven).await.unwrap_err().kind(), Kind::Trust);
            assert!(unproven.ech_retry().is_none());
            finished(&mut peer);

            // A server that rejects the retry too gets no third connection.
            let (mut peer, address) = server("X25519MLKEM768", "2", &["-ech_key", &old_key]);
            assert_eq!(connect(address, &old).await.unwrap(), (HYBRID, true));
            assert_eq!(connect(address, &retry).await.unwrap_err().kind(), Kind::Trust);
            assert!(retry.ech_retry().is_none());
            finished(&mut peer);
        });
}
