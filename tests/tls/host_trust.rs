//! The host trust profile over TLS: the wait for the verdict, its evidence, and each refusal.

use core::task::{Context, Waker};
use core::time::Duration;

use rsnetwork::drive::Blocked;
use rsnetwork::time::Deadline;
use rsnetwork::tls::{CertificateRevocationListDer, HostTrust, Verifier};

use super::*;

#[expect(dead_code, reason = "each test file uses some of the fixtures")]
#[path = "../fixtures/host_trust.rs"]
mod host;
use fixtures::at;
use host::{INTERMEDIATE, SERVER, SERVICE, held, immediate};

/// A leaf that has `server.test` only as the common name of its subject.
const SUBJECT: (&[u8], &[u8]) = (
    include_bytes!("host-subject.der"),
    include_bytes!("host-subject.key.der"),
);

fn client(trust: &HostTrust, now: u64) -> ClientConfig {
    client_trust(Trust::Host(trust), None, now, Resumption::Off)
}

fn server(leaf: (&[u8], &[u8]), issuers: &[&[u8]]) -> ServerConfig {
    let mut identity = identity(leaf);
    identity.chain.extend(issuers.iter().map(|der| certificate(der)));
    ServerConfig::new(ServerOptions {
        clock: Arc::new(At(VALID)),
        ..ServerOptions::new(identity, &[b"http/1.1"], &budget())
    })
    .unwrap()
}

#[test]
#[cfg_attr(target_os = "windows", ignore = "the test root must be in the local ROOT store")]
fn a_handshake_waits_for_the_verdict_of_the_host_and_names_its_service() {
    let (trust, evaluations) = held();
    let mut pair = Pair::new(&client(&trust, VALID), "server.test", &server(SERVER, &[INTERMEDIATE]));
    pair.request(&[]);
    pair.run();
    let mut cx = Context::from_waker(Waker::noop());
    assert_eq!(
        pair.client.wait(),
        Wait::Until {
            blocked: Blocked::Verdict,
            deadline: None
        }
    );
    assert!(pair.client.poll_verdict(&mut cx).is_pending());
    evaluations.try_recv().unwrap().run();
    assert!(pair.client.poll_verdict(&mut cx).is_ready());
    pair.run();
    assert_eq!((pair.client_error(), &pair.body[..]), (None, BODY));
    let peer = pair.client.parts().0.negotiated().unwrap().peer.unwrap();
    assert_eq!(peer.trust, Verifier::Host(SERVICE));
    // The service decided for one name, so a pool gives this connection no other name.
    assert!(!peer.covers("server.test"));
}

#[test]
#[cfg_attr(target_os = "windows", ignore = "the test root must be in the local ROOT store")]
fn the_service_of_the_host_refuses_a_missing_issuer_a_wrong_name_and_an_expired_chain() {
    let (trust, evaluations) = held();
    let full = &[INTERMEDIATE][..];
    for (leaf, issuers, name, now, reason) in [
        (
            SERVER,
            &[][..],
            "server.test",
            VALID,
            "the peer certificate chain reaches no trusted root",
        ),
        (
            SERVER,
            full,
            "other.test",
            VALID,
            "the peer certificate is not valid for its name",
        ),
        (
            SUBJECT,
            full,
            "server.test",
            VALID,
            "the peer certificate is not valid for its name",
        ),
        (SERVER, full, "server.test", EXPIRED, "the peer certificate expired"),
    ] {
        let mut pair = Pair::new(&client(&trust, now), name, &server(leaf, issuers));
        pair.run();
        evaluations.try_recv().unwrap().run();
        pair.run();
        assert_eq!(pair.client_error(), Some(Error::new(Kind::Trust, reason)));
    }
}

#[test]
#[cfg_attr(target_os = "windows", ignore = "the test root must be in the local ROOT store")]
fn a_session_ends_with_the_certificate_that_the_service_accepted() {
    /// 2028-01-01, the last second of `SERVER`.
    const END: u64 = 1_830_297_600;
    let clock = Moving::new(END - 1);
    let client = ClientConfig::new(ClientOptions {
        resumption: SESSIONS,
        clock: clock.clone(),
        ..ClientOptions::new(Trust::Host(&immediate()), &[b"http/1.1"], &budget())
    });
    let server = ServerConfig::new(ServerOptions {
        resumption: SESSIONS,
        clock: Arc::new(At(VALID)),
        ..ServerOptions::new(issued(SERVER, &[INTERMEDIATE]), &[b"http/1.1"], &budget())
    });
    let pair = connect_after(END, &clock, &client.unwrap(), &server.unwrap());
    assert_eq!(
        pair.client_error(),
        Some(Error::new(Kind::Trust, "the peer certificate expired"))
    );
}

/// The leaf `SERVER` names `/fast` as the address of its issuer, and `SUBJECT` names `/slow`. An
/// answer with the issuer comes last, because Windows can keep it for a later chain.
#[cfg(target_os = "windows")]
#[test]
#[ignore = "the test root must be in the local ROOT store"]
fn the_service_fetches_a_missing_issuer_only_with_retrieval_and_under_its_deadline() {
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::{sync::mpsc, thread};

    let listener = std::net::TcpListener::bind("127.0.0.1:18080").unwrap();
    let (connected, connections) = mpsc::channel();
    thread::spawn(move || {
        listener
            .incoming()
            .try_for_each(|stream| connected.send(stream.unwrap()))
    });
    let (trust, evaluations) = held();
    let waiting = |trust: &HostTrust, leaf| {
        let mut pair = Pair::new(&client(trust, VALID), "server.test", &server(leaf, &[]));
        pair.run();
        (pair, evaluations.try_recv().unwrap())
    };

    let (mut pair, evaluation) = waiting(&trust, SERVER);
    evaluation.run();
    pair.run();
    assert_eq!(pair.client_error().unwrap().kind(), Kind::Trust);
    assert!(
        connections.try_recv().is_err(),
        "the service made a request with no permission"
    );

    let trust = trust.with_retrieval(Duration::from_secs(5));
    for (leaf, path, status, issuer, end) in [
        (SUBJECT, "/slow", "404 Not Found", &[][..], Some(Kind::Deadline)),
        (SERVER, "/fast", "200 OK", INTERMEDIATE, None),
    ] {
        let (mut pair, evaluation) = waiting(&trust, leaf);
        let job = thread::spawn(move || evaluation.run());
        let mut stream = connections
            .recv_timeout(Duration::from_secs(60))
            .expect("the service requests the issuer");
        let mut head = BufReader::new(&stream).lines().map(Result::unwrap);
        assert_eq!(head.next().unwrap().split(' ').nth(1), Some(path));
        head.take_while(|line| !line.is_empty()).for_each(drop);
        if end.is_some() {
            pair.client.drive(Some(at(5_000))).unwrap();
        }
        write!(stream, "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n", issuer.len()).unwrap();
        stream.write_all(issuer).unwrap();
        job.join().unwrap();
        pair.run();
        assert_eq!(pair.client_error().map(|error| error.kind()), end);
    }
}

/// The permission for network requests is the one of the caller. `trustd` fetches nothing from a
/// loopback address, so no server of a test can see the request itself.
#[cfg(target_os = "macos")]
#[test]
fn an_evaluation_permits_network_requests_only_with_retrieval() {
    let (trust, evaluations) = held();
    for (trust, permitted) in [(trust.clone(), 0), (trust.with_retrieval(Duration::MAX), 1)] {
        let mut pair = Pair::new(&client(&trust, VALID), "server.test", &server(SERVER, &[INTERMEDIATE]));
        pair.run();
        evaluations.try_recv().unwrap().run();
        assert_eq!(
            host::service::FETCH.load(core::sync::atomic::Ordering::Relaxed),
            permitted
        );
    }
}

#[test]
fn a_handshake_with_no_verdict_ends_with_the_reason_of_the_host() {
    const FULL: Error = Error::new(Kind::Overload, "the blocking service of this test is full");
    let abandon = |evaluation| {
        drop(evaluation);
        Ok(())
    };
    for (trust, kind) in [
        (HostTrust::new(|_| Err(FULL)).unwrap(), Kind::Overload),
        (HostTrust::new(abandon).unwrap(), Kind::Cancelled),
    ] {
        let mut pair = Pair::new(&client(&trust, VALID), "server.test", &server(SERVER, &[INTERMEDIATE]));
        pair.run();
        assert_eq!(pair.client_error().unwrap().kind(), kind);
    }

    // The evaluation never runs, and the time for its network requests ends.
    let (trust, _evaluations) = held();
    let config = client(&trust.with_retrieval(Duration::from_secs(5)), VALID);
    let mut pair = Pair::new(&config, "server.test", &server(SERVER, &[INTERMEDIATE]));
    pair.run();
    assert_eq!(
        pair.client.wait(),
        Wait::Until {
            blocked: Blocked::Verdict,
            deadline: Some(Deadline::at(at(5_000)))
        }
    );
    pair.client.drive(Some(at(5_000))).unwrap();
    assert_eq!(pair.client_error().unwrap().kind(), Kind::Deadline);
}

#[test]
fn host_trust_takes_no_revocation_list_and_offers_no_ml_dsa_signature() {
    let (trust, _evaluations) = held();
    let list = CertificateRevocationListDer::from(&include_bytes!("crl/crl-root.crl.der")[..]);
    let budget = budget();
    let options = ClientOptions::new(Trust::Host(&trust), &[b"http/1.1"], &budget);
    assert_eq!(
        ClientConfig::with_crls(options, [list]).unwrap_err().kind(),
        Kind::Misuse
    );

    let mut pair = Pair::new(
        &client(&trust, VALID),
        "server.test",
        &server(MLDSA65, &[MLDSA_INTERMEDIATE]),
    );
    pair.run();
    assert_eq!(pair.client_error().unwrap().kind(), Kind::Unsupported);
}
