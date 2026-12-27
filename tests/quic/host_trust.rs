//! The host trust profile over QUIC: the wait for the verdict, its evidence, and its deadline.

use core::task::{Context, Waker};

use rsnetwork::drive::Blocked;
use rsnetwork::tls::{HostTrust, Verifier};

use super::*;

#[expect(dead_code, reason = "each test file uses some of the fixtures")]
#[path = "../fixtures/host_trust.rs"]
mod host;
use host::{INTERMEDIATE, SERVER, SERVICE, held};

const WAIT: Progress = Progress::Blocked(Blocked::Verdict);

/// A client that got the flight of its server, and waits for the verdict of `trust`.
fn waiting(trust: &HostTrust) -> Pair {
    let mut pair = Pair::new(
        &client_trust(Trust::Host(trust), Resumption::Off, Profile::default()),
        server_config(SERVER, &[INTERMEDIATE], Resumption::Off),
        (Limits::DEFAULT, Limits::DEFAULT),
    );
    pair.run(at(0), Order::Sent);
    assert_eq!(pair.client_outcome(at(0)), WAIT);
    pair
}

#[test]
#[cfg_attr(target_os = "windows", ignore = "the test root must be in the local ROOT store")]
fn a_quic_handshake_waits_for_the_verdict_of_the_host_and_names_its_service() {
    let (trust, evaluations) = held();
    let mut pair = waiting(&trust);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(pair.client.poll_verdict(&mut cx).is_pending());
    evaluations.try_recv().unwrap().run();
    assert!(pair.client.poll_verdict(&mut cx).is_ready());
    assert_ne!(pair.client_outcome(at(1)), WAIT);
    pair.run(at(1), Order::Sent);
    assert!(pair.client.is_confirmed());
    let peer = pair.client.negotiated().unwrap().peer.unwrap();
    assert_eq!(peer.trust, Verifier::Host(SERVICE));
}

#[test]
fn a_quic_handshake_with_no_verdict_ends_at_the_deadline_of_its_retrieval() {
    let (trust, _evaluations) = held();
    let mut pair = waiting(&trust.with_retrieval(Duration::from_secs(5)));
    // The probe timeout comes before the deadline, and the wait goes on.
    let _probe_timeout = pair.client.drive(at(4_999));
    let (_, turn) = pair.client.drive(at(4_999));
    assert_eq!(
        (turn.progress, turn.deadline.map(|deadline| deadline.instant())),
        (WAIT, Some(at(5_000)))
    );
    pair.client_outcome(at(5_000));
    Pair::send(&mut pair.client, at(5_000));
    let late = terminal(pair.client_outcome(at(5_000))).expect("the deadline ended the client");
    assert_eq!(late.unwrap_err().kind(), Kind::Deadline);
}

/// A driver asks a connection that waits for a verdict again at once when the verdict came. So a
/// connection that closed must not wait for it.
#[test]
fn a_quic_connection_that_closes_waits_for_no_verdict() {
    let (trust, _evaluations) = held();
    let mut pair = waiting(&trust);
    pair.client.close(0, at(0)).unwrap();
    assert_ne!(pair.client_outcome(at(0)), WAIT);
}
