//! The contracts of the caller-driven host: client and server connections against each other in
//! memory with injected time, the deadline on its own turn, the head timeout, the clock refusals,
//! and the report of a connection that drops before its release. `tests/tcp.rs` runs the host
//! over loopback sockets through `host::Tcp`.
//! Each expected byte, deadline, and outcome comes from the test's own input and clock.

use core::assert_matches;
use core::num::NonZeroUsize;
use core::time::Duration;

use rsnetwork::body::Outcome;
use rsnetwork::buffer::{Backing, Buffer as _, Lease};
use rsnetwork::drive::{Blocked, Inbound, Kind, Outbound};
use rsnetwork::h1::{Client, ClientEvent, Framing, Server, ServerEvent};
use rsnetwork::host::{Connection, Engine, Io as _, Wait};
use rsnetwork::time::{ClockDomain, Deadline, Instant, Suspend};
use rsnetwork::value::{Authority, Method, Status, Target};

#[expect(dead_code, reason = "each test file uses some of the fixtures")]
mod fixtures;
use fixtures::{BODY, HEAD, TURN, at, budget, clock, own_regions, queues, received};

fn open_server(timeout: Option<Duration>) -> Connection<Server> {
    let budget = budget();
    let (inbound, outbound) = queues(&budget);
    let server = Server::new(HEAD, BODY, TURN, &outbound, &budget)
        .unwrap()
        .head_timeout(timeout);
    Connection::new(server, inbound, outbound, Some(clock())).unwrap()
}

fn open_client() -> Connection<Client> {
    let budget = budget();
    let (inbound, outbound) = queues(&budget);
    let client = Client::new(HEAD, BODY, TURN, &outbound, &budget).unwrap();
    Connection::new(client, inbound, outbound, Some(clock())).unwrap()
}

/// The wait of a connection whose engine waits for input, with the deadline at `deadline`.
fn input(deadline: Option<Instant>) -> Wait {
    Wait::Until {
        blocked: Blocked::Input,
        deadline: deadline.map(Deadline::at),
    }
}

/// Sends each output of `from` into `to`, as a transport that accepts all of it does.
fn wire<A: Engine, B: Engine>(from: &mut Connection<A>, to: &mut Connection<B>) {
    while let Some(output) = from.output(&mut own_regions()) {
        to.receive(received(output.region.bytes())).unwrap();
        from.ack(output.id, output.region.initialized()).unwrap();
    }
}

/// Drives `connection` at `now` until it waits, and gives its events.
fn drive<E: Engine>(connection: &mut Connection<E>, now: Instant) -> Vec<E::Event> {
    let mut events = Vec::new();
    while let Some(event) = connection.drive(Some(now)).unwrap() {
        events.push(event);
    }
    events
}

#[test]
fn a_client_and_a_server_exchange_through_memory_with_injected_time() {
    let (mut client, mut server) = (open_client(), open_server(Some(Duration::from_secs(5))));
    let (engine, outbound) = client.parts();
    let head = Backing::from(Vec::with_capacity(256));
    let target = Target::new(b"/notes").unwrap();
    let authority = Authority::new(b"a.example").unwrap();
    engine
        .request(outbound, Method::GET, target, authority, &[], Framing::Length(0), head)
        .unwrap();
    engine.finish(outbound).unwrap();
    wire(&mut client, &mut server);

    let events = drive(&mut server, at(1_000));
    assert_matches!(
        &events[..],
        [ServerEvent::Request(_), ServerEvent::End(Outcome::Complete(None))]
    );
    let (engine, outbound) = server.parts();
    let head = Backing::from(Vec::with_capacity(256));
    engine
        .respond(outbound, Status::OK, &[], Framing::Length(2), head)
        .unwrap();
    engine.send(outbound, &Lease::from(b"ok".to_vec())).unwrap();
    engine.finish(outbound).unwrap();
    wire(&mut server, &mut client);
    drive(&mut server, at(2_000));
    assert_eq!(server.wait(), input(Some(at(7_000))));

    let events = drive(&mut client, at(2_000));
    let [
        ClientEvent::Response(response),
        ClientEvent::Data(data),
        ClientEvent::End(Outcome::Complete(None)),
    ] = &events[..]
    else {
        panic!("{events:?}");
    };
    assert_eq!((response.head().status().code(), data.bytes()), (200, &b"ok"[..]));
    assert_eq!(client.wait(), input(None));
}

/// A deadline that the engine starts on a turn reaches the host on that turn, also with no new
/// input: on the first drive, and on the drive after a response, when the next head deadline
/// starts. A host that read the deadline only after new input would wait with no deadline.
#[test]
fn a_new_deadline_reaches_the_host_on_its_turn() {
    let mut server = open_server(Some(Duration::from_secs(5)));
    assert!(drive(&mut server, at(0)).is_empty());
    assert_eq!(server.wait(), input(Some(at(5_000))));

    server.receive(received(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")).unwrap();
    assert_eq!(drive(&mut server, at(1_000)).len(), 2);
    assert_eq!(server.wait(), input(None));
    let (engine, outbound) = server.parts();
    let head = Backing::from(Vec::with_capacity(256));
    engine
        .respond(outbound, Status::new(204).unwrap(), &[], Framing::Length(0), head)
        .unwrap();
    engine.finish(outbound).unwrap();
    assert!(drive(&mut server, at(3_000)).is_empty());
    assert_eq!(server.wait(), input(Some(at(8_000))));
}

/// At its head deadline, a server connection with no byte of a head closes with no error and no
/// output. A connection with part of a head gets a 408 and ends with a deadline error. The
/// connection then releases after the transport accepts its output. When the output queue is
/// full, the 408 waits for room, and the connection ends after it (RFC 9110, section 15.5.9).
#[test]
fn the_head_timeout_closes_an_idle_connection_and_answers_a_slow_head_with_408() {
    let mut server = open_server(Some(Duration::from_secs(5)));
    drive(&mut server, at(0));
    drive(&mut server, at(4_000));
    assert_eq!(server.wait(), input(Some(at(5_000))));
    drive(&mut server, at(5_000));
    assert_eq!(server.wait(), Wait::Ended(Ok(())));
    assert_eq!(server.release(), Some(Ok(())));

    let mut server = open_server(Some(Duration::from_secs(5)));
    drive(&mut server, at(0));
    server.receive(received(b"GET /slow HTTP/1.1\r\nHo")).unwrap();
    drive(&mut server, at(2_000));
    drive(&mut server, at(5_000));
    assert_matches!(server.wait(), Wait::Ended(Err(error)) if error.kind() == Kind::Deadline);
    assert_eq!(server.release(), None);
    let response = server.output(&mut own_regions()).unwrap();
    assert_eq!(
        response.region.bytes(),
        b"HTTP/1.1 408 \r\nconnection: close\r\ncontent-length: 0\r\n\r\n"
    );
    server.ack(response.id, response.region.initialized()).unwrap();
    assert_matches!(server.release(), Some(Err(error)) if error.kind() == Kind::Deadline);

    let budget = budget();
    let inbound = Inbound::new(NonZeroUsize::new(16).unwrap(), &budget).unwrap();
    let outbound = Outbound::new(NonZeroUsize::new(1).unwrap(), &budget).unwrap();
    let engine = Server::new(HEAD, BODY, TURN, &outbound, &budget)
        .unwrap()
        .head_timeout(Some(Duration::from_secs(5)));
    let mut server = Connection::new(engine, inbound, outbound, Some(clock())).unwrap();
    server
        .receive(received(b"GET /1 HTTP/1.1\r\nHost: a\r\n\r\nGET /2 HTTP/1.1\r\nHo"))
        .unwrap();
    assert_eq!(drive(&mut server, at(0)).len(), 2);
    let (engine, outbound) = server.parts();
    let head = Backing::from(Vec::with_capacity(256));
    engine
        .respond(outbound, Status::OK, &[], Framing::Length(0), head)
        .unwrap();
    engine.finish(outbound).unwrap();
    drive(&mut server, at(1_000));
    drive(&mut server, at(6_000));
    assert_eq!(
        server.wait(),
        Wait::Until {
            blocked: Blocked::Output,
            deadline: None
        }
    );
    let response = server.output(&mut own_regions()).unwrap();
    assert_eq!(response.region.bytes(), b"HTTP/1.1 200 \r\ncontent-length: 0\r\n\r\n");
    server.ack(response.id, response.region.initialized()).unwrap();
    drive(&mut server, at(6_000));
    assert_matches!(server.wait(), Wait::Ended(Err(error)) if error.kind() == Kind::Deadline);
    let response = server.output(&mut own_regions()).unwrap();
    assert_eq!(
        response.region.bytes(),
        b"HTTP/1.1 408 \r\nconnection: close\r\ncontent-length: 0\r\n\r\n"
    );
}

/// A host with no clock cannot run the head timeout, so its connection refuses with an
/// unsupported capability. With the timeout off, or for a client, it needs no clock. A time on
/// another clock than the connection's refuses as misuse.
#[test]
fn a_host_with_no_clock_or_another_clock_refuses() {
    let budget = budget();
    let (inbound, outbound) = queues(&budget);
    let timed = Server::new(HEAD, BODY, TURN, &outbound, &budget).unwrap();
    let refused = Connection::new(timed, inbound, outbound, None);
    assert_eq!(
        refused.map(|_| ()).map_err(|error| error.kind()),
        Err(Kind::Unsupported)
    );

    let (inbound, outbound) = queues(&budget);
    let untimed = Server::new(HEAD, BODY, TURN, &outbound, &budget)
        .unwrap()
        .head_timeout(None);
    let mut untimed = Connection::new(untimed, inbound, outbound, None).unwrap();
    assert_eq!(untimed.drive(None).map(|event| event.is_none()), Ok(true));

    let mut server = open_server(Some(Duration::from_secs(5)));
    let other = Instant::new(ClockDomain::new(2, Suspend::Advances), 0);
    assert_eq!(
        server.drive(Some(other)).map(|_| ()).map_err(|error| error.kind()),
        Err(Kind::Misuse)
    );
    assert_eq!(
        server.drive(None).map(|_| ()).map_err(|error| error.kind()),
        Err(Kind::Misuse)
    );
}

/// A connection releases only after its terminal turn, when the transport accepted each output.
/// A connection that drops before it reports the regions and bytes that the transport has not
/// accepted, and the output that waits for its acknowledgement.
#[test]
fn a_connection_that_drops_before_its_release_reports_the_outstanding_output() {
    let mut server = open_server(None);
    server
        .receive(received(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"))
        .unwrap();
    drive(&mut server, at(0));
    let (engine, outbound) = server.parts();
    let head = Backing::from(Vec::with_capacity(256));
    engine
        .respond(outbound, Status::OK, &[], Framing::Chunked, head)
        .unwrap();
    engine.send(outbound, &Lease::from(b"hello".to_vec())).unwrap();
    engine.finish(outbound).unwrap();
    drive(&mut server, at(0));
    assert_eq!(server.wait(), Wait::Ended(Ok(())));
    assert_eq!(server.release(), None);

    let first = server.output(&mut own_regions()).unwrap();
    let first_len = first.region.initialized() as u64;
    assert_eq!(server.admit(first.id), Ok(first_len));
    assert_eq!(server.release(), None);
    let submitted = server.output(&mut own_regions()).unwrap();
    let outstanding = server.abandon();
    assert_eq!(outstanding.submitted, Some(submitted.id));
    assert_eq!(
        (outstanding.admitted_regions, outstanding.admitted_bytes),
        (1, first_len)
    );
    assert_eq!(outstanding.regions, 5);
    let head = b"HTTP/1.1 200 \r\nconnection: close\r\ntransfer-encoding: chunked\r\n\r\n";
    assert_eq!(
        outstanding.bytes,
        (head.len() + b"5\r\nhello\r\n0\r\n\r\n".len()) as u64
    );
}
