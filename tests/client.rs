//! The HTTP/1.1 client over TCP and over TLS, against the server engine of the core. The test is
//! the binding: it moves the bytes of the transport, and the application side makes only the calls
//! of the exchange. The rules: one deadline over the head and the whole body, reuse only of a clean
//! connection, and a body that the close delimits that ends with no `close_notify` is not complete.

use core::num::NonZeroUsize;
use core::time::Duration;
use std::assert_matches;
use std::collections::VecDeque;

use rsnetwork::body::{Collect, Outcome, Part, Read};
use rsnetwork::buffer::{Backing, Buffer as _, Lease, WriteLoan};
use rsnetwork::client::follow::{Body, Follow, Replay, Rules};
use rsnetwork::client::{
    Http1, INFORMATIONAL_MAX, Informational, Limits, Operation, Request, UNPROCESSED_AFTER_GOAWAY,
};
use rsnetwork::drive::{Blocked, Kind, Output, Received};
use rsnetwork::h1::{Framing, Server, ServerEvent};
use rsnetwork::host::{Connection, Engine, Io as _, Wait};
use rsnetwork::message::ResponseHead;
use rsnetwork::time::{Deadline, Instant};
use rsnetwork::value::{Field, Method, Scheme, Status};
// The TLS cases draw from the generator of the operating system: the `os-entropy` feature.
#[cfg(feature = "os-entropy")]
use rsnetwork::tls::Tls;

#[expect(dead_code, reason = "each test file uses some of the fixtures")]
mod fixtures;
#[cfg(feature = "os-entropy")]
use fixtures::tls::{TLS, client_config, server_config};
use fixtures::{BODY, CLIENT_LIMITS, ENDPOINT, HEAD, TURN, at, budget, clock, get, own_regions, queues};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Transport {
    Plain,
    #[cfg(feature = "os-entropy")]
    Tls,
}

/// Each transport of the build.
const TRANSPORTS: &[Transport] = &[
    Transport::Plain,
    #[cfg(feature = "os-entropy")]
    Transport::Tls,
];

/// One response of the server: its framing, the parts of its body, and whether it ends.
struct Reply {
    framing: Framing,
    parts: Vec<Vec<u8>>,
    finish: bool,
}

impl Reply {
    fn whole(body: &[u8]) -> Self {
        Self {
            framing: Framing::Length(body.len() as u64),
            parts: vec![body.to_vec()],
            finish: true,
        }
    }
}

/// The server end: the server engine over TCP or over TLS.
#[cfg_attr(
    feature = "os-entropy",
    expect(
        clippy::large_enum_variant,
        reason = "each pair holds one server end in place, as the client does"
    )
)]
enum Peer {
    Plain(Connection<Server>),
    #[cfg(feature = "os-entropy")]
    Tls(Connection<Tls<Server>>),
}

/// Runs `$body` with `$connection` bound to the connection of each transport of the server.
macro_rules! each {
    ($peer:expr, $connection:ident => $body:expr) => {
        match $peer {
            Peer::Plain($connection) => $body,
            #[cfg(feature = "os-entropy")]
            Peer::Tls($connection) => $body,
        }
    };
}

/// A client, a server that answers with its replies in order, and the transport between them.
struct Pair {
    client: Http1,
    server: Peer,
    replies: VecDeque<Reply>,
    /// The requests that reached the server.
    requests: usize,
    to_client: VecDeque<Vec<u8>>,
    to_server: VecDeque<Vec<u8>>,
    /// The transport ends before the last record of the server, its `close_notify`.
    cut: bool,
    /// The end of the transport is a reset, not an end of input.
    reset: bool,
}

/// An alert record over TLS 1.3: its header, the alert, its content type, and its tag.
const ALERT_RECORD: usize = 5 + 2 + 1 + 16;

impl Pair {
    fn new(transport: Transport, replies: Vec<Reply>) -> Self {
        Self::with(transport, replies, (&[b"http/1.1"], &[b"http/1.1"]))
    }

    /// A pair whose ends offer and accept `protocols` over TLS.
    #[cfg_attr(
        not(feature = "os-entropy"),
        expect(unused_variables, reason = "only the TLS transport offers protocols")
    )]
    fn with(transport: Transport, replies: Vec<Reply>, (offered, accepted): (&[&[u8]], &[&[u8]])) -> Self {
        let budget = budget();
        let (inbound, outbound) = queues(&budget);
        let engine = Server::new(HEAD, BODY, TURN, &outbound, &budget).unwrap();
        let (client, server) = match transport {
            Transport::Plain => (
                Http1::plain(CLIENT_LIMITS, clock(), &budget).unwrap(),
                Peer::Plain(Connection::new(engine, inbound, outbound, Some(clock())).unwrap()),
            ),
            #[cfg(feature = "os-entropy")]
            Transport::Tls => {
                let tls = Tls::server(&server_config(accepted), engine, (inbound, outbound), TLS, &budget).unwrap();
                let (inbound, outbound) = queues(&budget);
                (
                    Http1::tls(
                        &client_config(offered),
                        "server.test",
                        (CLIENT_LIMITS, TLS),
                        clock(),
                        &budget,
                    )
                    .unwrap(),
                    Peer::Tls(Connection::new(tls, inbound, outbound, Some(clock())).unwrap()),
                )
            }
        };
        Self {
            client,
            server,
            replies: replies.into(),
            requests: 0,
            to_client: VecDeque::new(),
            to_server: VecDeque::new(),
            cut: false,
            reset: false,
        }
    }

    /// The binding: drives the server, which answers each request with its next reply, and moves
    /// each output of both ends to the other, until no byte moves.
    fn transport(&mut self) {
        for _ in 0..256 {
            self.serve();
            while let Some(output) = each!(&mut self.server, connection => connection.output(&mut own_regions())) {
                self.to_client.push_back(output.region.bytes().to_vec());
                let accepted = output.region.initialized();
                each!(&mut self.server, connection => connection.ack(output.id, accepted)).unwrap();
            }
            if self.cut && matches!(each!(&self.server, connection => connection.wait()), Wait::Ended(_)) {
                self.cut = false;
                let last = self
                    .to_client
                    .back_mut()
                    .expect("the server ended with its close_notify");
                last.truncate(last.len() - ALERT_RECORD);
                self.to_client.push_back(Vec::new());
            }
            while let Some(output) = self.client.output(&mut own_regions()) {
                self.to_server.push_back(output.region.bytes().to_vec());
                self.client.ack(output.id, output.region.initialized()).unwrap();
            }
            let to_client = self.to_client.pop_front().map(|bytes| {
                // An empty part is the end of the transport.
                if bytes.is_empty() && self.reset {
                    self.client.reset();
                } else if bytes.is_empty() {
                    self.client.end_input();
                } else if let Err(rest) = give_client(&mut self.client, bytes) {
                    self.to_client.push_front(rest);
                }
            });
            let to_server = self.to_server.pop_front().map(|bytes| {
                if let Err(rest) = each!(&mut self.server, connection => give(connection, &bytes)) {
                    self.to_server.push_front(rest);
                }
            });
            if to_client.is_none() && to_server.is_none() {
                return;
            }
        }
        panic!("the transport still moves bytes after 256 rounds");
    }

    /// Drives the server until it waits, and answers each request.
    fn serve(&mut self) {
        for _ in 0..256 {
            let event = each!(&mut self.server, connection => connection.drive(Some(at(0)))).unwrap();
            match event {
                Some(ServerEvent::Request(_)) => {
                    self.requests += 1;
                    let reply = self.replies.pop_front().expect("a reply for each request");
                    let (server, outbound) = match &mut self.server {
                        Peer::Plain(connection) => connection.parts(),
                        #[cfg(feature = "os-entropy")]
                        Peer::Tls(connection) => connection.parts().0.parts(),
                    };
                    let head = Backing::from(Vec::with_capacity(256));
                    server.respond(outbound, Status::OK, &[], reply.framing, head).unwrap();
                    for part in reply.parts {
                        server.send(outbound, &Lease::from(part)).unwrap();
                    }
                    if reply.finish {
                        server.finish(outbound).unwrap();
                    }
                }
                Some(_) => {}
                None if each!(&self.server, connection => connection.wait()) != Wait::Now => return,
                None => {}
            }
        }
        panic!("the server did not wait after 256 drives");
    }
}

/// Gives `bytes` to the client in the input region that it lends, or as a read-only region.
/// Gives them back when the client cannot take them now.
fn give_client(client: &mut Http1, bytes: Vec<u8>) -> Result<(), Vec<u8>> {
    let Some(region) = client.region(&mut own_regions()).unwrap() else {
        let received = Received {
            region: Lease::from(bytes),
            endpoint: ENDPOINT,
            capacity: 1 << 20,
        };
        return client
            .receive(received)
            .map_err(|received| received.region.bytes().to_vec());
    };
    let mut loan = WriteLoan::new(region);
    let added = loan.fill_from(&bytes);
    client.received(loan.into_inner(), ENDPOINT, 1 << 20).unwrap();
    match bytes.get(added..) {
        Some(rest) if !rest.is_empty() => Err(rest.to_vec()),
        _ => Ok(()),
    }
}

/// Gives `bytes` to the server, as the client gives them. Gives back the bytes that the server
/// cannot take now, when its input queue is full.
fn give<E: Engine>(to: &mut Connection<E>, mut bytes: &[u8]) -> Result<(), Vec<u8>> {
    while !bytes.is_empty() {
        match to.region(&mut own_regions()).unwrap() {
            Some(region) => {
                let mut loan = WriteLoan::new(region);
                let added = loan.fill_from(bytes);
                to.received(loan.into_inner(), ENDPOINT, 1 << 20).unwrap();
                bytes = &bytes[added..];
            }
            None => {
                let region = Lease::from(bytes.to_vec());
                return to
                    .receive(Received {
                        region,
                        endpoint: ENDPOINT,
                        capacity: 1 << 20,
                    })
                    .map_err(|received| received.region.bytes().to_vec());
            }
        }
    }
    Ok(())
}

/// The response head of the request in flight. As a binding does, the transport moves the bytes
/// between the calls.
fn head(pair: &mut Pair, now: Instant) -> ResponseHead {
    for _ in 0..16 {
        if let Some(head) = pair.client.response(now).unwrap() {
            return head;
        }
        pair.transport();
    }
    panic!("no response head after 16 calls");
}

/// Sends `request` on the client of `pair`, with the transport between the tries.
fn send(
    pair: &mut Pair,
    request: &Request<'_>,
    deadline: Deadline,
    now: Instant,
) -> Result<(), rsnetwork::drive::Error> {
    for _ in 0..16 {
        if pair.client.send(request, deadline, now)? {
            return Ok(());
        }
        pair.transport();
    }
    panic!("the client did not take the request after 16 tries");
}

/// A POST whose transport fails after the request went out: the client reports that its
/// processing is not known, and the request goes again only with the replay mark of the caller
/// and a body that the caller keeps (N507).
#[test]
fn a_post_after_a_reset_reports_uncertain_completion_and_goes_again_only_with_the_mark() {
    let mut client = Http1::plain(CLIENT_LIMITS, clock(), &budget()).unwrap();
    let post = Request {
        method: Method::POST,
        length: Some(5),
        ..get(b"/")
    };
    assert!(client.send(&post, Deadline::at(at(1_000)), at(0)).unwrap());
    client.write(&Lease::from(&b"order"[..]), at(0)).unwrap();
    client.finish(at(0)).unwrap();
    while let Some(output) = client.output(&mut own_regions()) {
        client.ack(output.id, output.region.initialized()).unwrap();
    }
    client.reset();
    let error = (0..4)
        .find_map(|_| client.response(at(1)).err())
        .expect("the reset ends the exchange");
    assert_eq!(error.kind(), Kind::Uncertain);
    for (marks, again) in [
        ((Body::Retained, Replay::Never), false),
        ((Body::OneShot, Replay::Safe), false),
        ((Body::Retained, Replay::Safe), true),
    ] {
        let follow = Follow::new(Rules::default(), Scheme::HTTP, &post, marks, &budget()).unwrap();
        let mut operation = Operation::new(Deadline::at(at(1_000)), NonZeroUsize::new(2).unwrap());
        let expected = if again { Ok(()) } else { Err(error) };
        assert_eq!(follow.again(error, &mut operation, at(1)), expected, "{marks:?}");
    }
}

/// What the transport did with an output of the client.
type Take = fn(&mut Http1, &Output);

/// The connection ends at its second request. The request can go again with no mark only when the
/// transport took no byte of it and holds none (N534). Each call of the request tells it, and then no
/// byte of it can go on the old connection (N536).
#[test]
fn the_end_of_a_connection_tells_whether_a_byte_of_the_request_went() {
    // The transport saw no output, still sends it, gave it to its driver, or accepted it.
    let takes: [Option<Take>; 4] = [
        None,
        Some(|_, _| {}),
        Some(|client, output| {
            client.admit(output.id).unwrap();
        }),
        Some(|client, output| client.ack(output.id, output.region.initialized()).unwrap()),
    ];
    for &transport in TRANSPORTS {
        for (take, reset) in takes.into_iter().flat_map(|take| [(take, false), (take, true)]) {
            let mut pair = Pair::new(transport, vec![Reply::whole(b"ok")]);
            send(&mut pair, &get(b"/"), Deadline::at(at(1_000)), at(0)).unwrap();
            head(&mut pair, at(0));
            let post = Request {
                method: Method::POST,
                length: Some(5),
                ..get(b"/")
            };
            send(&mut pair, &post, Deadline::at(at(1_000)), at(0)).unwrap();
            if let Some(take) = take {
                let output = pair.client.output(&mut own_regions()).unwrap();
                take(&mut pair.client, &output);
            }
            if reset {
                pair.client.reset();
            } else {
                pair.client.end_input();
                pair.client.advance(at(0)).unwrap();
            }
            let failures = [
                pair.client.write(&Lease::from(&b"order"[..]), at(0)).unwrap_err(),
                pair.client.finish(at(0)).unwrap_err(),
                pair.client.response(at(0)).unwrap_err(),
            ];
            if take.is_some() {
                let kinds = failures.map(|error| error.kind());
                assert_eq!(kinds, [Kind::Uncertain; 3], "{transport:?}");
            } else {
                assert_eq!(failures, [UNPROCESSED_AFTER_GOAWAY; 3], "{transport:?}");
                assert!(pair.client.output(&mut own_regions()).is_none(), "{transport:?}");
                let released = Some(Err(UNPROCESSED_AFTER_GOAWAY));
                assert_eq!(pair.client.release(), released, "{transport:?}");
            }
        }
    }
}

/// After the transport failed, output that waits can never go. So the client releases, also when its
/// deadline ended it before.
#[test]
fn a_reset_releases_a_client_that_its_deadline_ended_with_output_that_waits() {
    for &transport in TRANSPORTS {
        let mut pair = Pair::new(transport, vec![Reply::whole(b"ok")]);
        send(&mut pair, &get(b"/"), Deadline::at(at(1_000)), at(0)).unwrap();
        head(&mut pair, at(0));
        send(&mut pair, &get(b"/"), Deadline::at(at(1_000)), at(0)).unwrap();
        let error = pair.client.response(at(1_000)).unwrap_err();
        assert_eq!(error.kind(), Kind::Deadline, "{transport:?}");
        assert_eq!(pair.client.release(), None, "{transport:?}");
        pair.client.reset();
        assert_eq!(pair.client.release(), Some(Err(error)), "{transport:?}");
    }
}

#[test]
fn a_slow_body_meets_its_original_deadline_with_its_partial_progress() {
    for &transport in TRANSPORTS {
        // A body of 100 bytes, of which the server sends 10, and then nothing.
        let mut pair = Pair::new(
            transport,
            vec![Reply {
                framing: Framing::Length(100),
                parts: vec![b"0123456789".to_vec()],
                finish: false,
            }],
        );
        let deadline = Deadline::at(at(1_000));
        send(&mut pair, &get(b"/"), deadline, at(0)).unwrap();
        let head = head(&mut pair, at(10));
        assert_eq!(head.status(), Status::OK, "{transport:?}");

        // From here, the application calls only the body.
        let mut region = WriteLoan::new(Vec::with_capacity(256));
        while region.filled().len() < 10 {
            match pair.client.read_into(at(500), &mut region).unwrap() {
                Read::Bytes(_) => {}
                Read::Wait => pair.transport(),
                read => panic!("{transport:?}: the body gave {read:?}"),
            }
        }
        assert_eq!(region.filled(), b"0123456789", "{transport:?}");
        assert!(matches!(
            pair.client.read_into(at(500), &mut region).unwrap(),
            Read::Wait
        ));
        // The binding wakes at the deadline of the exchange.
        assert_eq!(
            pair.client.wait(),
            Wait::Until {
                blocked: Blocked::Input,
                deadline: Some(deadline)
            },
            "{transport:?}"
        );
        pair.transport();
        let error = pair.client.read_into(at(1_000), &mut region).unwrap_err();
        assert_eq!(
            (error.kind(), error.reason()),
            (Kind::Deadline, "the deadline came before the end of the response"),
            "{transport:?}"
        );
        assert_eq!(pair.client.delivered(), 10, "{transport:?}");
        assert_eq!(pair.client.wait(), Wait::Ended(Err(error)), "{transport:?}");
    }
}

#[cfg(feature = "os-entropy")]
#[test]
fn over_tls_the_deadline_covers_the_handshake() {
    let mut pair = Pair::new(Transport::Tls, Vec::new());
    let deadline = Deadline::at(at(1_000));
    // The request waits for the handshake, and the server never answers.
    assert!(pair.client.send(&get(b"/"), deadline, at(0)).unwrap());
    assert_eq!(pair.client.response(at(999)).unwrap().map(|_| ()), None);
    let error = pair.client.response(at(1_000)).unwrap_err();
    assert_eq!(
        (error.kind(), error.reason()),
        (Kind::Deadline, "the deadline came before the response head")
    );
}

#[test]
fn an_unread_body_drains_before_the_next_request_or_the_connection_closes() {
    let deadline = Deadline::at(at(1_000));
    for &transport in TRANSPORTS {
        // The application reads 8 bytes of the body, and leaves 32 bytes unread. That is within the
        // drain, so the connection carries the next request, and its response is exactly its own.
        let first = Reply {
            framing: Framing::Length(40),
            parts: vec![vec![b'a'; 8], vec![b'b'; 32]],
            finish: true,
        };
        let mut pair = Pair::new(transport, vec![first, Reply::whole(b"second")]);
        send(&mut pair, &get(b"/"), deadline, at(0)).unwrap();
        head(&mut pair, at(1));
        let mut region = WriteLoan::new(Vec::with_capacity(8));
        let read = pair.client.read_into(at(1), &mut region).unwrap();
        assert!(matches!(read, Read::Bytes(8)), "{transport:?}: {read:?}");
        send(&mut pair, &get(b"/"), deadline, at(2)).unwrap();
        head(&mut pair, at(3));
        let mut region = WriteLoan::new(Vec::with_capacity(64));
        let collected = loop {
            match pair.client.collect(at(3), &mut region).unwrap() {
                Collect::More => pair.transport(),
                collected => break collected,
            }
        };
        assert!(
            matches!(collected, Collect::Complete(None)),
            "{transport:?}: {collected:?}"
        );
        assert_eq!((region.filled(), pair.requests), (&b"second"[..], 2), "{transport:?}");

        // Here the rest of the body, 992 bytes, is still to come, and longer than the drain: the
        // connection closes, and carries no other request.
        let long = Reply {
            framing: Framing::Length(1000),
            parts: vec![vec![b'a'; 8]],
            finish: false,
        };
        let mut pair = Pair::new(transport, vec![long, Reply::whole(b"second")]);
        send(&mut pair, &get(b"/"), deadline, at(0)).unwrap();
        head(&mut pair, at(1));
        assert!(
            matches!(pair.client.next(at(1)).unwrap(), Some(Part::Data(_))),
            "{transport:?}"
        );
        let error = send(&mut pair, &get(b"/"), deadline, at(2)).unwrap_err();
        assert_eq!(
            (error.kind(), error.reason()),
            (Kind::Misuse, "the connection ended: make a new client"),
            "{transport:?}"
        );
        pair.transport();
        assert_eq!(pair.requests, 1, "{transport:?}");
    }
}

#[cfg(feature = "os-entropy")]
#[test]
fn over_tls_a_body_that_the_close_delimits_is_complete_only_after_close_notify() {
    let reply = || Reply {
        framing: Framing::Close,
        parts: vec![b"until the close".to_vec()],
        finish: true,
    };
    let body = |pair: &mut Pair| {
        let mut parts = Vec::new();
        for _ in 0..16 {
            match pair.client.next(at(1)).unwrap() {
                Some(Part::Data(data)) => parts.extend_from_slice(data.bytes()),
                Some(Part::End(outcome)) => return (parts, outcome),
                None => pair.transport(),
            }
        }
        panic!("the body did not end after 16 calls");
    };
    let deadline = Deadline::at(at(1_000));

    // The server sends `close_notify` after the body.
    let mut pair = Pair::new(Transport::Tls, vec![reply()]);
    send(&mut pair, &get(b"/"), deadline, at(0)).unwrap();
    head(&mut pair, at(1));
    let (parts, outcome) = body(&mut pair);
    assert_eq!(parts, b"until the close");
    assert!(matches!(outcome, Outcome::Complete(None)), "{outcome:?}");

    // The transport ends before the `close_notify` record, the last bytes that the server sends.
    let mut pair = Pair::new(Transport::Tls, vec![reply()]);
    pair.cut = true;
    send(&mut pair, &get(b"/"), deadline, at(0)).unwrap();
    head(&mut pair, at(1));
    let (parts, outcome) = body(&mut pair);
    assert_eq!(parts, b"until the close");
    assert!(matches!(outcome, Outcome::Truncated), "{outcome:?}");
}

#[cfg(feature = "os-entropy")]
#[test]
fn over_tls_a_server_that_selects_another_protocol_ends_the_client() {
    let mut pair = Pair::with(Transport::Tls, Vec::new(), (&[b"h2", b"http/1.1"], &[b"h2"]));
    let deadline = Deadline::at(at(1_000));
    assert!(pair.client.send(&get(b"/"), deadline, at(0)).unwrap());
    let error = (0..16)
        .find_map(|_| match pair.client.response(at(1)) {
            Ok(_) => {
                pair.transport();
                None
            }
            Err(error) => Some(error),
        })
        .expect("the client ends");
    assert_eq!(
        (error.kind(), error.reason()),
        (Kind::Unsupported, "the server selected a protocol other than HTTP/1.1")
    );
}

#[cfg(feature = "os-entropy")]
#[test]
fn a_close_after_the_exchange_sends_close_notify_and_releases_the_client() {
    let mut pair = Pair::new(Transport::Tls, vec![Reply::whole(b"done")]);
    send(&mut pair, &get(b"/"), Deadline::at(at(1_000)), at(0)).unwrap();
    head(&mut pair, at(1));
    let mut region = WriteLoan::new(Vec::with_capacity(64));
    let collected = loop {
        match pair.client.collect(at(1), &mut region).unwrap() {
            Collect::More => pair.transport(),
            collected => break collected,
        }
    };
    assert!(matches!(collected, Collect::Complete(None)));
    assert_eq!(pair.client.release(), None);
    pair.client.close(at(2)).unwrap();
    pair.transport();
    assert_eq!(pair.client.release(), Some(Ok(())));
    let Peer::Tls(server) = &mut pair.server else {
        panic!("the pair runs over TLS")
    };
    assert_eq!(server.parts().0.closure(), Some(rsnetwork::tls::Closure::Notified));
}

#[cfg(feature = "os-entropy")]
#[test]
fn a_reset_ends_a_body_that_the_close_delimits_as_reset_not_complete() {
    let reply = || Reply {
        framing: Framing::Close,
        parts: vec![b"until the close".to_vec()],
        finish: true,
    };
    let body = |pair: &mut Pair| {
        let mut parts = Vec::new();
        for _ in 0..16 {
            match pair.client.next(at(1)).unwrap() {
                Some(Part::Data(data)) => parts.extend_from_slice(data.bytes()),
                Some(Part::End(outcome)) => return (parts, outcome),
                None => pair.transport(),
            }
        }
        panic!("the body did not end after 16 calls");
    };
    let deadline = Deadline::at(at(1_000));

    // Over TCP, the transport fails after the bytes of the body.
    let mut pair = Pair::new(Transport::Plain, vec![reply()]);
    send(&mut pair, &get(b"/"), deadline, at(0)).unwrap();
    head(&mut pair, at(1));
    pair.client.reset();
    let (parts, outcome) = body(&mut pair);
    assert_eq!(parts, b"until the close");
    assert_matches!(outcome, Outcome::Reset(None));

    // Over TLS, the transport fails before the `close_notify` record.
    let mut pair = Pair::new(Transport::Tls, vec![reply()]);
    (pair.cut, pair.reset) = (true, true);
    send(&mut pair, &get(b"/"), deadline, at(0)).unwrap();
    head(&mut pair, at(1));
    let (parts, outcome) = body(&mut pair);
    assert_eq!(parts, b"until the close");
    assert_matches!(outcome, Outcome::Reset(None));
}

#[test]
fn a_response_before_the_end_of_the_request_body_leaves_the_client_working() {
    for &transport in TRANSPORTS {
        // The server answers at the request head, before the body, in three parts.
        let reply = Reply {
            framing: Framing::Length(9),
            parts: vec![b"one".to_vec(), b"two".to_vec(), b"six".to_vec()],
            finish: true,
        };
        let mut pair = Pair::new(transport, vec![reply]);
        let post = Request {
            method: Method::POST,
            length: Some(9),
            ..get(b"/")
        };
        send(&mut pair, &post, Deadline::at(at(1_000)), at(0)).unwrap();
        for part in [b"abc", b"def", b"ghi"] {
            pair.transport();
            pair.client.write(&Lease::from(&part[..]), at(0)).unwrap();
        }
        pair.client.finish(at(0)).unwrap();
        head(&mut pair, at(0));
        let mut parts = Vec::new();
        let outcome = loop {
            match pair.client.next(at(0)).unwrap() {
                Some(Part::Data(data)) => parts.extend_from_slice(data.bytes()),
                Some(Part::End(outcome)) => break outcome,
                None => pair.transport(),
            }
        };
        assert_eq!(parts, b"onetwosix", "{transport:?}");
        assert_matches!(outcome, Outcome::Complete(None), "{transport:?}");
    }
}

/// Request trailers wait for a place in a full output queue (N214). The test holds the
/// acknowledgements, so the queue stays full. Each chunk of a body takes three entries (its size
/// line, its data, and its CRLF) and the trailer section one, so a queue of 15 entries is full
/// when a write refuses with `Kind::Overload`: the trailer call then gives `false`. After the
/// transport accepted the output, it gives `true`, and the bytes are each part and then the last
/// chunk with the trailer section (RFC 9112, section 7.1.2).
#[test]
fn over_http1_request_trailers_wait_for_a_place_in_a_full_output_queue() {
    let limits = Limits {
        queue: NonZeroUsize::new(15).unwrap(),
        ..CLIENT_LIMITS
    };
    let mut client = Http1::plain(limits, clock(), &budget()).unwrap();
    let mut sent = Vec::new();
    let mut accept = |client: &mut Http1| {
        while let Some(output) = client.output(&mut own_regions()) {
            sent.extend_from_slice(output.region.bytes());
            client.ack(output.id, output.region.initialized()).unwrap();
        }
    };
    let post = Request {
        method: Method::POST,
        length: None,
        ..get(b"/")
    };
    assert!(client.send(&post, Deadline::at(at(1_000)), at(0)).unwrap());
    accept(&mut client);
    let part = Lease::from(vec![b'z'; 1000]);
    let mut parts = 0;
    loop {
        match client.write(&part, at(0)) {
            Ok(()) => parts += 1,
            Err(error) if error.kind() == Kind::Overload => break,
            Err(error) => panic!("{error}"),
        }
        assert!(parts < 1000, "the output queue is never full");
    }
    let trailers = [Field::new(b"x-request", b"done").unwrap()];
    let first = client.finish_with_trailers(&trailers, at(0));
    assert_eq!(first.map_err(|error| error.kind()), Ok(false), "the trailers wait");
    accept(&mut client);
    let second = client.finish_with_trailers(&trailers, at(0));
    assert_eq!(second.map_err(|error| error.kind()), Ok(true));
    accept(&mut client);
    assert_eq!(sent.iter().filter(|&&byte| byte == b'z').count(), parts * 1000);
    assert!(sent.ends_with(b"\r\n0\r\nx-request: done\r\n\r\n"), "{sent:?}");
}

#[cfg(all(feature = "tcp", not(target_family = "wasm")))]
#[test]
fn one_deadline_expires_in_the_body_after_the_second_family_connects() {
    use core::alloc::Layout;
    use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use core::num::NonZeroU32;
    use core::task::Poll;
    use rsnetwork::buffer::Pool;
    use rsnetwork::capacity::Permit;
    use rsnetwork::client::establish::{Candidate, ConnectError, Dial, Step};
    use rsnetwork::host::{Next, Tcp};
    use std::io::{Read as _, Write as _};
    use std::net::{TcpListener, TcpStream};

    let pair = |ip| {
        let listener = TcpListener::bind(SocketAddr::new(ip, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let stream = TcpStream::connect(address).unwrap();
        let (peer, _) = listener.accept().unwrap();
        (address, Some(stream), peer)
    };
    let (v6, mut first, mut losing_peer) = pair(IpAddr::V6(Ipv6Addr::LOCALHOST));
    let (v4, mut second, mut serving_peer) = pair(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let mem = budget();
    let lifetime = Deadline::at(at(500));
    let mut op = Operation::new(lifetime, NonZeroUsize::new(2).unwrap());
    let addresses = [v6, v4];
    // The host withholds the first completion. Both handles own real sockets.
    let mut race = Dial::default().race(&addresses, &mut op, at(40), &mem).unwrap();
    let mut started = Vec::new();
    let mut start = |candidate: &Candidate, place| {
        let addr = candidate.address;
        started.push(addr);
        Ok((if addr == v4 { second.take() } else { first.take() }, place, addr == v4))
    };
    let poll = |attempt: &mut (Option<TcpStream>, Permit, bool)| {
        if attempt.2 {
            Poll::Ready(Ok::<_, ConnectError>(attempt.0.take().unwrap()))
        } else {
            Poll::Pending
        }
    };
    for now in [40, 289] {
        assert_matches!(race.advance(at(now), &mut start, poll),Ok(Step::Wait(d)) if d==Deadline::at(at(290)));
    }
    let Step::Connected(winner) = race.advance(at(290), &mut start, poll).unwrap() else {
        panic!("the second family must connect");
    };
    drop(race);
    assert_eq!(started, [v6, v4]);
    let socket_timeout = Duration::from_secs(2);
    losing_peer.set_read_timeout(Some(socket_timeout)).unwrap();
    assert_eq!(losing_peer.read(&mut [0; 1]).unwrap(), 0);
    assert_eq!(op.occupied(), 0);
    let mut pool = Pool::new(&mem, NonZeroU32::new(2).unwrap(), Layout::new::<[u8; 1024]>()).unwrap();
    let mut tcp = Tcp::new(winner).unwrap();
    let mut client = Http1::plain(CLIENT_LIMITS, clock(), &mem).unwrap();
    assert!(client.send(&get(b"/"), &op, at(290)).unwrap());
    tcp.pump(&mut client, &mut pool).unwrap();
    let mut reply = [&b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\na"[..], b"bc"].into_iter();
    let until = std::time::Instant::now() + socket_timeout;
    let mut drive = |client: &mut Http1| {
        let remaining = until.saturating_duration_since(std::time::Instant::now());
        assert!(!remaining.is_zero(), "the loopback response did not arrive");
        if let Next::Wait { read: true, .. } = tcp.pump(client, &mut pool).unwrap() {
            if let Some(part) = reply.next() {
                serving_peer.write_all(part).unwrap();
            }
            // Wait for the kernel to deliver bytes. Only the binding consumes them.
            let socket = tcp.socket();
            socket.set_nonblocking(false).unwrap();
            socket.set_read_timeout(Some(remaining)).unwrap();
            assert_eq!(socket.peek(&mut [0]).unwrap(), 1);
            socket.set_nonblocking(true).unwrap();
        }
    };
    while client.response(at(300)).unwrap().is_none() {
        drive(&mut client);
    }
    let mut bytes = Vec::new();
    while bytes.len() < 3 {
        match client.next(at(300)).unwrap() {
            Some(Part::Data(data)) => bytes.extend_from_slice(data.bytes()),
            None => drive(&mut client),
            Some(Part::End(end)) => panic!("the response ended early with {end:?}"),
        }
    }
    assert_eq!(bytes, b"abc");
    assert_matches!(client.next(at(499)).unwrap(), None);
    assert_matches!(client.next(at(500)),Err(e) if e.kind()==Kind::Deadline && e.reason()=="the deadline came before the end of the response");
    assert_eq!(client.delivered(), 3);
}

#[test]
fn only_response_progress_renews_body_idle_time_within_the_absolute_lifetime() {
    use rsnetwork::client::Operation;
    for (lifetime, expiry, reason) in [
        (500, 160, "the response body reached its idle limit"),
        (145, 145, "the deadline came before the end of the response"),
    ] {
        let op = Operation::new(Deadline::at(at(lifetime)), NonZeroUsize::MIN)
            .with_body_idle(Duration::from_millis(50))
            .unwrap();
        let mut client = Http1::plain(CLIENT_LIMITS, clock(), &budget()).unwrap();
        assert!(client.send(&get(b"/"), &op, at(0)).unwrap());
        assert!(client.response(at(99)).unwrap().is_none());
        give_client(&mut client, b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n".to_vec()).unwrap();
        assert_eq!(client.response(at(100)).unwrap().unwrap().status().code(), 200);
        give_client(&mut client, b"ab".to_vec()).unwrap();
        assert_matches!(client.next(at(110)).unwrap(),Some(Part::Data(d)) if d.bytes()==b"ab");
        assert_matches!(client.next(at(expiry - 1)).unwrap(), None);
        assert_matches!(client.wait(),Wait::Until{deadline:Some(d),..} if d==Deadline::at(at(expiry)));
        assert_matches!(client.next(at(expiry)),Err(e) if e.kind()==Kind::Deadline && e.reason()==reason);
        assert_eq!(client.delivered(), 2);
    }
}

#[test]
fn a_complete_early_response_ends_its_idle_timer_while_the_upload_continues() {
    use rsnetwork::client::Operation;
    let op = Operation::new(Deadline::at(at(1_000)), NonZeroUsize::MIN)
        .with_body_idle(Duration::from_millis(50))
        .unwrap();
    let mut client = Http1::plain(CLIENT_LIMITS, clock(), &budget()).unwrap();
    let post = Request {
        method: Method::POST,
        length: Some(1),
        ..get(b"/")
    };
    assert!(client.send(&post, &op, at(0)).unwrap());
    give_client(&mut client, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()).unwrap();
    assert_eq!(client.response(at(10)).unwrap().unwrap().status().code(), 200);
    assert_matches!(client.next(at(10)).unwrap(), Some(Part::End(Outcome::Complete(None))));
    client.write(&Lease::from(&b"x"[..]), at(70)).unwrap();
    client.finish(at(70)).unwrap();
    while let Some(output) = client.output(&mut own_regions()) {
        client.ack(output.id, output.region.initialized()).unwrap();
    }
    assert_matches!(client.wait(), Wait::Until { deadline: None, .. });
}

/// Gives `false` for a call that refuses because the output queue is full: it waits.
fn queued(result: Result<(), rsnetwork::drive::Error>) -> bool {
    match result {
        Ok(()) => true,
        Err(error) if error.kind() == Kind::Overload => false,
        Err(error) => panic!("the call refused: {error}"),
    }
}

/// Calls `call` until it gives `true`, with a turn of the transport after each wait, as a binding
/// does.
fn until(pair: &mut Pair, mut call: impl FnMut(&mut Http1) -> bool) {
    for _ in 0..16 {
        if call(&mut pair.client) {
            return;
        }
        pair.transport();
    }
    panic!("the call still waits after 16 turns of the transport");
}

#[test]
fn a_request_written_before_the_tls_handshake_goes_when_its_calls_go_on() {
    // Only the calls drive a client. Before the end of the handshake, the flight of the server
    // waits in the input until a call reads it, so a call that waits for the output must drive.
    // 20 parts fill the output queue of 16 places with each framing.
    const PARTS: u64 = 20;
    let deadline = Deadline::at(at(1_000));
    let part = Lease::from(vec![b'u'; 4096]);
    let trailers = [Field::new(b"x-trailer", b"done").unwrap()];
    for &transport in TRANSPORTS {
        for length in [None, Some(PARTS * 4096)] {
            // The server answers with a head and keeps its response open, so it reads each byte of
            // the upload.
            let open = Reply {
                framing: Framing::Length(4),
                parts: Vec::new(),
                finish: false,
            };
            let mut pair = Pair::new(transport, vec![open]);
            let post = Request {
                method: Method::POST,
                length,
                ..get(b"/")
            };
            assert!(pair.client.send(&post, deadline, at(0)).unwrap());
            for _ in 0..PARTS {
                until(&mut pair, |client| queued(client.write(&part, at(0))));
            }
            match length {
                None => until(&mut pair, |client| {
                    client.finish_with_trailers(&trailers, at(0)).unwrap()
                }),
                Some(_) => until(&mut pair, |client| queued(client.finish(at(0)))),
            }
            let head = head(&mut pair, at(1));
            assert_eq!(head.status().code(), 200, "{transport:?} {length:?}");
        }
    }
}

/// A server can end the connection with a complete response (RFC 9112, section 9.6). The wrong
/// implementation that this test catches: a client that takes the end of the connection only in a
/// drive, and gives `false` with no drive, so its host calls again until the deadline.
#[test]
fn a_response_that_closes_the_connection_refuses_the_next_request() {
    let mut client = Http1::plain(CLIENT_LIMITS, clock(), &budget()).unwrap();
    let deadline = Deadline::at(at(1_000));
    assert!(client.send(&get(b"/"), deadline, at(0)).unwrap());
    while let Some(output) = client.output(&mut own_regions()) {
        client.ack(output.id, output.region.initialized()).unwrap();
    }
    let response = b"HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: 4\r\n\r\ndone";
    give_client(&mut client, response.to_vec()).unwrap();
    assert_eq!(client.response(at(1)).unwrap().unwrap().status().code(), 200);
    let mut region = WriteLoan::new(Vec::with_capacity(64));
    assert_matches!(client.collect(at(1), &mut region).unwrap(), Collect::Complete(None));
    let error = client.send(&get(b"/"), deadline, at(2)).unwrap_err();
    assert_eq!(
        (error.kind(), error.reason()),
        (Kind::Misuse, "the connection ended: make a new client")
    );
}

/// The wrong implementation that this test catches: a client that keeps only the last
/// informational head.
#[test]
fn each_early_hint_comes_in_order_before_the_final_head_and_the_bound_counts_the_rest() {
    let mut client = Http1::plain(CLIENT_LIMITS, clock(), &budget()).unwrap();
    for count in [2, INFORMATIONAL_MAX + 2] {
        assert!(client.send(&get(b"/"), Deadline::at(at(1_000)), at(0)).unwrap());
        while let Some(output) = client.output(&mut own_regions()) {
            client.ack(output.id, output.region.initialized()).unwrap();
        }
        let mut bytes = Vec::new();
        for hint in 0..count {
            bytes.extend_from_slice(format!("HTTP/1.1 103 Early Hints\r\nlink: </{hint}.css>\r\n\r\n").as_bytes());
        }
        bytes.extend_from_slice(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n");
        give_client(&mut client, bytes).unwrap();
        // A client that reads each hint as it comes keeps no queue. One that takes the final head
        // first finds the hints that waited, at most the bound of them.
        if count > INFORMATIONAL_MAX {
            assert_eq!(client.response(at(0)).unwrap().unwrap().status().code(), 200);
        }
        for hint in 0..count.min(INFORMATIONAL_MAX) {
            let link = format!("</{hint}.css>");
            assert_matches!(
                client.informational(at(0)).unwrap(),
                Some(Informational::Head(head))
                    if head.status().code() == 103 && head.fields().next().is_some_and(|field| field.value() == link.as_bytes())
            );
        }
        if count > INFORMATIONAL_MAX {
            assert_matches!(client.informational(at(0)).unwrap(), Some(Informational::Dropped(2)));
        }
        assert_matches!(client.informational(at(0)).unwrap(), None);
        assert_eq!(client.response(at(0)).unwrap().unwrap().status().code(), 200);
        let mut region = WriteLoan::new(Vec::with_capacity(64));
        assert_matches!(client.collect(at(0), &mut region).unwrap(), Collect::Complete(None));
    }
}
