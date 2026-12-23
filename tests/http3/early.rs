//! A request in early data (N522). Only a marked request goes before the handshake completes, and
//! the server sees its mark. A server that does not keep the SETTINGS of the session makes a full
//! handshake, and the request arrives one time (RFC 8470, and RFC 9114, section 7.2.4.2).

use core::num::NonZeroUsize;
use std::sync::Arc;

use rsnetwork::client::{self, Request};
use rsnetwork::drive::Kind;
use rsnetwork::h3;
use rsnetwork::message::Stream;
use rsnetwork::qpack;
use rsnetwork::quic::{self, Endpoint, EndpointKeys, EndpointLimits, Handle, Path, REDEEMED_BYTES_DEFAULT, Route};
use rsnetwork::server::Http3;
use rsnetwork::tls::{ClientConfig, Handshake, Resumption, ServerConfig};
use rsnetwork::value::Method;

use super::quic_path::{
    SERVER_ADDRESS, budget, client_address, configs_with, driven_at, from_server, give_at, ms, sent_at,
};
use super::{BODY_BYTES, get, later, ok};

/// Whether the `http` request of `head` has the mark of early data.
#[cfg(feature = "http")]
fn marked(head: &rsnetwork::message::RequestHead) -> bool {
    let limits = rsnetwork::h1::Limits {
        head_bytes: 4096,
        fields: 32,
        name_bytes: 64,
        value_bytes: 512,
    };
    let request = rsnetwork::http::Adapter::new(limits, &budget()).request(head, ());
    request
        .unwrap()
        .extensions()
        .get::<rsnetwork::http::EarlyData>()
        .is_some()
}

/// The configurations of a client and a server that keep sessions, for HTTP/3.
struct Service {
    client: ClientConfig,
    server: ServerConfig,
    keys: Arc<EndpointKeys>,
}

impl Service {
    fn new() -> Self {
        let sessions = Resumption::Process(NonZeroUsize::new(8).unwrap());
        let (client, server) = configs_with(None, b"h3", sessions, Default::default());
        let keys = Arc::new(EndpointKeys::generate(&server, 2, REDEEMED_BYTES_DEFAULT).unwrap());
        Self { client, server, keys }
    }
}

/// One connection of the client, and a listener that takes early data.
struct Visit {
    client: client::Http3,
    cq: quic::Connection,
    endpoint: Endpoint,
    /// The limits of the server.
    limits: h3::Limits,
    server: Option<(Handle, Http3)>,
}

impl Visit {
    fn new(service: &Service, limits: h3::Limits) -> Self {
        let admission = EndpointLimits {
            early_bytes_max: 1 << 16,
            ..EndpointLimits::default()
        };
        let keys = Arc::clone(&service.keys);
        let transport = quic::Limits::DEFAULT;
        let endpoint = Endpoint::new(&service.server, keys, 1, admission, transport, &budget()).unwrap();
        let path = Path {
            local: client_address(4301),
            peer: SERVER_ADDRESS,
        };
        let mut cq =
            quic::Connection::client(&service.client, "server.test", path, transport, &budget(), ms(0)).unwrap();
        let client = client::Http3::new(&mut cq, h3::Limits::default(), BODY_BYTES, ms(0).domain(), &budget());
        Self {
            client: client.unwrap(),
            cq,
            endpoint,
            limits,
            server: None,
        }
    }

    /// Calls the server of the connection, and its QUIC connection.
    fn server<T>(&mut self, call: impl FnOnce(&mut Http3, &mut quic::Connection) -> T) -> T {
        let (handle, server) = self.server.as_mut().expect("the listener accepted the client");
        self.endpoint.with_connection(*handle, |sq| call(server, sq)).unwrap()
    }

    fn drive_client(&mut self) {
        for event in driven_at(&mut self.cq, ms(0)) {
            self.client.event(&mut self.cq, event, ms(0)).unwrap();
        }
        self.client.drive(&mut self.cq, ms(0)).unwrap();
    }

    /// The datagrams that the client sends now reach the server. Gives whether it sent one.
    fn up(&mut self) -> bool {
        self.drive_client();
        let datagrams = sent_at(&mut self.cq, ms(0));
        for datagram in &datagrams {
            let path = from_server(client_address(4301));
            let route = self.endpoint.route(path, datagram, &mut [0; 1200], ms(0)).unwrap();
            if let Route::Accepted(handle) = route {
                let (limits, clock) = (self.limits, ms(0).domain());
                let server = self
                    .endpoint
                    .with_connection(handle, |sq| Http3::new(sq, limits, BODY_BYTES, clock, &budget()));
                self.server = Some((handle, server.unwrap().unwrap()));
            }
            self.server(|server, sq| {
                for event in give_at(sq, datagram, ms(0)) {
                    server.event(sq, event, ms(0)).unwrap();
                }
            });
        }
        !datagrams.is_empty()
    }

    /// The datagrams that the server sends now reach the client. Gives whether it sent one.
    fn down(&mut self) -> bool {
        let datagrams = self.server(|server, sq| {
            for event in driven_at(sq, ms(0)) {
                server.event(sq, event, ms(0)).unwrap();
            }
            server.drive(sq, ms(0)).unwrap();
            sent_at(sq, ms(0))
        });
        for datagram in &datagrams {
            for event in give_at(&mut self.cq, datagram, ms(0)) {
                self.client.event(&mut self.cq, event, ms(0)).unwrap();
            }
        }
        self.drive_client();
        !datagrams.is_empty()
    }

    /// Runs both ends until neither one sends a datagram.
    fn run(&mut self) {
        for _ in 0..64 {
            let (up, down) = (self.up(), self.down());
            if !(up || down) {
                return;
            }
        }
        panic!("the ends send with no end");
    }

    /// Sends `request` with the mark.
    fn send_early(&mut self, request: &Request<'_>) -> Option<Stream> {
        self.client.send_early(&mut self.cq, request, later(), ms(0)).unwrap()
    }

    /// Sends `request` with no mark.
    fn send(&mut self, request: &Request<'_>) -> Option<Stream> {
        self.client.send(&mut self.cq, request, later(), ms(0)).unwrap()
    }

    /// Answers each request that waits at the server, and gives its target and its mark.
    fn answer(&mut self) -> Vec<(Vec<u8>, bool)> {
        self.server(|server, sq| {
            let mut requests = Vec::new();
            while let Some((stream, head)) = server.request(sq, ms(0)).unwrap() {
                assert!(server.respond(sq, stream, &ok(Some(0)), ms(0)).unwrap());
                #[cfg(feature = "http")]
                assert_eq!(marked(&head), head.is_early());
                requests.push((head.target().as_bytes().to_vec(), head.is_early()));
            }
            requests
        })
    }

    /// Whether the response head of `stream` is at the client.
    fn answered(&mut self, stream: Stream) -> bool {
        self.client.response(&mut self.cq, stream, ms(0)).unwrap().is_some()
    }
}

/// The wrong implementation that this test catches: a client that sends a request with no mark in
/// early data, also after a marked request started the control stream.
#[test]
fn only_a_marked_request_goes_before_the_handshake_completes_and_the_server_sees_its_mark() {
    let service = Service::new();
    // With no session, a marked request waits for the handshake, and has no mark.
    let mut first = Visit::new(&service, h3::Limits::default());
    assert_eq!(first.send_early(&get(b"/")), None);
    first.run();
    first.send_early(&get(b"/")).unwrap();
    first.up();
    assert_eq!(first.answer(), [(b"/".to_vec(), false)]);
    first.run();
    drop(first);

    let pay = Request {
        method: Method::POST,
        ..get(b"/pay")
    };
    let mut visit = Visit::new(&service, h3::Limits::default());
    assert_eq!(visit.send(&pay), None);
    let marked = [&b"/a"[..], b"/b"].map(|target| visit.send_early(&get(target)).unwrap());
    assert_eq!(visit.send(&pay), None);
    // Both marked requests are in the first flight, and so is each answer.
    visit.up();
    assert_eq!(visit.answer(), [(b"/a".to_vec(), true), (b"/b".to_vec(), true)]);
    assert!(visit.server(|_, sq| sq.negotiated().is_none()));
    visit.down();
    assert!(marked.into_iter().all(|stream| visit.answered(stream)));

    visit.run();
    let paid = visit.send(&pay).unwrap();
    visit.up();
    assert_eq!(visit.answer(), [(b"/pay".to_vec(), false)]);
    visit.run();
    assert!(visit.answered(paid));
}

/// The wrong implementation that this test catches: a server that takes the early data of a client
/// that remembers SETTINGS which the server does not keep.
#[test]
fn a_server_that_does_not_keep_its_settings_gets_the_early_request_one_time_after_a_full_handshake() {
    let with = |change: fn(&mut qpack::Limits)| {
        let mut limits = h3::Limits::default();
        change(&mut limits.decoder);
        limits
    };
    for (limits, handshake) in [
        (with(|now| now.list_bytes += 1), Handshake::Resumed),
        (with(|now| now.blocked_streams += 1), Handshake::Resumed),
        (with(|now| now.list_bytes -= 1), Handshake::Full),
        (with(|now| now.blocked_streams -= 1), Handshake::Full),
        (with(|now| now.table_bytes -= 1), Handshake::Full),
        // RFC 9204, section 3.2.3: a client can use the table at once, so its capacity stays.
        (with(|now| now.table_bytes += 1), Handshake::Full),
    ] {
        let service = Service::new();
        Visit::new(&service, h3::Limits::default()).run();
        let mut visit = Visit::new(&service, limits);
        let stream = visit.send_early(&get(b"/")).unwrap();
        visit.up();
        let mut requests = visit.answer();
        let early = handshake == Handshake::Resumed;
        assert_eq!(requests.len(), usize::from(early), "{limits:?}");
        visit.run();
        requests.extend(visit.answer());
        assert_eq!(requests, [(b"/".to_vec(), early)], "{limits:?}");
        visit.run();
        assert!(visit.answered(stream));
        assert_eq!(visit.cq.negotiated().unwrap().handshake, handshake, "{limits:?}");
    }
}

/// The wrong implementation that this test catches: a server whose session has no SETTINGS,
/// because its HTTP/3 state came after the ClientHello.
#[test]
fn an_http3_state_that_comes_after_the_first_datagram_is_refused_when_early_data_is_permitted() {
    let service = Service::new();
    let mut visit = Visit::new(&service, h3::Limits::default());
    let datagram = &sent_at(&mut visit.cq, ms(0))[0];
    let path = from_server(client_address(4301));
    let Route::Accepted(handle) = visit.endpoint.route(path, datagram, &mut [0; 1200], ms(0)).unwrap() else {
        panic!("the listener takes the first datagram of the client");
    };
    let late = visit.endpoint.with_connection(handle, |sq| {
        give_at(sq, datagram, ms(0));
        Http3::new(sq, h3::Limits::default(), BODY_BYTES, ms(0).domain(), &budget())
    });
    assert_eq!(late.unwrap().err().map(|error| error.kind()), Some(Kind::Misuse));
}
