//! Early data (N323): a client that resumes a session sends the data of its marked streams in
//! 0-RTT packets, and a listener with a limit for early data takes them (RFC 9001, section 4.6).

use std::assert_matches;
use std::collections::BTreeMap;
use std::sync::Arc;

use super::endpoint::{address, configs_for};
use super::{CA, CLIENT_PORT, Pair, SERVER, SERVER_PORT, SESSIONS, at, budget, kinds, path};
use rsnetwork::buffer::{Backing, Buffer as _, Lease};
use rsnetwork::drive::{Kind, Progress, Turn};
use rsnetwork::quic::frame::Direction;
use rsnetwork::quic::packet::{Datagrams, Kind as PacketKind};
use rsnetwork::quic::{Connection, Endpoint, EndpointKeys, EndpointLimits, Event, Handle, Limits, Route, StreamId};
use rsnetwork::time::Instant;
use rsnetwork::tls::{ClientConfig, Handshake, ServerConfig};

/// A limit for early data that no flight of these tests reaches.
const EARLY: u64 = 1 << 16;

/// A client and a server that resume sessions.
struct Service {
    client: ClientConfig,
    server: ServerConfig,
    keys: Arc<EndpointKeys>,
}

impl Service {
    fn new() -> Self {
        let (client, server, keys) = configs_for(CA, SERVER, &[], SESSIONS);
        Self { client, server, keys }
    }

    /// The listener with the number `worker`, whose connections have `limits`, and take
    /// `early_bytes_max` bytes of 0-RTT packets.
    fn listener(&self, worker: u64, early_bytes_max: u64, limits: Limits) -> Endpoint {
        let admission = EndpointLimits {
            early_bytes_max,
            ..EndpointLimits::default()
        };
        Endpoint::new(
            &self.server,
            Arc::clone(&self.keys),
            worker,
            admission,
            limits,
            &budget(),
        )
        .unwrap()
    }
}

/// A client on the port `port` and its connection at a listener, with the events of each end.
struct Link<'a> {
    endpoint: &'a mut Endpoint,
    port: u16,
    client: Connection,
    handle: Option<Handle>,
    at_client: Vec<Event>,
    at_server: Vec<Event>,
}

impl<'a> Link<'a> {
    fn new(endpoint: &'a mut Endpoint, service: &Service, port: u16) -> Self {
        let route = path(CLIENT_PORT, SERVER_PORT);
        Self {
            endpoint,
            port,
            client: Connection::client(&service.client, "server.test", route, Limits::DEFAULT, &budget(), at(0))
                .unwrap(),
            handle: None,
            at_client: Vec::new(),
            at_server: Vec::new(),
        }
    }

    /// Opens an early stream of the client in `direction`, and sends `data` and its end on it.
    fn send_early(&mut self, direction: Direction, data: Vec<u8>) -> StreamId {
        let id = self.client.open_early(direction).unwrap();
        let id = id.expect("the session permits early data");
        self.client.send(id, Lease::from(data), true).unwrap();
        id
    }

    /// Gives `datagram` of the client to the listener at `now`.
    fn up(&mut self, datagram: Vec<u8>, now: Instant) {
        let mut reply = [0; 1200];
        let route = self.endpoint.route(address(self.port), &datagram, &mut reply, now);
        let handle = match route.unwrap() {
            Route::Accepted(handle) => *self.handle.insert(handle),
            Route::Existing(handle) => handle,
            Route::Reply(len) => return self.down(reply[..len].to_vec(), now),
            other => panic!("unexpected route {other:?}"),
        };
        let events = self
            .endpoint
            .with_connection(handle, |server| receive(server, datagram, now));
        self.at_server.extend(events.unwrap());
    }

    fn down(&mut self, datagram: Vec<u8>, now: Instant) {
        self.at_client.extend(receive(&mut self.client, datagram, now));
    }

    fn server<T>(&mut self, call: impl FnOnce(&mut Connection) -> T) -> T {
        let handle = self.handle.expect("the listener accepted the client");
        self.endpoint.with_connection(handle, call).unwrap()
    }

    /// Runs both ends at `now` until neither one sends a datagram.
    fn run(&mut self, now: Instant) {
        for _ in 0..64 {
            let (events, up) = turn(&mut self.client, now);
            self.at_client.extend(events);
            let down = if self.handle.is_some() {
                let (events, down) = self.server(|server| turn(server, now));
                self.at_server.extend(events);
                down
            } else {
                Vec::new()
            };
            if up.is_empty() && down.is_empty() {
                return;
            }
            up.into_iter().for_each(|datagram| self.up(datagram, now));
            down.into_iter().for_each(|datagram| self.down(datagram, now));
        }
        panic!("the ends send with no end");
    }
}

/// Gives `datagram` to `connection` at `now`, and gives the events.
fn receive(connection: &mut Connection, datagram: Vec<u8>, now: Instant) -> Vec<Event> {
    let len = connection.local_cid().as_bytes().len();
    let mut datagrams = Datagrams::new(Backing::from(datagram), None, len);
    let path = connection.path();
    events(|| connection.receive(&mut datagrams, path, now))
}

/// Drives `connection` at `now`, and gives the events and the datagrams that it sends.
fn turn(connection: &mut Connection, now: Instant) -> (Vec<Event>, Vec<Vec<u8>>) {
    (events(|| connection.drive(now)), Pair::send(connection, now))
}

/// The events of `call`, which runs until it gives none and has no work.
fn events(mut call: impl FnMut() -> (Option<Event>, Turn)) -> Vec<Event> {
    let mut events = Vec::new();
    for _ in 0..256 {
        match call() {
            (Some(event), _) => events.push(event),
            (None, turn) if turn.progress == Progress::Pending => {}
            (None, _) => return events,
        }
    }
    panic!("a call gives at most 256 events");
}

/// The stream data of `events`: the bytes, whether they end the stream, and whether they are early.
fn data(events: &[Event]) -> Vec<(&[u8], bool, bool)> {
    let data = |event| match event {
        &Event::Stream {
            ref data, end, early, ..
        } => Some((data.bytes(), end, early)),
        _ => None,
    };
    events.iter().filter_map(data).collect()
}

#[test]
fn a_marked_request_of_a_resumed_client_gets_its_answer_in_the_first_round_trip() {
    let service = Service::new();
    let mut endpoint = service.listener(37, EARLY, Limits::DEFAULT);
    // With no session, a marked stream waits for the handshake.
    let mut first = Link::new(&mut endpoint, &service, 4301);
    assert_eq!(first.client.open_early(Direction::Bidirectional), Ok(None));
    first.run(at(0));
    assert!(
        first
            .at_client
            .iter()
            .any(|event| matches!(event, Event::Openable(Direction::Bidirectional)))
    );
    assert_eq!(first.client.negotiated().unwrap().handshake, Handshake::Full);

    // The second client sends its datagrams in the other order, so its 0-RTT packet arrives before
    // the rest of the ClientHello.
    for (port, reversed) in [(4302, false), (4303, true)] {
        let mut link = Link::new(&mut endpoint, &service, port);
        // A stream with no mark never carries early data.
        assert_eq!(
            link.client.open(Direction::Bidirectional).unwrap_err().kind(),
            Kind::Misuse
        );
        let id = link.send_early(Direction::Bidirectional, b"request".to_vec());
        let mut flight = Pair::send(&mut link.client, at(0));
        if reversed {
            flight.reverse();
        }
        flight.into_iter().for_each(|datagram| link.up(datagram, at(0)));
        assert_eq!(data(&link.at_server), [(&b"request"[..], true, true)]);
        assert!(link.server(|server| server.negotiated().is_none()));
        // The answer goes with the first flight of the server.
        let answer = link.server(|server| {
            server.send(id, Lease::from(&b"answer"[..]), true).unwrap();
            Pair::send(server, at(0))
        });
        answer.into_iter().for_each(|datagram| link.down(datagram, at(0)));
        assert_eq!(data(&link.at_client), [(&b"answer"[..], true, false)]);
        assert_eq!(link.client.negotiated().unwrap().handshake, Handshake::Resumed);

        // The connection goes on, and its later data is not early.
        link.run(at(0));
        assert!(link.client.is_confirmed());
        link.at_server.clear();
        let id = link.client.open(Direction::Unidirectional).unwrap().unwrap();
        link.client.send(id, Lease::from(&b"later"[..]), true).unwrap();
        link.run(at(0));
        assert_eq!(data(&link.at_server), [(&b"later"[..], true, false)]);
    }
}

#[test]
fn a_copy_of_the_first_flight_gives_no_early_data() {
    let service = Service::new();
    let mut endpoint = service.listener(37, EARLY, Limits::DEFAULT);
    Link::new(&mut endpoint, &service, 4301).run(at(0));
    let mut link = Link::new(&mut endpoint, &service, 4302);
    link.send_early(Direction::Unidirectional, b"request".to_vec());
    let flight = Pair::send(&mut link.client, at(0));
    for datagram in flight.clone() {
        link.up(datagram, at(0));
    }
    assert_eq!(data(&link.at_server), [(&b"request"[..], true, true)]);
    // An attacker sends the same datagrams from another address.
    let mut copy = Link::new(&mut endpoint, &service, 4303);
    flight.into_iter().for_each(|datagram| copy.up(datagram, at(0)));
    assert!(copy.server(|server| server.negotiated().is_none()));
    assert!(copy.at_server.is_empty(), "{:?}", copy.at_server);
}

/// What a server read of one stream: its bytes, and its end or the code of its reset.
#[derive(Default)]
struct Read {
    bytes: Vec<u8>,
    end: Option<Result<(), u64>>,
}

#[test]
fn early_data_that_the_server_refuses_goes_again_after_the_handshake_within_the_new_limits() {
    // HTTP/3, the protocol of the configurations, needs three unidirectional streams.
    let lower = Limits {
        streams_uni_max: 3,
        stream_bytes_max: 1 << 14,
        ..Limits::DEFAULT
    };
    let servers = [
        // The server has no limit for early data any more. It still resumes the session.
        (0, Limits::DEFAULT, Handshake::Resumed),
        // The limits of the connection fell, so the client makes a full handshake. Three of its
        // streams are above the new stream limit.
        (EARLY, lower, Handshake::Full),
        // The server takes the first packets only.
        (3_000, Limits::DEFAULT, Handshake::Resumed),
    ];
    // Each stream goes out as early data, or the first one goes out in part.
    for ((early_bytes_max, limits, handshake), len) in servers.into_iter().flat_map(|s| [(s, 1_000), (s, 40_000)]) {
        let service = Service::new();
        let mut before = service.listener(37, EARLY, Limits::DEFAULT);
        Link::new(&mut before, &service, 4301).run(at(0));
        let mut after = service.listener(38, early_bytes_max, limits);
        let mut link = Link::new(&mut after, &service, 4302);
        let ids = [1, 2, 3, 4, 5].map(|mark| (link.send_early(Direction::Unidirectional, vec![mark; len]), mark));
        let cut = link.send_early(Direction::Unidirectional, vec![6; len]);
        let mut flight = Pair::send(&mut link.client, at(0));
        // The client cancels the last request before the server answers.
        link.client.reset(cut, 7).unwrap();
        flight.extend(Pair::send(&mut link.client, at(0)));
        flight.into_iter().for_each(|datagram| link.up(datagram, at(0)));
        let taken: usize = data(&link.at_server).iter().map(|(bytes, ..)| bytes.len()).sum();
        let part = early_bytes_max == 3_000;
        assert!(
            if part { (1..=3_000).contains(&taken) } else { taken == 0 },
            "{taken} early bytes"
        );

        let mut streams = BTreeMap::<u64, Read>::new();
        let mut ms = 0;
        while streams.values().filter(|read| read.end.is_some()).count() <= ids.len() {
            assert!(ms < 5_000, "{handshake:?}, {len} bytes: the data does not arrive");
            link.run(at(ms));
            ms += 10;
            for event in core::mem::take(&mut link.at_server) {
                let (stream, bytes, end) = match event {
                    Event::Stream {
                        stream,
                        data,
                        end,
                        early,
                    } => {
                        assert!(part || !early, "the server refused the early data");
                        let read = streams.entry(stream.get()).or_default();
                        assert_eq!(read.end, None, "no byte comes after the end of a stream");
                        read.bytes.extend_from_slice(data.bytes());
                        (stream, data.initialized() as u64, end.then_some(Ok(())))
                    }
                    Event::Reset { stream, code } => (stream, 0, Some(Err(code))),
                    _ => continue,
                };
                streams.entry(stream.get()).or_default().end = end;
                link.server(|server| {
                    server.release(stream, bytes)?;
                    end.map_or(Ok(()), |_| server.close_stream(stream))
                })
                .unwrap();
            }
        }
        for (id, mark) in ids {
            let read = &streams[&id.get()];
            assert!(read.bytes == vec![mark; len], "{handshake:?}: the bytes of {id:?}");
            assert_eq!(read.end, Some(Ok(())));
        }
        assert_eq!(streams[&cut.get()].end, Some(Err(7)));
        assert_eq!(link.client.negotiated().unwrap().handshake, handshake);
        assert!(!link.at_client.iter().any(|event| matches!(event, Event::Closed(_))));
    }
}

#[test]
fn early_data_goes_again_with_the_client_hello_after_a_retry_and_after_a_lost_flight() {
    for retry in [true, false] {
        let service = Service::new();
        let mut endpoint = service.listener(37, EARLY, Limits::DEFAULT);
        Link::new(&mut endpoint, &service, 4301).run(at(0));
        let admission = EndpointLimits {
            early_bytes_max: EARLY,
            retry_at: if retry { 0 } else { 32 },
            ..EndpointLimits::default()
        };
        let keys = Arc::clone(&service.keys);
        let mut endpoint = Endpoint::new(&service.server, keys, 38, admission, Limits::DEFAULT, &budget()).unwrap();
        let mut link = Link::new(&mut endpoint, &service, 4302);
        link.send_early(Direction::Unidirectional, b"request".to_vec());
        let lost = Pair::send(&mut link.client, at(0));
        let mut now = at(0);
        if retry {
            // The listener answers each datagram with a Retry packet, and keeps nothing.
            lost.into_iter().for_each(|datagram| link.up(datagram, now));
            assert_matches!(link.handle, None);
        } else {
            let _events = events(|| link.client.drive(now));
            now = link.client.drive(now).1.deadline.unwrap().instant();
        }
        let (_, again) = turn(&mut link.client, now);
        let cid_bytes = link.client.local_cid().as_bytes().len();
        assert!(
            again
                .iter()
                .any(|datagram| kinds(datagram, cid_bytes).contains(&PacketKind::ZeroRtt))
        );
        again.into_iter().for_each(|datagram| link.up(datagram, now));
        assert_eq!(data(&link.at_server), [(&b"request"[..], true, true)]);
        link.run(now);
        assert!(link.client.is_confirmed());
        assert_eq!(data(&link.at_server).len(), 1, "the data arrives one time");
    }
}
