//! A server engine of the core against a client that breaks the rules of the streams: each
//! frame past a window, a limit, a final size, or the direction of a stream closes the connection
//! with its code of RFC 9000, section 20.1, and takes no memory (N305). A stop after the client
//! acknowledged each byte of a stream and its end changes nothing. Data out of order keeps
//! the counts of its stream when the reassembly bound refuses a part of it, and a gap between its
//! pieces costs no memory. The same client probes a path that the connection does not use, and
//! moves between its frames (N307). It also gives a listener a connection ID whose reset token
//! the test knows (N304), and early data with the frames that a 0-RTT packet cannot carry (N323).
//! One test is the reverse: a client engine of the core against a server that takes only P-256.
//!
//! The peer is a harness: rustls runs its handshake, and the packet layer of the core seals and
//! opens its packets. It sends each frame that a test gives it, on a path with no loss.
#![cfg(feature = "os-entropy")]

use core::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use core::num::{NonZeroU64, NonZeroUsize};
use core::time::Duration;
use std::assert_matches;
use std::borrow::Cow;
use std::sync::Arc;

use rsnetwork::buffer::{Backing, Buffer as _, Lease};
use rsnetwork::capacity::Budget;
use rsnetwork::drive::{Blocked, Kind, Progress, Received, TurnLimits};
use rsnetwork::host::Io as _;
use rsnetwork::quic::attached::{Channel, Outcome, Part, PayloadsSealed};
use rsnetwork::quic::frame::{Direction, Frame};
use rsnetwork::quic::packet::ProtectionVersion::V1;
use rsnetwork::quic::packet::{self, Builder, Datagrams, Header, Keys, Kind as PacketKind, Outgoing, Side};
use rsnetwork::quic::params::Parameters;
use rsnetwork::quic::{
    CRYPTO_BUFFER_BYTES_MAX, Connection, ConnectionId, Endpoint, EndpointKeys, EndpointLimits, ErrorCode, Event,
    Handle, Limits, Path, REDEEMED_BYTES_DEFAULT, Route,
};
use rsnetwork::time::{ClockDomain, Deadline, Instant, Suspend};
use rsnetwork::tls::{
    ClientConfig, ClientOptions, Group, Handshake, PrivateKeyDer, Resumption, ServerConfig, ServerOptions, Trust,
};
use rustls::crypto::{self, CryptoProvider};
use rustls::enums::ApplicationProtocol;
use rustls::pki_types::ServerName;
use rustls::quic::{
    ClientHandshake, DirectionalKeys, KeyChange, PacketKeySet, Quic, QuicEvent, Secrets, ServerHandshake, Space,
    Version,
};
use rustls::{ClientSide, RootCertStore, TlsInputBuffer as _, VecInput};

#[expect(dead_code, reason = "each test file uses some of the fixtures")]
mod fixtures;
use fixtures::tls::{At, CA, SERVER, VALID, certificate, identity};

/// The levels of the packets: Initial, Handshake, and 1-RTT.
const DATA: usize = 2;

fn now() -> Instant {
    Instant::new(ClockDomain::new(1, Suspend::Pauses), 0)
}

/// The path of the server to a client at the port `port`.
fn path(port: u16) -> Path {
    Path {
        local: SocketAddr::from((Ipv4Addr::LOCALHOST, 443)),
        peer: SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
    }
}

/// The handshake of a peer in rustls.
enum Tls {
    Client(ClientHandshake),
    /// A server, with its configuration and its transport parameters.
    Server(ServerHandshake, Arc<rustls::ServerConfig>, Vec<u8>),
}

/// A peer that a test drives by hand.
struct Rogue {
    tls: Option<Tls>,
    /// The connection of a client after its handshake, which reads the session tickets.
    done: Option<rustls::Connection<ClientSide, Quic>>,
    events: Vec<QuicEvent>,
    keys: [Option<Keys>; 3],
    /// The 0-RTT keys of a client that resumes a session that permits early data.
    early: Option<DirectionalKeys>,
    /// The secrets of the 1-RTT phases after the first one.
    next: Option<Secrets>,
    /// The CRYPTO bytes of the other end at each level, in order, and their end.
    input: [VecInput; 3],
    received: [usize; 3],
    /// The CRYPTO bytes of the peer at each level, and the bytes of them that went out.
    output: [Vec<u8>; 3],
    sent: [usize; 3],
    /// The next packet number of each level, and the next one that the peer expects.
    numbers: [u64; 3],
    expected: [u64; 3],
    /// The level of the next messages of rustls, and the level that it reads.
    write: usize,
    read: usize,
    /// The connection ID of the other end, which its first packet gives, and the one of the peer.
    remote_cid: ConnectionId,
    cid: ConnectionId,
    /// The data of each STREAM frame of the other end.
    data: Vec<u8>,
    /// Each CONNECTION_CLOSE frame of the other end: its code and the type of the frame that caused it.
    closes: Vec<(u64, Option<u64>)>,
    /// The data of each PATH_RESPONSE frame of the other end.
    answers: Vec<[u8; 8]>,
    /// The data of each PATH_CHALLENGE frame of the other end.
    challenges: Vec<[u8; 8]>,
}

impl Rogue {
    /// Starts a client that offers `parameters`, with its connection ID in them.
    fn new(parameters: Parameters) -> Self {
        Self::start(&client_config(), parameters)
    }

    /// Starts a client of `config`, which resumes a session that `config` keeps.
    fn start(config: &Arc<rustls::ClientConfig>, mut parameters: Parameters) -> Self {
        let (original, cid) = (id(0xa5), id(0x5a));
        parameters.initial_source_cid = Some(cid);
        let mut events = Vec::new();
        let needs = config
            .connect(ServerName::try_from("server.test").unwrap())
            .start_quic_handshake(Version::V1, encoded(&parameters), &mut events)
            .unwrap();
        let early = needs.zero_rtt_keys();
        let tls = Tls::Client(ClientHandshake::NeedsInput(needs));
        let mut rogue = Self {
            early,
            events,
            ..Self::peer(tls, Side::Client, original, cid)
        };
        rogue.take_events();
        rogue
    }

    /// Starts a server of `config` for the client that sent `first`.
    fn server(config: &Arc<rustls::ServerConfig>, first: &[u8]) -> Self {
        let Ok(Header::Protected { dcid, .. }) = Header::parse(V1, first, 0) else {
            panic!("the first datagram of a client starts with an Initial packet")
        };
        let cid = id(0x5a);
        let parameters = Parameters {
            original_destination_cid: Some(dcid),
            initial_source_cid: Some(cid),
            data_bytes_initial: 1 << 16,
            stream_bytes_bidi_remote_initial: 1 << 16,
            streams_bidi_initial: 1,
            ..Parameters::default()
        };
        let start = ServerHandshake::NeedsInput(ServerHandshake::start(Version::V1));
        let tls = Tls::Server(start, Arc::clone(config), encoded(&parameters));
        Self::peer(tls, Side::Server, dcid, cid)
    }

    /// A peer with the connection ID `cid`, on `side` of the connection whose client sent its first
    /// packet to `original`.
    fn peer(tls: Tls, side: Side, original: ConnectionId, cid: ConnectionId) -> Self {
        Self {
            tls: Some(tls),
            done: None,
            events: Vec::new(),
            keys: [Some(packet::initial_keys(V1, &original, side)), None, None],
            early: None,
            next: None,
            input: [VecInput::default(), VecInput::default(), VecInput::default()],
            received: [0; 3],
            output: [Vec::new(), Vec::new(), Vec::new()],
            sent: [0; 3],
            numbers: [0; 3],
            expected: [0; 3],
            write: 0,
            read: 0,
            remote_cid: original,
            cid,
            data: Vec::new(),
            closes: Vec::new(),
            answers: Vec::new(),
            challenges: Vec::new(),
        }
    }

    /// Takes the messages and the keys that rustls gave.
    fn take_events(&mut self) {
        for event in self.events.drain(..) {
            match event {
                QuicEvent::Message(message) => self.output[self.write].extend_from_slice(&message),
                QuicEvent::KeyChange(KeyChange::Handshake { keys }) => {
                    self.keys[1] = Some(keys);
                    (self.write, self.read) = (1, 1);
                }
                QuicEvent::KeyChange(KeyChange::OneRtt { keys, next }) => {
                    self.keys[DATA] = Some(keys);
                    self.next = Some(next);
                    self.write = DATA;
                }
                _ => panic!("an event of rustls that the harness does not know"),
            }
        }
    }

    /// One packet of `level` with `frames`, in a datagram of its own.
    fn packet(&mut self, level: usize, frames: &[Frame<'_>]) -> Vec<u8> {
        let number = self.numbers[level];
        self.numbers[level] += 1;
        self.packet_at(level, number, None, frames)
    }

    /// One packet of `level` with the number `number` and `frames`. With `phase`, a 1-RTT packet
    /// has the key phase 1, and the packet key of that phase seals it.
    fn packet_at(
        &mut self,
        level: usize,
        number: u64,
        phase: Option<&mut PacketKeySet>,
        frames: &[Frame<'_>],
    ) -> Vec<u8> {
        let mut out = vec![0; 1500];
        let (dcid, scid) = (self.remote_cid, self.cid);
        let header = match level {
            0 => Outgoing::Initial {
                dcid: &dcid,
                scid: &scid,
                token: &[],
            },
            1 => Outgoing::Handshake {
                dcid: &dcid,
                scid: &scid,
            },
            _ => Outgoing::OneRtt {
                dcid: &dcid,
                spin: false,
                key_phase: phase.is_some(),
            },
        };
        let mut builder = Builder::new(V1, &mut out, header, number, 4).unwrap();
        for frame in frames {
            builder.frame(frame).unwrap();
        }
        if level == 0 {
            builder.pad_to(1200).unwrap();
        }
        let keys = self.keys[level].as_mut().unwrap();
        if let Some(next) = phase {
            core::mem::swap(&mut keys.local.packet, &mut next.local);
            let len = builder.seal(&keys.local).unwrap();
            core::mem::swap(&mut keys.local.packet, &mut next.local);
            out.truncate(len);
        } else {
            let len = builder.seal(&keys.local).unwrap();
            out.truncate(len);
        }
        out
    }

    /// The datagrams of the CRYPTO bytes that wait at `level`.
    fn crypto(&mut self, level: usize) -> Vec<Vec<u8>> {
        let mut datagrams = Vec::new();
        while self.sent[level] < self.output[level].len() {
            let end = self.output[level].len().min(self.sent[level] + 1000);
            let data = self.output[level][self.sent[level]..end].to_vec();
            let frame = Frame::Crypto {
                offset: self.sent[level] as u64,
                data: &data,
            };
            datagrams.push(self.packet(level, &[frame]));
            self.sent[level] = end;
        }
        datagrams
    }

    /// Opens the packets of `datagram` of the other end, and runs rustls on their CRYPTO data.
    fn receive(&mut self, datagram: &[u8]) {
        let mut datagrams = Datagrams::new(Backing::from(datagram.to_vec()), None, self.cid.as_bytes().len());
        while let Some(Ok(packet)) = datagrams.next_packet(V1) {
            let Header::Protected { kind, scid, .. } = *packet.header() else {
                continue;
            };
            let level = match kind {
                PacketKind::Initial => 0,
                PacketKind::Handshake => 1,
                _ => DATA,
            };
            let Some(keys) = &self.keys[level] else {
                continue;
            };
            let Ok(opened) = packet
                .unmask(&*keys.remote.header, self.expected[level])
                .and_then(|unmasked| unmasked.open(&*keys.remote.packet))
            else {
                continue;
            };
            self.expected[level] = self.expected[level].max(opened.number() + 1);
            if level == 0 {
                self.remote_cid = scid;
            }
            let payload = opened.payload();
            let mut bytes = payload.bytes();
            while !bytes.is_empty() {
                let (frame, len) = Frame::parse(bytes).unwrap();
                bytes = &bytes[len..];
                match frame {
                    // The path has no loss and keeps the order, so each frame continues the bytes.
                    Frame::Crypto { offset, mut data } => {
                        assert_eq!(offset, self.received[level] as u64, "the CRYPTO data is in order");
                        self.received[level] += data.len();
                        while !data.is_empty() {
                            self.input[level].read(&mut data).unwrap();
                        }
                    }
                    Frame::Stream { data, .. } => self.data.extend_from_slice(data),
                    Frame::ConnectionClose { code, frame_type, .. } => self.closes.push((code, frame_type)),
                    Frame::PathResponse { data } => self.answers.push(data),
                    Frame::PathChallenge { data } => self.challenges.push(data),
                    _ => {}
                }
            }
            self.advance();
        }
    }

    /// Runs rustls while it makes progress. rustls reports what a call consumed by the next call
    /// at the latest, so it waits for input after two calls in a row with no progress.
    fn advance(&mut self) {
        if let Some(connection) = &mut self.done {
            connection
                .read_hs(&mut self.input[DATA], Space::ApplicationData)
                .unwrap();
            return;
        }
        let mut stalled = false;
        for _ in 0..64 {
            let before = (self.read, self.input[self.read].slice_mut().len());
            let space = [Space::Initial, Space::Handshake, Space::ApplicationData][self.read];
            let (input, events) = (&mut self.input[self.read], &mut self.events);
            let (next, reads) = match self.tls.take() {
                Some(Tls::Client(ClientHandshake::NeedsInput(needs))) => {
                    (needs.process(input, events, space).map(Tls::Client), true)
                }
                Some(Tls::Client(ClientHandshake::VerifyServerIdentity(verify))) => {
                    (verify.with_config(events).map(Tls::Client), false)
                }
                Some(Tls::Client(ClientHandshake::Complete(connection))) => {
                    self.done = Some(connection);
                    return;
                }
                Some(Tls::Server(ServerHandshake::NeedsInput(needs), config, parameters)) => {
                    let next = needs.process(input, events, space);
                    (next.map(|next| Tls::Server(next, config, parameters)), true)
                }
                Some(Tls::Server(ServerHandshake::Accepted(accepted), config, parameters)) => {
                    let next = accepted.choose_config(Arc::clone(&config), parameters, events);
                    (next.map(|next| Tls::Server(next, config, Vec::new())), false)
                }
                None | Some(Tls::Server(ServerHandshake::Complete(_), ..)) => return,
                Some(_) => panic!("a state of rustls that the harness does not know"),
            };
            self.tls = Some(next.unwrap());
            let progress = !reads || !self.events.is_empty();
            self.take_events();
            if progress || (self.read, self.input[before.0].slice_mut().len()) != before {
                stalled = false;
            } else if core::mem::replace(&mut stalled, true) {
                return;
            }
        }
        panic!("rustls makes progress with no end");
    }

    /// A 1-RTT packet with `frames`.
    fn data(&mut self, frames: &[Frame<'_>]) -> Vec<u8> {
        self.packet(DATA, frames)
    }

    /// A 0-RTT packet with `frames`. The 0-RTT and the 1-RTT packets share their numbers.
    fn early(&mut self, frames: &[Frame<'_>]) -> Vec<u8> {
        let mut out = vec![0; 1500];
        let (dcid, scid) = (self.remote_cid, self.cid);
        let header = Outgoing::ZeroRtt {
            dcid: &dcid,
            scid: &scid,
        };
        let mut builder = Builder::new(V1, &mut out, header, self.numbers[DATA], 4).unwrap();
        self.numbers[DATA] += 1;
        for frame in frames {
            builder.frame(frame).unwrap();
        }
        let keys = self.early.as_ref().expect("the session permits early data");
        let len = builder.seal(keys).unwrap();
        out.truncate(len);
        out
    }
}

/// The configuration of a client that resumes sessions and offers early data.
fn client_config() -> Arc<rustls::ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(certificate(CA)).unwrap();
    let mut config =
        rustls::ClientConfig::builder_with_details(Arc::new(rscrypto_rustls::default_provider()), Arc::new(At(VALID)))
            .with_root_certificates(Arc::new(roots))
            .with_no_client_auth()
            .unwrap();
    config.alpn_protocols = vec![ApplicationProtocol::from(b"test".to_vec())];
    config.enable_early_data = true;
    Arc::new(config)
}

fn encoded(parameters: &Parameters) -> Vec<u8> {
    let mut encoded = vec![0; parameters.encoded_len().unwrap()];
    parameters.write(&mut encoded).unwrap();
    encoded
}

/// Each datagram that `connection` sends now.
fn sent(connection: &mut Connection) -> Vec<Vec<u8>> {
    routed(connection).into_iter().map(|(_, datagram)| datagram).collect()
}

/// Each datagram that `connection` sends now, with its path.
fn routed(connection: &mut Connection) -> Vec<(Path, Vec<u8>)> {
    let mut datagrams = Vec::new();
    for _ in 0..64 {
        let mut out = vec![0; 1500];
        match connection.transmit(&mut out, NonZeroUsize::MIN, now()).unwrap() {
            Some(sent) => {
                out.truncate(sent.len);
                datagrams.push((sent.path, out));
            }
            None => return datagrams,
        }
    }
    panic!("a server sends at most 64 datagrams at once");
}

/// Gives `datagram` to `connection` on its path, and gives the events of the call.
fn give(connection: &mut Connection, datagram: &[u8]) -> Vec<Event> {
    let path = connection.path();
    give_on(connection, path, datagram)
}

/// Gives `datagram` to `connection` as a datagram that arrived on `path`.
fn give_on(connection: &mut Connection, path: Path, datagram: &[u8]) -> Vec<Event> {
    give_at(connection, path, datagram, now())
}

/// Gives `datagram` to `connection` as a datagram that arrived on `path` at the time `at`.
fn give_at(connection: &mut Connection, path: Path, datagram: &[u8], at: Instant) -> Vec<Event> {
    give_segments(connection, path, datagram, None, at)
}

/// Gives `region` to `connection` as datagrams of `segment` bytes that arrived in one receive.
fn give_segments(
    connection: &mut Connection,
    path: Path,
    region: &[u8],
    segment: Option<NonZeroUsize>,
    at: Instant,
) -> Vec<Event> {
    let len = connection.local_cid().as_bytes().len();
    let mut datagrams = Datagrams::new(Backing::from(region.to_vec()), segment, len);
    let mut events = Vec::new();
    for _ in 0..64 {
        match connection.receive(&mut datagrams, path, at) {
            (Some(event), _) => events.push(event),
            (None, turn) if turn.progress == Progress::Pending => {}
            (None, _) => return events,
        }
    }
    panic!("a datagram gives at most 64 events");
}

fn server_config(budget: &Budget, resumption: Resumption) -> ServerConfig {
    ServerConfig::new(ServerOptions {
        resumption,
        clock: Arc::new(At(VALID)),
        ..ServerOptions::new(identity(SERVER), &[b"test"], budget)
    })
    .unwrap()
}

/// A server with `limits`, and the hostile client. With `complete`, the client sends its
/// Finished message, so the handshake completes at both ends.
fn pair(limits: Limits, complete: bool) -> (Connection, Rogue) {
    pair_offering(limits, complete, None)
}

/// As [`pair`], with a client that offers to take `channels` attached channels.
fn pair_offering(limits: Limits, complete: bool, channels: Option<u64>) -> (Connection, Rogue) {
    let budget = Budget::new(NonZeroU64::new(1 << 24).unwrap());
    let config = server_config(&budget, Resumption::Off);
    let mut rogue = Rogue::new(Parameters {
        data_bytes_initial: 1 << 20,
        attached_channels_max: channels,
        ..Parameters::default()
    });
    let hello = rogue.crypto(0);
    let header = Header::parse(V1, &hello[0], 0).unwrap();
    let mut server = Connection::server(&config, &header, path(4301), limits, &budget, now()).unwrap();
    for datagram in &hello {
        assert!(give(&mut server, datagram).is_empty());
    }
    for datagram in sent(&mut server) {
        rogue.receive(&datagram);
    }
    assert!(rogue.keys[DATA].is_some(), "the client has its 1-RTT keys");
    if complete {
        for datagram in rogue.crypto(1) {
            assert!(give(&mut server, &datagram).is_empty());
        }
        assert!(server.is_confirmed() && rogue.closes.is_empty());
        for datagram in sent(&mut server) {
            rogue.receive(&datagram);
        }
    }
    (server, rogue)
}

/// Gives the 1-RTT packet with `frames` to the server, and gives the events of the server.
fn attack(server: &mut Connection, rogue: &mut Rogue, frames: &[Frame<'_>]) -> Vec<Event> {
    let datagram = rogue.data(frames);
    give(server, &datagram)
}

/// Gives the 1-RTT packet with `frames`, which breaks a rule, to the server. Checks that the
/// server ends for its application at once, closes with `code` for a frame of type `frame`, and
/// gives its terminal outcome at the end of its closing period.
fn refused(server: &mut Connection, rogue: &mut Rogue, frames: &[Frame<'_>], code: ErrorCode, frame: u64) {
    let events = attack(server, rogue, frames);
    assert_matches!(&events[..], [Event::Closed(Err(error))] if error.kind() == Kind::Malformed);
    for datagram in sent(server) {
        rogue.receive(&datagram);
    }
    assert_eq!(rogue.closes, [(code.0, Some(frame))]);
    let turn = server.drive(now()).1;
    assert_eq!(turn.progress, Progress::Blocked(Blocked::Input));
    let end = turn.deadline.expect("a closing period has its end").instant();
    assert_matches!(server.drive(end).1.progress, Progress::Terminal(Err(error)) if error.kind() == Kind::Malformed);
}

fn stream(stream: u64, offset: u64, data: &[u8], fin: bool) -> Frame<'_> {
    Frame::Stream {
        stream,
        offset,
        data,
        fin,
    }
}

#[test]
fn data_past_the_window_of_a_stream_or_of_the_connection_closes_with_flow_control_error() {
    let limits = Limits {
        stream_bytes_max: 1000,
        data_bytes_max: 1500,
        ..Limits::DEFAULT
    };
    let bytes = [7; 1001];
    // One byte past the window of the stream, in order.
    let (mut server, mut rogue) = pair(limits, true);
    refused(
        &mut server,
        &mut rogue,
        &[stream(0, 0, &bytes, false)],
        ErrorCode::FLOW_CONTROL_ERROR,
        0x08,
    );

    // One byte past it far out of order: the offset alone breaks the rule, and no page holds it.
    let (mut server, mut rogue) = pair(limits, true);
    refused(
        &mut server,
        &mut rogue,
        &[stream(0, 1000, &bytes[..1], false)],
        ErrorCode::FLOW_CONTROL_ERROR,
        0x08,
    );

    // Each stream inside its window, and the second one byte past the window of the connection.
    let (mut server, mut rogue) = pair(limits, true);
    let events = attack(&mut server, &mut rogue, &[stream(0, 0, &bytes[..1000], false)]);
    assert_matches!(&events[..], [Event::Stream { data, end: false, .. }] if data.bytes() == &bytes[..1000]);
    refused(
        &mut server,
        &mut rogue,
        &[stream(4, 0, &bytes[..501], false)],
        ErrorCode::FLOW_CONTROL_ERROR,
        0x08,
    );

    // A reset counts its final size, also for the bytes that never arrived.
    let (mut server, mut rogue) = pair(limits, true);
    let reset = Frame::ResetStream {
        stream: 0,
        code: 1,
        final_size: 1001,
    };
    refused(&mut server, &mut rogue, &[reset], ErrorCode::FLOW_CONTROL_ERROR, 0x04);
}

#[test]
fn a_stream_past_the_stream_limit_closes_and_a_stream_opens_each_stream_below_it_with_no_state() {
    let limits = Limits {
        streams_bidi_max: 10,
        ..Limits::DEFAULT
    };
    // The client opens its last stream first: the nine streams below it open with it.
    let (mut server, mut rogue) = pair(limits, true);
    let events = attack(&mut server, &mut rogue, &[stream(36, 0, b"last", true)]);
    assert_matches!(&events[..], [Event::Stream { stream, end: true, .. }] if stream.get() == 36);
    // A stream below it carries data, and the server can send on it.
    let events = attack(&mut server, &mut rogue, &[stream(8, 0, b"low", false)]);
    assert_matches!(&events[..], [Event::Stream { stream, data, .. }] if stream.get() == 8 && data.bytes() == b"low");
    // The next stream is past the limit.
    refused(
        &mut server,
        &mut rogue,
        &[stream(40, 0, b"x", false)],
        ErrorCode::STREAM_LIMIT_ERROR,
        0x08,
    );
}

#[test]
fn a_frame_that_changes_a_final_size_closes_with_final_size_error() {
    // Data after the end of the stream.
    let (mut server, mut rogue) = pair(Limits::DEFAULT, true);
    let events = attack(&mut server, &mut rogue, &[stream(0, 0, b"0123456789", true)]);
    assert_matches!(&events[..], [Event::Stream { end: true, .. }]);
    refused(
        &mut server,
        &mut rogue,
        &[stream(0, 10, b"x", false)],
        ErrorCode::FINAL_SIZE_ERROR,
        0x08,
    );

    // An end before the bytes that arrived.
    let (mut server, mut rogue) = pair(Limits::DEFAULT, true);
    assert!(attack(&mut server, &mut rogue, &[stream(0, 5, b"56789", false)]).is_empty());
    refused(
        &mut server,
        &mut rogue,
        &[stream(0, 0, b"0123", true)],
        ErrorCode::FINAL_SIZE_ERROR,
        0x08,
    );

    // A reset with a final size below the bytes that arrived.
    let (mut server, mut rogue) = pair(Limits::DEFAULT, true);
    assert_eq!(
        attack(&mut server, &mut rogue, &[stream(0, 0, b"0123456789", false)]).len(),
        1
    );
    let reset = Frame::ResetStream {
        stream: 0,
        code: 1,
        final_size: 9,
    };
    refused(&mut server, &mut rogue, &[reset], ErrorCode::FINAL_SIZE_ERROR, 0x04);
}

/// A server that takes `offer` attached channels, and a client that offers attached channels too.
fn channels(offer: u32) -> (Connection, Rogue) {
    let limits = Limits {
        attached_channels_max: Some(offer),
        ..Limits::DEFAULT
    };
    pair_offering(limits, true, Some(8))
}

fn final_size(channel: u64, final_size: u64) -> Frame<'static> {
    Frame::ChannelFinalSize { channel, final_size }
}

/// RFC 9000, section 19.21: a frame of an extension needs the transport parameter of both ends.
/// A final size of an attached channel does not change (RFC 9000, section 4.5), and the peer
/// cannot name a channel of this end that this end did not open.
#[test]
fn a_channel_frame_that_breaks_a_rule_closes_the_connection_with_its_code() {
    const FINAL_SIZE: u64 = 0x1b9e_a9c8;
    // A server that offered no attached channels, and one whose client offered none.
    let offering = Limits {
        attached_channels_max: Some(1),
        ..Limits::DEFAULT
    };
    for limits in [Limits::DEFAULT, offering] {
        let (mut server, mut rogue) = pair(limits, true);
        let frame = [final_size(0, 5)];
        refused(
            &mut server,
            &mut rogue,
            &frame,
            ErrorCode::PROTOCOL_VIOLATION,
            FINAL_SIZE,
        );
    }
    // A final size that changes, after the same one two times.
    let (mut server, mut rogue) = channels(1);
    assert!(attack(&mut server, &mut rogue, &[final_size(0, 5), final_size(0, 5)]).is_empty());
    let frame = [final_size(0, 6)];
    refused(&mut server, &mut rogue, &frame, ErrorCode::FINAL_SIZE_ERROR, FINAL_SIZE);
    // A channel of the server, which the server did not open.
    let (mut server, mut rogue) = channels(1);
    let frame = [final_size(1, 5)];
    refused(
        &mut server,
        &mut rogue,
        &frame,
        ErrorCode::PROTOCOL_VIOLATION,
        FINAL_SIZE,
    );
}

/// [NET Resource and Progress Bounds]: the frames of a peer make state for at most two times the
/// channels that this end offered: the open ones, and the ones whose last acknowledgement did not
/// come. A packet past that is not received, so it leaves no state, and the channel gets its place
/// when another one ends. The peer attaches a TCP stream with the layout of the guide, which this
/// test writes with its own exporter. A read point above the bytes that this end sent comes from a
/// faulty peer, and ends the channel with the integrity outcome.
#[test]
fn the_frames_of_a_peer_make_state_for_at_most_two_times_the_offer() {
    let (mut server, mut rogue) = channels(1);
    let budget = Budget::new(NonZeroU64::new(1 << 20).unwrap());
    let exporter = rogue.done.as_mut().unwrap().exporter().unwrap();
    let cid = rogue.remote_cid;
    let attach = |server: &mut Connection, id: u64| {
        // The connection ID after its length, with zeros up to 20 bytes, and the channel.
        let mut bytes = vec![u8::try_from(cid.as_bytes().len()).unwrap()];
        bytes.extend_from_slice(cid.as_bytes());
        bytes.resize(21, 0);
        bytes.extend_from_slice(&id.to_be_bytes());
        let label = b"EXPERIMENTAL-rsnetwork-attached-tcp";
        let proof = exporter.derive(label, Some(&bytes), [0; 32]).unwrap();
        bytes.extend_from_slice(&proof);
        let mut stream = Channel::accept(Deadline::at(now()), &budget).unwrap();
        let received = Received {
            region: Lease::from(bytes),
            endpoint: rsnetwork::drive::Endpoint {
                peer: path(4301).peer,
                local: path(4301).local,
                ecn: rsnetwork::drive::Ecn::NotEct,
                segment: None,
            },
            capacity: 0,
        };
        stream.receive(received).unwrap();
        stream.advance(now()).unwrap();
        let queue = NonZeroUsize::new(4).unwrap();
        stream.attach(server, PayloadsSealed, queue, &budget).map(|_| stream)
    };
    for (channel, size) in [(0, 5), (2, 9), (4, 7)] {
        assert!(attack(&mut server, &mut rogue, &[final_size(channel, size)]).is_empty());
    }
    // The first channel ends, and gives its place back when the peer acknowledges the answer.
    let reset = Frame::ChannelReset {
        channel: 0,
        outcome: Outcome::Reset(1),
    };
    assert_matches!(
        attack(&mut server, &mut rogue, &[reset])[..],
        [Event::ChannelEnded {
            outcome: Outcome::Reset(1),
            ..
        }]
    );
    assert_matches!(attach(&mut server, 4), Err(error) if error.kind() == Kind::Overload);
    for datagram in sent(&mut server) {
        rogue.receive(&datagram);
    }
    let last = u8::try_from(rogue.expected[DATA] - 1).unwrap();
    let ack = [0x02, last, 0, 0, 0];
    let ack = Frame::parse(&ack).unwrap().0;
    assert!(attack(&mut server, &mut rogue, &[ack]).is_empty());
    let mut stream = attach(&mut server, 4).unwrap();
    // The packet that was not received told nothing, so the final size can be another one.
    assert!(attack(&mut server, &mut rogue, &[final_size(4, 0)]).is_empty());
    let read_point = Frame::ChannelReadPoint { channel: 4, offset: 5 };
    assert!(attack(&mut server, &mut rogue, &[read_point]).is_empty());
    stream.advance(now()).unwrap();
    assert_matches!(stream.read(), Some(Part::End(Outcome::Integrity)));
    assert_eq!(stream.delivery(), Some(Outcome::Integrity));
}

/// The bytes of each [`Event::Stream`] in `events`, in order.
fn stream_bytes(events: &[Event]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for event in events {
        let Event::Stream { data, .. } = event else {
            panic!("an event that is not stream data: {event:?}");
        };
        bytes.extend_from_slice(data.bytes());
    }
    bytes
}

#[test]
fn the_packets_of_one_receive_give_each_stream_its_own_bytes_in_order_and_keep_the_other_frames() {
    const SEGMENT: usize = 1200;
    let limits = Limits {
        unreliable_bytes_max: Some(4096),
        ..Limits::DEFAULT
    };
    let (mut server, mut rogue) = pair(limits, true);
    let bytes: Vec<u8> = (0..=250).cycle().take(3000).collect();
    let packets: [&[Frame<'_>]; 5] = [
        &[stream(0, 0, &bytes[..1000], false)],
        // The stream data moves behind the data of the packet before it, over this first frame.
        &[
            Frame::Datagram { data: b"unreliable" },
            stream(0, 1000, &bytes[1000..2000], false),
        ],
        &[
            stream(0, 2000, &bytes[2000..2500], false),
            stream(4, 0, &bytes[..500], false),
        ],
        // The first 500 bytes of this frame went up before.
        &[stream(0, 2000, &bytes[2000..], true)],
        &[
            stream(4, 500, &bytes[500..900], false),
            Frame::ResetStream {
                stream: 4,
                code: 7,
                final_size: 1000,
            },
        ],
    ];
    let mut region = Vec::new();
    for frames in packets {
        let len = rogue.packet_at(DATA, rogue.numbers[DATA], None, frames).len();
        let padding = Frame::Padding { len: SEGMENT - len };
        region.extend(rogue.data(&[frames, &[padding]].concat()));
    }
    let path = server.path();
    let events = give_segments(&mut server, path, &region, NonZeroUsize::new(SEGMENT), now());

    let (mut got, mut ends, mut unreliable) = ([Vec::new(), Vec::new()], Vec::new(), Vec::new());
    for event in &events {
        match event {
            Event::Stream { stream, data, end, .. } => {
                let got = &mut got[usize::from(stream.get() == 4)];
                got.extend_from_slice(data.bytes());
                ends.extend(end.then_some((stream.get(), got.len())));
            }
            Event::Unreliable(data) => unreliable.push(data.bytes()),
            // The reset comes after each byte that arrived before it.
            Event::Reset { stream, code } => assert_eq!((stream.get(), *code, got[1].len()), (4, 7, 900)),
            _ => panic!("an event that no frame of the test gives: {event:?}"),
        }
    }
    assert!(got[0] == bytes && got[1] == bytes[..900]);
    assert_eq!(ends, [(0, 3000)]);
    assert_eq!(unreliable, [b"unreliable"]);
    assert_matches!(events.last(), Some(Event::Reset { .. }));
}

#[test]
fn a_frame_whose_second_page_the_reassembly_bound_refuses_counts_its_bytes_and_its_stream_can_stop() {
    // The bound holds one page: a frame across two pages keeps its first page and is refused.
    let limits = Limits {
        reassembly_bytes_max: 4096,
        ..Limits::DEFAULT
    };
    let (mut server, mut rogue) = pair(limits, true);
    let bytes: Vec<u8> = (0..=u8::MAX).cycle().take(4200).collect();
    assert!(attack(&mut server, &mut rogue, &[stream(0, 4000, &bytes[4000..], false)]).is_empty());
    assert_eq!(server.reassembly_refused(), 1);
    // The bytes before the gap arrive, and the kept page goes up after them.
    let mut events = Vec::new();
    for offset in (0..4000).step_by(1000) {
        let frame = stream(0, offset as u64, &bytes[offset..offset + 1000], false);
        events.extend(attack(&mut server, &mut rogue, &[frame]));
    }
    assert_eq!(stream_bytes(&events), bytes[..4096]);
    let Event::Stream { stream: id, .. } = events[0] else {
        panic!("the events are stream data");
    };
    // The application stops the stream: the bytes that did not go up drop.
    server.stop(id, 7).unwrap();
    for datagram in sent(&mut server) {
        rogue.receive(&datagram);
    }
    assert!(rogue.closes.is_empty(), "the connection stays open");
}

#[test]
fn two_pieces_far_apart_on_a_stream_cost_only_their_pages_and_go_up_when_the_gap_before_them_fills() {
    // A gap of 64 GiB, whose cost for each page would pass the budget of 16 MiB.
    let far = 1 << 36;
    let limits = Limits {
        stream_bytes_max: far + 1,
        data_bytes_max: far + 1,
        ..Limits::DEFAULT
    };
    let (mut server, mut rogue) = pair(limits, true);
    assert!(attack(&mut server, &mut rogue, &[stream(0, 1, b"b", false)]).is_empty());
    assert!(attack(&mut server, &mut rogue, &[stream(0, far, b"z", false)]).is_empty());
    assert_eq!(server.reassembly_refused(), 0);
    let events = attack(&mut server, &mut rogue, &[stream(0, 0, b"a", false)]);
    assert_eq!(stream_bytes(&events), b"ab");
}

#[test]
fn a_packet_with_newer_keys_below_a_packet_with_older_keys_closes_with_key_update_error() {
    // Two packets of the first phase, with a gap between their numbers.
    let start = |server: &mut Connection, rogue: &mut Rogue| {
        let base = rogue.numbers[DATA];
        for number in [base, base + 2] {
            let datagram = rogue.packet_at(DATA, number, None, &[Frame::Ping]);
            assert!(give(server, &datagram).is_empty());
        }
        rogue.numbers[DATA] = base + 3;
        (base, rogue.next.as_mut().unwrap().next_packet_keys())
    };
    // A packet of the next phase above each packet of the first phase updates the keys.
    let (mut server, mut rogue) = pair(Limits::DEFAULT, true);
    let (base, mut next) = start(&mut server, &mut rogue);
    let datagram = rogue.packet_at(DATA, base + 3, Some(&mut next), &[Frame::Ping]);
    assert!(give(&mut server, &datagram).is_empty());
    let after = rogue.packet_at(DATA, base + 4, Some(&mut next), &[Frame::Ping]);
    assert!(give(&mut server, &after).is_empty(), "the connection stays open");
    // A packet of the next phase in the gap is an inversion.
    let (mut server, mut rogue) = pair(Limits::DEFAULT, true);
    let (base, mut next) = start(&mut server, &mut rogue);
    let datagram = rogue.packet_at(DATA, base + 1, Some(&mut next), &[Frame::Ping]);
    let events = give(&mut server, &datagram);
    assert_matches!(&events[..], [Event::Closed(Err(error))] if error.kind() == Kind::Malformed);
    for datagram in sent(&mut server) {
        rogue.receive(&datagram);
    }
    assert_eq!(rogue.closes, [(ErrorCode::KEY_UPDATE_ERROR.0, Some(0))]);
}

#[test]
fn a_part_of_a_client_hello_waits_for_input_also_with_one_frame_for_each_turn() {
    let limits = Limits {
        turn: TurnLimits {
            frames: 1,
            ..Limits::DEFAULT.turn
        },
        ..Limits::DEFAULT
    };
    let budget = Budget::new(NonZeroU64::new(1 << 24).unwrap());
    let config = server_config(&budget, Resumption::Off);
    let mut rogue = Rogue::new(Parameters::default());
    let hello = rogue.crypto(0);
    assert_eq!(hello.len(), 2, "the ClientHello takes two datagrams");
    let header = Header::parse(V1, &hello[0], 0).unwrap();
    let mut server = Connection::server(&config, &header, path(4301), limits, &budget, now()).unwrap();
    // rustls cannot take a part of a message: the server waits for the rest, and reports no work.
    assert!(give(&mut server, &hello[0]).is_empty());
    assert_matches!(server.drive(now()).1.progress, Progress::Blocked(Blocked::Input));
    // The rest arrives, and the handshake goes on.
    assert!(give(&mut server, &hello[1]).is_empty());
    for datagram in sent(&mut server) {
        rogue.receive(&datagram);
    }
    assert!(rogue.keys[DATA].is_some(), "the client has its 1-RTT keys");
}

#[test]
fn a_frame_on_a_stream_that_cannot_carry_it_closes_with_stream_state_error() {
    // Data on a unidirectional stream of the server, and on a stream that the server did not open.
    for id in [3, 1] {
        let (mut server, mut rogue) = pair(Limits::DEFAULT, true);
        refused(
            &mut server,
            &mut rogue,
            &[stream(id, 0, b"x", false)],
            ErrorCode::STREAM_STATE_ERROR,
            0x08,
        );
    }
    // Credit and a stop for a stream that the server only receives.
    let frames = [
        (Frame::MaxStreamData { stream: 2, max: 100 }, 0x11),
        (Frame::StopSending { stream: 2, code: 0 }, 0x05),
    ];
    for (frame, kind) in frames {
        let (mut server, mut rogue) = pair(Limits::DEFAULT, true);
        refused(&mut server, &mut rogue, &[frame], ErrorCode::STREAM_STATE_ERROR, kind);
    }
    // The server opens its own stream: then the client can send on it.
    let (mut server, mut rogue) = pair(Limits::DEFAULT, true);
    assert_eq!(
        server.open(Direction::Bidirectional).unwrap(),
        None,
        "the client gave no stream credit"
    );
    let credit = Frame::MaxStreams {
        direction: Direction::Bidirectional,
        max: 1,
    };
    assert_matches!(
        attack(&mut server, &mut rogue, &[credit])[..],
        [Event::Openable(Direction::Bidirectional)]
    );
    let opened = server
        .open(Direction::Bidirectional)
        .unwrap()
        .expect("the credit of the client");
    assert_eq!(opened.get(), 1);
    assert_eq!(attack(&mut server, &mut rogue, &[stream(1, 0, b"x", false)]).len(), 1);
}

#[test]
fn an_unreliable_datagram_that_the_server_did_not_offer_to_take_closes_the_connection() {
    let (mut server, mut rogue) = pair(Limits::DEFAULT, true);
    refused(
        &mut server,
        &mut rogue,
        &[Frame::Datagram { data: b"x" }],
        ErrorCode::PROTOCOL_VIOLATION,
        0x30,
    );
}

#[test]
fn a_stop_after_the_peer_acknowledged_each_byte_and_the_end_keeps_the_complete_delivery() {
    // The client acknowledges both packets of a stream, or only the packet with its end. In the
    // same packet, it stops the stream (RFC 9000, section 3.1).
    for each in [true, false] {
        let (mut server, mut rogue) = pair(Limits::DEFAULT, true);
        assert_eq!(server.open(Direction::Unidirectional).unwrap(), None);
        let credit = Frame::MaxStreams {
            direction: Direction::Unidirectional,
            max: 1,
        };
        assert_matches!(
            attack(&mut server, &mut rogue, &[credit])[..],
            [Event::Openable(Direction::Unidirectional)]
        );
        let stream = server.open(Direction::Unidirectional).unwrap().unwrap();
        let window = Frame::MaxStreamData {
            stream: stream.get(),
            max: 20,
        };
        assert!(attack(&mut server, &mut rogue, &[window]).is_empty());
        let mut numbers = [0; 2];
        for (number, (byte, end)) in numbers.iter_mut().zip([(1, false), (2, true)]) {
            server.send(stream, Lease::from(vec![byte; 10]), end).unwrap();
            for datagram in sent(&mut server) {
                rogue.receive(&datagram);
            }
            *number = rogue.expected[DATA] - 1;
        }
        let low = if each { numbers[0] } else { numbers[1] };
        let wire = [
            0x02,
            u8::try_from(numbers[1]).unwrap(),
            0,
            0,
            u8::try_from(numbers[1] - low).unwrap(),
        ];
        let ack = Frame::parse(&wire).unwrap().0;
        let stop = Frame::StopSending {
            stream: stream.get(),
            code: 5,
        };
        let events = attack(&mut server, &mut rogue, &[ack, stop]);
        if each {
            assert_matches!(events[..], [Event::Sent { .. }, Event::Acknowledged { stream: id, offset: 20, end: true }] if id == stream);
            assert_matches!(server.reset(stream, 6).map_err(|error| error.kind()), Err(Kind::Misuse));
        } else {
            // The first bytes still wait for an ACK: the stop resets the stream.
            assert_matches!(events[..], [.., Event::Stopped { stream: id, code: 5 }] if id == stream);
        }
    }
}

#[test]
fn a_server_opens_four_1_rtt_packets_that_arrive_before_its_handshake_completes_when_it_completes() {
    // The client has its 1-RTT keys, and the server did not see its Finished message. The server
    // reads no 1-RTT packet before its handshake completes (RFC 9001, section 5.7).
    let (mut server, mut rogue) = pair(Limits::DEFAULT, false);
    for id in 0..5 {
        assert!(attack(&mut server, &mut rogue, &[stream(4 * id, 0, b"early", false)]).is_empty());
    }
    // The Finished message arrives: the server opens the first four packets with no round trip,
    // and the client sends the fifth one again.
    let events: Vec<_> = rogue
        .crypto(1)
        .iter()
        .flat_map(|datagram| give(&mut server, datagram))
        .collect();
    assert!(server.is_confirmed());
    let ids: Vec<_> = events
        .iter()
        .map(|event| match event {
            Event::Stream { stream, data, .. } if data.bytes() == b"early" => stream.get(),
            other => panic!("unexpected event {other:?}"),
        })
        .collect();
    assert_eq!(ids, [0, 4, 8, 12]);
}

#[test]
fn crypto_data_past_the_buffer_bound_of_its_level_closes_with_crypto_buffer_exceeded() {
    let (mut server, mut rogue) = pair(Limits::DEFAULT, false);
    // A Handshake flight with no first byte: the server keeps each byte after the gap, up to the
    // bound, and rustls reads none of them.
    let data = [0x16; 1000];
    let mut offset = 1;
    while offset < CRYPTO_BUFFER_BYTES_MAX {
        let len = data.len().min(CRYPTO_BUFFER_BYTES_MAX - offset);
        let piece = Frame::Crypto {
            offset: offset as u64,
            data: &data[..len],
        };
        let datagram = rogue.packet(1, &[piece]);
        assert!(give(&mut server, &datagram).is_empty());
        offset += len;
    }
    for datagram in sent(&mut server) {
        rogue.receive(&datagram);
    }
    assert!(rogue.closes.is_empty(), "the bytes inside the bound wait for the gap");
    // The next byte passes the bound.
    let past = Frame::Crypto {
        offset: CRYPTO_BUFFER_BYTES_MAX as u64,
        data: b"x",
    };
    let events = give(&mut server, &rogue.packet(1, &[past]));
    assert_matches!(&events[..], [Event::Closed(Err(error))] if error.kind() == Kind::Overload);
    for datagram in sent(&mut server) {
        rogue.receive(&datagram);
    }
    let close = (ErrorCode::CRYPTO_BUFFER_EXCEEDED.0, Some(0x06));
    assert!(!rogue.closes.is_empty() && rogue.closes.iter().all(|sent| *sent == close));
    // The handshake is not confirmed, so the server ends at once.
    assert_matches!(
        server.drive(now()).1.progress,
        Progress::Terminal(Err(error))
            if (error.kind(), error.reason())
                == (Kind::Overload, "the CRYPTO data of the peer passed the buffer bound of its level")
    );
}

/// The datagrams that `server` sends now to the path `to`. Its acknowledgements go to the path of
/// the connection.
fn answers_to(server: &mut Connection, to: Path) -> Vec<Vec<u8>> {
    let sent = routed(server);
    sent.into_iter()
        .filter(|(path, _)| *path == to)
        .map(|(_, datagram)| datagram)
        .collect()
}

#[test]
fn a_probe_from_another_path_gets_its_answer_there_within_the_limit_and_moves_no_connection() {
    let (mut server, mut rogue) = pair(Limits::DEFAULT, true);
    let (home, other) = (server.path(), path(4400));
    // A probe of 1,200 bytes: the answer has the same data, on the path of the probe, in a datagram
    // of 1,200 bytes (RFC 9000, section 8.2.2).
    let probe = rogue.data(&[Frame::PathChallenge { data: [7; 8] }, Frame::Padding { len: 1200 }]);
    assert!(probe.len() >= 1200);
    assert!(give_on(&mut server, other, &probe).is_empty());
    // A datagram that no key opens, from a third address, changes nothing for the probe.
    let mut forged = vec![0x40];
    forged.extend_from_slice(rogue.remote_cid.as_bytes());
    forged.extend_from_slice(&[0x5c; 40]);
    assert!(give_on(&mut server, path(4700), &forged).is_empty());
    let answers = answers_to(&mut server, other);
    assert_eq!(answers.iter().map(Vec::len).collect::<Vec<_>>(), [1200]);
    rogue.receive(&answers[0]);
    assert_eq!(rogue.answers, [[7; 8]]);
    // A probe is no move: the connection stays on its path (RFC 9000, section 9.1).
    assert_eq!(server.path(), home);
    assert!(server.address_validated());

    // A small probe from an address that sent nothing before: its answer has at most three times
    // its bytes.
    let third = path(4500);
    let small = rogue.data(&[Frame::PathChallenge { data: [9; 8] }]);
    assert!(give_on(&mut server, third, &small).is_empty());
    let answers = answers_to(&mut server, third);
    assert_eq!(answers.len(), 1);
    assert!(answers[0].len() <= 3 * small.len());
    rogue.receive(&answers[0]);
    assert_eq!(rogue.answers, [[7; 8], [9; 8]]);
    assert_eq!(server.path(), home);
    // The server still serves the client on its path.
    let events = attack(&mut server, &mut rogue, &[stream(0, 0, b"after", false)]);
    assert_matches!(&events[..], [Event::Stream { data, .. }] if data.bytes() == b"after");
}

#[test]
fn a_datagram_from_a_new_address_pays_for_three_times_its_bytes_one_time() {
    let (mut server, mut rogue) = pair(Limits::DEFAULT, true);
    let moved = path(4400);
    // One datagram from a new address: a probe of the path, and then data of two streams. The data
    // of the first one gives an event, so the host can send before the server reads the end of the
    // packet.
    let datagram = rogue.data(&[
        Frame::PathChallenge { data: [7; 8] },
        Frame::MaxStreamData { stream: 0, max: 4096 },
        stream(0, 0, b"data", false),
        stream(4, 0, b"data", false),
    ]);
    let len = server.local_cid().as_bytes().len();
    let mut datagrams = Datagrams::new(Backing::from(datagram.clone()), None, len);
    let Some(Event::Stream { stream, .. }) = server.receive(&mut datagrams, moved, now()).0 else {
        panic!("the data of the first stream gives an event");
    };
    let bytes = |sent: Vec<Vec<u8>>| sent.iter().map(Vec::len).sum::<usize>();
    let answer = bytes(answers_to(&mut server, moved));
    assert!(answer > 0, "the answer to the probe goes to its path");
    // The response takes the credit that the answer and the challenge of the server leave.
    server.send(stream, Lease::from(vec![0; 4096]), false).unwrap();
    // The packet was not a probe: at its end the server follows the client to the new address.
    for _ in 0..64 {
        let (event, turn) = server.receive(&mut datagrams, moved, now());
        if event.is_none() && turn.progress != Progress::Pending {
            break;
        }
    }
    assert_eq!(server.path(), moved);
    assert!(!server.address_validated());
    // The answer had no padding, because 1,200 bytes are past the limit (RFC 9000, section
    // 8.2.2). Thus the credit still pays for the challenge of the server.
    let challenge = bytes(answers_to(&mut server, moved));
    assert!(challenge > 0, "the answer of {answer} bytes left no credit");
    let to_new = answer + challenge;
    assert!(
        to_new <= 3 * datagram.len(),
        "{to_new} bytes after {} bytes",
        datagram.len()
    );
}

/// A listener with the preferred address `preferred`, its connection with the hostile client
/// after the handshake, and the client.
fn listened(preferred: Option<SocketAddrV4>) -> (Endpoint, Handle, Rogue) {
    let budget = Budget::new(NonZeroU64::new(1 << 24).unwrap());
    let config = server_config(&budget, Resumption::Off);
    let keys = Arc::new(EndpointKeys::generate(&config, 0, REDEEMED_BYTES_DEFAULT).unwrap());
    let limits = EndpointLimits {
        connections_max: 4,
        handshakes_max: 2,
        retry_at: 2,
        ..EndpointLimits::default()
    };
    let mut endpoint = Endpoint::new(&config, keys, 1, limits, Limits::DEFAULT, &budget).unwrap();
    endpoint.prefer(preferred, None).unwrap();
    let mut rogue = Rogue::new(Parameters {
        data_bytes_initial: 1 << 20,
        ..Parameters::default()
    });
    let handle = shake(&mut endpoint, &mut rogue, 4301);
    (endpoint, handle, rogue)
}

/// The connection of `endpoint` with `rogue` on the port `port`, after the handshake.
fn shake(endpoint: &mut Endpoint, rogue: &mut Rogue, port: u16) -> Handle {
    let hello = rogue.crypto(0);
    let handle = admitted(endpoint, port, &hello[0]);
    for flight in [hello, Vec::new()] {
        for datagram in &flight {
            endpoint.with_connection(handle, |server| give(server, datagram));
        }
        for datagram in endpoint.with_connection(handle, sent).unwrap() {
            rogue.receive(&datagram);
        }
        if rogue.sent[1] == 0 {
            for datagram in rogue.crypto(1) {
                endpoint.with_connection(handle, |server| give(server, &datagram));
            }
        }
    }
    assert_eq!(
        endpoint.with_connection(handle, |server| server.is_confirmed()),
        Some(true)
    );
    handle
}

/// The connection that `endpoint` makes for `initial`, the first datagram of a client on the port
/// `port`.
fn admitted(endpoint: &mut Endpoint, port: u16, initial: &[u8]) -> Handle {
    let Route::Accepted(handle) = endpoint.route(path(port), initial, &mut [0; 1200], now()).unwrap() else {
        panic!("the listener takes the first Initial packet")
    };
    handle
}

#[test]
fn early_data_takes_no_unreliable_datagram_and_no_frame_that_only_a_later_packet_carries() {
    let budget = Budget::new(NonZeroU64::new(1 << 24).unwrap());
    let config = server_config(&budget, Resumption::Process(NonZeroUsize::new(8).unwrap()));
    let keys = Arc::new(EndpointKeys::generate(&config, 0, REDEEMED_BYTES_DEFAULT).unwrap());
    let admission = EndpointLimits {
        early_bytes_max: 1 << 16,
        ..EndpointLimits::default()
    };
    let limits = Limits {
        unreliable_bytes_max: Some(1 << 16),
        ..Limits::DEFAULT
    };
    let mut endpoint = Endpoint::new(&config, keys, 1, admission, limits, &budget).unwrap();
    let mut resumed = |port, frames: &[Frame<'_>]| {
        // The first client gets the session of the second one.
        let config = client_config();
        shake(&mut endpoint, &mut Rogue::start(&config, Parameters::default()), port);
        let mut rogue = Rogue::start(&config, Parameters::default());
        let hello = rogue.crypto(0);
        let handle = admitted(&mut endpoint, port + 100, &hello[0]);
        let early = rogue.early(frames);
        let answer = endpoint.with_connection(handle, |server| {
            for datagram in &hello {
                assert!(give(server, datagram).is_empty());
            }
            (give(server, &early), sent(server), server.drive(now()).1.progress)
        });
        let (events, datagrams, progress) = answer.unwrap();
        for datagram in datagrams {
            rogue.receive(&datagram);
        }
        (events, rogue.closes, progress)
    };
    // The event of an unreliable datagram has no mark, so an early one drops.
    let datagram = Frame::Datagram { data: b"unmarked" };
    let (events, closes, _) = resumed(4301, &[stream(0, 0, b"marked", false), datagram]);
    assert_matches!(&events[..], [Event::Stream { data, early: true, .. }] if data.bytes() == b"marked");
    assert!(closes.is_empty());
    // RFC 9000, section 12.4, table 3.
    let ack = Frame::parse(&[0x02, 0, 0, 0, 0]).unwrap().0;
    let later = [
        ack,
        Frame::Crypto { offset: 0, data: b"x" },
        Frame::PathResponse { data: [0; 8] },
        Frame::RetireConnectionId { sequence: 0 },
    ];
    for (port, frame) in (4302..).zip(later) {
        let (_, closes, progress) = resumed(port, &[frame]);
        assert_eq!(
            closes.first(),
            Some(&(ErrorCode::PROTOCOL_VIOLATION.0, Some(0))),
            "{frame:?}"
        );
        assert_matches!(progress, Progress::Terminal(Err(error)) if error.kind() == Kind::Malformed);
    }
}

#[test]
fn a_server_that_takes_only_p_256_adds_one_round_trip_and_gets_an_early_request_one_time() {
    let budget = Budget::new(NonZeroU64::new(1 << 24).unwrap());
    let client = ClientConfig::new(ClientOptions {
        resumption: Resumption::Process(NonZeroUsize::new(8).unwrap()),
        clock: Arc::new(At(VALID)),
        ..ClientOptions::new(Trust::Roots(&[certificate(CA)]), &[b"test"], &budget)
    })
    .unwrap();
    let provider = CryptoProvider {
        kx_groups: Cow::Owned(vec![rscrypto_rustls::kx_group::SECP256R1]),
        ..rscrypto_rustls::default_provider()
    };
    let chain = crypto::Identity::from_cert_chain(vec![certificate(SERVER.0)]);
    let key = PrivateKeyDer::try_from(SERVER.1.to_vec()).unwrap();
    let mut server = rustls::ServerConfig::builder_with_details(Arc::new(provider), Arc::new(At(VALID)))
        .with_no_client_auth()
        .with_single_cert(Arc::new(chain.unwrap()), key)
        .unwrap();
    server.alpn_protocols = vec![ApplicationProtocol::from(b"test".to_vec())];
    server.max_early_data_size = u32::MAX;
    let server = Arc::new(server);

    let connections: [(_, _, &[u8]); 2] = [
        (Handshake::Retried, PacketKind::Initial, &[]),
        (Handshake::ResumedWithRetry, PacketKind::ZeroRtt, &[7; 1_000]),
    ];
    for (handshake, last, early) in connections {
        let mut client =
            Connection::client(&client, "server.test", path(443), Limits::DEFAULT, &budget, now()).unwrap();
        // Only the second connection has a session, so only it sends early data.
        let stream = client.open_early(Direction::Bidirectional).unwrap();
        assert_eq!(stream.is_some(), !early.is_empty());
        if let Some(stream) = stream {
            client.send(stream, Lease::from(early), true).unwrap();
        }
        let mut flight = sent(&mut client);
        let header = Header::parse(V1, flight.last().unwrap(), 0);
        assert_matches!(header, Ok(Header::Protected { kind, .. }) if kind == last);
        let mut server = Rogue::server(&server, &flight[0]);
        // The HelloRetryRequest takes one round trip, and the rest of the handshake one more. The
        // third flight has the Finished message of the client, and the early request again.
        for _ in 0..3 {
            flight.iter().for_each(|datagram| server.receive(datagram));
            for datagram in [0, 1, DATA].into_iter().flat_map(|level| server.crypto(level)) {
                give(&mut client, &datagram);
            }
            flight = sent(&mut client);
        }
        let negotiated = client.negotiated().unwrap();
        assert_eq!((negotiated.handshake, negotiated.group), (handshake, Group::SECP256R1));
        assert_eq!(server.data, early);
    }
}

#[test]
fn a_stateless_reset_routes_from_each_address_that_the_connection_sent_to_with_its_token() {
    let (mut endpoint, handle, mut rogue) = listened(None);
    let (second, third, probed) = (path(4400), path(4500), path(4600));
    // The client gives a second connection ID, with its reset token.
    let token = [0xc3; 16];
    let spare = Frame::NewConnectionId {
        sequence: 1,
        retire_prior_to: 0,
        id: ConnectionId::new(&[0x6b; 8]).unwrap(),
        reset_token: token,
    };
    let datagram = rogue.data(&[spare]);
    endpoint.with_connection(handle, |server| give(server, &datagram));
    // The answer to a probe of another path uses that connection ID.
    let probe = rogue.data(&[Frame::PathChallenge { data: [7; 8] }, Frame::Padding { len: 1200 }]);
    let to_probed = endpoint.with_connection(handle, |server| {
        give_on(server, probed, &probe);
        answers_to(server, probed)
    });
    assert!(to_probed.is_some_and(|sent| !sent.is_empty()));
    // The client moves, and the server sends to the second address with that connection ID too.
    let datagram = rogue.data(&[Frame::Ping]);
    let to_second = endpoint.with_connection(handle, |server| {
        give_on(server, second, &datagram);
        answers_to(server, second)
    });
    assert!(to_second.is_some_and(|sent| !sent.is_empty()));
    // The client moves again. The server sent nothing to the third address, so a reset from
    // there is not valid. A reset from the probed or the second address is (RFC 9000, section
    // 10.3.1).
    let datagram = rogue.data(&[Frame::Ping]);
    endpoint.with_connection(handle, |server| give_on(server, third, &datagram));
    let mut reset = [0x41; 43];
    reset[27..].copy_from_slice(&token);
    let mut reply = [0; 1200];
    assert_ne!(
        endpoint.route(third, &reset, &mut reply, now()).unwrap(),
        Route::Reset(handle)
    );
    for from in [probed, second] {
        assert_eq!(
            endpoint.route(from, &reset, &mut reply, now()).unwrap(),
            Route::Reset(handle)
        );
    }
}

/// RFC 9000, section 10.3.1: the token of a connection ID that this end retired ends no connection.
#[test]
fn a_stateless_reset_with_the_token_of_a_retired_connection_id_is_not_valid() {
    let (mut endpoint, handle, mut rogue) = listened(None);
    let mut give = |datagram: &[u8], on: Path| {
        endpoint
            .with_connection(handle, |server| {
                give_on(server, on, datagram);
                answers_to(server, on)
            })
            .unwrap()
    };
    give(&rogue.data(&[issue(1, 0, 0x6b), issue(2, 0, 0x7c)]), path(4301));
    // The client moves two times, and answers the challenge of each new path after one more datagram
    // of the server there. So the server retires the connection ID of each path that it left.
    for moved in [path(4400), path(4500)] {
        for datagram in give(&rogue.data(&[Frame::Ping, Frame::Padding { len: 1200 }]), moved) {
            rogue.receive(&datagram);
        }
        let data = rogue.challenges.pop().unwrap();
        // The second PING gets its ACK at once.
        give(&rogue.data(&[Frame::Ping]), moved);
        for frame in [Frame::Ping, Frame::PathResponse { data }] {
            assert!(!give(&rogue.data(&[frame]), moved).is_empty());
        }
    }
    for (from, token, valid) in [(path(4400), 0x6b, false), (path(4500), 0x7c, true)] {
        let mut reset = [0x41; 43];
        reset[27..].fill(token);
        let route = endpoint.route(from, &reset, &mut [0; 1200], now()).unwrap();
        assert_eq!(route == Route::Reset(handle), valid, "{token:x}");
    }
}

#[test]
fn the_first_datagram_from_a_preferred_address_asks_its_path_and_the_server_moves_after_a_packet_that_is_no_probe() {
    let preferred = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8443);
    let (mut endpoint, handle, mut rogue) = listened(Some(preferred));
    let home = path(4301);
    let there = Path {
        local: SocketAddr::V4(preferred),
        peer: home.peer,
    };
    // Gives a datagram of the client on a path. Gives the path of the server, and its datagrams
    // to the preferred address.
    let mut give = |datagram: &[u8], on: Path| {
        endpoint
            .with_connection(handle, |server| {
                give_on(server, on, datagram);
                (server.path(), answers_to(server, there))
            })
            .unwrap()
    };
    // The client gives a connection ID for the new path, and probes the path to the preferred
    // address.
    give(&rogue.data(&[issue(1, 0, 0x6b)]), home);
    let probe = rogue.data(&[Frame::PathChallenge { data: [7; 8] }, Frame::Padding { len: 1200 }]);
    let (on, first) = give(&probe, there);
    // One datagram of 1,200 bytes answers the challenge and asks the path, so the first datagram
    // from that address has a challenge (RFC 9000, sections 8.2.1 and 9.6.2).
    assert_eq!((on, first.iter().map(Vec::len).collect::<Vec<_>>()), (home, vec![1200]));
    rogue.receive(&first[0]);
    assert_eq!((rogue.answers.as_slice(), rogue.challenges.len()), (&[[7; 8]][..], 1));
    // The client answers in a probe. The path is valid, but the client did not move there, so
    // the server stays and asks no more (RFC 9000, section 9.6.2).
    let data = rogue.challenges[0];
    let answer = rogue.data(&[Frame::PathResponse { data }, Frame::Padding { len: 1200 }]);
    assert_eq!(give(&answer, there), (home, Vec::new()));
    // The first packet of the client there that is no probe moves the server.
    assert_eq!(give(&rogue.data(&[Frame::Ping]), there).0, there);
}

/// The destination connection ID of each datagram of `datagrams`. The IDs of the client have 8 bytes.
fn destinations(datagrams: &[Vec<u8>]) -> Vec<ConnectionId> {
    let destination = |datagram: &Vec<u8>| match Header::parse(V1, datagram, 8) {
        Ok(Header::Protected { dcid, .. }) => dcid,
        _ => panic!("a 1-RTT packet"),
    };
    datagrams.iter().map(destination).collect()
}

/// The connection ID with each byte `byte`.
fn id(byte: u8) -> ConnectionId {
    ConnectionId::new(&[byte; 8]).unwrap()
}

/// The NEW_CONNECTION_ID frame of the client for the ID `id(byte)`.
fn issue(sequence: u64, retire_prior_to: u64, byte: u8) -> Frame<'static> {
    Frame::NewConnectionId {
        sequence,
        retire_prior_to,
        id: id(byte),
        reset_token: [byte; 16],
    }
}

/// A path to another address of the server, so that each path has its own local address.
fn away() -> Path {
    Path {
        local: SocketAddr::from((Ipv4Addr::LOCALHOST, 8443)),
        peer: SocketAddr::from((Ipv4Addr::LOCALHOST, 4400)),
    }
}

#[test]
fn a_path_whose_connection_id_the_peer_retires_takes_one_that_no_path_uses() {
    let (mut server, mut rogue) = pair(Limits::DEFAULT, true);
    let (home, away) = (server.path(), away());
    let datagram = rogue.data(&[issue(1, 0, 0x6b)]);
    assert!(give(&mut server, &datagram).is_empty());
    let datagram = rogue.data(&[Frame::Ping, Frame::Padding { len: 1200 }]);
    assert!(give_on(&mut server, away, &datagram).is_empty());
    assert_eq!(server.path(), away);
    let sent = answers_to(&mut server, away);
    assert!(!sent.is_empty() && destinations(&sent).iter().all(|used| *used == id(0x6b)));

    // The client probes the path that the connection left. Before the answer goes out, it
    // retires the connection ID of that path, and gives a new one.
    let probe = rogue.data(&[Frame::PathChallenge { data: [9; 8] }, Frame::Padding { len: 1200 }]);
    assert!(give_on(&mut server, home, &probe).is_empty());
    let datagram = rogue.data(&[issue(2, 1, 0x7c)]);
    assert!(give_on(&mut server, away, &datagram).is_empty());
    // The answer has the new ID: not the retired one, and not the one of the other local address
    // (RFC 9000, section 9.5).
    let answers = answers_to(&mut server, home);
    assert_eq!(destinations(&answers), [id(0x7c)]);

    // The client returns to the first path. The server sends there with the new ID: the ACK of the second
    // packet.
    for _ in 0..2 {
        let datagram = rogue.data(&[Frame::Ping]);
        assert!(give_on(&mut server, home, &datagram).is_empty());
    }
    assert_eq!(server.path(), home);
    let sent = answers_to(&mut server, home);
    assert!(!sent.is_empty() && destinations(&sent).iter().all(|used| *used == id(0x7c)));
}

/// A server that followed the client to another of its addresses, and the client. The client
/// then retired the connection ID of each path, and gave one new ID, which the active path took.
/// The path that the connection left has another local address, so it has no ID (RFC 9000,
/// section 9.5).
fn stranded() -> (Connection, Rogue) {
    let (mut server, mut rogue) = pair(Limits::DEFAULT, true);
    let away = away();
    let datagram = rogue.data(&[issue(1, 0, 0x6b)]);
    assert!(give(&mut server, &datagram).is_empty());
    let datagram = rogue.data(&[Frame::Ping, Frame::Padding { len: 1200 }]);
    assert!(give_on(&mut server, away, &datagram).is_empty());
    assert_eq!(server.path(), away);
    routed(&mut server);
    let datagram = rogue.data(&[issue(2, 2, 0x7c)]);
    assert!(give_on(&mut server, away, &datagram).is_empty());
    (server, rogue)
}

#[test]
fn a_path_with_no_connection_id_gets_no_datagram_until_the_peer_gives_one() {
    let (mut server, mut rogue) = stranded();
    let (home, away) = (path(4301), away());
    // The client sends from the first path again. The server cannot answer there, and stays.
    let datagram = rogue.data(&[Frame::Ping]);
    assert!(give_on(&mut server, home, &datagram).is_empty());
    assert_eq!(server.path(), away);
    let sent = routed(&mut server);
    assert!(!sent.is_empty() && sent.iter().all(|(to, _)| *to == away));
    let to_away: Vec<Vec<u8>> = sent.into_iter().map(|(_, datagram)| datagram).collect();
    assert!(destinations(&to_away).iter().all(|used| *used == id(0x7c)));

    // The next ID is for the first path, and the server follows the client back with it.
    let datagram = rogue.data(&[issue(3, 2, 0x8d)]);
    assert!(give_on(&mut server, away, &datagram).is_empty());
    let datagram = rogue.data(&[Frame::Ping]);
    assert!(give_on(&mut server, home, &datagram).is_empty());
    assert_eq!(server.path(), home);
    let sent = answers_to(&mut server, home);
    assert!(!sent.is_empty() && destinations(&sent).iter().all(|used| *used == id(0x8d)));
}

#[test]
fn a_validation_that_ends_with_no_connection_id_for_the_path_before_it_ends_the_connection() {
    let (mut server, _rogue) = stranded();
    // The new path gives no answer. At the end of the validation the server cannot return, and
    // it does not send the ID of one local address from another one. Three probe timeouts of a
    // path with no round-trip sample are 3,072 ms.
    assert_eq!(server.drive(ms(3071)).1.progress, Progress::Blocked(Blocked::Input));
    assert_matches!(
        server.drive(ms(3072)).1.progress,
        Progress::Terminal(Err(error)) if error.kind() == Kind::Deadline
    );
}

#[test]
fn the_newest_packet_that_is_no_probe_moves_the_connection_also_after_a_probe_with_a_higher_number() {
    let (mut server, mut rogue) = pair(Limits::DEFAULT, true);
    let (home, moved) = (server.path(), path(4400));
    let late = rogue.data(&[Frame::Ping]);
    let data = rogue.data(&[Frame::Ping]);
    let probe = rogue.data(&[Frame::PathChallenge { data: [7; 8] }, Frame::Padding { len: 1200 }]);
    // The probe has the highest number, and arrives first. A probe is no move.
    assert!(give_on(&mut server, moved, &probe).is_empty());
    assert_eq!(server.path(), home);
    // The packet before it is the newest one that is no probe: the client moved (RFC 9000,
    // section 9.3).
    assert!(give_on(&mut server, moved, &data).is_empty());
    assert_eq!(server.path(), moved);
    // An older packet from the old address arrives late, and brings no connection back.
    assert!(give_on(&mut server, home, &late).is_empty());
    assert_eq!(server.path(), moved);
}

fn ms(value: u64) -> Instant {
    now().checked_add(Duration::from_millis(value)).unwrap()
}

/// Each datagram that `server` sends at `at` to the path `to`.
fn sent_to_at(server: &mut Connection, to: Path, at: Instant) -> Vec<Vec<u8>> {
    let mut datagrams = Vec::new();
    let mut out = vec![0; 1500];
    for _ in 0..64 {
        match server.transmit(&mut out, NonZeroUsize::MIN, at).unwrap() {
            Some(sent) if sent.path == to => datagrams.push(out[..sent.len].to_vec()),
            Some(_) => {}
            None => return datagrams,
        }
    }
    panic!("a server sends at most 64 datagrams at once");
}

#[test]
fn a_validation_lasts_three_probe_timeouts_of_a_path_with_no_sample_also_for_a_new_port() {
    // Three probe timeouts of a path with no round-trip sample (RFC 9000, section 8.2.4). One
    // has 333 ms, four times the half of them, and the 25 ms that the peer can delay an
    // acknowledgement (RFC 9002, section 6.2).
    const PERIOD_MS: u64 = 3 * (999 + 25);
    for padded in [true, false] {
        let (mut server, mut rogue) = pair(Limits::DEFAULT, true);
        let (home, moved) = (server.path(), path(4400));
        // The first path has a round trip of 10 ms: the client acknowledges each packet of the
        // server.
        let start = ms(10);
        let largest = u8::try_from(rogue.expected[DATA] - 1).unwrap();
        let bytes = [2, largest, 0, 0, largest];
        let (ack, _) = Frame::parse(&bytes).unwrap();
        let datagram = rogue.data(&[ack]);
        assert!(give_at(&mut server, home, &datagram, start).is_empty());
        // Only the port of the client changes, so the new path starts with that short estimate.
        let frames = [Frame::Ping, Frame::Padding { len: 1200 }];
        let datagram = rogue.data(&frames[..if padded { 2 } else { 1 }]);
        assert!(give_at(&mut server, moved, &datagram, start).is_empty());
        for datagram in sent_to_at(&mut server, moved, start) {
            rogue.receive(&datagram);
        }
        assert_eq!(rogue.challenges.len(), 1);
        if !padded {
            // The datagram of the challenge was small. Its answer shows the address, and a
            // challenge of 1,200 bytes follows, with its own period (RFC 9000, section 8.2.1).
            let answer = rogue.data(&[Frame::PathResponse {
                data: rogue.challenges[0],
            }]);
            assert!(give_at(&mut server, moved, &answer, start).is_empty());
            assert!(server.address_validated());
        }
        // No answer comes. The server stays for the full period, and then returns.
        server.drive(ms(10 + PERIOD_MS - 1));
        assert_eq!(server.path(), moved, "padded: {padded}");
        server.drive(ms(10 + PERIOD_MS));
        assert_eq!(server.path(), home, "padded: {padded}");
    }
}

#[test]
fn each_challenge_has_new_data_and_the_answer_to_an_earlier_one_validates_the_path() {
    let (mut server, mut rogue) = pair(Limits::DEFAULT, true);
    let moved = path(4400);
    let datagram = rogue.data(&[Frame::Ping, Frame::Padding { len: 1200 }]);
    assert!(give_on(&mut server, moved, &datagram).is_empty());
    // The server sends its challenge again at each probe timeout.
    let mut at = now();
    for _ in 0..8 {
        for datagram in sent_to_at(&mut server, moved, at) {
            rogue.receive(&datagram);
        }
        if rogue.challenges.len() >= 2 {
            break;
        }
        at = server.drive(at).1.deadline.expect("a probe timeout").instant();
        server.drive(at);
    }
    // The timeout has two probes, each with a challenge.
    let [first, second, third] = rogue.challenges[..] else {
        panic!("three challenges, not {}", rogue.challenges.len())
    };
    assert!(
        first != second && second != third && first != third,
        "each PATH_CHALLENGE frame has its own data"
    );
    // The path is slow: the answer to the first challenge comes after the others went out.
    let answer = rogue.data(&[Frame::PathResponse { data: first }]);
    let len = server.local_cid().as_bytes().len();
    let mut datagrams = Datagrams::new(Backing::from(answer), None, len);
    assert!(server.receive(&mut datagrams, moved, at).0.is_none());
    assert!(server.address_validated());
    assert_eq!(server.path(), moved);
}

#[test]
fn a_server_that_closes_before_its_handshake_completes_sends_its_close_when_a_datagram_pays_for_it() {
    // The deadlines leave the time for the probes that spend the credit.
    let limits = Limits {
        idle_timeout: None,
        handshake_timeout: Duration::from_secs(600),
        ..Limits::DEFAULT
    };
    let (mut server, mut rogue) = pair(limits, false);
    let home = server.path();
    // The client gets nothing more: the probes of the server spend its amplification credit, and
    // then its only timer is the handshake deadline (RFC 9002, section 6.2.2.1).
    let mut at = now();
    for _ in 0..8 {
        let next = server.drive(at).1.deadline.expect("a timer").instant();
        if u128::from(next.as_nanos()) == limits.handshake_timeout.as_nanos() {
            break;
        }
        at = next;
        server.drive(at);
        sent_to_at(&mut server, home, at);
    }
    assert_eq!(
        server.recovery().bytes_in_flight,
        7200,
        "three times the two datagrams of the client"
    );
    server.close(7, at).unwrap();
    assert!(
        sent_to_at(&mut server, home, at).is_empty(),
        "the Initial close needs 1,200 bytes"
    );
    assert_eq!(server.drive(at).1.progress, Progress::Blocked(Blocked::Input));
    // A datagram of the client pays for the close (RFC 9000, section 10.2.3), and the server ends
    // when it is out, because the handshake is not confirmed.
    let ping = rogue.packet(0, &[Frame::Ping]);
    assert!(give_at(&mut server, home, &ping, at).is_empty());
    for datagram in sent_to_at(&mut server, home, at) {
        rogue.receive(&datagram);
    }
    let shown = (ErrorCode::APPLICATION_ERROR.0, Some(0));
    assert_eq!(rogue.closes, [shown, shown, (7, None)]);
    assert_eq!(server.drive(at).1.progress, Progress::Terminal(Ok(())));
}
