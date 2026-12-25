//! Attached channels on two QUIC connections in memory: the parents carry the final size, the
//! reset, and the read point, and the test moves the bytes of each channel as a TCP stream does. A
//! channel has no transport confidentiality, and it lives only as long as its parent.
#![cfg(feature = "os-entropy")]

#[expect(dead_code, reason = "the QUIC suites share the path and its impairment profiles")]
mod quic_path;

/// The datagrams of each pair move in memory.
type Net = quic_path::Memory;

use core::alloc::Layout;
use core::net::{Ipv4Addr, SocketAddr};
use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use std::assert_matches;

use quic_path::{Pair, Setup, budget, driven_at, give_at, ms, sent_at};
use rscrypto::HmacSha256;
use rsnetwork::buffer::{Buffer as _, Lease, Pool};
use rsnetwork::capacity::Budget;
use rsnetwork::drive::{Ecn, Endpoint, Error, Kind, Received};
use rsnetwork::host::{self, Io, Wait};
use rsnetwork::quic::attached::{Channel, ChannelId, Outcome, Part, PayloadsSealed};
use rsnetwork::quic::{self, Event, Limits};
use rsnetwork::time::{Deadline, Instant};

const CLIENT: usize = 0;
const SERVER: usize = 1;
const QUEUE: NonZeroUsize = NonZeroUsize::new(4).unwrap();
/// The length of the attachment that starts each TCP stream.
const ATTACHMENT: usize = 61;

/// One end of a channel on its TCP stream.
type Stream = host::Connection<Channel>;

/// Gives `bytes` to `stream`, as a TCP socket that received them. Gives whether its queue took them.
fn receive(stream: &mut Stream, bytes: Lease) -> bool {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
    let endpoint = Endpoint {
        peer: address,
        local: address,
        ecn: Ecn::NotEct,
        segment: None,
    };
    let received = Received {
        region: bytes,
        endpoint,
        capacity: 0,
    };
    stream.receive(received).is_ok()
}

/// An accepted TCP stream that received `bytes`.
fn arrived(bytes: &[u8]) -> Stream {
    let mut stream = Channel::accept(Deadline::at(ms(1_000)), &budget()).unwrap();
    assert!(receive(&mut stream, Lease::from(bytes.to_vec())));
    stream.advance(ms(0)).unwrap();
    stream
}

fn attach(stream: &mut Stream, parent: &mut quic::Connection) -> Result<ChannelId, Error> {
    stream.attach(parent, PayloadsSealed, QUEUE, &budget())
}

/// Two parents after their handshake, and the channels of each end.
struct Duo {
    ends: [quic::Connection; 2],
    channels: [Vec<Stream>; 2],
    pool: Pool,
}

impl Duo {
    /// A pair whose client takes `client` channels of its peer, and whose server takes `server`.
    fn offering(client: Option<u32>, server: Option<u32>) -> Self {
        let limits = |attached_channels_max| Limits {
            attached_channels_max,
            ..Limits::DEFAULT
        };
        let setup = Setup {
            client: limits(client),
            server: limits(server),
            ..Setup::default()
        };
        let pair = Pair::build(setup, usize::MAX, b"sealed");
        Self {
            ends: [pair.client, pair.server],
            channels: [Vec::new(), Vec::new()],
            pool: Pool::new(&budget(), NonZeroU32::MIN, Layout::new::<u64>()).unwrap(),
        }
    }

    fn new() -> Self {
        Self::offering(Some(8), Some(8))
    }

    /// Opens a channel at the client, and gives its place in the channels of that end.
    fn open(&mut self) -> Result<usize, Error> {
        let channel = Channel::open(&mut self.ends[CLIENT], PayloadsSealed, QUEUE, &budget())?;
        self.channels[CLIENT].push(channel);
        Ok(self.channels[CLIENT].len() - 1)
    }

    /// The first bytes of the TCP stream of the client at `place`.
    fn attachment(&mut self, place: usize) -> Vec<u8> {
        let stream = &mut self.channels[CLIENT][place];
        let output = stream.output(&mut self.pool).unwrap();
        stream.ack(output.id, output.region.initialized()).unwrap();
        assert_eq!(output.region.initialized(), ATTACHMENT);
        output.region.bytes().to_vec()
    }

    /// A channel of the client whose TCP stream is attached at the server: both have one place.
    fn channel(&mut self) -> usize {
        let place = self.open().unwrap();
        let mut stream = arrived(&self.attachment(place));
        let id = attach(&mut stream, &mut self.ends[SERVER]).unwrap();
        assert_eq!(self.channels[CLIENT][place].id(), Some(id));
        self.channels[SERVER].push(stream);
        assert_eq!(self.channels[SERVER].len() - 1, place);
        place
    }

    fn at(&mut self, end: usize, place: usize) -> &mut Stream {
        &mut self.channels[end][place]
    }

    /// Each channel takes what its parent told, and tells its parent what changed.
    fn drive_at(&mut self, now: Instant) {
        for end in [CLIENT, SERVER] {
            for channel in &mut self.channels[end] {
                channel.advance(now).unwrap();
                channel.sync(&mut self.ends[end]).unwrap();
            }
        }
    }

    /// The datagrams of the parents move at `now` until both are quiet. `lose` drops each datagram
    /// of the first round.
    fn parents_at(&mut self, now: Instant, mut lose: bool) {
        for _ in 0..64 {
            let mut moved = false;
            self.drive_at(now);
            for end in [CLIENT, SERVER] {
                driven_at(&mut self.ends[end], now);
                for datagram in sent_at(&mut self.ends[end], now) {
                    moved = true;
                    if !lose {
                        give_at(&mut self.ends[1 - end], &datagram, now);
                    }
                }
            }
            lose = false;
            if !moved {
                return;
            }
        }
        panic!("the parents did not reach a wait");
    }

    fn parents(&mut self) {
        self.parents_at(ms(0), false);
    }

    /// Moves the bytes of the channel at `place` from `end`, in order, while its peer takes them. A
    /// channel that released closes its TCP stream.
    fn tcp(&mut self, end: usize, place: usize) {
        let [client, server] = &mut self.channels;
        let (from, to) = if end == CLIENT {
            (&mut client[place], &mut server[place])
        } else {
            (&mut server[place], &mut client[place])
        };
        while let Some(output) = from.output(&mut self.pool) {
            let len = output.region.initialized();
            let taken = receive(to, output.region);
            from.ack(output.id, if taken { len } else { 0 }).unwrap();
            if !taken {
                return;
            }
        }
        from.advance(ms(0)).unwrap();
        if from.release().is_some() {
            to.end_input();
        }
    }

    /// Sends `bytes` and the final size from the channel at `place` of `end`.
    fn send(&mut self, end: usize, place: usize, bytes: &'static [u8]) {
        self.at(end, place).write(&Lease::from(bytes)).unwrap();
        self.at(end, place).finish().unwrap();
        self.tcp(end, place);
        self.parents();
    }

    /// Reads the channel at `place` of `end` until no part waits: its bytes, and its outcome.
    fn read(&mut self, end: usize, place: usize) -> (Vec<u8>, Option<Outcome>) {
        let mut bytes = Vec::new();
        let outcome = loop {
            self.at(end, place).advance(ms(0)).unwrap();
            match self.at(end, place).read() {
                Some(Part::Data(data)) => bytes.extend_from_slice(data.bytes()),
                Some(Part::End(outcome)) => break Some(outcome),
                None => break None,
            }
        };
        self.parents();
        (bytes, outcome)
    }
}

/// [NET Attached Channels]: each direction completes only when the consumer of its receiver read
/// each byte up to the final size that the parent carried. Until then the sender has no outcome,
/// and keeps its TCP stream open. After it, a reset changes no outcome. The channel gives only the
/// evidence of its own parent.
#[test]
fn each_direction_completes_when_the_consumer_of_the_peer_read_to_the_final_size() {
    let mut duo = Duo::new();
    let channel = duo.channel();
    duo.send(CLIENT, channel, b"sealed request");
    // TCP delivered the bytes and the end, and the consumer of the server did not read them.
    assert_eq!(duo.at(CLIENT, channel).delivery(), None);
    assert_eq!(duo.at(CLIENT, channel).release(), None);
    assert_matches!(duo.at(SERVER, channel).read(), Some(Part::Data(data)) if data.bytes() == b"sealed request");
    duo.parents();
    // The consumer has the last part, and did not accept it yet.
    assert_eq!(duo.at(CLIENT, channel).delivery(), None);
    assert_eq!(duo.read(SERVER, channel), (Vec::new(), Some(Outcome::Complete)));
    assert_eq!(duo.at(CLIENT, channel).delivery(), Some(Outcome::Complete));
    assert_eq!(duo.at(CLIENT, channel).delivered(), 14);
    // The other direction is its own byte stream, so the TCP stream stays open for it.
    assert_eq!(duo.at(SERVER, channel).delivery(), None);
    assert_eq!(duo.at(CLIENT, channel).release(), None);
    duo.send(SERVER, channel, b"sealed reply");
    assert_eq!(
        duo.read(CLIENT, channel),
        (b"sealed reply".to_vec(), Some(Outcome::Complete))
    );
    assert_eq!(duo.at(SERVER, channel).delivery(), Some(Outcome::Complete));
    for end in [CLIENT, SERVER] {
        assert_eq!(duo.at(end, channel).release(), Some(Ok(())));
        duo.at(end, channel).reset(9).unwrap();
        Io::reset(duo.at(end, channel));
        duo.parents();
        assert_eq!(duo.at(end, channel).delivery(), Some(Outcome::Complete));
        assert_matches!(duo.at(end, channel).read(), Some(Part::End(Outcome::Complete)));
    }

    let channel = &duo.channels[CLIENT][channel];
    assert!(channel.negotiated(&duo.ends[CLIENT]).unwrap().is_some());
    assert_matches!(channel.negotiated(&duo.ends[SERVER]), Err(error) if error.kind() == Kind::Misuse);
}

/// RFC 9000, section 19.21: an end sends a frame of an extension only after both ends offered it.
/// A channel opens only when each end declared attached channels in its limits.
#[test]
fn a_channel_opens_only_when_both_ends_offer_attached_channels() {
    for (client, server) in [(Some(8), None), (None, Some(8)), (None, None)] {
        let mut duo = Duo::offering(client, server);
        for end in [CLIENT, SERVER] {
            assert_matches!(
                Channel::open(&mut duo.ends[end], PayloadsSealed, QUEUE, &budget()),
                Err(error) if error.kind() == Kind::Unsupported
            );
        }
    }
}

/// [NET Attached Channels], attachment: the proof covers the parent and the channel, so it attaches
/// no other channel, and a proof of another connection attaches none. The acceptor compares it with
/// the proof of its own side of the parent.
#[test]
fn an_attachment_proves_only_its_channel_on_its_parent() {
    let mut duo = Duo::new();
    let mut other = Duo::new();
    let place = duo.open().unwrap();
    let good = duo.attachment(place);
    let foreign = {
        let place = other.open().unwrap();
        other.attachment(place)
    };
    // The connection ID and the channel of this parent, with the proof of another connection.
    let crossed = [&good[..29], &foreign[29..]].concat();
    // The observed proof of this channel, for the next channel of the same parent.
    let mut next = good.clone();
    next[28] += 2;
    let mut changed = good.clone();
    changed[ATTACHMENT - 1] ^= 1;
    for refused in [&crossed, &next, &changed, &foreign] {
        let mut stream = arrived(refused);
        assert_matches!(
            attach(&mut stream, &mut duo.ends[SERVER]),
            Err(error) if error.kind() == Kind::Trust
        );
    }
    // A refusal changed nothing: the true attachment comes in parts, and the bytes of the channel
    // follow it in one region.
    let mut stream = arrived(&good[..7]);
    assert_eq!(stream.parent(), None);
    assert!(receive(&mut stream, Lease::from([&good[7..], &b"sealed"[..]].concat())));
    stream.advance(ms(0)).unwrap();
    assert!(duo.ends[SERVER].is_local_id(stream.parent().unwrap()));
    attach(&mut stream, &mut duo.ends[SERVER]).unwrap();
    assert_matches!(stream.read(), Some(Part::Data(data)) if data.bytes() == b"sealed");
}

/// [NET Attached Channels], attachment: a context is used one time, so a replayed proof refuses,
/// while its channel is open and after it ended. The frames of a channel can come before its TCP
/// stream names it: the parent keeps what they tell.
#[test]
fn a_replayed_proof_refuses_and_a_frame_can_come_before_the_attachment() {
    let mut duo = Duo::new();
    let place = duo.open().unwrap();
    let attachment = duo.attachment(place);
    duo.at(CLIENT, place).write(&Lease::from(&b"early"[..])).unwrap();
    duo.at(CLIENT, place).finish().unwrap();
    duo.parents();
    let mut stream = arrived(&attachment);
    attach(&mut stream, &mut duo.ends[SERVER]).unwrap();
    duo.channels[SERVER].push(stream);
    duo.tcp(CLIENT, place);
    assert_eq!(duo.read(SERVER, place), (b"early".to_vec(), Some(Outcome::Complete)));
    for _ in 0..2 {
        assert_matches!(
            attach(&mut arrived(&attachment), &mut duo.ends[SERVER]),
            Err(error) if error.kind() == Kind::Partial
        );
        duo.at(SERVER, place).reset(1).unwrap();
        duo.parents();
    }
}

/// [NET Attached Channels], lifetime: the peer can end a channel before its TCP stream comes. The
/// parent tells it to an application that waits for the stream, and refuses the stream.
#[test]
fn a_channel_that_ends_before_its_tcp_stream_comes_tells_it_and_refuses_the_stream() {
    let mut duo = Duo::new();
    let place = duo.open().unwrap();
    let attachment = duo.attachment(place);
    let id = duo.at(CLIENT, place).id().unwrap();
    assert_eq!(duo.ends[SERVER].expects_channel(id), Ok(()));
    duo.at(CLIENT, place).reset(7).unwrap();
    duo.drive_at(ms(0));
    let mut events = Vec::new();
    for datagram in sent_at(&mut duo.ends[CLIENT], ms(0)) {
        events.extend(give_at(&mut duo.ends[SERVER], &datagram, ms(0)));
    }
    assert_matches!(
        events[..],
        [Event::ChannelEnded { channel, outcome: Outcome::Reset(7) }] if channel == id
    );
    for refused in [
        duo.ends[SERVER].expects_channel(id),
        attach(&mut arrived(&attachment), &mut duo.ends[SERVER]).map(drop),
    ] {
        assert_matches!(refused, Err(error) if error.kind() == Kind::Partial);
    }
}

/// [NET Resource and Progress Bounds]: a TCP client that proves nothing holds its stream only
/// until the deadline, and a stream that ends before its attachment tells it.
#[test]
fn a_tcp_stream_with_no_attachment_ends_at_its_deadline() {
    let mut late = arrived(b"\x08");
    late.advance(ms(999)).unwrap();
    assert_matches!(late.wait(), Wait::Until { deadline: Some(at), .. } if at == Deadline::at(ms(1_000)));
    late.advance(ms(1_000)).unwrap();
    assert_matches!(late.release(), Some(Err(error)) if error.kind() == Kind::Deadline);
    let mut cut = arrived(b"\x08");
    cut.end_input();
    cut.advance(ms(0)).unwrap();
    assert_matches!(cut.release(), Some(Err(error)) if error.kind() == Kind::Partial);
}

/// [NET Attached Channels], lifetime: a channel does not outlive its parent. The owner of a
/// parent retires it at a retirement, a trust reload, and an identity change, and each channel
/// then ends with the parent-end outcome at both ends. A sender whose bytes the peer did not read
/// has a partial delivery. A close or a drop of the parent ends its channels in the same way.
#[test]
fn a_retired_closed_or_dropped_parent_ends_each_channel() {
    let mut duo = Duo::new();
    let (idle, busy) = (duo.channel(), duo.channel());
    duo.at(CLIENT, busy).write(&Lease::from(&b"unread"[..])).unwrap();
    duo.tcp(CLIENT, busy);
    duo.parents();
    duo.ends[SERVER].retire().unwrap();
    duo.parents();
    for (end, place) in [(SERVER, idle), (SERVER, busy), (CLIENT, idle), (CLIENT, busy)] {
        assert_matches!(duo.at(end, place).read(), Some(Part::End(Outcome::ParentEnd)));
    }
    assert_eq!(duo.at(CLIENT, idle).delivery(), Some(Outcome::ParentEnd));
    assert_eq!(duo.at(CLIENT, busy).delivery(), Some(Outcome::Partial));
    assert_matches!(duo.at(CLIENT, busy).write(&Lease::from(&b"more"[..])), Err(error) if error.kind() == Kind::Partial);
    // The retired parent takes no channel, and its peer still has its own side of the parent.
    assert_matches!(
        Channel::open(&mut duo.ends[SERVER], PayloadsSealed, QUEUE, &budget()),
        Err(error) if error.kind() == Kind::Cancelled
    );
    let late = duo.open().unwrap();
    duo.at(CLIENT, late).finish().unwrap();
    duo.parents();
    assert_matches!(duo.at(CLIENT, late).read(), Some(Part::End(Outcome::ParentEnd)));

    let mut duo = Duo::new();
    let channel = duo.channel();
    duo.ends[CLIENT].close(0, ms(0)).unwrap();
    duo.parents();
    for end in [CLIENT, SERVER] {
        assert_matches!(duo.at(end, channel).read(), Some(Part::End(Outcome::ParentEnd)));
    }

    let mut duo = Duo::new();
    let channel = duo.channel();
    let mut stream = duo.channels[SERVER].remove(channel);
    drop(duo);
    stream.advance(ms(0)).unwrap();
    assert_matches!(stream.read(), Some(Part::End(Outcome::ParentEnd)));
}

/// [NET Attached Channels], integrity: the transport protects no byte, so the tag of each frame
/// covers the channel and the position of the frame, as the guide says. A changed byte and a frame
/// that comes again at another position fail their tag. The report ends the channel with the
/// integrity outcome at both ends, and the read point does not pass the changed frame, so the
/// sender never completes.
#[test]
fn a_changed_or_a_moved_frame_fails_its_tag_and_the_sender_does_not_complete() {
    const DATA: usize = 6;
    // Each end derives the key of the channel from its own side of the parent.
    let tag = |parent: &quic::Connection, id: ChannelId, position: u64, data: &[u8]| {
        let mut key = [0; 32];
        parent
            .export(b"EXPERIMENTAL-example", &id.get().to_be_bytes(), &mut key)
            .unwrap();
        HmacSha256::mac(&key, &[&position.to_be_bytes(), data].concat()).to_bytes()
    };
    for moved in [false, true] {
        let mut duo = Duo::new();
        let channel = duo.channel();
        let id = duo.at(CLIENT, channel).id().unwrap();
        let mut sent = Vec::new();
        for (position, data) in [(0, b"first "), (1, b"second")] {
            sent.extend_from_slice(data);
            sent.extend_from_slice(&tag(&duo.ends[CLIENT], id, position, data));
        }
        duo.at(CLIENT, channel).write(&Lease::from(sent.clone())).unwrap();
        duo.at(CLIENT, channel).finish().unwrap();
        if moved {
            sent.copy_within(..38, 38);
        } else {
            sent[38] ^= 1;
        }
        let mut valid = Vec::new();
        for (position, frame) in sent.as_chunks::<38>().0.iter().enumerate() {
            assert!(receive(duo.at(SERVER, channel), Lease::from(frame.to_vec())));
            assert_matches!(duo.at(SERVER, channel).read(), Some(Part::Data(data)) if data.bytes() == frame);
            // The host syncs after the read, and then the application checks the tag.
            duo.parents();
            let (data, found) = frame.split_at(DATA);
            valid.push(found == tag(&duo.ends[SERVER], id, position as u64, data));
        }
        assert_eq!(valid, [true, false]);
        duo.at(SERVER, channel).integrity_failed();
        assert_matches!(duo.at(SERVER, channel).read(), Some(Part::End(Outcome::Integrity)));
        duo.parents();
        assert_eq!(duo.at(CLIENT, channel).delivery(), Some(Outcome::Integrity));
        assert_matches!(duo.at(CLIENT, channel).read(), Some(Part::End(Outcome::Integrity)));
    }
}

/// [NET Attached Channels], completion and reset: a reset carries the code of the application to
/// the peer, also when the reset of the TCP stream comes first. A direction that completed before
/// keeps its outcome, also when the datagram of its last read point is lost.
#[test]
fn a_reset_gives_its_code_to_the_peer_and_a_complete_direction_keeps_its_outcome() {
    for (tcp_first, lost) in [(false, false), (true, false), (false, true)] {
        let mut duo = Duo::new();
        let channel = duo.channel();
        duo.send(CLIENT, channel, b"sealed");
        assert_matches!(duo.at(SERVER, channel).read(), Some(Part::Data(data)) if data.bytes() == b"sealed");
        assert_matches!(duo.at(SERVER, channel).read(), Some(Part::End(Outcome::Complete)));
        duo.parents_at(ms(0), lost);
        assert_eq!(duo.at(CLIENT, channel).delivery().is_none(), lost);
        duo.at(SERVER, channel).reset(9).unwrap();
        if tcp_first {
            Io::reset(duo.at(CLIENT, channel));
            duo.at(CLIENT, channel).advance(ms(0)).unwrap();
            assert_matches!(duo.at(CLIENT, channel).read(), None);
        }
        duo.parents();
        assert_eq!(duo.at(CLIENT, channel).delivery(), Some(Outcome::Complete));
        assert_matches!(duo.at(CLIENT, channel).read(), Some(Part::End(Outcome::Reset(9))));
        assert_matches!(duo.at(SERVER, channel).read(), Some(Part::End(Outcome::Complete)));
        assert_eq!(duo.at(SERVER, channel).delivery(), Some(Outcome::Reset(9)));
    }
}

/// [NET Attached Channels], completion and reset: an end of the TCP stream before the final size
/// gives a partial delivery, after the bytes that came. A reset of the TCP stream that no end
/// announced in the parent is a failure of the transport, not a reset of the peer. Each end gets
/// the outcome.
#[test]
fn an_early_end_of_the_tcp_stream_is_partial_and_an_unannounced_reset_is_a_transport_failure() {
    let mut duo = Duo::new();
    let channel = duo.channel();
    duo.at(CLIENT, channel).write(&Lease::from(&b"sealed"[..])).unwrap();
    duo.at(CLIENT, channel).finish().unwrap();
    assert!(receive(duo.at(SERVER, channel), Lease::from(&b"sea"[..])));
    duo.at(SERVER, channel).end_input();
    // The final size is not here yet, so the end can be the true one.
    assert_eq!(duo.read(SERVER, channel), (b"sea".to_vec(), None));
    duo.parents();
    assert_eq!(duo.read(SERVER, channel), (Vec::new(), Some(Outcome::Partial)));
    assert_eq!(duo.at(CLIENT, channel).delivery(), Some(Outcome::Partial));

    for failed in [CLIENT, SERVER] {
        let channel = duo.channel();
        duo.at(CLIENT, channel).write(&Lease::from(&b"sealed"[..])).unwrap();
        duo.at(CLIENT, channel).finish().unwrap();
        Io::reset(duo.at(failed, channel));
        duo.parents();
        assert_eq!(duo.at(CLIENT, channel).delivery(), Some(Outcome::PathFailed));
        assert_matches!(duo.at(SERVER, channel).read(), Some(Part::End(Outcome::PathFailed)));
    }
}

/// [NET Attached Channels], completion and reset: a load balancer can send the TCP stream to
/// another host, which closes it. The parent then never gets a final size, so the end that opened
/// the channel waits a short time for it, and both ends learn the partial delivery. An end that
/// completed closes its TCP stream too, and its last frames can come after that wait: then the
/// channel is still complete.
#[test]
fn a_tcp_stream_that_ends_with_no_final_size_ends_the_channel_after_a_short_wait() {
    let mut duo = Duo::new();
    let complete = duo.channel();
    duo.send(CLIENT, complete, b"sealed");
    assert_matches!(duo.at(SERVER, complete).read(), Some(Part::Data(data)) if data.bytes() == b"sealed");
    assert_matches!(duo.at(SERVER, complete).read(), Some(Part::End(Outcome::Complete)));
    duo.at(SERVER, complete).finish().unwrap();
    duo.tcp(SERVER, complete);
    let refused = duo.open().unwrap();
    duo.at(CLIENT, refused).end_input();
    // The datagrams with the last frames of the server are lost.
    duo.parents_at(ms(0), true);
    for place in [complete, refused] {
        assert_matches!(duo.at(CLIENT, place).read(), None);
        assert_matches!(
            duo.at(CLIENT, place).wait(),
            Wait::Until { deadline: Some(end), .. } if end == Deadline::at(ms(1_000))
        );
    }
    duo.parents_at(ms(1_000), false);
    assert_eq!(duo.at(CLIENT, complete).delivery(), Some(Outcome::Complete));
    assert_matches!(duo.at(CLIENT, complete).read(), Some(Part::End(Outcome::Complete)));
    assert_matches!(duo.at(CLIENT, refused).read(), Some(Part::End(Outcome::Partial)));
    let id = duo.at(CLIENT, refused).id().unwrap();
    assert_matches!(duo.ends[SERVER].expects_channel(id), Err(error) if error.kind() == Kind::Partial);
}

/// The state of the channels of a parent has a bound: an end opens at most as many channels as
/// its peer offered. A channel that ended gives its place back at once, also when the last
/// acknowledgement did not reach the other end. An end whose budget refuses a channel gives its
/// peer the refusal outcome.
#[test]
fn the_offer_of_the_peer_bounds_the_open_channels_and_a_refusal_reaches_the_peer() {
    let mut duo = Duo::offering(Some(8), Some(1));
    let first = duo.channel();
    assert_matches!(duo.open(), Err(error) if error.kind() == Kind::Overload);
    for end in [CLIENT, SERVER] {
        duo.at(end, first).finish().unwrap();
    }
    // The client gets each frame of the server, and its last acknowledgements are lost.
    let second = loop {
        duo.drive_at(ms(0));
        driven_at(&mut duo.ends[SERVER], ms(0));
        for datagram in sent_at(&mut duo.ends[SERVER], ms(0)) {
            give_at(&mut duo.ends[CLIENT], &datagram, ms(0));
        }
        duo.drive_at(ms(0));
        driven_at(&mut duo.ends[CLIENT], ms(0));
        let sent = sent_at(&mut duo.ends[CLIENT], ms(0));
        if let Ok(place) = duo.open() {
            break place;
        }
        assert!(!sent.is_empty(), "the channel of the client did not end");
        for datagram in sent {
            give_at(&mut duo.ends[SERVER], &datagram, ms(0));
        }
    };
    for end in [CLIENT, SERVER] {
        assert_matches!(duo.at(end, first).read(), Some(Part::End(Outcome::Complete)));
    }
    let mut stream = arrived(&duo.attachment(second));
    let poor = Budget::new(NonZeroU64::new(1).unwrap());
    assert_matches!(
        stream.attach(&mut duo.ends[SERVER], PayloadsSealed, QUEUE, &poor),
        Err(error) if error.kind() == Kind::Overload && error.reason().contains("queue")
    );
    duo.parents();
    assert_matches!(duo.at(CLIENT, second).read(), Some(Part::End(Outcome::Refused)));
}

/// The TCP stream has no transport integrity, so its path can add bytes. Bytes past the final size
/// that the parent carried never reach the consumer. When the consumer has more bytes than the
/// final size, they cannot go back, and the channel ends with the integrity outcome.
#[test]
fn bytes_that_the_path_adds_do_not_pass_the_final_size_of_the_parent() {
    let mut duo = Duo::new();
    let channel = duo.channel();
    duo.at(CLIENT, channel).write(&Lease::from(&b"sealed"[..])).unwrap();
    duo.at(CLIENT, channel).finish().unwrap();
    duo.parents();
    assert!(receive(duo.at(SERVER, channel), Lease::from(&b"sealed added"[..])));
    assert_eq!(duo.read(SERVER, channel), (b"sealed".to_vec(), Some(Outcome::Complete)));

    let channel = duo.channel();
    duo.at(CLIENT, channel).write(&Lease::from(&b"sealed"[..])).unwrap();
    assert!(receive(duo.at(SERVER, channel), Lease::from(&b"sealed added"[..])));
    assert_matches!(duo.at(SERVER, channel).read(), Some(Part::Data(_)));
    duo.at(CLIENT, channel).finish().unwrap();
    duo.parents();
    assert_matches!(duo.at(SERVER, channel).read(), Some(Part::End(Outcome::Integrity)));
    assert_eq!(duo.at(CLIENT, channel).delivery(), Some(Outcome::Integrity));
}

/// The frames of a channel are reliable: the parent sends a lost final size again, and the
/// channel completes.
#[test]
fn a_lost_final_size_goes_out_again_and_the_channel_completes() {
    let mut duo = Duo::new();
    let channel = duo.channel();
    duo.at(CLIENT, channel).write(&Lease::from(&b"sealed"[..])).unwrap();
    duo.at(CLIENT, channel).finish().unwrap();
    duo.tcp(CLIENT, channel);
    duo.parents_at(ms(0), true);
    assert_matches!(duo.at(SERVER, channel).read(), Some(Part::Data(_)));
    assert_matches!(duo.at(SERVER, channel).read(), None);
    // The probe timeout of the client sends the frame again.
    duo.parents_at(ms(5_000), false);
    assert_matches!(duo.at(SERVER, channel).read(), Some(Part::End(Outcome::Complete)));
    duo.parents_at(ms(5_000), false);
    assert_eq!(duo.at(CLIENT, channel).delivery(), Some(Outcome::Complete));
}
