//! Attached channels on two QUIC connections in memory: the parents carry the final size, the
//! reset, and the read point, and the test moves the bytes of each channel as the path of a form
//! does. A channel has no transport confidentiality, and it lives only as long as its parent.
#![cfg(feature = "os-entropy")]

#[expect(dead_code, reason = "the QUIC suites share the path and its impairment profiles")]
mod quic_path;

/// The datagrams of each pair move in memory.
type Net = quic_path::Memory;

use core::num::{NonZeroU64, NonZeroUsize};
use std::assert_matches;

use quic_path::{Pair, Setup, budget, driven_at, give_at, ms, sent_at};
use rsnetwork::buffer::{Buffer as _, Lease};
use rsnetwork::capacity::Budget;
use rsnetwork::drive::Kind;
use rsnetwork::quic::attached::{Channel, Form, Outcome, Part, PayloadsSealed, Protection};
use rsnetwork::quic::{self, Limits};
use rsnetwork::time::Instant;

const CLIENT: usize = 0;
const SERVER: usize = 1;
const QUEUE: NonZeroUsize = NonZeroUsize::new(4).unwrap();

/// Two parents after their handshake, and the channels of each end.
struct Duo {
    ends: [quic::Connection; 2],
    channels: [Vec<Channel>; 2],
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
        }
    }

    fn new() -> Self {
        Self::offering(Some(8), Some(8))
    }

    /// Opens a channel at `end`, and gives its place in the channels of that end.
    fn open(&mut self, end: usize) -> usize {
        let channel = Channel::open(&mut self.ends[end], PayloadsSealed, Form::Tcp, QUEUE, &budget()).unwrap();
        self.channels[end].push(channel);
        self.channels[end].len() - 1
    }

    /// Accepts, at the other end, the channel at `place` of `end`, as the path of a form does when
    /// it names the channel.
    fn accept(&mut self, end: usize, place: usize) -> usize {
        let id = self.channels[end][place].id();
        let other = 1 - end;
        let channel = Channel::accept(&mut self.ends[other], id, PayloadsSealed, Form::Tcp, QUEUE, &budget()).unwrap();
        self.channels[other].push(channel);
        self.channels[other].len() - 1
    }

    /// A channel of the client and its other end at the server.
    fn channel(&mut self) -> (usize, usize) {
        let opened = self.open(CLIENT);
        (opened, self.accept(CLIENT, opened))
    }

    fn at(&mut self, end: usize, place: usize) -> &mut Channel {
        &mut self.channels[end][place]
    }

    /// Gives each update of `events` to its channel at `end`.
    fn take(&mut self, end: usize, events: Vec<quic::Event>) {
        for event in events {
            if let quic::Event::Channel { channel, update } = event
                && let Some(known) = self.channels[end].iter_mut().find(|known| known.id() == channel)
            {
                known.update(update);
            }
        }
    }

    /// Each end syncs its channels, and the datagrams of the parents move at `now` until both
    /// are quiet. `lose` drops each datagram of the first round.
    fn parents_at(&mut self, now: Instant, mut lose: bool) {
        for _ in 0..64 {
            let mut moved = false;
            for end in [CLIENT, SERVER] {
                for channel in &mut self.channels[end] {
                    channel.sync(&mut self.ends[end]).unwrap();
                }
                let events = driven_at(&mut self.ends[end], now);
                self.take(end, events);
                for datagram in sent_at(&mut self.ends[end], now) {
                    moved = true;
                    if !lose {
                        let events = give_at(&mut self.ends[1 - end], &datagram, now);
                        self.take(1 - end, events);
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

    /// Moves the bytes of each channel to its other end, in order, as the path of a form does.
    fn path(&mut self) {
        for end in [CLIENT, SERVER] {
            for place in 0..self.channels[end].len() {
                let id = self.channels[end][place].id();
                while let Some(data) = self.channels[end][place].output() {
                    if let Some(other) = self.channels[1 - end].iter_mut().find(|other| other.id() == id) {
                        other.input(data).unwrap();
                    }
                }
            }
        }
    }

    /// Sends `bytes` and the final size from the channel at `place` of `end`.
    fn send(&mut self, end: usize, place: usize, bytes: &'static [u8]) {
        self.at(end, place).write(&Lease::from(bytes)).unwrap();
        self.at(end, place).finish().unwrap();
        self.path();
        self.parents();
    }

    /// Reads the channel at `place` of `end` to its end: its bytes, and its outcome.
    fn read(&mut self, end: usize, place: usize) -> (Vec<u8>, Outcome) {
        let mut bytes = Vec::new();
        loop {
            match self.at(end, place).read() {
                Some(Part::Data(data)) => bytes.extend_from_slice(data.bytes()),
                Some(Part::End(outcome)) => return (bytes, outcome),
                None => panic!("the channel has no part and no end"),
            }
        }
    }
}

/// [NET Attached Channels]: each direction completes only when the consumer of its receiver read
/// each byte up to the final size that the parent carried. The channel reports no transport
/// confidentiality, and only the evidence of its own parent.
#[test]
fn each_direction_completes_when_the_consumer_of_the_peer_read_to_the_final_size() {
    let mut duo = Duo::new();
    let (client, server) = duo.channel();
    duo.send(CLIENT, client, b"sealed request");
    // The bytes are at the server, and its consumer did not read them: the client has no outcome.
    assert_eq!(duo.at(CLIENT, client).delivery(), None);
    assert_matches!(duo.at(SERVER, server).read(), Some(Part::Data(data)) if data.bytes() == b"sealed request");
    duo.parents();
    // The consumer has the last part, and did not accept it yet.
    assert_eq!(duo.at(CLIENT, client).delivery(), None);
    assert_matches!(duo.at(SERVER, server).read(), Some(Part::End(Outcome::Complete)));
    duo.parents();
    assert_eq!(duo.at(CLIENT, client).delivery(), Some(Outcome::Complete));
    assert_eq!(duo.at(CLIENT, client).delivered(), 14);
    // The other direction is its own byte stream.
    assert_eq!(duo.at(SERVER, server).delivery(), None);
    duo.send(SERVER, server, b"sealed reply");
    assert_eq!(duo.read(CLIENT, client), (b"sealed reply".to_vec(), Outcome::Complete));
    duo.parents();
    assert_eq!(duo.at(SERVER, server).delivery(), Some(Outcome::Complete));

    let open = Protection {
        confidentiality: false,
        integrity: false,
    };
    assert_eq!(duo.channels[CLIENT][client].protection(), open);
    assert_eq!(Form::Tcp.protection(), open);
    assert_eq!(
        Form::Datagram.protection(),
        Protection {
            confidentiality: false,
            integrity: true
        }
    );
    let channel = &duo.channels[CLIENT][client];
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
                Channel::open(&mut duo.ends[end], PayloadsSealed, Form::Tcp, QUEUE, &budget()),
                Err(error) if error.kind() == Kind::Unsupported
            );
        }
    }
}

/// [NET Attached Channels], lifetime: a channel does not outlive its parent. The owner of a
/// parent retires it at a retirement, a trust reload, and an identity change, and each channel
/// then ends with the parent-end outcome at both ends. A sender whose bytes the peer did not read
/// has a partial delivery. A close of the parent ends its channels in the same way.
#[test]
fn a_retired_or_closed_parent_ends_each_channel_at_both_ends() {
    let mut duo = Duo::new();
    let (idle, idle_at_server) = duo.channel();
    let (busy, busy_at_server) = duo.channel();
    duo.at(CLIENT, busy).write(&Lease::from(&b"unread"[..])).unwrap();
    duo.path();
    duo.parents();
    duo.ends[SERVER].retire().unwrap();
    duo.parents();
    assert_matches!(
        duo.at(SERVER, idle_at_server).read(),
        Some(Part::End(Outcome::ParentEnd))
    );
    assert_matches!(
        duo.at(SERVER, busy_at_server).read(),
        Some(Part::End(Outcome::ParentEnd))
    );
    assert_matches!(duo.at(CLIENT, idle).read(), Some(Part::End(Outcome::ParentEnd)));
    assert_eq!(duo.at(CLIENT, busy).delivery(), Some(Outcome::Partial));
    assert_matches!(duo.at(CLIENT, busy).write(&Lease::from(&b"more"[..])), Err(error) if error.kind() == Kind::Partial);
    // The retired parent takes no channel, and its peer still has its own side of the parent.
    assert_matches!(
        Channel::open(&mut duo.ends[SERVER], PayloadsSealed, Form::Tcp, QUEUE, &budget()),
        Err(error) if error.kind() == Kind::Cancelled
    );
    let late = duo.open(CLIENT);
    duo.at(CLIENT, late).finish().unwrap();
    duo.parents();
    assert_matches!(duo.at(CLIENT, late).read(), Some(Part::End(Outcome::ParentEnd)));

    let mut duo = Duo::new();
    let (client, server) = duo.channel();
    duo.ends[CLIENT].close(0, ms(0)).unwrap();
    duo.parents();
    assert_matches!(duo.at(CLIENT, client).read(), Some(Part::End(Outcome::ParentEnd)));
    assert_matches!(duo.at(SERVER, server).read(), Some(Part::End(Outcome::ParentEnd)));
}

/// [NET Attached Channels], integrity: a tag failure that the application reports ends the
/// channel with the integrity outcome at both ends. The read point does not pass the part with the
/// changed bytes, so the sender never completes.
#[test]
fn a_reported_tag_failure_ends_the_channel_as_integrity_and_the_sender_does_not_complete() {
    let mut duo = Duo::new();
    let (client, server) = duo.channel();
    duo.at(CLIENT, client).write(&Lease::from(&b"sealed"[..])).unwrap();
    duo.at(CLIENT, client).finish().unwrap();
    // The path has no integrity: it changes a byte.
    let sent = duo.at(CLIENT, client).output().unwrap();
    let mut changed = sent.bytes().to_vec();
    changed[0] ^= 1;
    duo.at(SERVER, server).input(Lease::from(changed)).unwrap();
    duo.parents();
    assert_matches!(duo.at(SERVER, server).read(), Some(Part::Data(data)) if data.bytes() != b"sealed");
    // The host syncs after the read. Then the tag of the application does not match.
    duo.parents();
    duo.at(SERVER, server).integrity_failed();
    assert_matches!(duo.at(SERVER, server).read(), Some(Part::End(Outcome::Integrity)));
    duo.parents();
    assert_eq!(duo.at(CLIENT, client).delivery(), Some(Outcome::Integrity));
    assert_eq!(duo.at(CLIENT, client).delivered(), 0);
    assert_matches!(duo.at(CLIENT, client).read(), Some(Part::End(Outcome::Integrity)));
}

/// [NET Attached Channels], completion and reset: a reset carries the code of the application to
/// the peer, and a direction that completed before keeps its outcome.
#[test]
fn a_reset_gives_its_code_to_the_peer_and_a_complete_direction_keeps_its_outcome() {
    let mut duo = Duo::new();
    let (client, server) = duo.channel();
    duo.send(CLIENT, client, b"sealed");
    assert_eq!(duo.read(SERVER, server), (b"sealed".to_vec(), Outcome::Complete));
    duo.parents();
    duo.at(SERVER, server).reset(9).unwrap();
    duo.parents();
    assert_eq!(duo.at(CLIENT, client).delivery(), Some(Outcome::Complete));
    assert_matches!(duo.at(CLIENT, client).read(), Some(Part::End(Outcome::Reset(9))));
    assert_matches!(duo.at(SERVER, server).read(), Some(Part::End(Outcome::Complete)));
    assert_eq!(duo.at(SERVER, server).delivery(), Some(Outcome::Reset(9)));
}

/// The state of the channels of a parent has a bound: an end opens at most as many channels as
/// its peer offered, and a channel that ended gives its place back. An end whose budget refuses a
/// channel gives its peer the refusal outcome.
#[test]
fn the_offer_of_the_peer_bounds_the_open_channels_and_a_refusal_reaches_the_peer() {
    let mut duo = Duo::offering(Some(8), Some(1));
    let (first, at_server) = duo.channel();
    let full = Channel::open(&mut duo.ends[CLIENT], PayloadsSealed, Form::Tcp, QUEUE, &budget());
    assert_matches!(full, Err(error) if error.kind() == Kind::Overload);
    for (end, place) in [(CLIENT, first), (SERVER, at_server)] {
        duo.at(end, place).finish().unwrap();
    }
    duo.parents();
    for (end, place) in [(CLIENT, first), (SERVER, at_server)] {
        assert_matches!(duo.at(end, place).read(), Some(Part::End(Outcome::Complete)));
    }
    duo.parents();
    // Each end has the final size and the last read point of the other: the place is free.
    let second = duo.open(CLIENT);
    let id = duo.channels[CLIENT][second].id();
    let poor = Budget::new(NonZeroU64::new(1).unwrap());
    let refused = Channel::accept(&mut duo.ends[SERVER], id, PayloadsSealed, Form::Tcp, QUEUE, &poor);
    assert_matches!(refused, Err(error) if error.kind() == Kind::Overload);
    duo.parents();
    assert_matches!(duo.at(CLIENT, second).read(), Some(Part::End(Outcome::Refused)));
}

/// The frames of a channel can come before the path of its form names it: the parent keeps what
/// they tell. An identifier is used one time in a parent, so a second accept of it refuses.
#[test]
fn a_frame_can_come_before_the_accept_and_an_identifier_is_used_one_time() {
    let mut duo = Duo::new();
    let opened = duo.open(CLIENT);
    duo.at(CLIENT, opened).write(&Lease::from(&b"early"[..])).unwrap();
    duo.at(CLIENT, opened).finish().unwrap();
    duo.parents();
    let accepted = duo.accept(CLIENT, opened);
    duo.path();
    assert_eq!(duo.read(SERVER, accepted), (b"early".to_vec(), Outcome::Complete));
    let id = duo.channels[CLIENT][opened].id();
    for _ in 0..2 {
        // While the channel is open, and after it ended.
        let again = Channel::accept(&mut duo.ends[SERVER], id, PayloadsSealed, Form::Tcp, QUEUE, &budget());
        assert_matches!(again, Err(error) if error.kind() == Kind::Misuse);
        duo.at(SERVER, accepted).reset(1).unwrap();
        duo.parents();
    }
    // An end accepts only a channel of its peer.
    let own = Channel::accept(&mut duo.ends[CLIENT], id, PayloadsSealed, Form::Tcp, QUEUE, &budget());
    assert_matches!(own, Err(error) if error.kind() == Kind::Misuse);
}

/// The TCP form has no transport integrity, so its path can add bytes. Bytes past the final size
/// that the parent carried never reach the consumer. When the consumer has more bytes than the
/// final size, they cannot go back, and the channel ends with the integrity outcome.
#[test]
fn bytes_that_the_path_adds_do_not_pass_the_final_size_of_the_parent() {
    let mut duo = Duo::new();
    let (client, server) = duo.channel();
    duo.send(CLIENT, client, b"sealed");
    duo.at(SERVER, server).input(Lease::from(&b" added"[..])).unwrap();
    assert_eq!(duo.read(SERVER, server), (b"sealed".to_vec(), Outcome::Complete));

    let (client, server) = duo.channel();
    duo.at(CLIENT, client).write(&Lease::from(&b"sealed"[..])).unwrap();
    duo.path();
    duo.at(SERVER, server).input(Lease::from(&b" added"[..])).unwrap();
    for _ in 0..2 {
        assert_matches!(duo.at(SERVER, server).read(), Some(Part::Data(_)));
    }
    duo.at(CLIENT, client).finish().unwrap();
    duo.parents();
    assert_matches!(duo.at(SERVER, server).read(), Some(Part::End(Outcome::Integrity)));
    duo.parents();
    assert_eq!(duo.at(CLIENT, client).delivery(), Some(Outcome::Integrity));
}

/// The frames of a channel are reliable: the parent sends a lost final size again, and the
/// channel completes.
#[test]
fn a_lost_final_size_goes_out_again_and_the_channel_completes() {
    let mut duo = Duo::new();
    let (client, server) = duo.channel();
    duo.at(CLIENT, client).write(&Lease::from(&b"sealed"[..])).unwrap();
    duo.at(CLIENT, client).finish().unwrap();
    duo.path();
    duo.parents_at(ms(0), true);
    assert_matches!(duo.at(SERVER, server).read(), Some(Part::Data(_)));
    assert_matches!(duo.at(SERVER, server).read(), None);
    // The probe timeout of the client sends the frame again.
    duo.parents_at(ms(5_000), false);
    assert_matches!(duo.at(SERVER, server).read(), Some(Part::End(Outcome::Complete)));
    duo.parents_at(ms(5_000), false);
    assert_eq!(duo.at(CLIENT, client).delivery(), Some(Outcome::Complete));
}
