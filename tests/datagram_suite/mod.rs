//! Socket contracts shared by the caller-driven, Tokio, and rsasync QUIC bindings, and
//! [`Sockets`], which carries the datagrams of a QUIC pair of `quic_path` through the sockets of a
//! binding. Each send and receive has the owned form of `rsnetwork::bind::quic::Socket`, which the
//! QUIC driver of a binding calls.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use core::num::NonZeroUsize;
use core::time::Duration;
use std::collections::BTreeMap;
use std::{io, net::UdpSocket};

use crate::quic_path::{Flight, Net};
use rsnetwork::bind::quic::Outgoing;
use rsnetwork::buffer::{Backing, Buffer as _, BufferMut as _};
use rsnetwork::drive::{Ecn, Endpoint};
use rsnetwork::host::udp::{Arrival, BATCH_BYTES_MAX, Report};
use rsnetwork::quic::Path;
use rsnetwork::quic::packet::Datagrams;

pub(crate) const PATIENCE: Duration = Duration::from_secs(3);

/// The send buffer of the sockets of a QUIC pair: macOS refuses a datagram above the buffer,
/// 9,216 bytes by default, so an application sets it.
pub(crate) const SEND_BUFFER: u32 = 1 << 16;

pub(crate) trait Socket: Sized {
    /// A socket of the binding bound to `address`, with the send buffer `send_buffer` when it is
    /// `Some`.
    fn open(address: SocketAddr, send_buffer: Option<u32>) -> Self;
    fn local_addr(&self) -> SocketAddr;
    fn segments(&self) -> NonZeroUsize;
    fn report(&self) -> Report;
    /// Sends the first datagrams of `out`, as the QUIC driver of the binding does.
    fn send(&mut self, out: &mut Outgoing) -> io::Result<usize>;
    /// Receives into the region of `region`, as the QUIC driver of the binding does.
    fn recv(&mut self, region: &mut Option<Backing>) -> io::Result<Arrival>;
}

/// A receive region of `capacity` bytes.
fn region(capacity: usize) -> Option<Backing> {
    Some(Backing::from(Vec::with_capacity(capacity)))
}

/// The received bytes in `region`.
fn filled(region: &Option<Backing>) -> &[u8] {
    region.as_ref().expect("the socket gives the region back").bytes()
}

pub(crate) fn wildcard<S: Socket>() {
    let mut server = S::open((Ipv4Addr::UNSPECIFIED, 0).into(), None);
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    client.set_read_timeout(Some(PATIENCE)).unwrap();
    let peer = client.local_addr().unwrap();
    // Linux routes all of 127/8 to loopback. macOS configures only 127.0.0.1 by default.
    let octets: &[u8] = if cfg!(target_os = "linux") { &[1, 2] } else { &[1] };
    for octet in octets {
        let destination = SocketAddr::from(([127, 0, 0, *octet], server.local_addr().port()));
        client.send_to(b"request", destination).unwrap();
        let mut region = region(64);
        let Arrival::Received(received) = server.recv(&mut region).unwrap() else {
            panic!("the complete request fits")
        };
        assert_eq!(filled(&region), b"request");
        assert_eq!((received.endpoint.local, received.endpoint.peer), (destination, peer));
        // The reply goes back on the endpoint of the request: from its destination to its source.
        let endpoint = Endpoint {
            ecn: Ecn::Ect0,
            segment: None,
            ..received.endpoint
        };
        let mut reply = Outgoing::new(b"response".to_vec(), endpoint).unwrap();
        assert_eq!(server.send(&mut reply).unwrap(), 1);
        assert!(reply.is_empty());
        let mut bytes = [0; 64];
        let (len, from) = client.recv_from(&mut bytes).unwrap();
        assert_eq!((&bytes[..len], from), (b"response".as_slice(), destination));
    }
    assert_eq!(server.report().plain_datagrams, octets.len() as u64);
}

pub(crate) fn truncation<S: Socket>() {
    let mut receiver = S::open((Ipv4Addr::LOCALHOST, 0).into(), None);
    let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let destination = receiver.local_addr();
    sender.send_to(&[0x5a; 32], destination).unwrap();
    let mut region = region(8);
    assert!(matches!(receiver.recv(&mut region).unwrap(), Arrival::Truncated));
    // The bytes of a truncated receive have no meaning, so the region takes the next receive
    // with no byte, as the QUIC driver gives it.
    region.as_mut().unwrap().truncate(0);
    sender.send_to(b"complete", destination).unwrap();
    let Arrival::Received(_) = receiver.recv(&mut region).unwrap() else {
        panic!("an exact fit is complete")
    };
    assert_eq!(filled(&region), b"complete");
    assert_eq!(receiver.report().truncated_receives, 1);
}

#[cfg(target_os = "macos")]
pub(crate) fn scoped_destination<S: Socket>() {
    use core::net::Ipv6Addr;
    use std::net::ToSocketAddrs as _;

    let mut server = S::open((Ipv6Addr::UNSPECIFIED, 0).into(), None);
    let port = server.local_addr().port();
    let destination = ("fe80::1%lo0", port)
        .to_socket_addrs()
        .unwrap()
        .next()
        .expect("macOS loopback has a link-local address");
    let client = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
    client.send_to(b"scope", destination).unwrap();
    let mut region = region(16);
    let Arrival::Received(received) = server.recv(&mut region).unwrap() else {
        panic!("the request fits")
    };
    assert_eq!(filled(&region), b"scope");
    assert_eq!(received.endpoint.peer, client.local_addr().unwrap());
    assert_eq!(
        received.endpoint.local, destination,
        "the local path includes its interface"
    );
}

pub(crate) fn segments<S: Socket>() {
    let mut sender = S::open((Ipv4Addr::LOCALHOST, 0).into(), Some(SEND_BUFFER));
    let mut receiver = S::open((Ipv4Addr::LOCALHOST, 0).into(), None);
    let segment_bytes = 1_200;
    let payload: Vec<_> = (0..15 * segment_bytes + 73)
        .map(|n| u8::try_from(n % 251).unwrap())
        .collect();
    let endpoint = Endpoint {
        local: sender.local_addr(),
        peer: receiver.local_addr(),
        ecn: Ecn::Ect1,
        segment: NonZeroUsize::new(segment_bytes),
    };
    let mut batch = Outgoing::new(payload.clone(), endpoint).unwrap();
    assert_eq!(sender.send(&mut batch).unwrap(), 16);
    assert!(batch.is_empty());
    let mut count = 0;
    for _ in 0..16 {
        let mut region = region(payload.len());
        let Arrival::Received(packet) = receiver.recv(&mut region).unwrap() else {
            panic!("the full batch fits")
        };
        assert_eq!(packet.endpoint.ecn, Ecn::Ect1);
        assert_eq!(
            (packet.endpoint.local, packet.endpoint.peer),
            (endpoint.peer, endpoint.local)
        );
        let size = packet.endpoint.segment.map_or(packet.len, |size| size.get());
        for datagram in filled(&region).chunks(size) {
            let expected = payload
                .chunks(segment_bytes)
                .nth(count)
                .expect("one receive per sent datagram");
            assert_eq!(datagram, expected);
            count += 1;
        }
        if count == 16 {
            break;
        }
    }
    assert_eq!(count, 16);
    let (sent, received) = (sender.report(), receiver.report());
    let offloaded = if cfg!(target_os = "macos") { 0 } else { 16 };
    assert_eq!(
        (sent.offloaded_datagrams, sent.emulated_datagrams),
        (offloaded, 16 - offloaded)
    );
    assert_eq!(received.coalesced_datagrams + received.plain_receives, 16);
    // Windows decides which datagrams it coalesces.
    if cfg!(not(windows)) {
        assert_eq!(received.coalesced_datagrams, offloaded);
    }
}

/// A datagram above the send buffer of the socket does not go: the batch passes it, the report
/// counts it, and the next datagram goes. macOS refuses it with `EMSGSIZE`, because its default
/// send buffer holds 9,216 bytes (`net.inet.udp.maxdgram`).
#[cfg(target_os = "macos")]
pub(crate) fn oversized<S: Socket>() {
    let mut sender = S::open((Ipv4Addr::LOCALHOST, 0).into(), None);
    let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    receiver.set_read_timeout(Some(PATIENCE)).unwrap();
    let one = Endpoint {
        local: sender.local_addr(),
        peer: receiver.local_addr().unwrap(),
        ecn: Ecn::NotEct,
        segment: None,
    };
    let mut batch = Outgoing::new(vec![1; 12_000], one).unwrap();
    assert_eq!(sender.send(&mut batch).unwrap(), 0);
    assert!(batch.is_empty());
    assert_eq!(sender.report().oversized_datagrams, 1);
    let mut next = Outgoing::new(b"next".to_vec(), one).unwrap();
    assert_eq!(sender.send(&mut next).unwrap(), 1);
    let mut bytes = [0; 64];
    let (len, _) = receiver.recv_from(&mut bytes).unwrap();
    assert_eq!(&bytes[..len], b"next");
}

/// A bulk upload of 1 MiB through the sockets of the binding: it goes in segmented sends on Linux
/// and Windows (GSO and USO), and arrives in coalesced receives on Linux (GRO). macOS has no
/// segmentation offload. On Windows, a network filter can turn the coalesced receives (URO) off.
pub(crate) fn bulk() {
    use crate::quic_path::{Pair, feed, ms};
    use rsnetwork::quic::Limits;
    use rsnetwork::quic::frame::Direction;

    const LEN: usize = 1 << 20;
    let mut pair = Pair::new(Limits::DEFAULT, Limits::DEFAULT);
    let stream = pair.open(Direction::Unidirectional);
    feed(&mut pair.client, stream, 0, LEN, LEN / 4);
    pair.run_until(ms(0), |pair| pair.at_server.complete(stream, LEN));
    let total = pair.net.reports().fold(Report::default(), |total, report| Report {
        offloaded_datagrams: total.offloaded_datagrams + report.offloaded_datagrams,
        coalesced_receives: total.coalesced_receives + report.coalesced_receives,
        ..total
    });
    let offloads = cfg!(not(target_os = "macos"));
    assert_eq!(total.offloaded_datagrams > 0, offloads, "{total:?}");
    if cfg!(not(windows)) {
        assert_eq!(total.coalesced_receives > 0, offloads, "{total:?}");
    }
}

/// A datagram above a packet of 1,500 bytes looks like the merged datagrams of a faulty network driver.
/// After it, each datagram of a segmented send arrives alone.
#[cfg(windows)]
pub(crate) fn merged<S: Socket>() {
    let address = (Ipv4Addr::LOCALHOST, 0).into();
    let (mut sender, mut receiver) = (S::open(address, None), S::open(address, None));
    for (len, datagrams, unsized_receives) in [(1_472, 1, 0), (1_473, 1, 1), (1_200, 16, 1)] {
        let endpoint = Endpoint {
            local: sender.local_addr(),
            peer: receiver.local_addr(),
            ecn: Ecn::NotEct,
            segment: NonZeroUsize::new(len),
        };
        let mut batch = Outgoing::new(vec![7; len * datagrams], endpoint).unwrap();
        assert_eq!(sender.send(&mut batch).unwrap(), datagrams);
        for _ in 0..datagrams {
            let arrival = receiver.recv(&mut region(1 << 16));
            std::assert_matches!(arrival, Ok(Arrival::Received(received)) if received.len == len);
        }
        assert_eq!(receiver.report().unsized_receives, unsized_receives);
    }
}

/// The datagrams of a QUIC pair through the sockets of a binding. Each address of the path has a
/// socket of its own, bound to the wildcard address of its family. A datagram goes from the socket
/// of its sender to the socket of its receiver, with its mark. Datagrams that arrive together on
/// one path go as one segmented send, up to the segment limit of the socket. The receiver must
/// name the address of each end, so a binding that loses an address fails each cell.
pub(crate) struct Sockets<S> {
    sockets: BTreeMap<SocketAddr, S>,
}

impl<S> Default for Sockets<S> {
    fn default() -> Self {
        Self {
            sockets: BTreeMap::new(),
        }
    }
}

impl<S: Socket> Sockets<S> {
    /// The address of the socket of `address`: on loopback, or the one of its host. It opens
    /// the socket at its first use.
    fn real(&mut self, address: SocketAddr) -> SocketAddr {
        let (any, loopback): (IpAddr, IpAddr) = if address.is_ipv4() {
            (Ipv4Addr::UNSPECIFIED.into(), Ipv4Addr::LOCALHOST.into())
        } else {
            (Ipv6Addr::UNSPECIFIED.into(), Ipv6Addr::LOCALHOST.into())
        };
        // The send buffer holds the largest datagram of the tests.
        let socket = self
            .sockets
            .entry(address)
            .or_insert_with(|| S::open((any, 0).into(), Some(SEND_BUFFER)));
        let local = socket.local_addr();
        let ip = if local.ip().is_unspecified() {
            loopback
        } else {
            local.ip()
        };
        SocketAddr::new(ip, local.port())
    }

    /// The counts of each socket.
    pub(crate) fn reports(&self) -> impl Iterator<Item = Report> {
        self.sockets.values().map(Socket::report)
    }
}

impl<S: Socket> Net for Sockets<S> {
    fn carry(&mut self, flights: Vec<Flight>, cid_bytes: usize) -> Vec<(Path, Datagrams)> {
        let mut received = Vec::new();
        let mut flights = flights.into_iter().peekable();
        while let Some(first) = flights.next() {
            let (from, to) = (self.real(first.path.peer), self.real(first.path.local));
            let segment = first.bytes.len();
            let limit = self.sockets[&first.path.peer].segments().get();
            let mut bytes = first.bytes;
            let mut count = 1;
            while count < limit
                && let Some(next) = flights.next_if(|next| {
                    next.path == first.path
                        && next.mark == first.mark
                        && next.bytes.len() <= segment
                        && bytes.len() + next.bytes.len() <= BATCH_BYTES_MAX
                })
            {
                count += 1;
                let last = next.bytes.len() < segment;
                bytes.extend(next.bytes);
                if last {
                    break;
                }
            }
            let endpoint = Endpoint {
                local: from,
                peer: to,
                ecn: first.mark,
                segment: NonZeroUsize::new(segment),
            };
            let mut batch = Outgoing::new(bytes, endpoint).unwrap();
            let sender = self.sockets.get_mut(&first.path.peer).unwrap();
            let oversized = sender.report().oversized_datagrams;
            while !batch.is_empty() {
                sender.send(&mut batch).unwrap();
            }
            assert_eq!(
                sender.report().oversized_datagrams,
                oversized,
                "the host carries each datagram that the path of the test carries, here of {segment} bytes"
            );
            let receiver = self.sockets.get_mut(&first.path.local).unwrap();
            let sent = batch.lend();
            let mut expected = sent.chunks(segment);
            let mut unrelated = 0;
            while expected.len() > 0 {
                let mut region = region(1 << 16);
                let Arrival::Received(arrival) = receiver.recv(&mut region).unwrap() else {
                    panic!("each datagram of the path fits in 64 KiB");
                };
                // A wildcard socket can also get traffic for a previous owner of its port.
                // A wrong address on any datagram of this send must still fail the test.
                let bytes = filled(&region);
                if arrival.endpoint.peer != from && !sent.chunks(segment).any(|part| bytes.starts_with(part)) {
                    const UNRELATED_MAX: usize = 8;
                    unrelated += 1;
                    assert!(
                        unrelated <= UNRELATED_MAX,
                        "too much unrelated traffic on the test port"
                    );
                    continue;
                }
                assert_eq!(
                    (arrival.endpoint.local, arrival.endpoint.peer),
                    (to, from),
                    "the socket names the receiver and the sender of each datagram"
                );
                assert!(!bytes.is_empty(), "each receive carries a QUIC packet");
                let size = arrival.endpoint.segment.map_or(arrival.len, NonZeroUsize::get);
                for datagram in bytes.chunks(size) {
                    assert!(
                        expected.next() == Some(datagram),
                        "each datagram keeps its bytes and boundary"
                    );
                }
                let (_, datagrams) = arrival.packets(region.unwrap(), cid_bytes).unwrap();
                received.push((first.path, datagrams));
            }
        }
        received
    }
}
