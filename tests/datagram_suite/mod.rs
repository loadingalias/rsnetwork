//! Socket contracts shared by the caller-driven and Tokio QUIC bindings, and [`Sockets`], which
//! carries the datagrams of a QUIC pair of `quic_path` through the sockets of a binding.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use core::num::NonZeroUsize;
use core::time::Duration;
use std::collections::BTreeMap;
use std::{io, net::UdpSocket};

use crate::quic_path::{Flight, Net};
use rsnetwork::buffer::{Backing, WriteLoan};
use rsnetwork::drive::{Ecn, Endpoint};
use rsnetwork::host::udp::{Arrival, BATCH_BYTES_MAX, Batch, Report, Udp};
use rsnetwork::quic::Path;
use rsnetwork::quic::packet::Datagrams;

pub(crate) const PATIENCE: Duration = Duration::from_secs(3);

pub(crate) trait Socket: Sized {
    fn open(socket: UdpSocket) -> Self;
    fn path(&self) -> &Udp;
    fn send(&mut self, batch: &mut Batch<'_>) -> io::Result<usize>;
    fn recv(&mut self, region: &mut WriteLoan<Vec<u8>>) -> io::Result<Arrival>;
}

pub(crate) fn wildcard<S: Socket>() {
    let mut server = S::open(UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap());
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    client.set_read_timeout(Some(PATIENCE)).unwrap();
    let peer = client.local_addr().unwrap();
    // Linux routes all of 127/8 to loopback. macOS configures only 127.0.0.1 by default.
    let octets: &[u8] = if cfg!(target_os = "linux") { &[1, 2] } else { &[1] };
    for octet in octets {
        let destination = SocketAddr::from(([127, 0, 0, *octet], server.path().local_addr().port()));
        client.send_to(b"request", destination).unwrap();
        let mut region = WriteLoan::new(Vec::with_capacity(64));
        let Arrival::Received(received) = server.recv(&mut region).unwrap() else {
            panic!("the complete request fits")
        };
        assert_eq!(region.filled(), b"request");
        assert_eq!((received.endpoint.local, received.endpoint.peer), (destination, peer));
        // The reply goes back on the endpoint of the request: from its destination to its source.
        let endpoint = Endpoint {
            ecn: Ecn::Ect0,
            segment: None,
            ..received.endpoint
        };
        let mut reply = Batch::new(b"response", endpoint).unwrap();
        assert_eq!(server.send(&mut reply).unwrap(), 1);
        assert!(reply.remaining().is_empty());
        let mut bytes = [0; 64];
        let (len, from) = client.recv_from(&mut bytes).unwrap();
        assert_eq!((&bytes[..len], from), (b"response".as_slice(), destination));
    }
    assert_eq!(server.path().report().plain_datagrams, octets.len() as u64);
}

pub(crate) fn truncation<S: Socket>() {
    let mut receiver = S::open(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap());
    let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let destination = receiver.path().local_addr();
    sender.send_to(&[0x5a; 32], destination).unwrap();
    // A truncated receive records no byte, so the same region takes the next receive.
    let mut region = WriteLoan::new(Vec::with_capacity(8));
    assert!(matches!(receiver.recv(&mut region).unwrap(), Arrival::Truncated));
    sender.send_to(b"complete", destination).unwrap();
    let Arrival::Received(_) = receiver.recv(&mut region).unwrap() else {
        panic!("an exact fit is complete")
    };
    assert_eq!(region.filled(), b"complete");
    assert_eq!(receiver.path().report().truncated_receives, 1);
}

#[cfg(target_os = "macos")]
pub(crate) fn scoped_destination<S: Socket>() {
    use core::net::Ipv6Addr;
    use std::net::ToSocketAddrs as _;

    let mut server = S::open(UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).unwrap());
    let port = server.path().local_addr().port();
    let destination = ("fe80::1%lo0", port)
        .to_socket_addrs()
        .unwrap()
        .next()
        .expect("macOS loopback has a link-local address");
    let client = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
    client.send_to(b"scope", destination).unwrap();
    let mut region = WriteLoan::new(Vec::with_capacity(16));
    let Arrival::Received(received) = server.recv(&mut region).unwrap() else {
        panic!("the request fits")
    };
    assert_eq!(region.filled(), b"scope");
    assert_eq!(received.endpoint.peer, client.local_addr().unwrap());
    assert_eq!(
        received.endpoint.local, destination,
        "the local path includes its interface"
    );
}

pub(crate) fn segments<S: Socket>() {
    let mut sender = S::open(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap());
    let mut receiver = S::open(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap());
    let segment_bytes = 1_200;
    let payload: Vec<_> = (0..15 * segment_bytes + 73)
        .map(|n| u8::try_from(n % 251).unwrap())
        .collect();
    let endpoint = Endpoint {
        local: sender.path().local_addr(),
        peer: receiver.path().local_addr(),
        ecn: Ecn::Ect1,
        segment: NonZeroUsize::new(segment_bytes),
    };
    let mut batch = Batch::new(&payload, endpoint).unwrap();
    assert_eq!(sender.send(&mut batch).unwrap(), 16);
    assert!(batch.remaining().is_empty());
    let mut count = 0;
    for _ in 0..16 {
        let mut region = WriteLoan::new(Vec::with_capacity(payload.len()));
        let Arrival::Received(packet) = receiver.recv(&mut region).unwrap() else {
            panic!("the full batch fits")
        };
        assert_eq!(packet.endpoint.ecn, Ecn::Ect1);
        assert_eq!(
            (packet.endpoint.local, packet.endpoint.peer),
            (endpoint.peer, endpoint.local)
        );
        let size = packet.endpoint.segment.map_or(packet.len, |size| size.get());
        for datagram in region.filled().chunks(size) {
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
    if cfg!(target_os = "linux") {
        assert_eq!(sender.path().report().offloaded_datagrams, 16);
        assert!(receiver.path().report().coalesced_receives > 0);
        assert_eq!(receiver.path().report().coalesced_datagrams, 16);
    } else {
        assert_eq!(sender.path().report().emulated_datagrams, 16);
        assert_eq!(receiver.path().report().plain_receives, 16);
    }
}

/// A datagram above the send buffer of the socket does not go: the batch passes it, the report
/// counts it, and the next datagram goes. macOS refuses it with `EMSGSIZE`, because its default
/// send buffer holds 9,216 bytes (`net.inet.udp.maxdgram`).
#[cfg(target_os = "macos")]
pub(crate) fn oversized<S: Socket>() {
    let mut sender = S::open(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap());
    let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    receiver.set_read_timeout(Some(PATIENCE)).unwrap();
    let one = Endpoint {
        local: sender.path().local_addr(),
        peer: receiver.local_addr().unwrap(),
        ecn: Ecn::NotEct,
        segment: None,
    };
    let large = vec![1; 12_000];
    let mut batch = Batch::new(&large, one).unwrap();
    assert_eq!(sender.send(&mut batch).unwrap(), 0);
    assert!(batch.remaining().is_empty());
    assert_eq!(sender.path().report().oversized_datagrams, 1);
    let mut next = Batch::new(b"next", one).unwrap();
    assert_eq!(sender.send(&mut next).unwrap(), 1);
    let mut bytes = [0; 64];
    let (len, _) = receiver.recv_from(&mut bytes).unwrap();
    assert_eq!(&bytes[..len], b"next");
}

/// A bulk upload of 1 MiB through the sockets of the binding: on Linux, it goes in segmented sends
/// and arrives in coalesced receives (GSO and GRO). macOS has no segmentation offload, so each
/// datagram goes and arrives alone.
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
        plain_datagrams: total.plain_datagrams + report.plain_datagrams,
        ..total
    });
    if cfg!(target_os = "linux") {
        assert!(total.offloaded_datagrams > 0, "no segmented send: {total:?}");
        assert!(total.coalesced_receives > 0, "no coalesced receive: {total:?}");
    } else {
        assert_eq!((total.offloaded_datagrams, total.coalesced_receives), (0, 0));
        assert!(total.plain_datagrams > LEN as u64 / 1500, "{total:?}");
    }
}

/// The datagrams of a QUIC pair through the sockets of a binding. Each address of the path has a
/// socket of its own, bound to the wildcard address of its family. A datagram goes from the socket
/// of its sender to the socket of its receiver, with its mark. Datagrams that arrive together on
/// one path go as one segmented send, up to the segment limit of the socket. The receiver must
/// name the loopback address of each end, so a binding that loses an address fails each cell.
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
    /// The loopback address of the socket of `address`. It opens the socket at its first use.
    fn real(&mut self, address: SocketAddr) -> SocketAddr {
        let (any, loopback): (IpAddr, IpAddr) = if address.is_ipv4() {
            (Ipv4Addr::UNSPECIFIED.into(), Ipv4Addr::LOCALHOST.into())
        } else {
            (Ipv6Addr::UNSPECIFIED.into(), Ipv6Addr::LOCALHOST.into())
        };
        let socket = self.sockets.entry(address).or_insert_with(|| {
            // The send buffer holds the largest datagram of the tests, as an application sets it:
            // macOS refuses a datagram above the buffer, 9,216 bytes by default.
            let socket = socket2::Socket::from(UdpSocket::bind((any, 0)).unwrap());
            socket.set_send_buffer_size(1 << 16).unwrap();
            S::open(socket.into())
        });
        SocketAddr::new(loopback, socket.path().local_addr().port())
    }

    /// The counts of each socket.
    pub(crate) fn reports(&self) -> impl Iterator<Item = Report> {
        self.sockets.values().map(|socket| socket.path().report())
    }
}

impl<S: Socket> Net for Sockets<S> {
    fn carry(&mut self, flights: Vec<Flight>, cid_bytes: usize) -> Vec<(Path, Datagrams)> {
        let mut received = Vec::new();
        let mut flights = flights.into_iter().peekable();
        while let Some(first) = flights.next() {
            let (from, to) = (self.real(first.path.peer), self.real(first.path.local));
            let segment = first.bytes.len();
            let limit = self.sockets[&first.path.peer].path().segments().get();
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
            let mut batch = Batch::new(&bytes, endpoint).unwrap();
            let sender = self.sockets.get_mut(&first.path.peer).unwrap();
            let oversized = sender.path().report().oversized_datagrams;
            while !batch.remaining().is_empty() {
                sender.send(&mut batch).unwrap();
            }
            assert_eq!(
                sender.path().report().oversized_datagrams,
                oversized,
                "the host carries each datagram that the path of the test carries, here of {segment} bytes"
            );
            let receiver = self.sockets.get_mut(&first.path.local).unwrap();
            while count > 0 {
                let mut region = WriteLoan::new(Vec::with_capacity(1 << 16));
                let Arrival::Received(arrival) = receiver.recv(&mut region).unwrap() else {
                    panic!("each datagram of the path fits in 64 KiB");
                };
                assert_eq!(
                    (arrival.endpoint.local, arrival.endpoint.peer),
                    (to, from),
                    "the socket names the receiver and the sender of each datagram"
                );
                let datagrams = arrival
                    .endpoint
                    .segment
                    .map_or(1, |segment| arrival.len.div_ceil(segment.get()));
                count = count
                    .checked_sub(datagrams)
                    .expect("a receive holds only datagrams of its send");
                let (_, datagrams) = arrival.packets(Backing::from(region.into_inner()), cid_bytes).unwrap();
                received.push((first.path, datagrams));
            }
        }
        received
    }
}
