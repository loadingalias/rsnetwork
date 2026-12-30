//! The datagrams of a UDP socket past the network stack of Linux (N608). The peer is the network stack
//! of another host: it checks each packet that these tests send, and makes the packets that they
//! receive. `tests/xdp/run.sh` runs them. Each test makes its hosts, which needs root.
#![cfg(all(
    feature = "xdp",
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

#[path = "xdp/lan.rs"]
mod lan;

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use core::num::NonZeroU32;
use core::time::Duration;
use std::io;
use std::net::UdpSocket;
use std::os::fd::AsFd as _;
use std::time::Instant;

use rscrypto::InternetChecksum;
use rsnetwork::buffer::{Backing, Buffer as _, Lease, WriteLoan};
use rsnetwork::drive::{Ecn, Endpoint};
use rsnetwork::host::udp::xdp::Xdp;
use rsnetwork::host::udp::{Arrival, Batch, Udp};

const V4: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
const V6: IpAddr = IpAddr::V6(Ipv6Addr::UNSPECIFIED);

/// Runs `f` on a new host, with the address of the host in the family of `family`. The host lives as
/// long as a socket that `f` gives.
fn on_a_host<T: Send>(family: IpAddr, f: impl FnOnce(IpAddr) -> T + Send) -> T {
    std::thread::scope(|scope| scope.spawn(|| f(lan::enter(family))).join().unwrap())
}

/// A UDP socket on the network stack of its host.
struct Stack {
    socket: UdpSocket,
    udp: Udp,
}

impl Stack {
    fn bind(address: IpAddr) -> Self {
        let socket = UdpSocket::bind((address, 0)).unwrap();
        let udp = Udp::new(&socket).unwrap();
        Self { socket, udp }
    }

    fn send(&mut self, peer: SocketAddr, payload: &[u8]) {
        let endpoint = Endpoint {
            local: self.udp.local_addr(),
            peer,
            ecn: Ecn::Ect0,
            segment: None,
        };
        let mut batch = Batch::new(payload, endpoint).unwrap();
        assert_eq!(self.udp.send(&self.socket, &mut batch).unwrap(), 1);
    }

    fn recv(&mut self) -> (Endpoint, Backing) {
        next(|region| self.udp.recv(&self.socket, region))
    }
}

/// A UDP socket with its way past the network stack.
struct Server {
    stack: Stack,
    xdp: Xdp,
}

impl Server {
    fn bind(address: IpAddr) -> Self {
        let stack = Stack::bind(address);
        let xdp = lan::way(stack.udp.local_addr());
        Self { stack, xdp }
    }

    /// The next datagram that came past the network stack.
    fn recv(&mut self) -> (Endpoint, Backing) {
        next(|region| self.xdp.recv(region))
    }

    /// Sends `payload` as a binding does, and gives whether it went past the network stack.
    fn send(&mut self, peer: SocketAddr, payload: &[u8]) -> bool {
        let endpoint = Endpoint {
            local: self.xdp.local_addr(),
            peer,
            ecn: Ecn::Ect1,
            segment: None,
        };
        let mut batch = Batch::new(payload, endpoint).unwrap();
        let past = self.xdp.send(&mut batch) == 1;
        self.xdp.flush();
        if !past {
            let sent = self.stack.udp.send(&self.stack.socket, &mut batch);
            assert_eq!(sent.unwrap(), 1);
        }
        past
    }
}

/// The next datagram of `recv`, in a region of its own.
fn next(mut recv: impl FnMut(&mut WriteLoan<Backing>) -> io::Result<Arrival>) -> (Endpoint, Backing) {
    let end = Instant::now() + Duration::from_secs(3);
    let mut region = WriteLoan::new(Backing::from(Vec::with_capacity(1 << 14)));
    loop {
        match recv(&mut region) {
            Ok(Arrival::Received(received)) => return (received.endpoint, region.into_inner()),
            Ok(Arrival::Truncated) => {}
            Err(error) => assert_eq!(error.kind(), io::ErrorKind::WouldBlock),
        }
        assert!(Instant::now() < end, "no datagram came");
        std::thread::yield_now();
    }
}

#[test]
#[ignore = "needs root: tests/xdp/run.sh"]
fn a_datagram_and_its_reply_keep_their_bytes_addresses_and_marks_in_each_family() {
    for family in [V4, V6] {
        let (mut server, mut peer) = (on_a_host(family, Server::bind), on_a_host(family, Stack::bind));
        let (here, there) = (server.xdp.local_addr(), peer.udp.local_addr());
        let mut past = 0;
        // An odd size, and the largest one: the MTU of 3,498 bytes less the headers of IPv6 and UDP.
        for size in [1, 1_201, 3_450] {
            let payload: Vec<u8> = (0..=250).cycle().take(size).collect();
            peer.send(here, &payload);
            let (endpoint, bytes) = server.recv();
            assert_eq!((endpoint.local, endpoint.peer, endpoint.ecn), (here, there, Ecn::Ect0));
            assert!(bytes.bytes() == payload);
            past += u32::from(server.send(there, &payload));
            // The network stack discards a packet with a wrong length or checksum.
            let (endpoint, bytes) = peer.recv();
            assert_eq!((endpoint.local, endpoint.peer, endpoint.ecn), (there, here, Ecn::Ect1));
            assert!(bytes.bytes() == payload);
        }
        assert!(past > 0, "each reply took the network stack");
    }
}

#[test]
#[ignore = "needs root: tests/xdp/run.sh"]
fn a_held_region_keeps_its_bytes_while_more_packets_than_frames_arrive() {
    let (mut server, mut peer) = (on_a_host(V4, Server::bind), on_a_host(V4, Stack::bind));
    let payload = |number: u32| number.to_be_bytes().repeat(300);
    // `lan::frames` gives 256 frames.
    let held: Vec<Backing> = (0..1_000)
        .map(|number| {
            peer.send(server.xdp.local_addr(), &payload(number));
            server.recv().1
        })
        .collect();
    for (number, region) in (0..).zip(&held) {
        assert!(region.bytes() == payload(number), "region {number}");
    }
}

#[test]
#[ignore = "needs root: tests/xdp/run.sh"]
fn a_datagram_above_the_region_is_truncated_and_the_next_one_is_complete() {
    let (mut server, mut peer) = (on_a_host(V4, Server::bind), on_a_host(V4, Stack::bind));
    peer.send(server.xdp.local_addr(), &[7; 2_000]);
    let mut small = WriteLoan::new(Backing::from(Vec::with_capacity(100)));
    let end = Instant::now() + Duration::from_secs(3);
    while !matches!(server.xdp.recv(&mut small), Ok(Arrival::Truncated)) {
        assert!(Instant::now() < end, "no datagram came");
    }
    assert_eq!(server.xdp.report().truncated_receives, 1);
    peer.send(server.xdp.local_addr(), b"complete");
    assert_eq!(server.recv().1.bytes(), b"complete");
}

#[test]
#[ignore = "needs root: tests/xdp/run.sh"]
fn the_network_stack_keeps_each_packet_that_is_no_whole_datagram_for_the_address() {
    let (mut server, mut other) = on_a_host(V4, |address| (Server::bind(address), Stack::bind(address)));
    let peer = on_a_host(V4, |address| UdpSocket::bind((address, 0)).unwrap());
    // Another port of the address.
    peer.send_to(b"other", other.udp.local_addr()).unwrap();
    assert_eq!(other.recv().1.bytes(), b"other");
    // A datagram above the MTU arrives in fragments, which the network stack puts together.
    let large = vec![7; 8_000];
    peer.send_to(&large, server.xdp.local_addr()).unwrap();
    assert!(server.stack.recv().1.bytes() == large);
}

#[test]
#[ignore = "needs root: tests/xdp/run.sh"]
fn a_peer_behind_a_router_gets_the_reply() {
    // The router has an address of both networks. The two networks share the Ethernet.
    let router = on_a_host(V4, |address| {
        lan::run("ip addr add 10.1.0.1/24 dev eth0");
        for (name, value) in [
            ("ip_forward", "1"),
            ("conf/all/send_redirects", "0"),
            ("conf/eth0/send_redirects", "0"),
        ] {
            std::fs::write(format!("/proc/sys/net/ipv4/{name}"), value).unwrap();
        }
        Stack::bind(address)
    });
    let mut server = on_a_host(V4, |address| {
        let router = router.udp.local_addr().ip();
        lan::run(&format!("ip route add 10.1.0.0/24 via {router}"));
        Server::bind(address)
    });
    let mut peer = on_a_host(V4, |_| {
        lan::run("ip addr flush dev eth0");
        lan::run("ip addr add 10.1.0.2/24 dev eth0");
        lan::run("ip route add default via 10.1.0.1");
        Stack::bind(Ipv4Addr::new(10, 1, 0, 2).into())
    });
    peer.send(server.xdp.local_addr(), b"request");
    let there = server.recv().0.peer;
    assert!(!server.send(there, b"first"), "the network stack finds the router");
    assert_eq!(peer.recv().1.bytes(), b"first");
    assert!(server.send(there, b"second"), "the reply took the network stack");
    assert_eq!(peer.recv().1.bytes(), b"second");
}

/// A packet with 4 bytes of payload from `from` to `to`, a host of `lan`. `total` and `len` are the
/// lengths in its IPv4 header and in its UDP header. Its checksums are correct. No host has its source
/// MAC address, from which the bridge learns.
fn packet(from: SocketAddrV4, to: SocketAddrV4, payload: [u8; 4], total: u16, len: u16) -> Vec<u8> {
    let mac = |host: u8| [2, 0, 0, 0, 0, host];
    let mut header = [0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    header[2..4].copy_from_slice(&total.to_be_bytes());
    header[12..16].copy_from_slice(&from.ip().octets());
    header[16..].copy_from_slice(&to.ip().octets());
    let checksum = InternetChecksum::ipv4_header(&header);
    header[10..12].copy_from_slice(&checksum.to_be_bytes());
    let ports = [
        from.port().to_be_bytes(),
        to.port().to_be_bytes(),
        len.to_be_bytes(),
        [0; 2],
    ];
    let mut datagram = [ports.as_flattened(), &payload].concat();
    let checksum = InternetChecksum::udp((*from.ip()).into(), (*to.ip()).into(), &datagram);
    datagram[6..8].copy_from_slice(&checksum.to_be_bytes());
    [&mac(to.ip().octets()[3])[..], &mac(0xff), &[8, 0], &header, &datagram].concat()
}

#[test]
#[ignore = "needs root: tests/xdp/run.sh"]
fn a_packet_that_the_network_stack_discards_is_no_datagram_and_stops_no_later_one() {
    let mut server = on_a_host(V4, Server::bind);
    let SocketAddr::V4(here) = server.xdp.local_addr() else {
        panic!("the server has an IPv4 address")
    };
    // This socket sends each packet as it is.
    let index = NonZeroU32::new(lan::INDEX).unwrap();
    let (mut raw, mut stack) = on_a_host(V4, |address| {
        let raw = rssocket::xdp::Socket::bind(&lan::budget(), index, 0, lan::frames()).unwrap();
        (raw, Stack::bind(address))
    });
    // The network stack asks for the server until it answers. After that, the bridge forwards each packet.
    stack.send(here.into(), b"first");
    let SocketAddr::V4(there) = server.recv().0.peer else {
        panic!("the peer has an IPv4 address")
    };
    let (total, len) = (20 + 8 + 4, 8 + 4);
    let changed = |byte: usize| {
        let mut packet = packet(there, here, *b"fake", total, len);
        packet[byte] ^= 1;
        packet
    };
    let packets = [
        packet(there, here, *b"fake", total + 1, len + 1), // longer than the packet
        packet(there, here, *b"fake", total, len + 1),     // longer than its IPv4 packet
        packet(there, here, *b"fake", total, 7),           // shorter than the header
        packet(there, here, *b"fake", 27, len),
        changed(14 + 10),                         // the checksum of the IPv4 header
        changed(14 + 20),                         // the source port, which only the checksum of the datagram protects
        packet(here, here, *b"fake", total, len), // from the server itself
        packet(there, here, *b"true", total, len),
    ];
    for bytes in packets {
        let mut frame = WriteLoan::new(raw.frame().unwrap());
        frame.fill_from(&bytes);
        raw.send(Lease::from(frame.into_inner())).unwrap();
    }
    raw.flush().unwrap();
    let (endpoint, bytes) = server.recv();
    assert_eq!((endpoint.peer, bytes.bytes()), (there.into(), &b"true"[..]));
}

#[test]
#[ignore = "needs root: tests/xdp/run.sh"]
fn a_dropped_way_leaves_the_next_datagram_to_the_network_stack() {
    let (mut server, mut peer) = (on_a_host(V4, Server::bind), on_a_host(V4, Stack::bind));
    let here = server.xdp.local_addr();
    peer.send(here, b"past");
    assert_eq!(server.recv().1.bytes(), b"past");
    // The wait of a runtime can hold a duplicate of the descriptor for longer.
    let _wait = server.xdp.as_fd().try_clone_to_owned().unwrap();
    drop(server.xdp);
    peer.send(here, b"stack");
    assert_eq!(server.stack.recv().1.bytes(), b"stack");
}
