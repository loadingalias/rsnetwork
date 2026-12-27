//! The QUIC datagram contract on caller-driven sockets, and the path tests and conformance cells
//! of `quic_path` with each datagram through these sockets (N311).
#![cfg(all(feature = "udp", feature = "os-entropy", not(target_family = "wasm")))]

#[path = "quic_path/cells.rs"]
mod cells;
mod datagram_suite;
#[expect(
    dead_code,
    reason = "the pairs here move their datagrams through `Sockets`, not `Memory`, and build no configuration of their own"
)]
mod quic_path;
#[path = "quic_path/streams.rs"]
mod streams;

/// The datagrams of each pair go through the UDP sockets of the caller-driven host.
type Net = datagram_suite::Sockets<Caller>;

use core::net::SocketAddr;
use core::num::NonZeroUsize;
use datagram_suite::{PATIENCE, Socket};
use rsnetwork::bind::quic::Outgoing;
use rsnetwork::buffer::{Backing, WriteLoan};
#[cfg(windows)]
use rsnetwork::drive::{Ecn, Endpoint};
use rsnetwork::host::udp::{Arrival, Report, Udp};
#[cfg(windows)]
use std::assert_matches;
use std::{io, net::UdpSocket, time::Instant};

fn ready<T>(mut call: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    let until = Instant::now() + PATIENCE;
    loop {
        match call() {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < until => std::thread::yield_now(),
            result => return result,
        }
    }
}

/// A socket of the caller, with its datagram state.
struct Caller {
    socket: UdpSocket,
    udp: Udp,
}

impl Socket for Caller {
    fn open(address: SocketAddr, send_buffer: Option<u32>) -> Self {
        let socket = socket2::Socket::from(UdpSocket::bind(address).unwrap());
        if let Some(bytes) = send_buffer {
            socket.set_send_buffer_size(bytes as usize).unwrap();
        }
        let socket = socket.into();
        let udp = Udp::new(&socket).unwrap();
        Self { socket, udp }
    }
    fn local_addr(&self) -> SocketAddr {
        self.udp.local_addr()
    }
    fn segments(&self) -> NonZeroUsize {
        self.udp.segments()
    }
    fn report(&self) -> Report {
        self.udp.report()
    }
    fn send(&mut self, out: &mut Outgoing) -> io::Result<usize> {
        ready(|| out.send_with(|batch| self.udp.send(&self.socket, batch)))
    }
    fn recv(&mut self, region: &mut Option<Backing>) -> io::Result<Arrival> {
        let mut loan = WriteLoan::new(region.take().unwrap());
        let received = ready(|| self.udp.recv(&self.socket, &mut loan));
        *region = Some(loan.into_inner());
        received
    }
}

#[test]
fn a_wildcard_socket_replies_from_each_received_destination() {
    datagram_suite::wildcard::<Caller>();
}
#[cfg(target_os = "macos")]
#[test]
fn a_wildcard_socket_preserves_the_scope_of_a_link_local_destination() {
    datagram_suite::scoped_destination::<Caller>();
}
#[test]
fn a_truncated_datagram_is_discarded_and_the_next_datagram_is_complete() {
    datagram_suite::truncation::<Caller>();
}
#[test]
fn a_segmented_batch_preserves_payloads_marks_and_boundaries() {
    datagram_suite::segments::<Caller>();
}

#[cfg(target_os = "macos")]
#[test]
fn a_datagram_above_the_send_buffer_is_passed_and_counted_and_the_next_one_goes() {
    datagram_suite::oversized::<Caller>();
}

/// A datagram above a packet of 1,500 bytes looks like the merged datagrams of a faulty network driver.
/// After it, each datagram of a segmented send arrives alone.
#[cfg(windows)]
#[test]
fn a_receive_above_one_packet_with_no_segment_size_is_counted_and_ends_the_coalesced_receives() {
    let address = "127.0.0.1:0".parse().unwrap();
    let (mut sender, mut receiver) = (Caller::open(address, None), Caller::open(address, None));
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
            let mut region = Some(Backing::from(Vec::with_capacity(1 << 16)));
            assert_matches!(receiver.recv(&mut region), Ok(Arrival::Received(received)) if received.len == len);
        }
        assert_eq!(receiver.report().unsized_receives, unsized_receives);
    }
}

#[test]
fn a_bulk_transfer_uses_the_offloads_of_the_system() {
    datagram_suite::bulk();
}
