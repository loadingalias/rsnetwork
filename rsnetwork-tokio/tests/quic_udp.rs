//! The QUIC datagram contract on Tokio sockets, and the path tests and conformance cells of
//! `quic_path` with each datagram through these sockets (N311).
#![cfg(test)]

#[path = "../../tests/quic_path/cells.rs"]
mod cells;
#[path = "../../tests/datagram_suite/mod.rs"]
mod datagram_suite;
#[cfg(all(feature = "xdp", target_os = "linux"))]
#[path = "../../tests/xdp/lan.rs"]
mod lan;
#[expect(
    dead_code,
    reason = "the pairs here move their datagrams through `Sockets`, not `Memory`, and build no configuration of their own"
)]
#[path = "../../tests/quic_path/mod.rs"]
mod quic_path;
#[path = "../../tests/quic_path/streams.rs"]
mod streams;

/// The datagrams of each pair go through the UDP sockets of the Tokio binding.
type Net = datagram_suite::Sockets<Tokio>;

use core::future::poll_fn;
use core::net::SocketAddr;
use core::num::NonZeroUsize;
use datagram_suite::{PATIENCE, Socket};
use rsnetwork::bind::quic::{Outgoing, Socket as _};
use rsnetwork::buffer::Backing;
use rsnetwork::host::udp::{Arrival, Report};
use rsnetwork_tokio::udp::Udp;
use std::{io, net::UdpSocket};
use tokio::runtime::{Builder, Runtime};

/// A socket of the binding, with the calls that its QUIC driver makes.
struct Tokio {
    socket: Udp,
    runtime: Runtime,
}

impl Socket for Tokio {
    fn open(address: SocketAddr, send_buffer: Option<u32>) -> Self {
        let bind = |address: SocketAddr| {
            let socket = socket2::Socket::from(UdpSocket::bind(address).unwrap());
            if let Some(bytes) = send_buffer {
                socket.set_send_buffer_size(bytes as usize).unwrap();
            }
            Udp::new(socket.into()).unwrap()
        };
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        #[cfg(all(feature = "xdp", target_os = "linux"))]
        if std::env::var_os("RSNETWORK_XDP").is_some() {
            let on_its_host = || {
                let _runtime = runtime.enter();
                let socket = bind((lan::enter(address.ip()), 0).into());
                let way = lan::way(socket.local_addr());
                socket.with_xdp(way).unwrap()
            };
            let socket = std::thread::scope(|scope| scope.spawn(on_its_host).join().unwrap());
            return Self { socket, runtime };
        }
        let socket = runtime.block_on(async { bind(address) });
        Self { socket, runtime }
    }
    fn local_addr(&self) -> SocketAddr {
        self.socket.local_addr()
    }
    fn segments(&self) -> NonZeroUsize {
        self.socket.segments()
    }
    fn report(&self) -> Report {
        self.socket.path().report()
    }
    fn send(&mut self, out: &mut Outgoing) -> io::Result<usize> {
        let send = poll_fn(|cx| self.socket.poll_send(cx, out));
        let sent = self
            .runtime
            .block_on(async { tokio::time::timeout(PATIENCE, send).await? });
        self.socket.flush();
        sent
    }
    fn recv(&mut self, region: &mut Option<Backing>) -> io::Result<Arrival> {
        let receive = poll_fn(|cx| self.socket.poll_recv(cx, region));
        self.runtime
            .block_on(async { tokio::time::timeout(PATIENCE, receive).await? })
    }
}

#[test]
fn a_wildcard_socket_replies_from_each_received_destination() {
    datagram_suite::wildcard::<Tokio>();
}
#[cfg(target_os = "macos")]
#[test]
fn a_wildcard_socket_preserves_the_scope_of_a_link_local_destination() {
    datagram_suite::scoped_destination::<Tokio>();
}
#[test]
fn a_truncated_datagram_is_discarded_and_the_next_datagram_is_complete() {
    datagram_suite::truncation::<Tokio>();
}
#[test]
fn a_segmented_batch_preserves_payloads_marks_and_boundaries() {
    datagram_suite::segments::<Tokio>();
}

#[cfg(target_os = "macos")]
#[test]
fn a_datagram_above_the_send_buffer_is_passed_and_counted_and_the_next_one_goes() {
    datagram_suite::oversized::<Tokio>();
}

#[cfg(windows)]
#[test]
fn a_receive_above_one_packet_with_no_segment_size_is_counted_and_ends_the_coalesced_receives() {
    datagram_suite::merged::<Tokio>();
}

#[test]
fn a_bulk_transfer_uses_the_offloads_of_the_system() {
    datagram_suite::bulk();
}
