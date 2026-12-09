//! The QUIC datagram contract on Tokio sockets, and the path tests and conformance cells of
//! `quic_path` with each datagram through these sockets (N311).
#![cfg(test)]
#![cfg(any(
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
    all(target_os = "macos", target_arch = "aarch64")
))]

#[path = "../../tests/quic_path/cells.rs"]
mod cells;
#[path = "../../tests/datagram_suite/mod.rs"]
mod datagram_suite;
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

use datagram_suite::{PATIENCE, Socket};
use rsnetwork::buffer::WriteLoan;
use rsnetwork::host::udp::{self, Arrival, Batch};
use rsnetwork_tokio::udp::Udp;
use std::{io, net::UdpSocket};
use tokio::runtime::{Builder, Runtime};

struct Tokio {
    socket: Udp,
    runtime: Runtime,
}

impl Socket for Tokio {
    fn open(socket: UdpSocket) -> Self {
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        let socket = runtime.block_on(async { Udp::new(socket).unwrap() });
        Self { socket, runtime }
    }
    fn path(&self) -> &udp::Udp {
        self.socket.path()
    }
    fn send(&mut self, batch: &mut Batch<'_>) -> io::Result<usize> {
        self.runtime
            .block_on(async { tokio::time::timeout(PATIENCE, self.socket.send(batch)).await? })
    }
    fn recv(&mut self, region: &mut WriteLoan<Vec<u8>>) -> io::Result<Arrival> {
        self.runtime
            .block_on(async { tokio::time::timeout(PATIENCE, self.socket.recv(region)).await? })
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

#[test]
fn a_bulk_transfer_goes_in_segmented_sends_and_coalesced_receives_on_linux() {
    datagram_suite::bulk();
}
