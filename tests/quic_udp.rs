//! The QUIC datagram contract on caller-driven sockets, and the path tests and conformance cells
//! of `quic_path` with each datagram through these sockets (N311).
#![cfg(all(
    feature = "udp",
    feature = "os-entropy",
    any(
        all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
        all(target_os = "macos", target_arch = "aarch64")
    )
))]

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
type Net = datagram_suite::Sockets<Udp>;

use datagram_suite::{PATIENCE, Socket};
use rsnetwork::buffer::WriteLoan;
use rsnetwork::host::udp::{Arrival, Batch, Udp};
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

impl Socket for Udp {
    fn open(socket: UdpSocket) -> Self {
        Self::new(socket).unwrap()
    }
    fn path(&self) -> &Udp {
        self
    }
    fn send(&mut self, batch: &mut Batch<'_>) -> io::Result<usize> {
        ready(|| self.send(batch))
    }
    fn recv(&mut self, region: &mut WriteLoan<Vec<u8>>) -> io::Result<Arrival> {
        ready(|| self.recv(region))
    }
}

#[test]
fn a_wildcard_socket_replies_from_each_received_destination() {
    datagram_suite::wildcard::<Udp>();
}
#[cfg(target_os = "macos")]
#[test]
fn a_wildcard_socket_preserves_the_scope_of_a_link_local_destination() {
    datagram_suite::scoped_destination::<Udp>();
}
#[test]
fn a_truncated_datagram_is_discarded_and_the_next_datagram_is_complete() {
    datagram_suite::truncation::<Udp>();
}
#[test]
fn a_segmented_batch_preserves_payloads_marks_and_boundaries() {
    datagram_suite::segments::<Udp>();
}

#[cfg(target_os = "macos")]
#[test]
fn a_datagram_above_the_send_buffer_is_passed_and_counted_and_the_next_one_goes() {
    datagram_suite::oversized::<Udp>();
}

#[test]
fn a_bulk_transfer_goes_in_segmented_sends_and_coalesced_receives_on_linux() {
    datagram_suite::bulk();
}
