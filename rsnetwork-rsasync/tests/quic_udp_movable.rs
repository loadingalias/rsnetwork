//! The QUIC datagram contract and the path cells on the UDP sockets of the movable mode (N319).
#![cfg(test)]
#![cfg(any(
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
    all(target_os = "macos", target_arch = "aarch64")
))]
// The support resets a connection with `SO_LINGER` 0.
#![feature(tcp_linger)]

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
mod quic_udp;
#[path = "../../tests/quic_path/streams.rs"]
mod streams;
#[expect(
    dead_code,
    unused_macros,
    reason = "these cases need only the patience of the support, in one mode"
)]
#[macro_use]
mod support;

use quic_udp::{Rsasync, cases};

/// The datagrams of each pair go through the UDP sockets of the movable mode.
type Net = datagram_suite::Sockets<Rsasync<rsasync::movable::UdpSocket>>;

cases!(rsasync::movable::UdpSocket);
