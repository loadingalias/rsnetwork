//! The path tests of `quic_path/streams.rs` with the datagrams in memory. `tests/quic_udp.rs` and
//! the Tokio binding run the same tests through their UDP sockets (N311).
#![cfg(feature = "os-entropy")]

#[expect(
    dead_code,
    reason = "the cells of `tests/quic_conformance.rs` use the seed, the marks, and the shared bottleneck"
)]
mod quic_path;
#[path = "quic_path/streams.rs"]
mod streams;

/// The datagrams of each pair move in memory.
type Net = quic_path::Memory;
