//! The gRPC client of both rsasync modes against independent servers (`tests/grpc/run.sh`).
#![cfg(test)]
#![cfg(feature = "grpc")]
#![cfg(all(
    any(target_os = "linux", target_os = "macos"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
// The proxy of the support resets a connection with `SO_LINGER` 0.
#![feature(tcp_linger)]

#[path = "../../tests/grpc/peers.rs"]
mod peers;
#[macro_use]
#[expect(dead_code, reason = "the peers need only an HTTP/2 client of the support")]
mod support;

use rsnetwork_rsasync::Clock;

each_mode! {
    #[test]
    #[ignore = "needs the servers of tests/grpc/run.sh"]
    fn the_grpc_interop_suite_passes_on_its_c_core() {
        mode::run(|| peers::interop(mode::h2_client));
    }

    #[test]
    #[ignore = "needs the servers of tests/grpc/run.sh"]
    fn a_build_cache_stores_and_reads_a_blob_of_ten_windows_within_one_window() {
        mode::run(|| peers::cache(mode::h2_client));
    }
}
