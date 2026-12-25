//! The gRPC client of the Tokio binding against independent servers (`tests/grpc/run.sh`).
#![cfg(test)]
#![cfg(feature = "grpc")]

#[path = "../../tests/grpc/peers.rs"]
mod peers;
#[expect(dead_code, reason = "the peers need only an HTTP/2 client of the support")]
mod support;

use rsnetwork_tokio::Clock;

#[test]
#[ignore = "needs the servers of tests/grpc/run.sh"]
fn the_grpc_interop_suite_passes_on_its_c_core() {
    support::on_each_runtime(|| peers::interop(support::h2_client));
}

#[test]
#[ignore = "needs the servers of tests/grpc/run.sh"]
fn a_build_cache_stores_and_reads_a_blob_of_ten_windows_within_one_window() {
    support::on_each_runtime(|| peers::cache(support::h2_client));
}
