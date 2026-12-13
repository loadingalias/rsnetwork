//! The stub resolver on the Tokio binding (N521), through its public calls only: the cases of
//! `tests/dns_api` against a DNS server on loopback. Each case runs in a task of a current-thread
//! and of a multi-thread runtime, so its lookups are tasks that the runtime can move.
#![cfg(test)]
#![cfg(all(
    feature = "dns",
    any(
        all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
        all(target_os = "macos", target_arch = "aarch64")
    )
))]
#![feature(future_join)]

#[path = "../../tests/dns_api/mod.rs"]
mod dns_api;

use core::time::Duration;

use rsnetwork_tokio::udp::Udp;
use tokio::runtime::Builder;

/// The longest wait for each step of a case.
const PATIENCE: Duration = Duration::from_secs(10);

struct Tokio;

impl dns_api::Binding for Tokio {
    type Socket = Udp;

    async fn sleep(duration: Duration) {
        tokio::time::sleep(duration).await;
    }
    async fn within<F: Future>(future: F) -> F::Output {
        tokio::time::timeout(PATIENCE, future).await.unwrap()
    }
}

/// Runs `case` in a spawned task of a current-thread and of a multi-thread runtime.
fn in_a_task<F: Future<Output = ()> + Send + 'static>(case: impl Fn() -> F) {
    for runtime in [
        Builder::new_current_thread().enable_all().build().unwrap(),
        Builder::new_multi_thread().enable_all().build().unwrap(),
    ] {
        runtime.block_on(async { tokio::spawn(case()).await.unwrap() });
    }
}

dns_api::cases!(Tokio, in_a_task);
