//! The stub resolver on the rsasync binding (N521), through its public calls only: the cases of
//! `tests/dns_api` against a DNS server on loopback, in the local and the movable mode. A movable
//! case runs in a movable task, so its lookups can move between the workers.
#![cfg(test)]
#![cfg(all(
    feature = "dns",
    any(
        all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
        all(target_os = "macos", target_arch = "aarch64")
    )
))]
// The support resets a connection with `SO_LINGER` 0.
#![feature(tcp_linger)]
#![feature(future_join)]

#[path = "../../tests/dns_api/mod.rs"]
mod dns_api;
#[expect(
    dead_code,
    unused_macros,
    reason = "these cases need only the runtimes and the waits of the support"
)]
#[macro_use]
mod support;

use core::marker::PhantomData;
use core::time::Duration;

use rsnetwork_rsasync::quic::Socket;
use rsnetwork_rsasync::{Clock, Udp};

/// The rsasync binding in the mode of the socket `S`.
struct Rsasync<S>(PhantomData<S>);

impl<S: Udp> dns_api::Binding for Rsasync<S> {
    type Socket = Socket<S>;

    async fn sleep(duration: Duration) {
        rsasync::task::timer(Clock.deadline(duration)).unwrap().await.unwrap();
    }
    async fn within<F: Future>(future: F) -> F::Output {
        support::within(future).await
    }
}

mod local {
    use super::*;

    dns_api::cases!(Rsasync<rsasync::local::UdpSocket>, support::local::run);
}

mod movable {
    use super::*;

    dns_api::cases!(Rsasync<rsasync::movable::UdpSocket>, support::movable::run);
}
