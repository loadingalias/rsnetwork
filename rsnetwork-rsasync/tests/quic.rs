//! The raw QUIC API on the rsasync binding (N319), through its public calls only, over loopback:
//! the cases of N313 that each binding shares, in each mode, the receive regions that the
//! transport opens in place, and the driver of an endpoint whose task moves between the workers.
// Clippy applies `allow-unwrap-in-tests` and `allow-panic-in-tests` to the helpers of a test
// outside `tests/` of the workspace root only under `cfg(test)`.
#![cfg(test)]
#![cfg(any(
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
    all(target_os = "macos", target_arch = "aarch64")
))]
// The support resets a connection with `SO_LINGER` 0.
#![feature(tcp_linger)]
#![feature(future_join)]

#[path = "../../tests/quic_api/mod.rs"]
mod quic_api;
#[expect(
    dead_code,
    unused_macros,
    reason = "these cases need only the fixtures, the runtimes, and the waits of the support"
)]
#[macro_use]
mod support;

use core::alloc::Layout;
use core::future::join;
use core::marker::PhantomData;
use core::net::SocketAddr;
use core::num::NonZeroU32;
use core::time::Duration;

use rsasync::driver::UdpOptions;
use rsnetwork::bind::quic::Socket as _;
use rsnetwork::body::{Outcome, Part};
use rsnetwork::buffer::{Lease, WriteLoan};
use rsnetwork::drive::Error;
use rsnetwork::host::Pools;
use rsnetwork::quic::{self, Limits};
use rsnetwork::time::Instant;
use rsnetwork_rsasync::Clock;
use rsnetwork_rsasync::Udp;
use rsnetwork_rsasync::quic::{Endpoint, Socket};
use support::{budget, leave, within};

/// The rsasync binding in the mode of the socket `S`, for the cases that each binding shares.
struct Rsasync<S>(PhantomData<S>);

type Local = Rsasync<rsasync::local::UdpSocket>;
type Movable = Rsasync<rsasync::movable::UdpSocket>;

/// Receive regions of 64 KiB, which hold the largest coalesced receive.
fn pools() -> Pools {
    Pools::new(
        &budget(),
        NonZeroU32::new(8).unwrap(),
        Layout::array::<u8>(64 * 1024).unwrap(),
    )
}

/// A socket of the mode of `S` on `127.0.0.1`.
async fn bound<S: Udp>() -> Socket<S> {
    let loopback = SocketAddr::from(([127, 0, 0, 1], 0));
    Socket::bind(loopback, UdpOptions::default()).await.unwrap()
}

impl<S: Udp> quic_api::Binding for Rsasync<S> {
    type Socket = Socket<S>;
    type Endpoint = Endpoint<S>;

    async fn server(listener: quic::Endpoint) -> Endpoint<S> {
        Endpoint::server(bound().await, listener, pools()).unwrap()
    }
    async fn client() -> Endpoint<S> {
        Endpoint::client(bound().await, pools()).unwrap()
    }
    type Bound = Socket<S>;
    async fn bind() -> Socket<S> {
        bound().await
    }
    fn rebind(client: &Endpoint<S>, socket: Socket<S>) -> Result<SocketAddr, Error> {
        let address = socket.local_addr();
        client.rebind(socket).map(|()| address)
    }
    async fn close(endpoint: &Endpoint<S>) -> Result<(), Error> {
        endpoint.close(0).await
    }
    async fn sleep(duration: Duration) {
        rsasync::task::timer(Clock.deadline(duration)).unwrap().await.unwrap();
    }
    async fn within<F: Future>(future: F) -> F::Output {
        within(future).await
    }
    fn now() -> Instant {
        Clock.now()
    }
}

/// The Linux runs of the QUIC cases of this binding are the io_uring evidence of N319: rsasync
/// falls back to epoll on a kernel with no io_uring, and these cases then prove nothing of it.
#[cfg(target_os = "linux")]
#[test]
fn the_runtime_of_the_quic_cases_drives_its_sockets_with_io_uring_on_linux() {
    let runtime = rsasync::runtime::Runtime::builder().local_workers(1).build().unwrap();
    let backend = runtime.report().workers()[0].driver().backend();
    assert_eq!(backend, rsasync::driver::Backend::IoUring);
}

mod local {
    use super::*;

    quic_api::cases!(Local, support::local::run);

    #[test]
    fn each_stream_view_of_the_transport_lies_in_a_receive_region_of_the_pool_of_its_endpoint() {
        support::local::run(|| async {
            // The driver of a local endpoint runs on this thread, so it receives into the slots
            // of the pool of this thread.
            let received = pools();
            let regions: Vec<_> = received
                .with(|pool| {
                    let mut slots = Vec::new();
                    while let Ok(slot) = pool.acquire() {
                        slots.push(WriteLoan::new(slot));
                    }
                    slots
                        .iter_mut()
                        .map(|slot| {
                            let start = slot.as_mut_ptr().addr();
                            start..start + slot.capacity()
                        })
                        .collect()
                })
                .unwrap();
            assert_eq!(regions.len(), 8);
            let (client_config, server_config) = quic_api::configs();
            let listener = quic_api::listener(&server_config, Limits::DEFAULT);
            let server = Endpoint::server(bound().await, listener, received).unwrap();
            let client = Endpoint::client(bound().await, pools()).unwrap();
            let (at_client, at_server) =
                quic_api::connect::<Local>(&client, &server, server.local_addr(), &client_config, Limits::DEFAULT)
                    .await;
            // Each stream is read at once, so it keeps at most one view: a stream with more views
            // copies its later bytes after decryption.
            for round in 0..16 {
                let mut send = at_client.open_uni().await.unwrap();
                send.write(&Lease::from(vec![round; 1000])).await.unwrap();
                send.finish().await.unwrap();
                let mut recv = within(at_server.accept_uni()).await.unwrap();
                let mut bytes = 0;
                loop {
                    match within(recv.next()).await.unwrap() {
                        Part::Data(view) => {
                            let at = view.as_ref().as_ptr().addr();
                            assert!(
                                regions.iter().any(|region| region.contains(&at)),
                                "a view of the transport is outside each receive region of the pool"
                            );
                            bytes += view.as_ref().len();
                        }
                        Part::End(outcome) => {
                            assert!(matches!(outcome, Outcome::Complete(None)), "{outcome:?}");
                            break;
                        }
                    }
                }
                assert_eq!(bytes, 1000);
            }
            drop((at_client, at_server));
            assert_eq!(join!(client.close(0), server.close(0)).await, (Ok(()), Ok(())));
        });
    }
}

mod movable {
    use super::*;

    quic_api::cases!(Movable, support::movable::run);

    #[test]
    fn the_driver_task_of_each_endpoint_moves_between_the_workers_and_keeps_its_datagram_io() {
        support::movable::run(|| async {
            let ends = quic_api::ends::<Movable>(Limits::DEFAULT, Limits::DEFAULT).await;
            quic_api::echo::<Movable>(&ends.at_client, &ends.at_server, b"ping", 3).await;
            // One worker is blocked in each exchange, so each driver task runs on one worker in
            // the first, and on the other worker in the second, where it ends the receives that
            // it started on the first.
            let first = leave().await;
            quic_api::echo::<Movable>(&ends.at_client, &ends.at_server, b"one", 64 * 1024).await;
            // The first worker runs again before the task leaves the second one.
            drop(first);
            let second = leave().await;
            quic_api::echo::<Movable>(&ends.at_client, &ends.at_server, b"other", 64 * 1024).await;
            drop(second);
            ends.close().await;
        });
    }
}
