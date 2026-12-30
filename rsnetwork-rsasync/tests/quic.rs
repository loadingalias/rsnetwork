//! The raw QUIC API on the rsasync binding (N319), through its public calls only, over loopback:
//! the cases of N313 that each binding shares, in each mode, the receive regions that the
//! transport opens in place, and the driver of an endpoint whose task moves between the workers.
// Clippy applies `allow-unwrap-in-tests` and `allow-panic-in-tests` to the helpers of a test
// outside `tests/` of the workspace root only under `cfg(test)`.
#![cfg(test)]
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

use core::future::join;
use core::marker::PhantomData;
use core::net::SocketAddr;
use core::time::Duration;

use quic_api::attached::Tcp;
use rsasync::driver::{TcpOptions, UdpOptions};
use rsnetwork::bind::quic::Socket as _;
use rsnetwork::body::{Outcome, Part};
use rsnetwork::buffer::{Lease, WriteLoan};
use rsnetwork::drive::{Error, Kind};
use rsnetwork::quic::{self, Limits};
use rsnetwork::time::Instant;
use rsnetwork_rsasync::quic::{Endpoint, Socket};
use rsnetwork_rsasync::{Clock, Udp};
use support::datagrams::{bound, pools};
use support::{leave, within};

/// The rsasync binding in the mode of the socket `S`, for the cases that each binding shares.
struct Rsasync<S>(PhantomData<S>);

type Local = Rsasync<rsasync::local::UdpSocket>;
type Movable = Rsasync<rsasync::movable::UdpSocket>;

/// The TCP streams of a mode, and whether they have zero-copy sends to [`host`].
trait Mode: Udp {
    fn zero_copy() -> bool;
    async fn tcp() -> [Tcp<Rsasync<Self>>; 2];
}

/// The address of the listeners of [`Mode::tcp`]. On Linux, it is the source address of the default
/// route: rsasync uses no zero-copy send to a loopback address. The connect of a UDP socket sends no
/// packet.
fn host() -> SocketAddr {
    let mut address = support::LOOPBACK;
    if cfg!(target_os = "linux") {
        let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        socket.connect("192.0.2.1:9").unwrap();
        address.set_ip(socket.local_addr().unwrap().ip());
    }
    address
}

impl Mode for rsasync::local::UdpSocket {
    fn zero_copy() -> bool {
        cfg!(target_os = "linux")
    }

    async fn tcp() -> [rsasync::local::TcpStream; 2] {
        let (mut listener, address) = support::local::listener_at(host(), TcpOptions::default()).await;
        let connected = support::local::connect(address).await;
        [connected, support::local::accept(&mut listener).await]
    }
}

impl Mode for rsasync::movable::UdpSocket {
    /// On epoll, the send queue of a movable stream copies.
    fn zero_copy() -> bool {
        cfg_select! {
            target_os = "linux" => support::permitted_backend() == rsasync::driver::Backend::IoUring,
            _ => false,
        }
    }

    async fn tcp() -> [rsasync::movable::TcpStream; 2] {
        let (mut listener, address) = support::movable::listener_at(host(), TcpOptions::default()).await;
        let connected = support::movable::connect(address).await;
        [connected, support::movable::accept(&mut listener).await]
    }
}

impl<S: Mode> quic_api::Binding for Rsasync<S> {
    type Socket = Socket<S>;
    type Endpoint = Endpoint<S>;

    fn zero_copy() -> bool {
        S::zero_copy()
    }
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
    async fn tcp() -> [Tcp<Self>; 2] {
        S::tcp().await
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

/// The driver of a worker owns a limited number of sockets. A bind past it refuses as an overload, because
/// a socket that closes makes room.
#[test]
fn a_bind_on_a_worker_with_no_free_socket_refuses_as_overload() {
    let driver = rsasync::driver::Config::new().resources(4);
    let runtime = support::local::builder().driver(driver).build().unwrap();
    support::local::on(&runtime, async {
        let mut sockets = Vec::new();
        let refused = loop {
            match Socket::<rsasync::local::UdpSocket>::bind(support::LOOPBACK, UdpOptions::default()).await {
                Ok(socket) => sockets.push(socket),
                Err(refused) => break refused,
            }
        };
        assert_eq!(refused.kind(), Kind::Overload, "{refused}");
        drop(sockets);
    });
}

/// [NET Supported Targets]: a run of this binding is evidence only for the backend that its workers
/// report. So the report names io_uring, or epoll where the host turned io_uring off.
#[cfg(target_os = "linux")]
#[test]
fn the_report_of_the_runtime_names_the_backend_that_the_kernel_permits() {
    let runtime = rsasync::runtime::Runtime::builder().local_workers(1).movable_workers(1);
    for worker in runtime.build().unwrap().report().workers() {
        assert_eq!(worker.driver().backend(), support::permitted_backend());
    }
}

mod local {
    use super::*;

    quic_api::cases!(Local, support::local::run);

    /// [NET Attached Channels], zero copy: a completed channel closes with no zero-copy send that still
    /// waits for its peer. Only a worker of the runtime reports such a close.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_completed_channel_leaves_no_zero_copy_send_that_waits_for_the_peer() {
        use quic_api::attached::a_channel_completes_when_the_peer_read_each_byte_and_then_carries_the_reply as case;

        let runtime = support::local::runtime();
        let worker = rsasync::runtime::WorkerId::new(0);
        let task = runtime.handle().unwrap().spawn_on(worker, case::<Local>).unwrap();
        support::local::on(&runtime, task).unwrap();
        let shutdown = runtime.shutdown();
        let [worker] = shutdown.workers() else {
            panic!("the runtime has one worker");
        };
        assert_eq!((worker.detached(), worker.resets()), (0, 0));
    }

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
