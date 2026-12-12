//! QUIC on several local workers (N312): the endpoint of each worker gives each datagram of a
//! connection of another worker to that worker, through the forward queues of `bind::Workers`,
//! and counts each one that it drops. On macOS, the socket that binds last at an address of a
//! reuse-port group takes each datagram, so a second worker that binds takes the datagrams of the
//! connections of the first one. On Linux, the kernel spreads the datagrams of the group by their
//! addresses, and the cases run through `quic::Server`.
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

#[expect(
    dead_code,
    unused_imports,
    unused_macros,
    reason = "these cases need only the TLS configurations of the shared cases"
)]
#[path = "../../tests/quic_api/mod.rs"]
mod quic_api;
#[expect(
    dead_code,
    unused_macros,
    reason = "these cases need only the fixtures and the waits of the support"
)]
#[macro_use]
mod support;

use core::alloc::Layout;
use core::net::SocketAddr;
use core::num::NonZeroU32;
use std::sync::Arc;

use rsasync::driver::UdpOptions;
use rsasync::local::UdpSocket;
use rsnetwork::body::Collect;
use rsnetwork::buffer::{Lease, WriteLoan};
use rsnetwork::host::Pools;
use rsnetwork::quic::{self, EndpointKeys, EndpointLimits, Limits, REDEEMED_BYTES_DEFAULT};
use rsnetwork::tls::ClientConfig;
use rsnetwork_rsasync::Clock;
use rsnetwork_rsasync::quic::{Connection, Endpoint, Socket};
use support::{budget, within};

/// Receive regions of 64 KiB, which hold the largest coalesced receive.
fn pools() -> Pools {
    Pools::new(
        &budget(),
        NonZeroU32::new(8).unwrap(),
        Layout::array::<u8>(64 * 1024).unwrap(),
    )
}

/// A local socket at `address`, in a reuse-port group.
async fn bound(address: SocketAddr) -> Socket<UdpSocket> {
    let shared = UdpOptions {
        reuse_port: Some(true),
        ..UdpOptions::default()
    };
    Socket::bind(address, shared).await.unwrap()
}

/// The loopback address with a port of the system.
fn loopback() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 0))
}

/// Answers each stream of `connection` with its bytes, until the connection ends.
async fn echo(connection: Connection<UdpSocket>) {
    while let Ok((mut send, mut recv)) = connection.accept_bi().await {
        let mut request = WriteLoan::new(Vec::with_capacity(512 * 1024));
        if let Ok(Collect::Complete(_)) = recv.collect(&mut request).await
            && send.write(&Lease::from(request.into_inner())).await.is_ok()
        {
            let _finished = send.finish().await;
        }
    }
}

/// Sends `bytes` on a new stream of `connection`, and gives the answer.
async fn request(connection: &Connection<UdpSocket>, bytes: &[u8]) -> Vec<u8> {
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    send.write(&Lease::from(bytes.to_vec())).await.unwrap();
    send.finish().await.unwrap();
    let mut answer = WriteLoan::new(Vec::with_capacity(bytes.len()));
    let collected = within(recv.collect(&mut answer)).await.unwrap();
    assert!(matches!(collected, Collect::Complete(None)), "{collected:?}");
    answer.into_inner()
}

/// A connection of `client` to the server at `address`.
async fn connect(client: &Endpoint<UdpSocket>, address: SocketAddr, config: &ClientConfig) -> Connection<UdpSocket> {
    let path = client.path(address).unwrap();
    let core = quic::Connection::client(config, quic_api::NAME, path, Limits::DEFAULT, &budget(), Clock.now()).unwrap();
    within(client.connect(core)).await.unwrap()
}

/// The keys of the workers of one server, and a listener of `config` for each worker number.
fn listeners(
    config: &rsnetwork::tls::ServerConfig,
) -> impl Fn(u64) -> Result<quic::Endpoint, rsnetwork::drive::Error> + Clone + Send + 'static {
    let keys = Arc::new(EndpointKeys::generate(config, 1, REDEEMED_BYTES_DEFAULT).unwrap());
    let config = config.clone();
    move |worker| {
        quic::Endpoint::new(
            &config,
            Arc::clone(&keys),
            worker,
            EndpointLimits::default(),
            Limits::DEFAULT,
            &budget(),
        )
    }
}

#[cfg(target_os = "macos")]
mod last_bind {
    use core::num::NonZeroUsize;
    use std::sync::mpsc;

    use rsasync::channel::oneshot;
    use rsasync::runtime::{Handle, Runtime, WorkerId};
    use rsasync::task::{JoinHandle, spawn_local};
    use rsnetwork::bind::quic::{Forwards, Workers};

    use super::*;

    /// The server endpoint of `worker` at `address`, on that worker, in the group `workers`.
    /// It gives its address to `bound`, and runs `echo` for each connection until `stop`.
    fn serve(
        handle: &mut Handle,
        worker: u32,
        address: SocketAddr,
        make: impl Fn(u64) -> Result<quic::Endpoint, rsnetwork::drive::Error> + Send + 'static,
        workers: &Workers,
    ) -> (oneshot::Receiver<SocketAddr>, oneshot::Sender<()>, JoinHandle<()>) {
        let (bound_at, address_of) = oneshot::channel(&budget()).unwrap();
        let (stop, mut stopped) = oneshot::channel::<()>(&budget()).unwrap();
        let workers = workers.clone();
        let task = handle.spawn_on(WorkerId::new(worker), move || async move {
            let listener = make(u64::from(worker)).unwrap();
            let endpoint = Endpoint::server_in(bound(address).await, listener, &workers, pools()).unwrap();
            bound_at.send(endpoint.local_addr()).unwrap();
            let accepting = async {
                while let Ok(connection) = endpoint.accept().await {
                    drop(spawn_local(echo(connection)));
                }
            };
            let stopping = async {
                let _stopped = stopped.recv().await;
            };
            let mut accepting = core::pin::pin!(accepting);
            let mut stopping = core::pin::pin!(stopping);
            core::future::poll_fn(|cx| {
                if stopping.as_mut().poll(cx).is_ready() || accepting.as_mut().poll(cx).is_ready() {
                    return core::task::Poll::Ready(());
                }
                core::task::Poll::Pending
            })
            .await;
            endpoint.close(0).await.unwrap();
        });
        (
            address_of,
            stop,
            task.unwrap_or_else(|_| panic!("the worker takes the task")),
        )
    }

    /// Runs `test` in the root of a runtime with two local workers, the endpoints of a group of
    /// two workers with `places` places, and the client in the root. Worker 1 binds the address
    /// first, and the client connects to it. Then worker 0 binds the same address, and takes each
    /// later datagram. Gives the counts of each worker at the end.
    fn with_two_workers<F: Future<Output = ()>>(
        places: usize,
        test: impl FnOnce(Connection<UdpSocket>, Handle) -> F,
    ) -> [Forwards; 2] {
        let runtime = Runtime::builder().local_workers(2).build().unwrap();
        let mut handle = runtime.handle().unwrap();
        let workers = Workers::new(
            NonZeroUsize::new(2).unwrap(),
            NonZeroUsize::new(places).unwrap(),
            &budget(),
        )
        .unwrap();
        let (client_config, server_config) = quic_api::configs();
        let make = listeners(&server_config);
        let reports = runtime
            .block_on(async {
                let (mut address_of, first_stop, first) = serve(&mut handle, 1, loopback(), make.clone(), &workers);
                let address = address_of.recv().await.unwrap();
                let client = Endpoint::<UdpSocket>::client(
                    Socket::bind(loopback(), UdpOptions::default()).await.unwrap(),
                    pools(),
                )
                .unwrap();
                let connection = connect(&client, address, &client_config).await;
                assert_eq!(request(&connection, b"ping").await, b"ping");
                let (mut second_bound, second_stop, second) = serve(&mut handle, 0, address, make, &workers);
                assert_eq!(second_bound.recv().await.unwrap(), address);
                test(connection, handle).await;
                client.close(0).await.unwrap();
                for (stop, task) in [(first_stop, first), (second_stop, second)] {
                    stop.send(()).unwrap();
                    task.join().await;
                }
                [workers.report(0).unwrap(), workers.report(1).unwrap()]
            })
            .unwrap_or_else(|_| panic!("the root of the test ended"));
        assert!(
            !runtime.shutdown().expired(),
            "each operation ended in the grace period"
        );
        reports
    }

    #[test]
    fn a_datagram_that_reaches_another_worker_goes_to_the_worker_of_its_connection() {
        let [second, first] = with_two_workers(16, |connection, _| async move {
            // Each datagram of the client now reaches worker 0, and its connection is on worker 1.
            let bytes: Vec<u8> = (0..256 * 1024)
                .map(|at: usize| u8::try_from(at % 251).unwrap())
                .collect();
            assert_eq!(request(&connection, &bytes).await, bytes);
        });
        assert!(second.forwarded > 0, "{second:?}");
        assert_eq!((second.dropped, second.misrouted), (0, 0), "{second:?}");
        assert_eq!(
            first,
            Forwards::default(),
            "the worker of the connection forwards nothing"
        );
    }

    #[test]
    fn a_full_forward_queue_drops_and_counts_each_region_and_the_connection_recovers() {
        let [second, _] = with_two_workers(2, |connection, mut handle| async move {
            // Worker 1, the worker of the connection, stops until the release, so its queue of two
            // places fills.
            let (release, held) = mpsc::channel::<()>();
            let blocked = handle.spawn_on(WorkerId::new(1), move || async move {
                assert!(held.recv().is_err());
            });
            let bytes: Vec<u8> = (0..256 * 1024)
                .map(|at: usize| u8::try_from(at % 251).unwrap())
                .collect();
            let answer = async {
                let answer = request(&connection, &bytes).await;
                assert_eq!(answer, bytes);
            };
            let releasing = async {
                rsasync::task::timer(Clock.deadline(core::time::Duration::from_millis(200)))
                    .unwrap()
                    .await
                    .unwrap();
                drop(release);
            };
            core::future::join!(answer, releasing).await;
            drop(blocked);
        });
        assert!(second.dropped > 0, "{second:?}");
        assert!(second.forwarded > 0, "{second:?}");
    }
}

#[cfg(target_os = "linux")]
mod server {
    use rsasync::runtime::Runtime;
    use rsnetwork::drive::{Error, Kind};
    use rsnetwork_rsasync::quic::Server;

    use super::*;

    /// The local workers of the server.
    const WORKERS: u32 = 4;

    #[test]
    fn a_client_that_rebinds_reaches_another_worker_and_its_connection_goes_on_at_its_own_worker() {
        let runtime = Runtime::builder().local_workers(WORKERS).build().unwrap();
        let mut handle = runtime.handle().unwrap();
        runtime
            .block_on(async move {
                let (client_config, server_config) = quic_api::configs();
                let options = UdpOptions::default();
                let server = Server::serve(
                    &mut handle,
                    loopback(),
                    options,
                    pools(),
                    listeners(&server_config),
                    echo,
                )
                .await
                .unwrap();
                let client = Endpoint::<UdpSocket>::client(bound(loopback()).await, pools()).unwrap();
                let connection = connect(&client, server.local_addr(), &client_config).await;
                assert_eq!(request(&connection, b"before").await, b"before");
                let forwarded = || {
                    (0..WORKERS as usize)
                        .map(|worker| server.forwards(worker).unwrap().forwarded)
                        .sum::<u64>()
                };
                // The kernel gives each new port of the client to a worker by a hash of the
                // addresses: another worker 3 times in 4. So 32 moves all reach the worker of the
                // connection with a chance of 2^-64.
                let mut moves = 0;
                while forwarded() == 0 {
                    moves += 1;
                    assert!(
                        moves <= 32,
                        "each new port of the client reached the worker of its connection"
                    );
                    within(connection.spare_id()).await.unwrap();
                    client.rebind(bound(loopback()).await).unwrap();
                    assert_eq!(request(&connection, b"after a move").await, b"after a move");
                }
                for worker in 0..WORKERS as usize {
                    let forwards = server.forwards(worker).unwrap();
                    assert_eq!((forwards.dropped, forwards.misrouted), (0, 0), "{forwards:?}");
                }
                drop(connection);
                client.close(0).await.unwrap();
                server.close(0).await;
            })
            .unwrap_or_else(|_| panic!("the root of the test ended"));
        assert!(
            !runtime.shutdown().expired(),
            "each operation ended in the grace period"
        );
    }

    #[test]
    fn a_server_whose_worker_cannot_make_its_listener_serves_on_no_worker() {
        let runtime = Runtime::builder().local_workers(WORKERS).build().unwrap();
        let mut handle = runtime.handle().unwrap();
        runtime
            .block_on(async move {
                let (_, server_config) = quic_api::configs();
                let make = listeners(&server_config);
                let refusing = move |worker| {
                    if worker == 2 {
                        Err(Error::new(Kind::Overload, "no room for the listener of worker 2"))
                    } else {
                        make(worker)
                    }
                };
                let options = UdpOptions::default();
                let refused = Server::serve(&mut handle, loopback(), options, pools(), refusing, echo).await;
                assert_eq!(refused.map(|_| ()).unwrap_err().kind(), Kind::Overload);
            })
            .unwrap_or_else(|_| panic!("the root of the test ended"));
        assert!(
            !runtime.shutdown().expired(),
            "each operation ended in the grace period"
        );
    }
}
