//! What the tests of the rsasync binding share: limits, TLS configurations from the certificates of
//! `tests/tls`, the helpers of each mode (`local` and `movable`, with the same names), and a proxy
//! that forwards whole TLS records.
//!
//! [`each_mode!`] writes each case one time for each mode: in a module `local` and in a module
//! `movable`, where `mode` names the helpers of that mode.

use core::alloc::Layout;
use core::future::poll_fn;
use core::net::SocketAddr;
use core::num::{NonZeroU32, NonZeroUsize};
use core::pin::Pin;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::Poll;
use core::time::Duration;
use std::io::{Read as _, Write as _};
use std::net::{Shutdown, TcpStream};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver};
use std::thread;

#[cfg(target_os = "linux")]
use rsasync::driver::Backend;
use rsasync::driver::TcpOptions;
use rsasync::event::Event;
use rsasync::runtime::{Builder, ReceiveBuffers, Runtime};
use rsnetwork::client::{self};
use rsnetwork::host::Pools;
use rsnetwork::server::{self};
use rsnetwork::tls::{
    CertificateDer, ClientConfig, ClientOptions, Entropy, Identity, PrivateKeyDer, RECORD_BYTES_MAX, Resumption,
    ServerConfig, ServerOptions, Trust,
};
use rsnetwork_rsasync::client::{Http1, Http2};
use rsnetwork_rsasync::server::Http;
#[cfg(any(target_os = "linux", target_arch = "aarch64"))]
use rsnetwork_rsasync::server::{AnyExchange, Http3Listener};
use rsnetwork_rsasync::{Clock, Tcp};

#[path = "../../../tests/binding/mod.rs"]
mod common;
pub(crate) use common::*;

#[cfg(any(target_os = "linux", target_arch = "aarch64"))]
pub(crate) mod datagrams;

/// The Tower service returns the native request body, with its trailers.
#[cfg(feature = "tower")]
#[derive(Clone, Debug)]
pub(crate) struct Echo;

#[cfg(feature = "tower")]
impl<B> rsnetwork::tower::Service<rsnetwork::http::Request<B>> for Echo {
    type Response = rsnetwork::http::Response<B>;
    type Error = rsnetwork::drive::Error;
    type Future = core::future::Ready<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _: &mut core::task::Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: rsnetwork::http::Request<B>) -> Self::Future {
        core::future::ready(Ok(Self::Response::new(request.into_body())))
    }
}

/// The backend that the kernel of this host permits: io_uring, or epoll where the setting
/// `kernel.io_uring_disabled` turns io_uring off.
#[cfg(target_os = "linux")]
pub(crate) fn permitted_backend() -> Backend {
    match std::fs::read_to_string("/proc/sys/kernel/io_uring_disabled") {
        Ok(setting) if setting.trim() == "2" => Backend::Epoll,
        _ => Backend::IoUring,
    }
}

/// The receive buffers of each worker: 64 buffers that each hold a whole TLS record, so a record
/// is in at most two buffers.
pub(crate) fn receive_buffers() -> ReceiveBuffers {
    ReceiveBuffers::new(NonZeroU32::new(64).unwrap(), Layout::array::<u8>(17 * 1024).unwrap())
}

/// The regions that TLS seals its records into: 16 slots of one record for each worker.
pub(crate) fn pools() -> Pools {
    Pools::new(
        &budget(),
        NonZeroU32::new(16).unwrap(),
        Layout::array::<u8>(RECORD_BYTES_MAX).unwrap(),
    )
}

pub(crate) fn server_config() -> ServerConfig {
    server_with(&[b"h2", b"http/1.1"])
}

pub(crate) fn server_with(protocols: &[&[u8]]) -> ServerConfig {
    server_as(SERVER, protocols)
}

/// A server configuration with the certificate and the key of `identity`.
pub(crate) fn server_as((chain, key): (&[u8], &[u8]), protocols: &[&[u8]]) -> ServerConfig {
    ServerConfig::new(ServerOptions {
        profile: Default::default(),
        identity: Identity {
            chain: vec![CertificateDer::from(chain.to_vec())],
            key: PrivateKeyDer::try_from(key.to_vec()).unwrap(),
        },
        client_roots: None,
        protocols,
        resumption: Resumption::Off,
        budget: &budget(),
        clock: Arc::new(At),
        entropy: Entropy::System,
        diagnostics: Default::default(),
    })
    .unwrap()
}

/// A client configuration with ALPN `http/1.1`, which the server selects.
pub(crate) fn client_config() -> ClientConfig {
    client_with(&[b"http/1.1"])
}

pub(crate) fn client_with(protocols: &[&[u8]]) -> ClientConfig {
    client_trust(Trust::Roots(&[CertificateDer::from(CA.to_vec())]), protocols)
}

pub(crate) fn client_trust(trust: Trust<'_>, protocols: &[&[u8]]) -> ClientConfig {
    ClientConfig::new(ClientOptions {
        profile: Default::default(),
        trust,
        identity: None,
        protocols,
        resumption: Resumption::Off,
        budget: &budget(),
        clock: Arc::new(At),
        entropy: Entropy::System,
        diagnostics: Default::default(),
    })
    .unwrap()
}

/// An HTTP/2 client of the core over `transport`, on the clock of the binding: with prior
/// knowledge over TCP, and with ALPN `h2` over TLS.
pub(crate) fn core_h2_client(transport: Transport) -> client::Http2 {
    match transport {
        Transport::Plain => client::Http2::plain(CLIENT, Clock.domain(), &budget()).unwrap(),
        Transport::Tls => client::Http2::tls(
            &client_with(&[b"h2"]),
            "server.test",
            (CLIENT, TLS),
            Clock.domain(),
            &budget(),
        )
        .unwrap(),
    }
}

/// A count that the tasks of each worker raise, and that a task waits for.
pub(crate) struct Count {
    pub(crate) count: AtomicUsize,
    raised: Event,
}

impl Count {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            count: AtomicUsize::new(0),
            raised: Event::new(),
        })
    }

    /// Adds one to the count, and gives the new count.
    pub(crate) fn raise(&self) -> usize {
        let count = self.count.fetch_add(1, Ordering::SeqCst) + 1;
        self.raised.notify_all();
        count
    }

    /// Waits until the count is `count` or more.
    pub(crate) async fn reach(&self, count: usize) {
        loop {
            // The wait counts from its call, so a raise after the check ends it.
            let raised = self.raised.wait();
            if self.count.load(Ordering::SeqCst) >= count {
                return;
            }
            raised.await;
        }
    }
}

/// Region `index` of a sequence of `size` bytes: each region has bytes of its own, so a byte out
/// of its order or sent two times changes the sequence.
pub(crate) fn region(index: usize, size: usize) -> Vec<u8> {
    (0..size)
        .map(|byte| u8::try_from((index * 31 + byte) % 251).unwrap())
        .collect()
}

/// Forwards each whole record of `from` to `to` at once, until the end of `from`. In a cut and
/// in a reset, an alert record waits until the next record, so the last record, `close_notify`,
/// does not go. Gives the size of the last record.
fn forward(mut from: TcpStream, mut to: TcpStream, last: Last, resets: Option<&Receiver<()>>) -> Option<usize> {
    let (mut pending, mut held, mut size): (Vec<u8>, Option<Vec<u8>>, _) = (Vec::new(), None, None);
    let mut bytes = [0; 64 * 1024];
    loop {
        match from.read(&mut bytes) {
            Ok(0) | Err(_) => break,
            Ok(count) => pending.extend_from_slice(&bytes[..count]),
        }
        while let [_, _, _, high, low, ..] = pending[..] {
            let end = 5 + usize::from(u16::from_be_bytes([high, low]));
            if pending.len() < end {
                break;
            }
            let record: Vec<u8> = pending.drain(..end).collect();
            size = Some(record.len());
            let before = held.take();
            let wait = last != Last::Forward && record.len() == ALERT_RECORD;
            let sent = before
                .iter()
                .chain((!wait).then_some(&record))
                .try_for_each(|bytes| to.write_all(bytes));
            if sent.is_err() {
                return size;
            }
            if wait {
                held = Some(record);
            }
        }
    }
    match last {
        Last::Forward | Last::Cut => drop(to.shutdown(Shutdown::Write)),
        Last::Reset => {
            let resets = resets.expect("the server side can reset");
            resets.recv_timeout(PATIENCE).expect("the test resets the client");
            to.set_linger(Some(Duration::ZERO)).unwrap();
            // The other direction holds a second handle of the socket: its read ends, so it drops
            // the handle, and the close of the last handle resets the connection.
            drop(to.shutdown(Shutdown::Read));
        }
    }
    size
}

/// The output of `future`, which must come before [`PATIENCE`].
pub(crate) async fn within<F: Future>(future: F) -> F::Output {
    let mut future = core::pin::pin!(future);
    let mut timer = rsasync::task::timer(Clock.deadline(PATIENCE)).unwrap();
    poll_fn(|cx| {
        if let Poll::Ready(output) = future.as_mut().poll(cx) {
            return Poll::Ready(output);
        }
        assert!(
            Pin::new(&mut timer).poll(cx).is_pending(),
            "the call waited past the patience"
        );
        Poll::Pending
    })
    .await
}

/// A local task that blocks the worker that it runs on until the drop of this value.
pub(crate) struct Blocked {
    _release: mpsc::Sender<()>,
}

/// Moves the task to the other worker: it blocks this worker with a local task, and wakes the
/// task from another thread, so the idle worker takes it. The worker stays blocked until the drop
/// of the result.
pub(crate) async fn leave() -> Blocked {
    let from = thread::current().id();
    let (release, blocked) = mpsc::channel::<()>();
    let mut blocked = Some(blocked);
    poll_fn(|cx| {
        if thread::current().id() != from {
            return Poll::Ready(());
        }
        if let Some(blocked) = blocked.take() {
            let waker = cx.waker().clone();
            let blocker = rsasync::task::spawn_local(async move {
                thread::spawn(move || waker.wake());
                // The drop of the sender ends the wait, with an error.
                assert!(blocked.recv().is_err());
            });
            drop(blocker.unwrap());
        }
        Poll::Pending
    })
    .await;
    Blocked { _release: release }
}

/// The output of `task`, which completes.
pub(crate) async fn join<T>(task: rsasync::task::JoinHandle<T>) -> T {
    match task.join().await {
        rsasync::task::Outcome::Completed(output) => output,
        _ => panic!("the task did not complete"),
    }
}

/// A client of the binding over `transport` on `stream`.
pub(crate) fn client<S: Tcp>(transport: Transport, stream: S) -> Http1<S> {
    Http1::new(core_client(transport), stream, pools()).unwrap()
}

/// A server of the binding over `transport` on `stream`.
pub(crate) fn server<S: Tcp>(transport: Transport, stream: S) -> Http<S> {
    Http::new(core_server(transport), stream, pools()).unwrap()
}

/// The address of a listener on a free loopback port.
const LOOPBACK: SocketAddr = SocketAddr::new(core::net::IpAddr::V4(core::net::Ipv4Addr::LOCALHOST), 0);

/// The movable workers of a runtime of the movable cases.
const MOVABLE_WORKERS: u32 = 2;

/// Writes each item one time in a module `local` and one time in a module `movable`. In each one,
/// `mode` names the helpers of that mode, and `super::*` the items of the test file.
macro_rules! each_mode {
    ($($item:item)*) => {
        mod local {
            use super::*;
            use crate::support::local as mode;
            $($item)*
        }
        mod movable {
            use super::*;
            use crate::support::movable as mode;
            $($item)*
        }
    };
}

/// The helpers of a mode that have the same text in both: the stream, the listener, and the
/// connections of the binding on them.
macro_rules! streams {
    ($mode:ident) => {
        /// The TCP stream of the mode.
        pub(crate) type Tcp = rsasync::$mode::TcpStream;
        /// The UDP socket of the mode.
        pub(crate) type Udp = rsasync::$mode::UdpSocket;
        /// The TCP listener of the mode.
        pub(crate) type Listener = rsasync::$mode::TcpListener;

        /// A TCP stream connected to `address`, with `options`.
        pub(crate) async fn connect_with(address: SocketAddr, options: TcpOptions) -> Tcp {
            Tcp::connect(address, options).unwrap().await.unwrap().unwrap()
        }

        /// A TCP stream connected to `address`.
        pub(crate) async fn connect(address: SocketAddr) -> Tcp {
            connect_with(address, TcpOptions::default()).await
        }

        /// A listener with `options` on a free loopback port, and its address.
        pub(crate) async fn listener_with(options: TcpOptions) -> (Listener, SocketAddr) {
            let listener = Listener::bind(super::LOOPBACK, options)
                .unwrap()
                .await
                .unwrap()
                .unwrap();
            let address = listener.local_addr();
            (listener, address)
        }

        /// A listener on a free loopback port, and its address.
        pub(crate) async fn listener() -> (Listener, SocketAddr) {
            listener_with(TcpOptions::default()).await
        }

        /// The next connection of `listener`.
        pub(crate) async fn accept(listener: &mut Listener) -> Tcp {
            listener.accept().unwrap().await.unwrap().unwrap().0
        }

        /// A client of the binding over `transport`, connected to `address`.
        pub(crate) async fn client(transport: Transport, address: SocketAddr) -> Http1<Tcp> {
            super::client(transport, connect(address).await)
        }

        /// A server of the binding over `transport` on the next connection of `listener`.
        pub(crate) async fn server(transport: Transport, listener: &mut Listener) -> Http<Tcp> {
            super::server(transport, accept(listener).await)
        }

        /// A server of the binding that serves HTTP/2 over `transport`, on the next connection
        /// of `listener`.
        pub(crate) async fn h2_server(transport: Transport, listener: &mut Listener) -> Http<Tcp> {
            Http::new(core_h2_server(transport), accept(listener).await, pools()).unwrap()
        }

        /// An HTTP/2 client of the binding over `transport`, connected to `address`.
        pub(crate) async fn h2_client(transport: Transport, address: SocketAddr) -> Http2<Tcp> {
            Http2::new(core_h2_client(transport), connect(address).await, pools()).unwrap()
        }
    };
}

/// The helpers of the local mode: each case runs in the root of `Runtime::block_on`, which owns a
/// driver of its own, and its servers on one local worker.
pub(crate) mod local {
    use super::*;

    streams!(local);

    /// The server of the mode.
    pub(crate) type Server = rsnetwork_rsasync::local::Server;
    use rsnetwork_rsasync::local::Accept;

    /// Runs `test` in the root of `Runtime::block_on`, with the receive buffers of
    /// [`receive_buffers`]. The shutdown of the runtime finds no operation that still runs at the
    /// end of its grace period.
    pub(crate) fn run<F: Future>(test: impl FnOnce() -> F) -> F::Output {
        let runtime = Runtime::builder()
            .receive_buffers(Some(receive_buffers()))
            .build()
            .unwrap();
        let output = runtime
            .block_on(test())
            .unwrap_or_else(|_| panic!("the root of the test ended"));
        assert!(
            !runtime.shutdown().expired(),
            "each operation ended in the grace period"
        );
        output
    }

    /// Spawns `future` on the owner of this thread.
    pub(crate) fn spawn<F: Future + 'static>(future: F) -> rsasync::task::JoinHandle<F::Output> {
        rsasync::task::spawn_local(future).unwrap_or_else(|_| panic!("the owner has a free task slot"))
    }

    /// The builder of [`runtime`], for a case that sets a limit of its runtime.
    pub(crate) fn builder() -> Builder {
        Runtime::builder()
            .local_workers(1)
            .receive_buffers(Some(receive_buffers()))
    }

    /// A runtime with one local worker for a server.
    pub(crate) fn runtime() -> Runtime {
        builder().build().unwrap()
    }

    /// A plain server on `runtime` with `handler`, at most `connections` at a time.
    pub(crate) fn serve<H, F>(runtime: &Runtime, connections: NonZeroUsize, handler: H) -> Server
    where
        H: Fn(rsnetwork_rsasync::server::Exchange<Tcp>) -> F + Clone + Send + 'static,
        F: Future<Output = Result<(), rsnetwork::drive::Error>> + 'static,
    {
        serve_with(runtime, connections, || Ok(core_server(Transport::Plain)), handler)
    }

    /// A server on `runtime` with the servers of the core of `make` and with `handler`, at most
    /// `connections` at a time.
    pub(crate) fn serve_with<M, H, F>(runtime: &Runtime, connections: NonZeroUsize, make: M, handler: H) -> Server
    where
        M: Fn() -> Result<server::Http, rsnetwork::drive::Error> + Clone + Send + 'static,
        H: Fn(rsnetwork_rsasync::server::Exchange<Tcp>) -> F + Clone + Send + 'static,
        F: Future<Output = Result<(), rsnetwork::drive::Error>> + 'static,
    {
        let mut handle = runtime.handle().unwrap();
        let serve = Server::serve(&mut handle, LOOPBACK, Accept::new(connections), pools(), make, handler);
        runtime.block_on(serve).unwrap().unwrap()
    }

    #[cfg(any(target_os = "linux", target_arch = "aarch64"))]
    pub(crate) fn serve_all<M, H, F>(http3: Http3Listener<M>, handler: H) -> (Runtime, Server)
    where
        M: Fn(u64) -> Result<rsnetwork::quic::Endpoint, rsnetwork::drive::Error> + Clone + Send + 'static,
        H: Fn(AnyExchange<Tcp>) -> F + Clone + Send + 'static,
        F: Future<Output = Result<(), rsnetwork::drive::Error>> + 'static,
    {
        let runtime = builder().local_workers(2).build().unwrap();
        let mut handle = runtime.handle().unwrap();
        let accept = Accept::new(NonZeroUsize::new(4).unwrap());
        let make = || Ok(core_server(Transport::Tls));
        let serve = Server::serve_all(&mut handle, LOOPBACK, accept, pools(), make, http3, handler);
        let server = on(&runtime, serve).unwrap();
        (runtime, server)
    }

    /// Runs `test` on `runtime`, in the root of its `block_on`.
    pub(crate) fn on<F: Future>(runtime: &Runtime, test: F) -> F::Output {
        runtime
            .block_on(test)
            .unwrap_or_else(|_| panic!("the root of the test ended"))
    }
}

/// The helpers of the movable mode: each case runs in a movable task of a runtime with
/// [`MOVABLE_WORKERS`] movable workers, and its servers in the movable pool.
pub(crate) mod movable {
    use super::*;

    streams!(movable);

    /// The server of the mode.
    pub(crate) type Server = rsnetwork_rsasync::movable::Server;

    /// The builder of [`runtime`], for a case that sets a limit of its runtime.
    pub(crate) fn builder() -> Builder {
        Runtime::builder()
            .movable_workers(MOVABLE_WORKERS)
            .receive_buffers(Some(receive_buffers()))
    }

    /// A runtime with the movable workers of the cases.
    pub(crate) fn runtime() -> Runtime {
        builder().build().unwrap()
    }

    /// Runs `test` in a movable task of [`runtime`], as [`local::run`] does.
    pub(crate) fn run<F>(test: impl FnOnce() -> F) -> F::Output
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let runtime = runtime();
        let output = runtime
            .block_on(async { join(spawn(test())).await })
            .unwrap_or_else(|_| panic!("the root of the test ended"));
        assert!(
            !runtime.shutdown().expired(),
            "each operation ended in the grace period"
        );
        output
    }

    /// Spawns `future` in the movable pool of the runtime of this thread.
    pub(crate) fn spawn<F>(future: F) -> rsasync::task::JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        rsasync::task::spawn_movable(future).unwrap_or_else(|_| panic!("the pool has a free task slot"))
    }

    /// A plain server on `runtime` with `handler`, at most `connections` at a time.
    pub(crate) fn serve<H, F>(runtime: &Runtime, connections: NonZeroUsize, handler: H) -> Server
    where
        H: Fn(rsnetwork_rsasync::server::Exchange<Tcp>) -> F + Clone + Send + 'static,
        F: Future<Output = Result<(), rsnetwork::drive::Error>> + Send + 'static,
    {
        serve_with(runtime, connections, || Ok(core_server(Transport::Plain)), handler)
    }

    /// A server on `runtime` with the servers of the core of `make` and with `handler`, at most
    /// `connections` at a time.
    pub(crate) fn serve_with<M, H, F>(runtime: &Runtime, connections: NonZeroUsize, make: M, handler: H) -> Server
    where
        M: FnMut() -> Result<server::Http, rsnetwork::drive::Error> + Send + 'static,
        H: Fn(rsnetwork_rsasync::server::Exchange<Tcp>) -> F + Clone + Send + 'static,
        F: Future<Output = Result<(), rsnetwork::drive::Error>> + Send + 'static,
    {
        runtime
            .block_on(async move {
                let (listener, _) = listener().await;
                Server::serve(listener, connections, pools(), make, handler).unwrap()
            })
            .unwrap()
    }

    /// A listener on a loopback port that is free for UDP too. The kernel gives a port that is free
    /// for TCP only: another test can hold the UDP port of the same number.
    #[cfg(any(target_os = "linux", target_arch = "aarch64"))]
    async fn shared_listener() -> Listener {
        for _ in 0..16 {
            let (listener, address) = listener().await;
            if std::net::UdpSocket::bind(address).is_ok() {
                return listener;
            }
        }
        panic!("no TCP port of 16 had a free UDP port of the same number");
    }

    #[cfg(any(target_os = "linux", target_arch = "aarch64"))]
    pub(crate) fn serve_all<M, H, F>(http3: Http3Listener<M>, handler: H) -> (Runtime, Server)
    where
        M: Fn(u64) -> Result<rsnetwork::quic::Endpoint, rsnetwork::drive::Error>,
        H: Fn(AnyExchange<Tcp>) -> F + Clone + Send + 'static,
        F: Future<Output = Result<(), rsnetwork::drive::Error>> + Send + 'static,
    {
        let runtime = runtime();
        let server = runtime
            .block_on(async move {
                let listener = shared_listener().await;
                let make = || Ok(core_server(Transport::Tls));
                Server::serve_all(listener, NonZeroUsize::new(4).unwrap(), pools(), make, http3, handler)
                    .await
                    .unwrap()
            })
            .unwrap();
        (runtime, server)
    }

    /// Runs `test` on `runtime`, in a movable task.
    pub(crate) fn on<F>(runtime: &Runtime, test: F) -> F::Output
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        runtime
            .block_on(async { join(spawn(test)).await })
            .unwrap_or_else(|_| panic!("the root of the test ended"))
    }
}
