//! What the tests of the rsasync binding share: limits, TLS configurations from the certificates of
//! `tests/tls`, the helpers of each mode (`local` and `movable`, with the same names), and a proxy
//! that forwards whole TLS records.
//!
//! [`each_mode!`] writes each case one time for each mode: in a module `local` and in a module
//! `movable`, where `mode` names the helpers of that mode.

use core::alloc::Layout;
use core::future::poll_fn;
use core::net::SocketAddr;
use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use core::pin::Pin;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::Poll;
use core::time::Duration;
use std::io::{ErrorKind, Read as _, Write as _};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::{self, JoinHandle};

use rsasync::driver::TcpOptions;
use rsasync::event::Event;
use rsasync::runtime::{ReceiveBuffers, Runtime};
use rsnetwork::body::Collect;
use rsnetwork::capacity::Budget;
use rsnetwork::client::{self, Request};
use rsnetwork::drive::TurnLimits;
use rsnetwork::h1::{self, BodyLimits};
use rsnetwork::h2;
use rsnetwork::host::Pools;
use rsnetwork::server::{self, Linger, Response};
use rsnetwork::tls::{
    self, CertificateDer, ClientConfig, ClientOptions, Entropy, Identity, PrivateKeyDer, RECORD_BYTES_MAX, Resumption,
    ServerConfig, ServerOptions, TimeProvider, UnixTime,
};
use rsnetwork::value::{Authority, Method, Status, Target};
use rsnetwork_rsasync::client::{Http1, Http2};
use rsnetwork_rsasync::server::Http;
use rsnetwork_rsasync::{Clock, Tcp};

const CA: &[u8] = include_bytes!("../../../tests/tls/ca.der");
const SERVER: (&[u8], &[u8]) = (
    include_bytes!("../../../tests/tls/server.der"),
    include_bytes!("../../../tests/tls/server.key.der"),
);

/// 2027-01-01, inside the validity of each test certificate.
const VALID: u64 = 1_798_761_600;

/// The bytes of a TLS 1.3 alert record: its header, the alert, the content type, and the tag.
pub(crate) const ALERT_RECORD: usize = 5 + 2 + 1 + 16;

/// The longest that a test waits for a peer.
pub(crate) const PATIENCE: Duration = Duration::from_secs(10);

pub(crate) const HEAD: h1::Limits = h1::Limits {
    head_bytes: 1024,
    fields: 16,
    name_bytes: 64,
    value_bytes: 256,
};

/// A drain of 64 bytes: the rest of a body within it drains, and a longer rest closes.
pub(crate) const BODY: BodyLimits = BodyLimits {
    body_bytes: 1 << 26,
    drain_bytes: 64,
    extension_bytes: 64,
    trailer_bytes: 256,
    trailer_fields: 4,
};

/// The HTTP/2 limits: at most 8 streams at a time.
pub(crate) const H2: h2::Limits = h2::Limits {
    settings: h2::Settings {
        max_concurrent_streams: 8,
        max_header_list_size: 4096,
        ..h2::Settings::INITIAL
    },
    work: 64 * 1024,
    encoder_table_bytes: 4096,
    connection_window: 1 << 20,
};

pub(crate) const TURN: TurnLimits = TurnLimits {
    bytes: 1 << 20,
    frames: 1 << 10,
    visits: 1 << 12,
};

pub(crate) const QUEUE: NonZeroUsize = NonZeroUsize::new(32).unwrap();

/// The time that a server waits for a request head, also over TLS.
pub(crate) const HEAD_TIMEOUT: Duration = Duration::from_millis(300);

/// The linger of a server: at most this time and 1000 bytes.
pub(crate) const LINGER: Linger = Linger {
    time: Duration::from_millis(300),
    bytes: 1000,
};

pub(crate) const TLS: tls::Limits = tls::Limits {
    input_bytes: 32 * 1024,
    key_records_max: u64::MAX,
    turn: TURN,
};

/// TCP, or TLS 1.3 to `server.test`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Transport {
    Plain,
    Tls,
}

/// A wall clock that stays at one time, inside the validity of each certificate.
#[derive(Debug)]
struct At;

impl TimeProvider for At {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::from_secs(VALID)))
    }
}

pub(crate) fn budget() -> Budget {
    Budget::new(NonZeroU64::new(1 << 28).unwrap())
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
    let (chain, key) = SERVER;
    ServerConfig::new(ServerOptions {
        identity: Identity {
            chain: vec![CertificateDer::from(chain.to_vec())],
            key: PrivateKeyDer::try_from(key.to_vec()).unwrap(),
        },
        client_roots: None,
        protocols: &[b"h2", b"http/1.1"],
        resumption: Resumption::Off,
        budget: &budget(),
        clock: Arc::new(At),
        entropy: Entropy::System,
    })
    .unwrap()
}

/// A client configuration with ALPN `http/1.1`, which the server selects.
pub(crate) fn client_config() -> ClientConfig {
    client_with(&[b"http/1.1"])
}

fn client_with(protocols: &[&[u8]]) -> ClientConfig {
    ClientConfig::new(ClientOptions {
        roots: &[CertificateDer::from(CA.to_vec())],
        identity: None,
        protocols,
        resumption: Resumption::Off,
        budget: &budget(),
        clock: Arc::new(At),
        entropy: Entropy::System,
    })
    .unwrap()
}

/// A client of the core over `transport`, on the clock of the binding.
pub(crate) fn core_client(transport: Transport) -> client::Http1 {
    match transport {
        Transport::Plain => client::Http1::plain(CLIENT, Clock.domain(), &budget()).unwrap(),
        Transport::Tls => client::Http1::tls(
            &client_config(),
            "server.test",
            (CLIENT, TLS),
            Clock.domain(),
            &budget(),
        )
        .unwrap(),
    }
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

/// A server of the core over `transport` that serves HTTP/2: with prior knowledge over TCP, and
/// when ALPN selects `h2` over TLS.
pub(crate) fn core_h2_server(transport: Transport) -> server::Http {
    let limits = server::Limits {
        cleartext: server::Cleartext::Http2,
        ..server_limits()
    };
    match transport {
        Transport::Plain => server::Http::plain(limits, Clock.domain(), &budget()).unwrap(),
        Transport::Tls => server::Http::tls(&server_config(), (limits, TLS), Clock.domain(), &budget()).unwrap(),
    }
}

/// The limits of a client of the tests.
pub(crate) const CLIENT: client::Limits = client::Limits {
    head: HEAD,
    h2: H2,
    body: BODY,
    turn: TURN,
    queue: QUEUE,
};

/// The limits of a server of the tests.
pub(crate) fn server_limits() -> server::Limits {
    server::Limits {
        head: HEAD,
        h2: H2,
        body: BODY,
        turn: TURN,
        queue: QUEUE,
        head_timeout: Some(HEAD_TIMEOUT),
        linger: LINGER,
        cleartext: server::Cleartext::Http1,
    }
}

/// A server of the core over `transport`, on the clock of the binding.
pub(crate) fn core_server(transport: Transport) -> server::Http {
    let limits = server_limits();
    match transport {
        Transport::Plain => server::Http::plain(limits, Clock.domain(), &budget()).unwrap(),
        Transport::Tls => server::Http::tls(&server_config(), (limits, TLS), Clock.domain(), &budget()).unwrap(),
    }
}

pub(crate) fn get() -> Request<'static> {
    Request {
        method: Method::GET,
        target: Target::new(b"/").unwrap(),
        authority: Authority::new(b"server.test").unwrap(),
        fields: &[],
        length: Some(0),
    }
}

pub(crate) fn ok(length: Option<u64>) -> Response<'static> {
    Response {
        status: Status::new(200).unwrap(),
        fields: &[],
        length,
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

/// Polls `call` one time, and gives its output, or `None` when it waits.
pub(crate) async fn once<F: Future>(mut call: Pin<&mut F>) -> Option<F::Output> {
    poll_fn(|cx| {
        Poll::Ready(match call.as_mut().poll(cx) {
            Poll::Ready(output) => Some(output),
            Poll::Pending => None,
        })
    })
    .await
}

/// The trailer fields of a complete body, as owned pairs.
pub(crate) fn trailer_fields(collected: &Collect) -> Vec<(Vec<u8>, Vec<u8>)> {
    let Collect::Complete(Some(trailers)) = collected else {
        panic!("the body is not complete with trailers: {collected:?}");
    };
    trailers
        .fields()
        .map(|field| (field.name().to_vec(), field.value().to_vec()))
        .collect()
}

/// What a [`Proxy`] does with the last record that the server sends before the end of its stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Last {
    /// Forwards it, and then the end of the stream.
    Forward,
    /// Holds it back, and forwards the end of the stream: the stream ends before that record.
    Cut,
    /// Holds it back, and resets the connection of the client when the test says so.
    Reset,
}

/// A TCP proxy between a TLS client and a TLS server, which forwards whole records. It records
/// the size of the last record of each side before the end of its stream.
pub(crate) struct Proxy {
    pub(crate) address: SocketAddr,
    /// The test tells the proxy to reset the client, in [`Last::Reset`].
    pub(crate) reset: Sender<()>,
    task: JoinHandle<(Option<usize>, Option<usize>)>,
}

impl Proxy {
    /// A proxy to `server` that does `last` with the last record of the server.
    pub(crate) fn new(server: SocketAddr, last: Last) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (reset, resets) = mpsc::channel();
        let task = thread::spawn(move || {
            let (client, _) = listener.accept().unwrap();
            let server = TcpStream::connect(server).unwrap();
            let upstream = {
                let (from, to) = (client.try_clone().unwrap(), server.try_clone().unwrap());
                thread::spawn(move || forward(from, to, Last::Forward, None))
            };
            let downstream = forward(server, client, last, Some(&resets));
            (upstream.join().unwrap(), downstream)
        });
        Self { address, reset, task }
    }

    /// The size of the last record of the client and of the server before the end of each
    /// stream, after both ended.
    pub(crate) fn last_records(self) -> (Option<usize>, Option<usize>) {
        self.task.join().unwrap()
    }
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

/// The output of `task`, which completes.
pub(crate) async fn join<T>(task: rsasync::task::JoinHandle<T>) -> T {
    match task.join().await {
        rsasync::task::Outcome::Completed(output) => output,
        _ => panic!("the task did not complete"),
    }
}

/// Reads from `socket` until its end, and gives each byte.
pub(crate) fn read_to_end(socket: &mut TcpStream) -> Vec<u8> {
    socket.set_read_timeout(Some(PATIENCE)).unwrap();
    let mut bytes = Vec::new();
    match socket.read_to_end(&mut bytes) {
        Ok(_) => bytes,
        Err(error) if error.kind() == ErrorKind::ConnectionReset => bytes,
        Err(error) => panic!("the peer cannot read: {error}"),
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

    /// A runtime with one local worker for a server.
    pub(crate) fn runtime() -> Runtime {
        Runtime::builder()
            .local_workers(1)
            .receive_buffers(Some(receive_buffers()))
            .build()
            .unwrap()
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

    /// A runtime with the movable workers of the cases.
    pub(crate) fn runtime() -> Runtime {
        Runtime::builder()
            .movable_workers(MOVABLE_WORKERS)
            .receive_buffers(Some(receive_buffers()))
            .build()
            .unwrap()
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
