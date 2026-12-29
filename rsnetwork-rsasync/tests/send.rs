//! The send and close checks of the rsasync binding (N108 on the local workers, N109 on the
//! movable pool): a write returns when the send queue of the stream took its output, and the
//! driver sends it in order with no further call; a write that finds no room waits, and completes
//! one time; a TLS write that a full budget holds back goes on with a slot that returns (N142); a
//! reset reaches the write and the close that wait; a server that drops ends its handlers; and
//! handlers that wait with each receive buffer stop no other connection (N140). Each case runs in
//! each mode, on a runtime of its own.
// Clippy applies `allow-unwrap-in-tests` and `allow-panic-in-tests` to the helpers of a test
// outside `tests/` of the workspace root only under `cfg(test)`.
#![cfg(test)]
// A peer resets its connection with `SO_LINGER` 0.
#![feature(tcp_linger)]

#[expect(
    dead_code,
    reason = "these cases need only the limits, the configurations, and the runtime of the support"
)]
#[macro_use]
mod support;

use core::alloc::Layout;
use core::future::{pending, poll_fn};
use core::net::SocketAddr;
use core::num::{NonZeroU32, NonZeroUsize};
use core::pin::pin;
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::mpsc;
use std::task::Wake;
use std::thread;
use std::time::Instant;

use rsasync::driver::TcpOptions;
use rsasync::runtime::ReceiveBuffers;
use rsnetwork::body::Part;
use rsnetwork::buffer::{Buffer as _, Lease};
use rsnetwork::capacity::Budget;
use rsnetwork::client::Request;
use rsnetwork::drive::Kind;
use rsnetwork::host::Pools;
use rsnetwork::tls::{self, StreamLimits};
use rsnetwork::value::{Authority, Method, Target};
use rsnetwork_rsasync::Clock;
use rsnetwork_rsasync::client::Http1;
use rsnetwork_rsasync::server::Exchange;
use rsnetwork_rsasync::tls::Stream;
use support::{PATIENCE, TLS, Transport, ok, once, region, within};

const LIMITS: StreamLimits = StreamLimits {
    tls: TLS,
    queue: NonZeroUsize::new(16).unwrap(),
    handshake_timeout: Some(PATIENCE),
};

/// The kernel buffers of each socket of the cases: small, so the kernel takes only a part of the
/// output while the peer reads nothing.
const KERNEL_BUFFER: u32 = 16 * 1024;

/// Reads a request head and `length` body bytes from `socket`, and gives the body.
fn read_request(socket: &mut std::net::TcpStream, length: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut chunk = vec![0; 64 * 1024];
    loop {
        if let Some(head) = bytes.windows(4).position(|end| end == b"\r\n\r\n")
            && bytes.len() >= head + 4 + length
        {
            return bytes.split_off(head + 4);
        }
        let count = socket.read(&mut chunk).unwrap();
        assert!(count > 0, "the stream ended after {} bytes", bytes.len());
        bytes.extend_from_slice(&chunk[..count]);
    }
}

/// A request of `length` body bytes.
fn post(length: usize) -> Request<'static> {
    Request {
        method: Method::POST,
        target: Target::new(b"/").unwrap(),
        authority: Authority::new(b"server.test").unwrap(),
        fields: &[],
        length: Some(length as u64),
    }
}

/// A resource of a handler, which records its release.
struct Resource(Arc<AtomicBool>);

impl Drop for Resource {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// A waker that records its wake.
struct Woken(AtomicBool);

impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// Waits on this thread until `released`, at most [`PATIENCE`].
fn released(released: &AtomicBool) {
    let start = Instant::now();
    while !released.load(Ordering::Relaxed) {
        assert!(start.elapsed() < PATIENCE, "the handler kept its resource");
        thread::sleep(Duration::from_millis(5));
    }
}

each_mode! {
    /// A TCP stream to `address`, with a small send buffer.
    async fn connect(address: SocketAddr) -> mode::Tcp {
        let options = TcpOptions {
            send_buffer: Some(KERNEL_BUFFER),
            ..TcpOptions::default()
        };
        mode::connect_with(address, options).await
    }

    /// A TLS client stream before its handshake, on `memory` and `pools`, and the task of its server,
    /// which gives the server stream after the handshake. The server socket has a small receive buffer.
    async fn tls_connect(
        memory: &Budget,
        pools: Pools,
    ) -> (Stream<mode::Tcp>, rsasync::task::JoinHandle<Stream<mode::Tcp>>) {
        let options = TcpOptions {
            receive_buffer: Some(KERNEL_BUFFER),
            ..TcpOptions::default()
        };
        let (mut listener, address) = mode::listener_with(options).await;
        let serving = mode::spawn(async move {
            let tcp = mode::accept(&mut listener).await;
            let core = tls::Stream::accept(&support::server_config(), LIMITS, Clock.domain(), &support::budget()).unwrap();
            let mut stream = Stream::new(core, tcp, support::pools()).unwrap();
            stream.handshake().await.unwrap();
            stream
        });
        let config = support::client_config();
        let core = tls::Stream::connect(&config, "server.test", LIMITS, Clock.domain(), memory).unwrap();
        (Stream::new(core, connect(address).await, pools).unwrap(), serving)
    }

    /// A TLS client stream and its server, after their handshake.
    async fn tls_pair() -> (Stream<mode::Tcp>, Stream<mode::Tcp>) {
        tls_pair_on(&support::budget(), support::pools()).await
    }

    /// As [`tls_pair`], with a client on `memory` and `pools`.
    async fn tls_pair_on(memory: &Budget, pools: Pools) -> (Stream<mode::Tcp>, Stream<mode::Tcp>) {
        let (mut client, serving) = tls_connect(memory, pools).await;
        client.handshake().await.unwrap();
        (client, serving.await.unwrap())
    }

    /// The next `length` bytes of `stream`, each of which must come before [`PATIENCE`].
    async fn read_all(stream: &mut Stream<mode::Tcp>, length: usize) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(length);
        while bytes.len() < length {
            match within(stream.next()).await.unwrap() {
                Part::Data(data) => bytes.extend_from_slice(data.bytes()),
                Part::End(outcome) => panic!("the stream ended with {outcome:?}"),
            }
        }
        bytes
    }

    #[test]
    fn a_write_returns_when_the_queue_takes_it_and_the_driver_sends_the_rest_with_no_call() {
        // The request head and 15 regions fill the 16 places of the send queue of the stream.
        const REGIONS: usize = 15;
        const SIZE: usize = 64 * 1024;
        // Over TCP: the peer reads nothing until each write returned.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (written, resume) = mpsc::channel::<()>();
        let peer = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket.set_read_timeout(Some(PATIENCE)).unwrap();
            resume.recv_timeout(PATIENCE).unwrap();
            // The kernel took a part of the output, and holds it for the peer.
            let mut peeked = vec![0; REGIONS * SIZE];
            let waiting = socket.peek(&mut peeked).unwrap();
            (waiting, read_request(&mut socket, REGIONS * SIZE))
        });
        let peer = mode::run(move || async move {
            let mut client = Http1::new(
                support::core_client(Transport::Plain),
                connect(address).await,
                support::pools(),
            )
            .unwrap();
            client
                .send(&post(REGIONS * SIZE), Clock.deadline(PATIENCE))
                .await
                .unwrap();
            for index in 0..REGIONS {
                client.write(&Lease::from(region(index, SIZE))).await.unwrap();
            }
            written.send(()).unwrap();
            // No more call on the writer: the driver sends the rest while the runtime runs. The client
            // stays open until the peer read each byte.
            let read = within(async {
                while !peer.is_finished() {
                    rsasync::task::timer(Clock.deadline(Duration::from_millis(5)))
                        .unwrap()
                        .await
                        .unwrap();
                }
            });
            read.await;
            drop(client);
            peer
        });
        let (waiting, body) = peer.join().unwrap();
        assert!(
            waiting > 0 && waiting < REGIONS * SIZE,
            "the kernel took {waiting} bytes when each write returned"
        );
        let expected: Vec<u8> = (0..REGIONS).flat_map(|index| region(index, SIZE)).collect();
        assert!(body == expected, "the body came out of its order");

        // Over TLS: the server pauses until each write returned, and then reads with no call on the
        // client.
        mode::run(|| async {
            const RECORDS: usize = 8;
            const RECORD: usize = 16 * 1024;
            let (mut client, mut server) = tls_pair().await;
            for index in 0..RECORDS {
                client.write(&Lease::from(region(index, RECORD))).await.unwrap();
            }
            assert!(
                client.sent() < client.written(),
                "the kernel took each byte before the writes returned"
            );
            let bytes = read_all(&mut server, RECORDS * RECORD).await;
            let expected: Vec<u8> = (0..RECORDS).flat_map(|index| region(index, RECORD)).collect();
            assert!(bytes == expected, "the stream came out of its order");
            drop((client, server));
        });
    }

    #[test]
    fn a_tls_write_returns_when_the_send_queue_has_each_of_its_records_also_before_the_handshake() {
        // One write of more plaintext than the core seals ahead of the kernel: the server reads in a
        // task of its own, and the client makes no call after the write.
        mode::run(|| async {
            const LENGTH: usize = 1 << 20;
            let (mut client, mut server) = tls_pair().await;
            let reading = mode::spawn(async move { read_all(&mut server, LENGTH).await });
            client.write(&Lease::from(region(0, LENGTH))).await.unwrap();
            let bytes = within(reading).await.unwrap();
            assert!(bytes == region(0, LENGTH), "the stream came out of its order");
            drop(client);
        });
        // A write before the handshake: the client makes no other call, so the write completes the
        // handshake before it returns.
        mode::run(|| async {
            const LENGTH: usize = 4096;
            let (mut client, serving) = tls_connect(&support::budget(), support::pools()).await;
            let reading = mode::spawn(async move { read_all(&mut serving.await.unwrap(), LENGTH).await });
            client.write(&Lease::from(region(1, LENGTH))).await.unwrap();
            let bytes = within(reading).await.unwrap();
            assert!(bytes == region(1, LENGTH), "the stream came out of its order");
            drop(client);
        });
    }

    #[test]
    fn a_tls_write_that_a_full_budget_holds_back_goes_out_in_a_slot_that_returns() {
        mode::run(|| async {
            let memory = support::budget();
            let pools = Pools::new(&memory, NonZeroU32::MIN, Layout::array::<u8>(tls::RECORD_BYTES_MAX).unwrap());
            let (mut client, mut server) = tls_pair_on(&memory, pools.clone()).await;
            // Another connection of the worker has the only slot, and the budget has no unit.
            let slot = pools.with(|pool| pool.acquire().unwrap()).unwrap();
            let rest = memory.reserve(memory.available()).unwrap();
            let data = Lease::from(&b"data"[..]);
            let mut write = pin!(client.write(&data));
            // The write waits with a waker of the test, so only a wake of the write tells that it
            // can go on.
            let woken = Arc::new(Woken(AtomicBool::new(false)));
            let waker = Waker::from(Arc::clone(&woken));
            let waits = write.as_mut().poll(&mut Context::from_waker(&waker));
            assert!(waits.is_pending(), "the write found a region");
            drop(slot);
            assert!(woken.0.load(Ordering::Relaxed), "the returned slot woke no write");
            drop(rest);
            within(write).await.unwrap();
            assert_eq!(read_all(&mut server, 4).await, b"data");
        });
    }

    #[test]
    fn a_write_that_finds_no_room_waits_completes_one_time_and_gives_the_error_of_a_reset() {
        const SIZE: usize = 64 * 1024;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        // The peer reads nothing until a write waits, then reads the regions up to the one that
        // waits, and then pauses again until it resets the connection.
        let (waits, waited) = mpsc::channel::<usize>();
        let (drained, drains) = mpsc::channel::<()>();
        let (reset, resets) = mpsc::channel::<()>();
        let peer = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket.set_read_timeout(Some(PATIENCE)).unwrap();
            let regions = waited.recv_timeout(PATIENCE).unwrap();
            let body = read_request(&mut socket, regions * SIZE);
            drained.send(()).unwrap();
            resets.recv_timeout(PATIENCE).unwrap();
            support::reset_at_close(&socket);
            (regions, body)
        });
        mode::run(move || async move {
            let mut client = Http1::new(
                support::core_client(Transport::Plain),
                connect(address).await,
                support::pools(),
            )
            .unwrap();
            client.send(&post(1 << 30), Clock.deadline(PATIENCE)).await.unwrap();
            // Write until a write waits for room.
            let mut index = 0;
            loop {
                let data = Lease::from(region(index, SIZE));
                let mut write = pin!(client.write(&data));
                index += 1;
                if once(write.as_mut()).await.is_some() {
                    continue;
                }
                // The peer reads each region up to this one: the room comes back, and the write ends.
                waits.send(index).unwrap();
                within(write).await.unwrap();
                break;
            }
            // The driver sends while the peer reads: wait without a block of the thread of the runtime.
            within(async move {
                while drains.try_recv().is_err() {
                    rsasync::task::timer(Clock.deadline(Duration::from_millis(5)))
                        .unwrap()
                        .await
                        .unwrap();
                }
            })
            .await;
            // A later write waits too, and the reset of the peer ends it with an error. The kernel can
            // take more bytes before the reset arrives, so the writes go on until one fails.
            let mut reset = Some(reset);
            let error = loop {
                let data = Lease::from(region(index, SIZE));
                let mut write = pin!(client.write(&data));
                index += 1;
                let written = match once(write.as_mut()).await {
                    Some(written) => written,
                    None => {
                        if let Some(reset) = reset.take() {
                            reset.send(()).unwrap();
                        }
                        within(write).await
                    }
                };
                if let Err(error) = written {
                    break error;
                }
            };
            assert!(
                reset.is_none() && matches!(error.kind(), Kind::Partial | Kind::Uncertain),
                "{error:?} is not the error of the reset"
            );
        });
        let (regions, body) = peer.join().unwrap();
        // Each region up to the one that waited, each one time, in order.
        let expected: Vec<u8> = (0..regions).flat_map(|index| region(index, SIZE)).collect();
        assert!(
            body[..expected.len()] == expected[..],
            "a region came out of its order or two times"
        );
    }

    #[test]
    fn a_tls_close_with_ciphertext_that_waits_gives_the_error_of_a_reset_of_the_peer() {
        mode::run(|| async {
            const RECORD: usize = 16 * 1024;
            let (mut client, server) = tls_pair().await;
            // The kernel takes no more when a write waits through the timer. macOS takes more than
            // `KERNEL_BUFFER`, so no fixed number of records fills it.
            let mut full = false;
            while !full {
                let data = Lease::from(region(0, RECORD));
                let mut write = pin!(client.write(&data));
                let mut timer = pin!(rsasync::task::timer(Clock.deadline(Duration::from_millis(50))).unwrap());
                full = poll_fn(|cx| match write.as_mut().poll(cx) {
                    Poll::Ready(written) => Poll::Ready(written.map(|()| false).unwrap()),
                    Poll::Pending => timer.as_mut().poll(cx).map(|_| true),
                })
                .await;
            }
            // The server read nothing, and its drop resets the connection.
            drop(server);
            let closed = within(client.close()).await;
            assert!(closed.is_err(), "a close after the reset of the peer succeeded");
        });
    }

    #[test]
    fn a_server_or_a_close_that_drops_ends_a_handler_that_waits_for_another_future() {
        let runtime = mode::runtime();
        for close in [false, true] {
            let release = Arc::new(AtomicBool::new(false));
            let (started, starts) = mpsc::channel::<()>();
            let handler = {
                let release = Arc::clone(&release);
                move |exchange: Exchange<mode::Tcp>| {
                    let (resource, started) = (Resource(Arc::clone(&release)), started.clone());
                    async move {
                        let _held = (resource, exchange);
                        started.send(()).unwrap();
                        // A future of the application that never ends, and wakes nothing.
                        pending::<()>().await;
                        Ok(())
                    }
                }
            };
            let server = mode::serve(&runtime, NonZeroUsize::new(4).unwrap(), handler);
            let mut client = std::net::TcpStream::connect(server.local_addr()).unwrap();
            client
                .write_all(b"GET / HTTP/1.1\r\nhost: server.test\r\n\r\n")
                .unwrap();
            starts.recv_timeout(PATIENCE).unwrap();
            if close {
                // A close with a far deadline, whose future drops before the deadline.
                runtime
                    .block_on(async {
                        let mut closing = pin!(server.close(Clock.deadline(PATIENCE * 6)));
                        assert!(
                            once(closing.as_mut()).await.is_none(),
                            "the close ended with a handler that waits"
                        );
                    })
                    .unwrap();
            } else {
                drop(server);
            }
            // The runtime runs on, with no request and no wake of the application.
            released(&release);
            drop(client);
        }
        assert!(
            !runtime.shutdown().expired(),
            "each operation ended in the grace period"
        );
    }

    #[test]
    fn handlers_that_wait_with_each_receive_buffer_stop_no_other_connection() {
        // One more connection than the receive buffers of the two workers that a mode has at most.
        const CONNECTIONS: usize = 5;
        let buffers = ReceiveBuffers::new(NonZeroU32::new(2).unwrap(), Layout::array::<u8>(17 * 1024).unwrap());
        let runtime = mode::builder().receive_buffers(buffers).build().unwrap();
        // An event stream with no event: the head of its request is a view of a receive buffer.
        let handler = |mut exchange: Exchange<mode::Tcp>| async move {
            exchange.respond(&ok(None)).await?;
            pending().await
        };
        let server = mode::serve(&runtime, NonZeroUsize::new(CONNECTIONS).unwrap(), handler);
        let clients = [(); CONNECTIONS].map(|()| {
            let mut client = std::net::TcpStream::connect(server.local_addr()).unwrap();
            client.set_read_timeout(Some(PATIENCE)).unwrap();
            client
                .write_all(b"GET / HTTP/1.1\r\nhost: server.test\r\n\r\n")
                .unwrap();
            let mut status = [0; 12];
            client.read_exact(&mut status).expect("the handlers that wait stop this connection");
            assert_eq!(&status, b"HTTP/1.1 200");
            client
        });
        drop((server, clients));
        assert!(
            !runtime.shutdown().expired(),
            "each operation ended in the grace period"
        );
    }
}
