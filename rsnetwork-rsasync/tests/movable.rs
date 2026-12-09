//! A connection on the movable pool of the rsasync binding (N109) keeps its I/O when its task moves
//! to another worker: the receive that the call started runs on at its home, the worker that
//! started it, and the call takes its result on the other worker. No received byte is lost when the
//! calls of a connection run on several workers (N128). The streams of an HTTP/2 connection
//! complete after the task that drives it moved (N209).
// Clippy applies `allow-unwrap-in-tests` and `allow-panic-in-tests` to the helpers of a test
// outside `tests/` of the workspace root only under `cfg(test)`.
#![cfg(test)]
#![cfg(all(
    any(target_os = "linux", target_os = "macos"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
// The proxy of the support resets a connection with `SO_LINGER` 0.
#![feature(tcp_linger)]

#[expect(
    dead_code,
    unused_macros,
    reason = "these cases need only the configurations and the movable helpers of the support"
)]
mod support;

use core::future::poll_fn;
use core::net::SocketAddr;
use core::num::NonZeroUsize;
use core::pin::{Pin, pin};
use core::task::Poll;
use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, mpsc};
use std::thread::{self, ThreadId};

use rsasync::runtime::Runtime;
use rsnetwork::body::{Collect, Outcome, Part};
use rsnetwork::buffer::{Buffer as _, Lease, WriteLoan};
use rsnetwork::client::Request;
use rsnetwork::drive::Kind;
use rsnetwork::value::Target;
use rsnetwork_rsasync::Clock;
use rsnetwork_rsasync::server::Exchange;
use support::{Count, PATIENCE, Transport, get, ok, within};

/// The movable workers of the pipelined case: the calls of each connection run on several of them.
const WORKERS: u32 = 4;

/// The connections of the pipelined case, each with its own client thread.
const CONNECTIONS: usize = 4;

/// The requests of each connection of the pipelined case.
const REQUESTS: usize = 1000;

/// The requests of a connection that wait for their responses at one time.
const WINDOW: usize = 8;

const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nhost: server.test\r\n\r\n";

const RESPONSE: &[u8] = b"HTTP/1.1 200 \r\ncontent-length: 2\r\n\r\nok";

/// A local task that blocks the worker that it runs on until the drop of this value.
struct Blocked {
    _release: mpsc::Sender<()>,
}

/// Moves the task to the other worker: it blocks this worker with a local task, and wakes the
/// task from another thread, so the idle worker takes it. The worker stays blocked until the drop
/// of the result.
async fn leave() -> Blocked {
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

/// Polls `future` one time.
async fn poll_once<F: Future + Unpin>(future: &mut F) -> Poll<F::Output> {
    poll_fn(|cx| Poll::Ready(Pin::new(&mut *future).poll(cx))).await
}

/// Waits for the next wake of the task, which an earlier poll registered.
async fn next_wake() {
    let mut waited = false;
    poll_fn(|_| {
        if waited {
            return Poll::Ready(());
        }
        waited = true;
        Poll::Pending
    })
    .await;
}

/// The output of `future`, which the task polls only on a worker other than `home`, and the
/// thread that gave it.
async fn elsewhere<F: Future + Unpin>(home: ThreadId, mut future: F) -> (F::Output, ThreadId) {
    loop {
        let blocked = if thread::current().id() == home {
            Some(leave().await)
        } else {
            None
        };
        if let Poll::Ready(output) = poll_once(&mut future).await {
            return (output, thread::current().id());
        }
        drop(blocked);
        next_wake().await;
    }
}

#[test]
fn a_connection_whose_task_moves_to_another_worker_keeps_its_io_and_completes_its_request() {
    // The peer answers only after the task of the client moved.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (answer, answers) = mpsc::channel::<()>();
    let peer = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket.set_read_timeout(Some(PATIENCE)).unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            socket.read_exact(&mut byte).unwrap();
            request.push(byte[0]);
        }
        answers.recv_timeout(PATIENCE).unwrap();
        socket
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
            .unwrap();
        // The client closes after the response.
        assert_eq!(socket.read(&mut [0; 16]).unwrap(), 0);
    });
    let taker = support::movable::run(move || async move {
        let mut client = support::movable::client(Transport::Plain, address).await;
        client.send(&get(), Clock.deadline(PATIENCE)).await.unwrap();
        // The call starts its receive on this worker, its home, and waits.
        let home = thread::current().id();
        let (head, taker) = {
            let mut response = pin!(client.response());
            assert!(poll_once(&mut response).await.is_pending());
            // The task moves while the receive runs, and polls the call on the other worker.
            let blocked = leave().await;
            assert_ne!(thread::current().id(), home, "the other worker took the task");
            assert!(poll_once(&mut response).await.is_pending());
            // The home stays blocked: the other worker harvests its driver (rsasync R537), and
            // the response arrives.
            answer.send(()).unwrap();
            let taken = within(elsewhere(home, response)).await;
            drop(blocked);
            taken
        };
        assert_eq!(head.unwrap().status().code(), 200);
        let Part::Data(body) = client.next().await.unwrap() else {
            panic!("the body ended before its bytes");
        };
        assert_eq!(body.bytes(), b"ok");
        assert!(matches!(
            client.next().await.unwrap(),
            Part::End(Outcome::Complete(None))
        ));
        client.close().await.unwrap();
        (home, taker)
    });
    peer.join().unwrap();
    let (home, taker) = taker;
    assert_ne!(taker, home, "the call took its response on the home of its receive");
}

#[test]
fn an_http2_connection_whose_task_moves_to_another_worker_completes_each_of_its_streams() {
    // The handler of each stream answers only after the task of the client moved.
    let runtime = support::movable::runtime();
    let release = Count::new();
    let handler = {
        let release = Arc::clone(&release);
        move |mut exchange: Exchange<support::movable::Tcp>| {
            let release = Arc::clone(&release);
            async move {
                if exchange.head().target().as_bytes() != b"/first" {
                    release.reach(1).await;
                }
                exchange.respond(&ok(Some(2))).await?;
                exchange.write(&Lease::from(&b"ok"[..])).await?;
                exchange.finish().await
            }
        }
    };
    let make = || Ok(support::core_h2_server(Transport::Plain));
    let server = support::movable::serve_with(&runtime, NonZeroUsize::MIN, make, handler);
    let address = server.local_addr();
    let (home, taker) = support::movable::on(&runtime, async move {
        let client = support::movable::h2_client(Transport::Plain, address).await;
        // One exchange completes first, with the SETTINGS of each end. Then no frame comes until
        // the release: a wake from the home worker would keep the task there (`leave`).
        let warm = Request {
            target: Target::new(b"/first").unwrap(),
            ..get()
        };
        let mut exchange = client.send(&warm, Clock.deadline(PATIENCE)).await.unwrap();
        within(exchange.response()).await.unwrap();
        let mut region = WriteLoan::new(Vec::with_capacity(8));
        within(exchange.collect(&mut region)).await.unwrap();
        drop(exchange);
        let mut first = client.send(&get(), Clock.deadline(PATIENCE)).await.unwrap();
        let mut second = client.send(&get(), Clock.deadline(PATIENCE)).await.unwrap();
        // The call starts the receive of the connection on this worker, its home, and waits.
        let home = thread::current().id();
        let (head, taker) = {
            let mut response = pin!(first.response());
            assert!(poll_once(&mut response).await.is_pending());
            // The task moves while the receive runs, and polls the call on the other worker.
            let blocked = leave().await;
            assert_ne!(thread::current().id(), home, "the other worker took the task");
            assert!(poll_once(&mut response).await.is_pending());
            // The home stays blocked: the other worker harvests its driver (rsasync R537), and
            // the responses arrive.
            release.raise();
            let taken = within(elsewhere(home, response)).await;
            drop(blocked);
            taken
        };
        assert_eq!(head.unwrap().status().code(), 200);
        assert_eq!(within(second.response()).await.unwrap().status().code(), 200);
        for exchange in [&mut first, &mut second] {
            let mut region = WriteLoan::new(Vec::with_capacity(8));
            let collected = within(exchange.collect(&mut region)).await.unwrap();
            assert!(matches!(collected, Collect::Complete(None)), "{collected:?}");
            assert_eq!(region.filled(), b"ok");
        }
        drop((first, second));
        within(client.close()).await.unwrap();
        within(server.close(Clock.deadline(PATIENCE))).await;
        (home, taker)
    });
    assert_ne!(taker, home, "the call took its response on the home of its receive");
    assert!(
        !runtime.shutdown().expired(),
        "each operation ended in the grace period"
    );
}

#[test]
fn each_pipelined_request_gets_its_response_while_the_calls_of_its_connection_run_on_several_workers() {
    // A receive whose home is another worker can end while a call of its connection gives its
    // value. A call that drops the region of that receive loses its requests: their responses
    // never come, and over TLS the next record fails its authentication.
    let runtime = Runtime::builder()
        .movable_workers(WORKERS)
        .receive_buffers(Some(support::receive_buffers()))
        .build()
        .unwrap();
    let handler = |mut exchange: Exchange<support::movable::Tcp>| async move {
        exchange.respond(&ok(Some(2))).await?;
        exchange.write(&Lease::from(&b"ok"[..])).await?;
        exchange.finish().await
    };
    let server = support::movable::serve(&runtime, NonZeroUsize::new(CONNECTIONS).unwrap(), handler);
    let address = server.local_addr();
    let clients: Vec<_> = (0..CONNECTIONS)
        .map(|_| thread::spawn(move || pipeline(address)))
        .collect();
    for client in clients {
        assert_eq!(
            client.join().unwrap(),
            REQUESTS,
            "responses of the pipelined requests of one connection"
        );
    }
    runtime.block_on(server.close(Clock.deadline(PATIENCE))).unwrap();
    assert!(
        !runtime.shutdown().expired(),
        "each operation ended in the grace period"
    );
}

/// Sends [`REQUESTS`] requests on one connection to `address`, with [`WINDOW`] of them in flight,
/// and gives the number of responses that came before a wait of [`PATIENCE`] for the next one.
fn pipeline(address: SocketAddr) -> usize {
    let mut socket = TcpStream::connect(address).unwrap();
    socket.set_nodelay(true).unwrap();
    socket.set_read_timeout(Some(PATIENCE)).unwrap();
    let (mut sent, mut received, mut rest) = (0, 0, Vec::new());
    while received < REQUESTS {
        while sent < REQUESTS && sent - received < WINDOW {
            socket.write_all(REQUEST).unwrap();
            sent += 1;
        }
        let mut bytes = [0; 4096];
        // A read that times out or ends: the responses of the requests in flight did not come.
        let Ok(read @ 1..) = socket.read(&mut bytes) else {
            break;
        };
        rest.extend_from_slice(&bytes[..read]);
        let (responses, tail) = rest.as_chunks::<{ RESPONSE.len() }>();
        assert!(
            responses.iter().all(|response| response == RESPONSE),
            "each response is the response of its request"
        );
        received += responses.len();
        rest = tail.to_vec();
    }
    received
}

#[test]
fn serve_refuses_a_connection_limit_whose_places_it_cannot_allocate() {
    // The places of `usize::MAX` connections overflow the address space. A server whose accept
    // task holds no places serves nothing, so `serve` must refuse it.
    let refused = support::movable::run(|| async {
        let (listener, _) = support::movable::listener().await;
        let make = || Ok(support::core_server(Transport::Plain));
        let handler = |_: Exchange<support::movable::Tcp>| async { Ok(()) };
        support::movable::Server::serve(listener, NonZeroUsize::MAX, support::pools(), make, handler)
            .err()
            .map(|error| error.kind())
    });
    assert_eq!(refused, Some(Kind::Overload));
}
