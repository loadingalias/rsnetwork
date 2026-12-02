//! A connection on the movable pool of the rsasync binding (N109) keeps its I/O when its task moves
//! to another worker: the receive that the call started runs on at its home, the worker that
//! started it, and the call takes its result on the other worker.
// Clippy applies `allow-unwrap-in-tests` and `allow-panic-in-tests` to the helpers of a test
// outside `tests/` of the workspace root only under `cfg(test)`.
#![cfg(test)]
#![cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
// The proxy of the support resets a connection with `SO_LINGER` 0.
#![feature(tcp_linger)]

#[expect(
    dead_code,
    unused_macros,
    reason = "this case needs only the configurations and the movable helpers of the support"
)]
mod support;

use core::future::poll_fn;
use core::pin::{Pin, pin};
use core::task::Poll;
use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::sync::mpsc;
use std::thread::{self, ThreadId};

use rsnetwork::body::{Outcome, Part};
use rsnetwork::buffer::Buffer as _;
use rsnetwork_rsasync::Clock;
use support::{PATIENCE, Transport, get, within};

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
            // The home drives its receive again, with no task, and the response arrives.
            drop(blocked);
            answer.send(()).unwrap();
            within(elsewhere(home, response)).await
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
