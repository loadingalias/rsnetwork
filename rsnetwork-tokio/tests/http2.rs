//! HTTP/2 on the Tokio binding (N213): streams of one connection in tasks of their own, the N103
//! and N104 cases whose result depends on the socket, the timer, or the tasks, the close of a
//! server, which joins each handler task, and the N203 floods. It also has the wait of a server for
//! its budget (N716, N717), on HTTP/1.1, on HTTP/2, and in a TLS handshake. Each case runs on a
//! current-thread and on a multi-thread runtime.
// Clippy applies `allow-unwrap-in-tests` and `allow-panic-in-tests` to the helpers of a test
// outside `tests/` of the workspace root only under `cfg(test)`.
#![cfg(test)]
#![feature(future_join)]

#[path = "../../tests/binding/h2.rs"]
mod peer;
#[expect(dead_code, reason = "the HTTP/2 cases use only the HTTP/2 helpers and the proxy")]
mod support;
use peer::{
    C31, STARVED, STREAMS, answer_a_batch, answer_a_slow_client, cancel_a_wait, end_a_stalled_response, frame,
    hold_each_slot, preface, rapid_reset, raw, starve, starve_a_handshake,
};

use core::alloc::Layout;
use core::future::poll_fn;
use core::num::{NonZeroU32, NonZeroUsize};
use core::pin::pin;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::io::{Read as _, Write as _};
use std::net::{Shutdown, TcpStream};
use std::sync::Arc;
use std::task::Wake;
use std::thread;
use std::time::Instant;

use rsnetwork::body::{Collect, Outcome, Part, Read};
use rsnetwork::buffer::{Lease, WriteLoan};
use rsnetwork::client::Request;
use rsnetwork::drive::{Error, Kind};
use rsnetwork::h2;
use rsnetwork::h2::frame::ErrorCode;
use rsnetwork::priority::{Priority, Urgency};
use rsnetwork::server::{Cleartext, Closed, Delivery};
use rsnetwork::tls::RECORD_BYTES_MAX;
use rsnetwork::value::{Authority, Field, Method, Status, Target};
use rsnetwork_tokio::server::{Exchange, Http, Report, Server};
use rsnetwork_tokio::{Clock, Pools, Socket};
use support::{ALERT_RECORD, Held, Last, PATIENCE, Proxy, Transport, ok, on_each_runtime};
use tokio::sync::{Notify, Semaphore, mpsc, oneshot};

/// The deadline of the exchanges whose peer stops.
const DEADLINE: Duration = Duration::from_millis(300);

fn request(target: &'static [u8], length: Option<u64>) -> Request<'static> {
    Request {
        method: if length == Some(0) { Method::GET } else { Method::POST },
        target: Target::new(target).unwrap(),
        authority: Authority::new(b"server.test").unwrap(),
        fields: &[],
        length,
    }
}

/// A server of the binding that serves HTTP/2 over `transport`, with `handler` for each request.
fn serve<H, F>(transport: Transport, listener: tokio::net::TcpListener, handler: H) -> Server
where
    H: Fn(Exchange) -> F + Send + Sync + 'static,
    F: Future<Output = Result<(), rsnetwork::drive::Error>> + Send + 'static,
{
    let pools = support::pools(&support::budget());
    let make = move || Ok(support::core_h2_server(transport));
    Server::serve(listener, NonZeroUsize::new(4).unwrap(), pools, make, handler)
}

/// Awaits `future`, which a correct binding ends within [`PATIENCE`].
async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(PATIENCE, future)
        .await
        .expect("the future ends within its patience")
}

/// Collects the body of `exchange`: its result and its bytes.
async fn collect(exchange: &mut rsnetwork_tokio::client::Exchange) -> (Collect, Vec<u8>) {
    let mut region = WriteLoan::new(Vec::with_capacity(64));
    let collected = exchange.collect(&mut region).await.unwrap();
    (collected, region.filled().to_vec())
}

#[test]
fn two_tasks_share_one_connection_and_a_stalled_body_holds_back_only_its_own_stream() {
    on_each_runtime(|| async {
        for transport in [Transport::Plain, Transport::Tls] {
            let (listener, address) = support::listener().await;
            let release = Arc::new(Notify::new());
            let handler = {
                let release = Arc::clone(&release);
                move |mut exchange: Exchange| {
                    let release = Arc::clone(&release);
                    async move {
                        if exchange.head().target().as_bytes() == b"/slow" {
                            exchange.respond(&ok(Some(8))).await?;
                            exchange.write(&Lease::from(&b"slow"[..])).await?;
                            release.notified().await;
                            exchange.write(&Lease::from(&b"rest"[..])).await?;
                        } else {
                            exchange.respond(&ok(Some(5))).await?;
                            exchange.write(&Lease::from(&b"quick"[..])).await?;
                        }
                        exchange.finish().await
                    }
                }
            };
            let server = serve(transport, listener, handler);
            let client = support::h2_client(transport, address).await;
            let (read, first) = oneshot::channel();
            let slow = tokio::spawn({
                let client = client.clone();
                async move {
                    let mut exchange = client
                        .send(&request(b"/slow", Some(0)), Clock.deadline(PATIENCE))
                        .await
                        .unwrap();
                    exchange.response().await.unwrap();
                    let mut region = WriteLoan::new(Vec::with_capacity(64));
                    while region.filled().len() < 4 {
                        assert!(matches!(exchange.read_into(&mut region).await.unwrap(), Read::Bytes(_)));
                    }
                    read.send(()).unwrap();
                    // This read waits: the rest comes after the other stream completed.
                    let collected = exchange.collect(&mut region).await.unwrap();
                    (collected, region.filled().to_vec())
                }
            });
            within(first).await.unwrap();
            let quick = tokio::spawn({
                let client = client.clone();
                async move {
                    let mut exchange = client
                        .send(&request(b"/quick", Some(0)), Clock.deadline(PATIENCE))
                        .await
                        .unwrap();
                    exchange.response().await.unwrap();
                    collect(&mut exchange).await
                }
            });
            let (collected, body) = within(quick).await.unwrap();
            assert!(
                matches!(collected, Collect::Complete(None)),
                "{transport:?}: {collected:?}"
            );
            assert_eq!(body, b"quick", "{transport:?}");
            assert!(!slow.is_finished(), "{transport:?}: the slow stream waits for its rest");
            release.notify_one();
            let (collected, body) = within(slow).await.unwrap();
            assert!(
                matches!(collected, Collect::Complete(None)),
                "{transport:?}: {collected:?}"
            );
            assert_eq!(body, b"slowrest", "{transport:?}");
            within(client.close()).await.unwrap();
            let report = within(server.close(Clock.deadline(PATIENCE))).await;
            assert_eq!(
                report,
                Report {
                    accepted: 1,
                    refused: 0,
                    failed: 0,
                    aborted: 0
                },
                "{transport:?}"
            );
        }
    });
}

#[test]
fn a_slow_body_meets_its_deadline_on_its_stream_while_another_task_drives_the_connection() {
    on_each_runtime(|| async {
        for transport in [Transport::Plain, Transport::Tls] {
            // A body of 100 bytes, of which the server sends 10, and then nothing.
            let (listener, address) = support::listener().await;
            let release = Arc::new(Notify::new());
            let handler = {
                let release = Arc::clone(&release);
                move |mut exchange: Exchange| {
                    let release = Arc::clone(&release);
                    async move {
                        if exchange.head().target().as_bytes() == b"/slow" {
                            exchange.respond(&ok(Some(100))).await?;
                            exchange.write(&Lease::from(&b"0123456789"[..])).await?;
                            release.notified().await;
                            return Ok(());
                        }
                        exchange.respond_with(Status::OK, &[], &Lease::from(&b"ok"[..])).await
                    }
                }
            };
            let server = serve(transport, listener, handler);
            let client = support::h2_client(transport, address).await;
            let started = Instant::now();
            let mut slow = client
                .send(&request(b"/slow", Some(0)), Clock.deadline(DEADLINE))
                .await
                .unwrap();
            slow.response().await.unwrap();
            let mut region = WriteLoan::new(Vec::with_capacity(256));
            while region.filled().len() < 10 {
                assert!(matches!(slow.read_into(&mut region).await.unwrap(), Read::Bytes(_)));
            }
            let error = within(slow.read_into(&mut region)).await.unwrap_err();
            assert_eq!(
                (error.kind(), error.reason()),
                (Kind::Deadline, "the deadline came before the end of the response"),
                "{transport:?}"
            );
            assert!(started.elapsed() >= DEADLINE, "{transport:?}: {:?}", started.elapsed());
            assert_eq!(slow.delivered(), 10, "{transport:?}");
            drop(slow);
            // The connection goes on.
            let mut quick = client
                .send(&request(b"/quick", Some(0)), Clock.deadline(PATIENCE))
                .await
                .unwrap();
            quick.response().await.unwrap();
            let (collected, body) = collect(&mut quick).await;
            assert!(
                matches!(collected, Collect::Complete(None)),
                "{transport:?}: {collected:?}"
            );
            assert_eq!(body, b"ok", "{transport:?}");
            drop(quick);
            release.notify_one();
            within(client.close()).await.unwrap();
            within(server.close(Clock.deadline(PATIENCE))).await;
        }
    });
}

/// A waker that counts its wakes.
struct Wakes(AtomicUsize);

impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

/// Until this task yields, a current-thread runtime cannot poll the driver.
#[test]
fn only_the_client_driver_sends_and_a_cancelled_close_returns_the_join() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (listener, address) = support::listener().await;
        let stream = tokio::net::TcpStream::connect(address).await.unwrap();
        let (peer, _) = listener.accept().await.unwrap();
        let mut peer = peer.into_std().unwrap();
        stream.writable().await.unwrap();
        let tasks = runtime.metrics().num_alive_tasks();
        let client = rsnetwork_tokio::client::Http2::new(
            support::core_h2_client(Transport::Plain),
            stream,
            support::pools(&support::budget()),
        )
        .unwrap();
        let head = request(b"/", Some(0));
        let cx = &mut Context::from_waker(Waker::noop());
        let Poll::Ready(Ok(exchange)) = pin!(client.send(&head, Clock.deadline(PATIENCE))).poll(cx) else {
            panic!("a free stream takes the request before the driver runs")
        };
        assert_eq!(peer.read(&mut [0]).unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
        assert_eq!(runtime.metrics().num_alive_tasks(), tasks + 1);
        // No client call runs while the server waits for the request.
        let mut server = rsnetwork_tokio::server::Http::new(
            support::core_h2_server(Transport::Plain),
            tokio::net::TcpStream::from_std(peer).unwrap(),
            support::pools(&support::budget()),
        )
        .unwrap();
        let request = within(server.request()).await.unwrap().unwrap();
        assert_eq!(request.head().target().as_bytes(), b"/");
        drop((request, exchange));
        assert!(pin!(client.clone().close()).poll(cx).is_pending());
        within(client.close()).await.unwrap();
        assert_eq!(runtime.metrics().num_alive_tasks(), tasks);
    });
}

#[test]
fn the_last_handle_cancels_an_idle_driver_while_the_peer_stays_open() {
    on_each_runtime(|| async {
        let metrics = tokio::runtime::Handle::current().metrics();
        let before = metrics.num_alive_tasks();
        let (listener, address) = support::listener().await;
        let client = support::h2_client(Transport::Plain, address).await;
        let (peer, _) = listener.accept().await.unwrap();
        within(peer.readable()).await.unwrap();
        assert_eq!(metrics.num_alive_tasks(), before + 1);
        drop(client);
        within(async {
            while metrics.num_alive_tasks() != before {
                tokio::task::yield_now().await;
            }
        })
        .await;
    });
}

#[test]
fn runtime_shutdown_wakes_the_exchange_and_releases_the_socket_before_the_last_handle_drops() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (mut exchange, mut peer) = runtime.block_on(async {
        let (listener, address) = support::listener().await;
        let client = support::h2_client(Transport::Plain, address).await;
        let (peer, _) = listener.accept().await.unwrap();
        let exchange = client
            .send(&request(b"/", Some(0)), Clock.deadline(PATIENCE))
            .await
            .unwrap();
        (exchange, peer.into_std().unwrap())
    });
    let wakes = Arc::new(Wakes(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&wakes));
    let cx = &mut Context::from_waker(&waker);
    peer.set_nonblocking(false).unwrap();
    peer.set_read_timeout(Some(PATIENCE)).unwrap();
    let mut response = pin!(exchange.response());
    assert!(response.as_mut().poll(cx).is_pending());
    drop(runtime);
    assert!(wakes.0.load(Ordering::Relaxed) > 0);
    assert!(matches!(response.poll(cx), Poll::Ready(Err(error)) if error.kind() == Kind::Cancelled));
    // The peer can have the preface and the request already. A live socket would time out.
    let end = peer.read_exact(&mut [0; 4096]).unwrap_err();
    assert!(
        matches!(
            end.kind(),
            std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
        ),
        "{end:?}"
    );
}

/// How the client ends the stream of an exchange with no call of that stream.
#[derive(Clone, Copy, Debug)]
enum Ending {
    /// The deadline of the exchange comes.
    Deadline,
    /// The exchange drops.
    Drop,
}

#[test]
fn a_stream_that_ends_with_no_call_resets_while_another_stream_waits() {
    on_each_runtime(|| async {
        for transport in [Transport::Plain, Transport::Tls] {
            let (listener, address) = support::listener().await;
            let (started, mut starts) = mpsc::unbounded_channel();
            let (seen, mut sight) = mpsc::unbounded_channel();
            let release = Arc::new(Notify::new());
            let handler = {
                let release = Arc::clone(&release);
                move |mut exchange: Exchange| {
                    let (started, seen, release) = (started.clone(), seen.clone(), Arc::clone(&release));
                    async move {
                        started.send(()).unwrap();
                        if exchange.head().target().as_bytes() == b"/late" {
                            // The request body waits for the client, until the client resets the
                            // stream.
                            loop {
                                if let Part::End(outcome) = exchange.next().await? {
                                    seen.send(outcome).unwrap();
                                    return Ok(());
                                }
                            }
                        }
                        release.notified().await;
                        exchange.respond_with(Status::OK, &[], &Lease::from(&b"ok"[..])).await
                    }
                }
            };
            let server = serve(transport, listener, handler);
            let client = support::h2_client(transport, address).await;
            // This request stays open. Its own deadline comes after the
            // patience of each wait of the test.
            let slow = tokio::spawn({
                let client = client.clone();
                async move {
                    let deadline = Clock.deadline(PATIENCE.saturating_mul(6));
                    let mut exchange = client.send(&request(b"/slow", Some(0)), deadline).await.unwrap();
                    exchange.response().await.unwrap();
                    collect(&mut exchange).await
                }
            });
            within(starts.recv()).await.unwrap();
            for ending in [Ending::Deadline, Ending::Drop] {
                let deadline = Clock.deadline(match ending {
                    Ending::Deadline => DEADLINE,
                    Ending::Drop => PATIENCE,
                });
                let started = Instant::now();
                let mut late = client.send(&request(b"/late", None), deadline).await.unwrap();
                late.write(&Lease::from(&b"late"[..])).await.unwrap();
                // A handler that did not start never sees the request that the client resets.
                within(starts.recv()).await.unwrap();
                let late = match ending {
                    Ending::Deadline => Some(late),
                    Ending::Drop => {
                        drop(late);
                        None
                    }
                };
                // No call of `/late` runs until the server saw its reset.
                let outcome = within(sight.recv()).await.unwrap();
                assert!(
                    matches!(outcome, Outcome::Reset(Some(code)) if code == u64::from(ErrorCode::CANCEL.0)),
                    "{transport:?} {ending:?}: {outcome:?}"
                );
                if let Some(mut late) = late {
                    assert!(started.elapsed() >= DEADLINE, "{transport:?}: {:?}", started.elapsed());
                    let error = within(late.response()).await.unwrap_err();
                    assert_eq!(error.kind(), Kind::Deadline, "{transport:?}: {error:?}");
                }
            }
            release.notify_one();
            let (collected, body) = within(slow).await.unwrap();
            assert!(
                matches!(collected, Collect::Complete(None)),
                "{transport:?}: {collected:?}"
            );
            assert_eq!(body, b"ok", "{transport:?}");
            within(client.close()).await.unwrap();
            within(server.close(Clock.deadline(PATIENCE))).await;
        }
    });
}

#[test]
fn over_tls_the_deadline_covers_the_handshake() {
    on_each_runtime(|| async {
        // The server accepts the connection, and sends nothing.
        let (listener, address) = support::listener().await;
        let silent = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            core::future::pending::<()>().await;
            drop(socket);
        });
        let client = support::h2_client(Transport::Tls, address).await;
        let started = Instant::now();
        let mut exchange = client
            .send(&request(b"/", Some(0)), Clock.deadline(DEADLINE))
            .await
            .unwrap();
        let error = within(exchange.response()).await.unwrap_err();
        assert_eq!(error.kind(), Kind::Deadline, "{error:?}");
        assert!(started.elapsed() >= DEADLINE, "{:?}", started.elapsed());
        silent.abort();
    });
}

#[test]
fn a_close_after_the_exchange_sends_close_notify_and_releases_both_ends() {
    on_each_runtime(|| async {
        let (listener, address) = support::listener().await;
        let serving = tokio::spawn(async move {
            let mut server = support::h2_server(Transport::Tls, &listener).await;
            let mut exchange = server.request().await.unwrap().expect("a request");
            exchange
                .respond_with(Status::OK, &[], &Lease::from(&b"done"[..]))
                .await
                .unwrap();
            drop(exchange);
            assert!(server.request().await.unwrap().is_none());
            server.close().await.unwrap()
        });
        let proxy = Proxy::new(address, Last::Forward);
        let client = support::h2_client(Transport::Tls, proxy.address).await;
        let mut exchange = client
            .send(&request(b"/", Some(0)), Clock.deadline(PATIENCE))
            .await
            .unwrap();
        exchange.response().await.unwrap();
        let (collected, body) = collect(&mut exchange).await;
        assert!(matches!(collected, Collect::Complete(None)), "{collected:?}");
        assert_eq!(body, b"done");
        drop(exchange);
        assert_eq!(within(client.close()).await, Ok(()));
        assert_eq!(within(serving).await.unwrap().result, Ok(()));
        // The last record of the client before the end of its stream is an alert: close_notify.
        assert_eq!(proxy.last_records().0, Some(ALERT_RECORD));
    });
}

#[test]
fn a_reset_of_the_transport_ends_each_body_in_flight_as_reset_not_complete() {
    on_each_runtime(|| async {
        // The server resets the connection after 10 bytes of each of two bodies.
        let (listener, address) = support::listener().await;
        let (sent, reset) = oneshot::channel::<()>();
        let resetting = tokio::spawn(async move {
            let mut server = support::h2_server(Transport::Plain, &listener).await;
            let mut exchanges = Vec::new();
            for _ in 0..2 {
                let mut exchange = server.request().await.unwrap().expect("a request");
                exchange.respond(&ok(Some(100))).await.unwrap();
                exchange.write(&Lease::from(&b"0123456789"[..])).await.unwrap();
                exchanges.push(exchange);
            }
            reset.await.unwrap();
            // The last handle drops before the release of the connection: it resets.
            drop((server, exchanges));
        });
        let client = support::h2_client(Transport::Plain, address).await;
        let mut readers = Vec::new();
        let (read, mut reads) = mpsc::unbounded_channel();
        for target in [&b"/a"[..], b"/b"] {
            let (client, read) = (client.clone(), read.clone());
            readers.push(tokio::spawn(async move {
                let mut exchange = client
                    .send(&request(target, Some(0)), Clock.deadline(PATIENCE))
                    .await
                    .unwrap();
                exchange.response().await.unwrap();
                let mut region = WriteLoan::new(Vec::with_capacity(256));
                while region.filled().len() < 10 {
                    assert!(matches!(exchange.read_into(&mut region).await.unwrap(), Read::Bytes(_)));
                }
                read.send(()).unwrap();
                let end = exchange.read_into(&mut region).await.unwrap();
                assert!(matches!(end, Read::Done(Outcome::Reset(None))), "client: {end:?}");
            }));
        }
        for _ in 0..2 {
            within(reads.recv()).await.unwrap();
        }
        sent.send(()).unwrap();
        for reader in readers {
            within(reader).await.unwrap();
        }
        resetting.await.unwrap();

        // The client resets the connection inside each of two request bodies.
        let (listener, address) = support::listener().await;
        let (read, mut reads) = mpsc::unbounded_channel();
        let serving = tokio::spawn(async move {
            let mut server = support::h2_server(Transport::Plain, &listener).await;
            let mut readers = Vec::new();
            for _ in 0..2 {
                let mut exchange = server.request().await.unwrap().expect("a request");
                let read = read.clone();
                readers.push(tokio::spawn(async move {
                    let mut region = WriteLoan::new(Vec::with_capacity(256));
                    while region.filled().len() < 4 {
                        assert!(matches!(exchange.read_into(&mut region).await.unwrap(), Read::Bytes(_)));
                    }
                    read.send(()).unwrap();
                    let end = exchange.read_into(&mut region).await.unwrap();
                    assert!(matches!(end, Read::Done(Outcome::Reset(None))), "server: {end:?}");
                }));
            }
            for reader in readers {
                reader.await.unwrap();
            }
            server.close().await.unwrap()
        });
        let peer = peer::partial_requests(address);
        for _ in 0..2 {
            within(reads.recv()).await.unwrap();
        }
        drop(peer);
        let closed = within(serving).await.unwrap();
        assert!(
            matches!(closed, Closed { result: Err(error), .. } if error.kind() == Kind::Partial),
            "{closed:?}"
        );
    });
}

#[test]
fn a_delivery_needs_each_byte_and_a_reset_after_the_finish_makes_it_partial() {
    on_each_runtime(|| async {
        // The client reads each byte: the delivery is complete.
        let (listener, address) = support::listener().await;
        let (collected, collect_done) = oneshot::channel();
        let serving = tokio::spawn(async move {
            let mut server = support::h2_server(Transport::Plain, &listener).await;
            let mut exchange = server.request().await.unwrap().expect("a request");
            exchange.respond(&ok(None)).await.unwrap();
            exchange.write(&Lease::from(&b"hello"[..])).await.unwrap();
            exchange.finish().await.unwrap();
            // The connection drives the rest of the delivery after the handler finished.
            let mut request = pin!(server.request());
            let mut collect_done = pin!(collect_done);
            poll_fn(|cx| {
                assert!(
                    request.as_mut().poll(cx).is_pending(),
                    "the client sends no other request"
                );
                collect_done.as_mut().poll(cx)
            })
            .await
            .unwrap();
            exchange.delivery()
        });
        let client = support::h2_client(Transport::Plain, address).await;
        let mut exchange = client
            .send(&request(b"/", Some(0)), Clock.deadline(PATIENCE))
            .await
            .unwrap();
        exchange.response().await.unwrap();
        let (_, body) = collect(&mut exchange).await;
        assert_eq!(body, b"hello");
        collected.send(()).unwrap();
        assert_eq!(within(serving).await.unwrap(), Some(Delivery::Complete { accepted: 5 }));
        drop((exchange, client));

        // The client reads nothing, so the stream window holds back the rest, and then the client
        // resets the connection after the handler finished.
        let (listener, address) = support::listener().await;
        let (finished, finish) = oneshot::channel();
        let total = 1 << 20;
        let serving = tokio::spawn(async move {
            let mut server = support::h2_server(Transport::Plain, &listener).await;
            let mut exchange = server.request().await.unwrap().expect("a request");
            exchange.respond(&ok(Some(total))).await.unwrap();
            exchange.write(&Lease::from(vec![b'x'; 1 << 20])).await.unwrap();
            exchange.finish().await.unwrap();
            let delivery = exchange.delivery();
            assert!(
                matches!(delivery, Some(Delivery::Sending { finished: true, accepted }) if accepted < total),
                "{delivery:?}"
            );
            finished.send(()).unwrap();
            let closed = server.close().await.unwrap();
            (closed, exchange.delivery())
        });
        let peer = peer::reset_peer(address, &frame(1, 5, 1, C31));
        within(finish).await.unwrap();
        drop(peer);
        let (closed, delivery) = within(serving).await.unwrap();
        assert!(
            matches!(closed, Closed { result: Err(error), .. } if error.kind() == Kind::Partial),
            "{closed:?}"
        );
        assert!(
            matches!(
                delivery,
                Some(Delivery::Partial { finished: true, accepted, error }) if accepted < total && error.kind() == Kind::Partial
            ),
            "{delivery:?}"
        );
    });
}

#[test]
fn cancelling_the_request_loop_wakes_a_handler_blocked_on_stream_credit_during_drain() {
    on_each_runtime(|| async {
        let (listener, address) = support::listener().await;
        let client = support::h2_client(Transport::Plain, address).await;
        let mut server = support::h2_server(Transport::Plain, &listener).await;
        server.own_io();
        let mut response = within(client.send(&request(b"/", Some(0)), Clock.deadline(PATIENCE)))
            .await
            .unwrap();
        let mut exchange = within(server.request()).await.unwrap().unwrap();
        exchange.respond(&ok(Some(WINDOWS as u64 + 1))).await.unwrap();
        exchange.write(&Lease::from(pattern())).await.unwrap();

        // The client has not read the first chunk. The next write needs a WINDOW_UPDATE.
        // Even a blocked write must leave every byte to the request loop.
        let wakes = Arc::new(Wakes(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&wakes));
        let last = Lease::from(&b"!"[..]);
        assert!(
            pin!(exchange.write(&last))
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        assert!(matches!(
            exchange.delivery(),
            Some(Delivery::Sending { accepted: 0, .. })
        ));

        let mut owner = Box::pin(server.request());
        assert!(
            owner
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        let mut write = Box::pin(exchange.write(&last));
        assert!(write.as_mut().poll(&mut Context::from_waker(&waker)).is_pending());

        // Shutdown won the race with the next request. Only the handler can read the credit now.
        assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
        drop(owner);
        server.shutdown(Clock.deadline(PATIENCE)).unwrap();
        assert_ne!(
            wakes.0.load(Ordering::Relaxed),
            0,
            "the handler still waits for the cancelled owner"
        );
        let reading = tokio::spawn(async move {
            response.response().await.unwrap();
            let mut body = WriteLoan::new(Vec::with_capacity(WINDOWS + 1));
            assert!(matches!(
                response.collect(&mut body).await.unwrap(),
                Collect::Complete(None)
            ));
            assert!(body.filled().strip_suffix(b"!") == Some(pattern().as_slice()));
            drop(response);
            client.close().await.unwrap();
        });
        within(write).await.unwrap();
        exchange.finish().await.unwrap();
        drop(exchange);
        let closed = within(server.close()).await.unwrap();
        within(reading).await.unwrap();
        assert_eq!(closed.result, Ok(()));
    });
}

#[test]
fn a_close_of_the_server_drains_accepted_streams_refuses_new_ones_and_joins_each_handler_task() {
    on_each_runtime(|| async {
        let before = tokio::runtime::Handle::current().metrics().num_alive_tasks();
        let (listener, address) = support::listener().await;
        let (started, mut starts) = mpsc::unbounded_channel();
        let proceed = Arc::new(Notify::new());
        // Each handler holds a copy until it ends.
        let alive = Arc::new(());
        let handler = {
            let (proceed, alive) = (Arc::clone(&proceed), Arc::clone(&alive));
            move |mut exchange: Exchange| {
                let (started, proceed, alive) = (started.clone(), Arc::clone(&proceed), Arc::clone(&alive));
                async move {
                    let _alive = Held(alive);
                    let proceeding = proceed.notified();
                    started.send(()).unwrap();
                    proceeding.await;
                    exchange.respond_with(Status::OK, &[], &Lease::from(&b"ok"[..])).await
                }
            }
        };
        let server = serve(Transport::Plain, listener, handler);
        let client = support::h2_client(Transport::Plain, address).await;
        let mut exchanges = Vec::new();
        for target in [&b"/a"[..], b"/b"] {
            let client = client.clone();
            exchanges.push(tokio::spawn(async move {
                let mut exchange = client
                    .send(&request(target, Some(0)), Clock.deadline(PATIENCE))
                    .await
                    .unwrap();
                exchange.response().await.unwrap();
                collect(&mut exchange).await
            }));
        }
        for _ in 0..2 {
            within(starts.recv()).await.unwrap();
        }
        // The close waits for the two handlers.
        let mut closing = pin!(server.close(Clock.deadline(Duration::from_secs(5))));
        poll_fn(|cx| {
            assert!(closing.as_mut().poll(cx).is_pending(), "the close waits for its tasks");
            Poll::Ready(())
        })
        .await;
        // A new request after the GOAWAY refuses: at the client when the GOAWAY arrived, else at
        // the server, which the client learns as a request that the server did not process.
        let refused = match within(client.send(&request(b"/c", Some(0)), Clock.deadline(PATIENCE))).await {
            Err(error) => error,
            Ok(mut exchange) => within(exchange.response()).await.unwrap_err(),
        };
        assert!(matches!(refused.kind(), Kind::Misuse | Kind::Overload), "{refused:?}");
        proceed.notify_waiters();
        for exchange in exchanges {
            let (collected, body) = within(exchange).await.unwrap();
            assert!(matches!(collected, Collect::Complete(None)), "{collected:?}");
            assert_eq!(body, b"ok");
        }
        let report = within(closing).await;
        assert_eq!(Arc::strong_count(&alive), 1, "the close joined each handler task");
        assert_eq!(
            report,
            Report {
                accepted: 1,
                refused: 0,
                failed: 0,
                aborted: 0
            }
        );
        drop(client);
        // The runtime released each task that the close joined.
        support::joined(before).await;
    });
}

#[test]
fn a_close_at_its_deadline_aborts_and_joins_each_handler_task_before_it_returns() {
    on_each_runtime(|| async {
        let before = tokio::runtime::Handle::current().metrics().num_alive_tasks();
        let (listener, address) = support::listener().await;
        let (started, mut starts) = mpsc::unbounded_channel();
        // The handler holds a copy and its exchange, and waits with no end.
        let alive = Arc::new(());
        let handler = {
            let alive = Arc::clone(&alive);
            move |exchange: Exchange| {
                let (started, alive) = (started.clone(), Arc::clone(&alive));
                async move {
                    let _held = (Held(alive), exchange);
                    started.send(()).unwrap();
                    core::future::pending().await
                }
            }
        };
        let server = serve(Transport::Plain, listener, handler);
        let client = support::h2_client(Transport::Plain, address).await;
        let waiting = {
            let client = client.clone();
            tokio::spawn(async move {
                let mut exchange = client.send(&request(b"/", Some(0)), Clock.deadline(PATIENCE)).await?;
                exchange.response().await.map(drop)
            })
        };
        within(starts.recv()).await.unwrap();
        let report = within(server.close(Clock.deadline(Duration::from_millis(50)))).await;
        assert_eq!(
            Arc::strong_count(&alive),
            1,
            "the close joined the handler that it aborted"
        );
        assert_eq!(
            report,
            Report {
                accepted: 1,
                refused: 0,
                failed: 0,
                aborted: 1
            }
        );
        assert!(within(waiting).await.unwrap().is_err(), "the response did not come");
        drop(client);
        support::joined(before).await;
    });
}

#[test]
fn a_close_that_the_caller_drops_aborts_each_task_of_the_server_as_a_drop_of_the_server_does() {
    on_each_runtime(|| async {
        // The close and the request have a deadline of one hour, so only an abort ends them soon.
        let hour = Duration::from_secs(3600);
        let before = tokio::runtime::Handle::current().metrics().num_alive_tasks();
        let (listener, address) = support::listener().await;
        let (started, mut starts) = mpsc::unbounded_channel();
        let handler = move |exchange: Exchange| {
            let started = started.clone();
            async move {
                let _held = exchange;
                started.send(()).unwrap();
                core::future::pending().await
            }
        };
        let server = serve(Transport::Plain, listener, handler);
        let client = support::h2_client(Transport::Plain, address).await;
        let waiting = {
            let client = client.clone();
            tokio::spawn(async move {
                let mut exchange = client.send(&request(b"/", Some(0)), Clock.deadline(hour)).await?;
                exchange.response().await.map(drop)
            })
        };
        within(starts.recv()).await.unwrap();
        let closing = tokio::time::timeout(Duration::from_millis(50), server.close(Clock.deadline(hour)));
        assert!(closing.await.is_err(), "the close waits for its handler");
        assert!(within(waiting).await.unwrap().is_err(), "the response did not come");
        drop(client);
        support::joined(before).await;
    });
}

/// The frames of `bytes`: the type, the flags, and the payload of each.
fn frames(mut bytes: &[u8]) -> Vec<(u8, u8, Vec<u8>)> {
    let mut frames = Vec::new();
    while let Some((head, rest)) = bytes.split_first_chunk::<9>() {
        let length = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
        let Some((payload, rest)) = rest.split_at_checked(length) else {
            break;
        };
        frames.push((head[3], head[4], payload.to_vec()));
        bytes = rest;
    }
    frames
}

#[test]
fn a_rapid_reset_flood_starts_no_more_handlers_than_the_stream_limit() {
    on_each_runtime(|| async {
        let (listener, address) = support::listener().await;
        let (in_flight, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let gate = Arc::new(Semaphore::new(0));
        let (started, mut starts) = mpsc::unbounded_channel();
        let handler = {
            let (in_flight, most, gate) = (Arc::clone(&in_flight), Arc::clone(&most), Arc::clone(&gate));
            move |exchange: Exchange| {
                let (in_flight, most, gate, started) = (
                    Arc::clone(&in_flight),
                    Arc::clone(&most),
                    Arc::clone(&gate),
                    started.clone(),
                );
                async move {
                    most.fetch_max(in_flight.fetch_add(1, Ordering::AcqRel) + 1, Ordering::AcqRel);
                    started.send(()).unwrap();
                    // The handler holds its stream until the test lets it go.
                    gate.acquire().await.unwrap().forget();
                    in_flight.fetch_sub(1, Ordering::AcqRel);
                    drop(exchange);
                    Ok(())
                }
            }
        };
        let server = serve(Transport::Plain, listener, handler);
        let mut client = TcpStream::connect(address).unwrap();
        let [first, second] = rapid_reset();
        client.write_all(&first).unwrap();
        for _ in 0..STREAMS {
            within(starts.recv()).await.unwrap();
        }
        // The handlers of the reset streams still run, so each later start waits for the end of one.
        client.write_all(&second).unwrap();
        for _ in 0..STREAMS {
            gate.add_permits(1);
            within(starts.recv()).await.unwrap();
        }
        gate.add_permits(STREAMS);
        assert_eq!(most.load(Ordering::Acquire), STREAMS);
        // The client answers no PING of a graceful close.
        drop(client);
        within(server.close(Clock.deadline(PATIENCE))).await;
    });
}

#[test]
fn each_small_response_to_the_requests_of_one_receive_costs_no_task() {
    on_each_runtime(|| async {
        let (listener, address) = support::listener().await;
        let client = TcpStream::connect(address).unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        let slot = Layout::array::<u8>(16 * 1024).unwrap();
        let pools = Pools::new(&support::budget(), NonZeroU32::MIN, slot);
        let bind = |core| Http::new(core, stream, pools).unwrap();
        within(answer_a_batch(client, bind)).await;
    });
}

#[test]
fn a_call_of_the_one_owner_refuses_while_reset_streams_hold_each_slot() {
    on_each_runtime(|| async {
        let (listener, address) = support::listener().await;
        let client = TcpStream::connect(address).unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        let bind = |core| Socket::new(core, stream, support::pools(&support::budget())).unwrap();
        within(hold_each_slot(client, bind)).await;
    });
}

#[test]
fn a_continuation_flood_ends_the_connection_with_compression_error() {
    on_each_runtime(|| async {
        let (listener, address) = support::listener().await;
        let server = serve(Transport::Plain, listener, |_exchange: Exchange| async { Ok(()) });
        // A HEADERS frame with an empty fragment and no END_HEADERS, and empty CONTINUATION frames.
        let flood = [frame(0x1, 0, 1, b""), frame(0x9, 0, 1, b"").repeat(100_000)].concat();
        let received = within(tokio::task::spawn_blocking(move || raw(address, flood).join().unwrap()))
            .await
            .unwrap();
        let goaway = frames(&received).into_iter().find(|&(kind, ..)| kind == 0x7);
        // GOAWAY with the last stream 0 and COMPRESSION_ERROR (RFC 9113, section 7).
        assert_eq!(goaway, Some((0x7, 0, [0, 0, 0, 0, 0, 0, 0, 9].to_vec())));
        let report = within(server.close(Clock.deadline(PATIENCE))).await;
        assert_eq!((report.accepted, report.failed), (1, 1));
    });
}

#[test]
fn a_response_whose_client_reads_nothing_ends_at_the_output_timeout() {
    on_each_runtime(|| async {
        for cleartext in [Cleartext::Http1, Cleartext::Http2] {
            let (listener, address) = support::listener().await;
            let client = TcpStream::connect(address).unwrap();
            let (stream, _) = listener.accept().await.unwrap();
            let bind = |core| Http::new(core, stream, support::pools(&support::budget())).unwrap();
            within(end_a_stalled_response(cleartext, client, bind)).await;
        }
    });
}

#[test]
fn a_slow_client_gets_its_whole_response_after_two_times_the_output_timeout() {
    on_each_runtime(|| async {
        let (listener, address) = support::listener().await;
        let client = TcpStream::connect(address).unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        let bind = |core| Http::new(core, stream, support::pools(&support::budget())).unwrap();
        within(answer_a_slow_client(client, bind)).await;
    });
}

#[test]
fn a_head_that_meets_a_full_budget_gets_its_response_after_a_release() {
    on_each_runtime(|| async {
        for case in STARVED {
            let (listener, address) = support::listener().await;
            let client = TcpStream::connect(address).unwrap();
            let (stream, _) = listener.accept().await.unwrap();
            let bind = |core| Http::new(core, stream, support::pools(&support::budget())).unwrap();
            within(starve(case, client, bind)).await;
        }
    });
}

#[test]
fn a_tls_handshake_that_meets_a_full_budget_completes_after_a_release() {
    on_each_runtime(|| async {
        let (listener, address) = support::listener().await;
        let client = support::client(Transport::Tls, address).await;
        let (stream, _) = listener.accept().await.unwrap();
        let slot = Layout::array::<u8>(RECORD_BYTES_MAX).unwrap();
        let pools = Pools::new(&support::budget(), NonZeroU32::MIN, slot);
        let bind = |core| Http::new(core, stream, pools).unwrap();
        within(starve_a_handshake(client, bind)).await;
    });
}

#[test]
fn a_call_that_drops_in_its_wait_for_capacity_holds_back_no_other_connection() {
    on_each_runtime(|| async {
        let (listener, address) = support::listener().await;
        let clients = [(); 2].map(|()| TcpStream::connect(address).unwrap());
        let [(shared, _), (owned, _)] = [listener.accept().await.unwrap(), listener.accept().await.unwrap()];
        let pools = || support::pools(&support::budget());
        let share = |core| Http::new(core, shared, pools()).unwrap();
        let own = |core| Socket::new(core, owned, pools()).unwrap();
        within(cancel_a_wait(clients, share, own)).await;
    });
}

#[test]
fn a_ping_and_settings_flood_from_a_peer_that_reads_late_gets_each_answer_in_its_order() {
    on_each_runtime(|| async {
        const PINGS: u64 = 30_000;
        let (listener, address) = support::listener().await;
        let server = serve(Transport::Plain, listener, |_exchange: Exchange| async { Ok(()) });
        // Each PING has its number, and an empty SETTINGS frame follows it.
        let pings: Vec<u8> = (0..PINGS)
            .flat_map(|index| [frame(0x6, 0, 0, &index.to_be_bytes()), frame(0x4, 0, 0, b"")].concat())
            .collect();
        let received = within(tokio::task::spawn_blocking(move || {
            let socket = TcpStream::connect(address).unwrap();
            let mut writer = socket.try_clone().unwrap();
            let writing = thread::spawn(move || {
                writer.write_all(&[preface(), pings].concat()).unwrap();
                writer.shutdown(Shutdown::Write).unwrap();
            });
            // The peer reads nothing for a while, so the output of the server fills.
            thread::sleep(Duration::from_millis(100));
            let mut socket = socket;
            socket.set_read_timeout(Some(PATIENCE)).unwrap();
            let mut bytes = Vec::new();
            drop(socket.read_to_end(&mut bytes));
            writing.join().unwrap();
            bytes
        }))
        .await
        .unwrap();
        let received = frames(&received);
        let answers: Vec<u64> = received
            .iter()
            .filter(|&&(kind, flags, _)| kind == 0x6 && flags == 0x1)
            .map(|(.., payload)| u64::from_be_bytes(payload.as_slice().try_into().unwrap()))
            .collect();
        assert_eq!(answers, (0..PINGS).collect::<Vec<_>>());
        // One acknowledgement for each SETTINGS frame, also the one of the preface.
        let acknowledged = received
            .iter()
            .filter(|&&(kind, flags, _)| kind == 0x4 && flags == 0x1)
            .count();
        assert_eq!(acknowledged as u64, PINGS + 1);
        within(server.close(Clock.deadline(PATIENCE))).await;
    });
}

/// The bytes of each body of the trailer test: four times the initial window of a stream, so each
/// body waits for its reader before its end.
const WINDOWS: usize = 4 * 65_535;

/// The body of the trailer test: bytes in a pattern, so a byte out of its place shows.
fn pattern() -> Vec<u8> {
    (0..=250_u8).cycle().take(WINDOWS).collect()
}

/// What the handler of the trailer test learned.
#[derive(Debug)]
enum Seen {
    /// The request body and its trailers.
    Request(bool, Vec<(Vec<u8>, Vec<u8>)>),
    /// Whether the call that ends the response with trailers waited at its first poll.
    Waited(bool),
}

#[test]
fn trailers_wait_for_the_chunk_before_them_and_follow_each_byte_in_each_direction() {
    on_each_runtime(|| async {
        for transport in [Transport::Plain, Transport::Tls] {
            let (listener, address) = support::listener().await;
            let reads = Arc::new(Notify::new());
            let (seen, mut sees) = mpsc::unbounded_channel();
            let handler = {
                let reads = Arc::clone(&reads);
                move |mut exchange: Exchange| {
                    let (reads, seen) = (Arc::clone(&reads), seen.clone());
                    async move {
                        // The handler reads nothing until the request trailers wait.
                        reads.notified().await;
                        let mut region = WriteLoan::new(Vec::with_capacity(WINDOWS));
                        let request = exchange.collect(&mut region).await?;
                        let body = region.filled() == pattern();
                        seen.send(Seen::Request(body, support::trailer_fields(&request)))
                            .unwrap();
                        exchange.respond(&ok(None)).await?;
                        exchange.write(&Lease::from(pattern())).await?;
                        // The client reads nothing yet, so the chunk waits for its window.
                        let trailer = [Field::new(b"x-response", b"done").unwrap()];
                        let mut finish = pin!(exchange.finish_with_trailers(&trailer));
                        let finished = support::once(finish.as_mut()).await;
                        seen.send(Seen::Waited(finished.is_none())).unwrap();
                        match finished {
                            Some(result) => result,
                            None => finish.await,
                        }
                    }
                }
            };
            let server = serve(transport, listener, handler);
            let client = support::h2_client(transport, address).await;
            let mut exchange = client
                .send(&request(b"/trailers", None), Clock.deadline(PATIENCE))
                .await
                .unwrap();
            exchange.write(&Lease::from(pattern())).await.unwrap();
            // The server reads nothing yet, so the chunk waits for its window.
            let trailer = [Field::new(b"x-request", b"done").unwrap()];
            {
                let mut finish = pin!(exchange.finish_with_trailers(&trailer));
                let finished = support::once(finish.as_mut()).await;
                assert!(
                    finished.is_none(),
                    "{transport:?}: the request trailers wait for the chunk before them: {finished:?}"
                );
                reads.notify_one();
                within(finish).await.unwrap();
            }
            let Seen::Request(body, trailers) = within(sees.recv()).await.unwrap() else {
                panic!("{transport:?}: the handler reports the request first");
            };
            assert!(body, "{transport:?}: each request byte arrives in its order");
            assert_eq!(trailers, [(b"x-request".to_vec(), b"done".to_vec())], "{transport:?}");
            within(exchange.response()).await.unwrap();
            let waited = within(sees.recv()).await.unwrap();
            assert!(
                matches!(waited, Seen::Waited(true)),
                "{transport:?}: the response trailers wait for the chunk before them: {waited:?}"
            );
            let mut region = WriteLoan::new(Vec::with_capacity(WINDOWS));
            let response = within(exchange.collect(&mut region)).await.unwrap();
            assert_eq!(region.filled(), pattern(), "{transport:?}");
            assert_eq!(
                support::trailer_fields(&response),
                [(b"x-response".to_vec(), b"done".to_vec())],
                "{transport:?}"
            );
            within(client.close()).await.unwrap();
            let report = within(server.close(Clock.deadline(PATIENCE))).await;
            assert_eq!(
                report,
                Report {
                    accepted: 1,
                    refused: 0,
                    failed: 0,
                    aborted: 0
                },
                "{transport:?}"
            );
        }
    });
}

#[test]
fn a_server_collects_a_request_body_longer_than_the_window_of_its_stream() {
    on_each_runtime(|| async {
        let (listener, address) = support::listener().await;
        let handler = |mut exchange: Exchange| async move {
            let mut region = WriteLoan::new(Vec::with_capacity(WINDOWS));
            let collected = exchange.collect(&mut region).await?;
            let complete = matches!(collected, Collect::Complete(None)) && region.filled() == pattern();
            exchange.respond(&ok(Some(0))).await?;
            // A handler that fails counts in the report of the close.
            complete
                .then_some(())
                .ok_or(Error::new(Kind::Partial, "the collect did not give the whole body"))
        };
        let server = serve(Transport::Plain, listener, handler);
        let client = support::h2_client(Transport::Plain, address).await;
        let length = Some(WINDOWS as u64);
        let mut exchange = client
            .send(&request(b"/collect", length), Clock.deadline(PATIENCE))
            .await
            .unwrap();
        exchange.write(&Lease::from(pattern())).await.unwrap();
        exchange.finish().await.unwrap();
        // The response comes only after the server collected each byte.
        within(exchange.response()).await.unwrap();
        within(client.close()).await.unwrap();
        let report = within(server.close(Clock.deadline(PATIENCE))).await;
        assert_eq!(
            (report.accepted, report.failed),
            (1, 0),
            "the handler collected each byte"
        );
    });
}

/// How a test gives the response of `/b` the highest urgency (RFC 9218).
#[derive(Clone, Copy, Debug)]
enum Signal {
    /// The request of `/b` has the `priority` field `u=0`, and `/a` has `u=7`.
    Field,
    /// The handler of `/b` calls `prioritize`.
    Server,
    /// The client calls `prioritize` on the exchange of `/b`: a PRIORITY_UPDATE.
    Update,
}

/// The highest urgency, for a response that the client uses whole.
const URGENT: Priority = Priority {
    urgency: Urgency::HIGHEST,
    incremental: false,
};

/// The initial HTTP/2 connection window in bytes.
const CONNECTION_WINDOW: usize = 65_535;

/// Each response needs more than two connection windows.
const LARGE: usize = 256 * 1024;

/// Both responses have queued data when the client releases the first window of `/a`.
/// It then reads only `/b`. The unread bytes of `/a` keep their connection credit.
/// Thus `/a` cannot finish until the client resumes it, and an ignored priority stalls `/b`.
#[test]
fn a_response_of_a_higher_urgency_completes_first_on_one_connection() {
    on_each_runtime(|| async {
        for signal in [Signal::Field, Signal::Server, Signal::Update] {
            let (listener, address) = support::listener().await;
            let (queued, mut bodies) = mpsc::unbounded_channel();
            let handler = move |mut exchange: Exchange| {
                let queued = queued.clone();
                async move {
                    let low = exchange.head().target().as_bytes() == b"/a";
                    if !low && matches!(signal, Signal::Server) {
                        exchange.prioritize(URGENT);
                    }
                    exchange.respond(&ok(Some(LARGE as u64))).await?;
                    let remaining = if low {
                        exchange.write(&Lease::from(vec![b'a'; CONNECTION_WINDOW])).await?;
                        LARGE - CONNECTION_WINDOW
                    } else {
                        LARGE
                    };
                    // A second chunk can enter the stream only after the first used its send credit.
                    exchange.write(&Lease::from(vec![b'x'; remaining])).await?;
                    queued.send(()).unwrap();
                    exchange.finish().await
                }
            };
            let server = serve(Transport::Plain, listener, handler);
            let limits = rsnetwork::client::Limits {
                h2: h2::Limits {
                    settings: h2::Settings {
                        initial_window_size: 1 << 20,
                        ..support::H2.settings
                    },
                    connection_window: u32::try_from(CONNECTION_WINDOW).unwrap(),
                    ..support::H2
                },
                ..support::CLIENT
            };
            let core = rsnetwork::client::Http2::plain(limits, Clock.domain(), &support::budget()).unwrap();
            let stream = tokio::net::TcpStream::connect(address).await.unwrap();
            let client = rsnetwork_tokio::client::Http2::new(core, stream, support::pools(&support::budget())).unwrap();
            let fields = |value| match signal {
                Signal::Field => vec![Field::new(b"priority", value).unwrap()],
                Signal::Server | Signal::Update => Vec::new(),
            };
            let (low, high) = (fields(b"u=7"), fields(b"u=0"));
            let send = |target, fields| {
                let client = client.clone();
                let request = Request {
                    fields,
                    ..request(target, Some(0))
                };
                async move { client.send(&request, Clock.deadline(PATIENCE)).await.unwrap() }
            };
            let mut a = within(send(b"/a", &low[..])).await;
            within(a.response()).await.unwrap();
            within(bodies.recv()).await.unwrap();
            let mut b = within(send(b"/b", &high[..])).await;
            if matches!(signal, Signal::Update) {
                within(b.prioritize(URGENT)).await.unwrap();
            }
            within(bodies.recv()).await.unwrap();
            let mut prefix = WriteLoan::new(Vec::with_capacity(CONNECTION_WINDOW));
            while prefix.filled().len() < CONNECTION_WINDOW {
                assert!(matches!(within(a.read_into(&mut prefix)).await.unwrap(), Read::Bytes(n) if n > 0));
            }
            assert!(prefix.filled().iter().all(|&byte| byte == b'a'));
            within(b.response()).await.unwrap();
            for (mut exchange, expected) in [(b, LARGE), (a, LARGE - CONNECTION_WINDOW)] {
                let mut body = WriteLoan::new(Vec::with_capacity(expected));
                let result = within(exchange.collect(&mut body))
                    .await
                    .expect("the scheduled response completes");
                assert!(matches!(result, Collect::Complete(None)), "{signal:?}: {result:?}");
                assert_eq!(body.filled().len(), expected, "{signal:?}");
            }
            within(client.close()).await.unwrap();
            within(server.close(Clock.deadline(PATIENCE))).await;
        }
    });
}

#[test]
fn a_waiting_http2_request_keeps_its_lifetime_and_a_stream_keeps_its_own_idle_limit() {
    use rsnetwork::buffer::Buffer as _;
    use rsnetwork::client::Operation;
    on_each_runtime(|| async {
        let (listener, address) = support::listener().await;
        let hold = Arc::new(Notify::new());
        let release = hold.clone();
        let server = serve(Transport::Plain, listener, move |mut exchange: Exchange| {
            let hold = hold.clone();
            async move {
                if exchange.head().target().as_bytes() == b"/slow" {
                    exchange.respond(&ok(Some(3))).await?;
                    exchange.write(&Lease::from(&b"a"[..])).await?;
                    hold.notified().await;
                } else {
                    exchange.respond(&ok(Some(0))).await?;
                    exchange.finish().await?;
                }
                Ok(())
            }
        });
        let mut limits = support::CLIENT;
        limits.h2.settings.max_concurrent_streams = 1;
        let mem = support::budget();
        let stream = tokio::net::TcpStream::connect(address).await.unwrap();
        let core = rsnetwork::client::Http2::plain(limits, Clock.domain(), &mem).unwrap();
        let client = rsnetwork_tokio::client::Http2::new(core, stream, support::pools(&mem)).unwrap();
        let slow_time = Operation::new(Clock.deadline(PATIENCE), NonZeroUsize::MIN)
            .with_body_idle(Duration::from_millis(300))
            .unwrap();
        let mut slow = client.send(&request(b"/slow", Some(0)), &slow_time).await.unwrap();
        slow.response().await.unwrap();
        assert!(matches!(slow.next().await.unwrap(),rsnetwork::body::Part::Data(d) if d.bytes()==b"a"));
        let waiting = Operation::new(Clock.deadline(Duration::from_millis(40)), NonZeroUsize::MIN);
        let error = within(client.send(&request(b"/waiting", Some(0)), &waiting))
            .await
            .unwrap_err();
        assert_eq!(
            (error.kind(), error.reason()),
            (Kind::Deadline, "the deadline came before the request went out")
        );
        let error = within(slow.next()).await.unwrap_err();
        assert_eq!(
            (error.kind(), error.reason()),
            (Kind::Deadline, "the response body reached its idle limit")
        );
        assert_eq!(slow.delivered(), 1);
        drop(slow);
        release.notify_one();
        let mut next = within(client.send(&request(b"/next", Some(0)), Clock.deadline(PATIENCE)))
            .await
            .unwrap();
        assert_eq!(within(next.response()).await.unwrap().status().code(), 200);
        drop(next);
        drop(client);
        within(server.close(Clock.deadline(PATIENCE))).await;
    });
}

/// The client has one place for a stream, and each caller keeps its exchange. The request that
/// waits goes out when the caller before it reads the end of its response, or its error.
#[test]
fn a_waiting_http2_request_goes_out_when_the_caller_before_it_reads_its_end() {
    on_each_runtime(|| async {
        let (listener, address) = support::listener().await;
        let server = serve(Transport::Plain, listener, |mut exchange: Exchange| async move {
            // An exchange that drops with no response resets its stream.
            if exchange.head().target().as_bytes() == b"/reset" {
                return Ok(());
            }
            exchange.respond(&ok(Some(0))).await
        });
        let mut limits = support::CLIENT;
        limits.h2.settings.max_concurrent_streams = 1;
        let mem = support::budget();
        let stream = tokio::net::TcpStream::connect(address).await.unwrap();
        let core = rsnetwork::client::Http2::plain(limits, Clock.domain(), &mem).unwrap();
        let client = rsnetwork_tokio::client::Http2::new(core, stream, support::pools(&mem)).unwrap();
        for target in [b"/empty", b"/reset"] {
            let send = |target| {
                let client = client.clone();
                async move {
                    client
                        .send(&request(target, Some(0)), Clock.deadline(PATIENCE))
                        .await
                        .unwrap()
                }
            };
            let mut first = within(send(target)).await;
            let next = tokio::spawn(send(b"/next!"));
            // The answer to the first request arrives, and nobody reads it.
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert!(!next.is_finished());
            match within(first.response()).await {
                Ok(_) => assert!(matches!(
                    within(collect(&mut first)).await,
                    (Collect::Complete(None), _)
                )),
                Err(error) => assert_eq!((target, error.kind()), (b"/reset", Kind::Uncertain)),
            }
            let mut next = within(next).await.unwrap();
            assert_eq!(within(next.response()).await.unwrap().status().code(), 200);
            drop((first, next));
        }
        drop(client);
        within(server.close(Clock.deadline(PATIENCE))).await;
    });
}

/// Serves the gRPC calls of the next connection of `listener` until its client closes. Each held
/// call gives the end of its request body to `report`.
#[cfg(feature = "grpc")]
fn serve_grpc(
    transport: Transport,
    listener: tokio::net::TcpListener,
    report: impl Fn(Outcome) + Clone + Send + 'static,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut server = support::h2_server(transport, &listener).await;
        let mut handlers = Vec::new();
        while let Some(exchange) = server.request().await.unwrap() {
            handlers.push(tokio::spawn(support::grpc_server(exchange, report.clone())));
        }
        for handler in handlers {
            handler.await.unwrap().unwrap();
        }
        server.close().await.unwrap();
    })
}

#[cfg(feature = "grpc")]
#[test]
fn a_unary_and_a_bidirectional_grpc_call_get_their_messages_and_their_status() {
    on_each_runtime(|| async {
        for transport in [Transport::Plain, Transport::Tls] {
            let (listener, address) = support::listener().await;
            let server = serve_grpc(transport, listener, drop);
            let client = support::h2_client(transport, address).await;
            let echo = support::grpc_call(b"/test.Echo/Echo");
            let mut unary = within(client.call(&echo, Clock.deadline(PATIENCE))).await.unwrap();
            within(unary.send_last(&Lease::from(&b"ping"[..]))).await.unwrap();
            assert_eq!(within(support::grpc_reply(&mut unary)).await, Some(b"ping".to_vec()));
            assert_eq!(within(support::grpc_reply(&mut unary)).await, None, "{transport:?}");
            // Each reply comes before the next message goes.
            let mut both = within(client.call(&echo, Clock.deadline(PATIENCE))).await.unwrap();
            within(both.send(&Lease::from(&b"one"[..]))).await.unwrap();
            assert_eq!(within(support::grpc_reply(&mut both)).await, Some(b"one".to_vec()));
            within(both.send_last(&Lease::from(&b"two"[..]))).await.unwrap();
            assert_eq!(within(support::grpc_reply(&mut both)).await, Some(b"two".to_vec()));
            assert_eq!(within(support::grpc_reply(&mut both)).await, None, "{transport:?}");
            drop((unary, both));
            within(client.close()).await.unwrap();
            within(server).await.unwrap();
        }
    });
}

#[cfg(feature = "grpc")]
#[test]
fn a_grpc_deadline_and_a_dropped_call_each_reset_the_stream_with_cancel() {
    use rsnetwork::grpc::Piece;
    use std::assert_matches;

    on_each_runtime(|| async {
        let (listener, address) = support::listener().await;
        let (ends, mut ended) = mpsc::unbounded_channel();
        let server = serve_grpc(Transport::Plain, listener, move |outcome| drop(ends.send(outcome)));
        let client = support::h2_client(Transport::Plain, address).await;
        let hold = support::grpc_call(b"/test.Echo/Hold");
        let cancel = u64::from(ErrorCode::CANCEL.0);
        // The server holds the call after one message, and the deadline ends it.
        let mut call = within(client.call(&hold, Clock.deadline(DEADLINE))).await.unwrap();
        within(call.send(&Lease::from(&b"wait"[..]))).await.unwrap();
        assert_matches!(within(call.next()).await, Ok(Piece::Message { rest: 0, .. }));
        assert_eq!(within(call.next()).await.unwrap_err().kind(), Kind::Deadline);
        assert_matches!(within(ended.recv()).await, Some(Outcome::Reset(Some(code))) if code == cancel);
        // A call that drops before its end resets its stream.
        let mut call = within(client.call(&hold, Clock.deadline(PATIENCE))).await.unwrap();
        within(call.send(&Lease::from(&b"wait"[..]))).await.unwrap();
        assert_matches!(within(call.next()).await, Ok(Piece::Message { rest: 0, .. }));
        drop(call);
        assert_matches!(within(ended.recv()).await, Some(Outcome::Reset(Some(code))) if code == cancel);
        within(client.close()).await.unwrap();
        within(server).await.unwrap();
    });
}
