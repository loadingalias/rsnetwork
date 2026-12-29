//! The HTTP/1.1 server on the Tokio binding: the N104 cases whose result depends on the socket,
//! the timer, or the tasks (N107), and the close of a server, which joins each task that it
//! spawned. Each case runs on a current-thread and on a multi-thread runtime. `http2.rs` has the
//! HTTP/2 cases (N213).
// Clippy applies `allow-unwrap-in-tests` and `allow-panic-in-tests` to the helpers of a test
// outside `tests/` of the workspace root only under `cfg(test)`.
#![cfg(test)]

#[expect(
    dead_code,
    reason = "the server cases forward each record; the client cases cut and reset"
)]
mod support;

use core::future::poll_fn;
use core::num::NonZeroUsize;
use core::pin::pin;
use core::task::Poll;
use core::time::Duration;
use std::io::Write as _;
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::mpsc;
use std::thread;
use std::time::Instant;

use rsnetwork::body::{Outcome, Read};
use rsnetwork::buffer::{Backing, Lease, WriteLoan};
use rsnetwork::client::Request;
use rsnetwork::drive::Kind;
use rsnetwork::server::{self, Closed, Delivery, Linger, Response};
use rsnetwork::value::{Authority, Field, Method, Status, Target};
use rsnetwork_tokio::Clock;
use rsnetwork_tokio::server::{Exchange, Report, Server};
use support::{
    ALERT_RECORD, HEAD_TIMEOUT, Held, Last, PATIENCE, Proxy, Transport, ok, on_each_runtime, once, read_to_end,
    trailer_fields,
};
use tokio::sync::{Notify, mpsc as channel, oneshot};

/// A body larger than the socket buffers of loopback: 16 parts of 1 MiB.
const PART: usize = 1 << 20;
const PARTS: usize = 16;

#[test]
fn a_reset_after_the_handler_finished_gives_a_partial_delivery_apart_from_the_finish() {
    on_each_runtime(|| async {
        for transport in [Transport::Plain, Transport::Tls] {
            let (listener, address) = support::listener().await;
            let (finished, finish) = oneshot::channel();
            let serving = tokio::spawn(async move {
                let mut server = support::server(transport, &listener).await;
                let mut exchange = server.request().await.unwrap().expect("a request");
                let total = (PART * PARTS) as u64;
                exchange.respond(&ok(Some(total))).await.unwrap();
                for _ in 0..PARTS {
                    exchange.write(&Lease::from(vec![b'x'; PART])).await.unwrap();
                }
                exchange.finish().await.unwrap();
                // The handler is complete, and the client reads nothing: the delivery goes on.
                let Some(Delivery::Sending {
                    finished: true,
                    accepted,
                }) = exchange.delivery()
                else {
                    panic!("{transport:?}: {:?}", exchange.delivery());
                };
                assert!(accepted < total, "{transport:?}: {accepted}");
                finished.send(()).unwrap();
                let closed = server.close().await.unwrap();
                (closed, exchange.delivery(), total)
            });
            let mut client = support::client(transport, address).await;
            client
                .send(&support::get(b"/"), Clock.deadline(PATIENCE))
                .await
                .unwrap();
            client.response().await.unwrap();
            finish.await.unwrap();
            // A client that drops before its release resets the connection.
            drop(client);
            let (closed, delivery, total) = serving.await.unwrap();
            assert!(
                matches!(closed, Closed { result: Err(error), .. } if error.kind() == Kind::Partial),
                "{transport:?}: {closed:?}"
            );
            assert!(
                matches!(
                    delivery,
                    Some(Delivery::Partial { finished: true, accepted, error })
                        if accepted < total && error.kind() == Kind::Partial
                ),
                "{transport:?}: {delivery:?}"
            );
        }
    });
}

#[test]
fn a_complete_delivery_needs_each_byte_of_the_response() {
    on_each_runtime(|| async {
        let (listener, address) = support::listener().await;
        let (collected, collect) = oneshot::channel();
        let serving = tokio::spawn(async move {
            let mut server = support::server(Transport::Plain, &listener).await;
            let mut exchange = server.request().await.unwrap().expect("a request");
            exchange.respond(&ok(None)).await.unwrap();
            exchange.write(&Lease::from(&b"hello"[..])).await.unwrap();
            exchange.finish().await.unwrap();
            collect.await.unwrap();
            exchange.delivery()
        });
        let mut client = support::client(Transport::Plain, address).await;
        client
            .send(&support::get(b"/"), Clock.deadline(PATIENCE))
            .await
            .unwrap();
        client.response().await.unwrap();
        let mut region = WriteLoan::new(Vec::with_capacity(64));
        client.collect(&mut region).await.unwrap();
        assert_eq!(region.filled(), b"hello");
        collected.send(()).unwrap();
        // The client read each byte, and the chunk framing does not count as body bytes.
        assert_eq!(serving.await.unwrap(), Some(Delivery::Complete { accepted: 5 }));
    });
}

#[test]
fn a_whole_response_to_head_gives_the_length_of_its_body_and_no_body() {
    on_each_runtime(|| async {
        let (listener, address) = support::listener().await;
        let server = Server::serve(
            listener,
            NonZeroUsize::MIN,
            support::pools(&support::budget()),
            || Ok(support::core_server(Transport::Plain)),
            |mut exchange| async move { exchange.respond_with(Status::OK, &[], &Lease::from(&b"ok"[..])).await },
        );
        let read = tokio::task::spawn_blocking(move || {
            let mut socket = TcpStream::connect(address).unwrap();
            socket
                .write_all(b"HEAD / HTTP/1.1\r\nhost: a\r\n\r\nGET / HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n")
                .unwrap();
            read_to_end(&mut socket)
        });
        let bytes = String::from_utf8(read.await.unwrap()).unwrap();
        let [head, get, body] = bytes.split("\r\n\r\n").collect::<Vec<_>>().try_into().unwrap();
        for head in [head, get] {
            assert!(
                head.starts_with("HTTP/1.1 200 ") && head.ends_with("content-length: 2"),
                "{head}"
            );
        }
        assert_eq!(body, "ok");
        assert_eq!(server.close(Clock.deadline(PATIENCE)).await.failed, 0);
    });
}

/// What the close test learns from the server.
#[derive(Debug, PartialEq, Eq)]
enum Event {
    /// The server accepted a connection.
    Started,
    /// The handler finished the response to `/a`, and waits.
    First,
}

#[test]
fn a_close_drains_the_request_in_flight_refuses_the_one_that_the_handler_did_not_see_and_joins_each_task() {
    on_each_runtime(|| async {
        let before = tokio::runtime::Handle::current().metrics().num_alive_tasks();
        let (listener, address) = support::listener().await;
        let (events, mut seen) = channel::unbounded_channel();
        let proceed = Arc::new(Notify::new());
        // Each handler holds a copy until it ends.
        let alive = Arc::new(());
        let handler = {
            let (events, proceed, alive) = (events.clone(), Arc::clone(&proceed), Arc::clone(&alive));
            move |mut exchange: Exchange| {
                let (events, proceed, alive) = (events.clone(), Arc::clone(&proceed), Arc::clone(&alive));
                async move {
                    let _alive = Held(alive);
                    exchange.respond_with(Status::OK, &[], &Lease::from(&b"ok"[..])).await?;
                    // The close comes before the connection takes `/b`. The event goes out at the end of a poll, so
                    // the handler returns in a poll that starts after the close.
                    if exchange.head().target().as_bytes() == b"/a" {
                        let mut wait = pin!(proceed.notified());
                        poll_fn(|cx| {
                            let waited = wait.as_mut().poll(cx);
                            if waited.is_pending() {
                                events.send(Event::First).unwrap();
                            }
                            waited
                        })
                        .await;
                    }
                    Ok(())
                }
            }
        };
        let make = move || {
            events.send(Event::Started).unwrap();
            Ok(support::core_server(Transport::Plain))
        };
        let pools = support::pools(&support::budget());
        let server = Server::serve(listener, NonZeroUsize::new(4).unwrap(), pools, make, handler);
        // Two pipelined requests on one connection, and a connection with no request.
        let pipelined = thread::spawn(move || {
            let mut socket = TcpStream::connect(address).unwrap();
            socket
                .write_all(b"GET /a HTTP/1.1\r\nhost: a\r\n\r\nGET /b HTTP/1.1\r\nhost: a\r\n\r\n")
                .unwrap();
            read_to_end(&mut socket)
        });
        let idle = thread::spawn(move || read_to_end(&mut TcpStream::connect(address).unwrap()));
        // Both connections started, and the handler finished the response to `/a`.
        let (mut started, mut first) = (0, false);
        while started < 2 || !first {
            match seen.recv().await.unwrap() {
                Event::Started => started += 1,
                Event::First => first = true,
            }
        }
        // The close starts, and then the handler returns.
        let mut closing = pin!(server.close(Clock.deadline(Duration::from_secs(5))));
        poll_fn(|cx| {
            assert!(closing.as_mut().poll(cx).is_pending(), "the close waits for its tasks");
            Poll::Ready(())
        })
        .await;
        proceed.notify_one();
        let report = closing.await;
        assert_eq!(Arc::strong_count(&alive), 1, "the close joined each handler");
        assert_eq!(
            report,
            Report {
                accepted: 2,
                refused: 0,
                failed: 0,
                aborted: 0
            }
        );
        // The runtime released each task that the close joined.
        support::joined(before).await;
        let bytes = pipelined.join().unwrap();
        let ok_end = bytes
            .windows(2)
            .position(|pair| pair == b"ok")
            .expect("the first response")
            + 2;
        let (first, refusal) = bytes.split_at(ok_end);
        assert!(first.starts_with(b"HTTP/1.1 200 "), "{}", first.escape_ascii());
        assert!(refusal.starts_with(b"HTTP/1.1 503 "), "{}", refusal.escape_ascii());
        assert!(refusal.windows(17).any(|line| line == b"connection: close"));
        assert_eq!(idle.join().unwrap(), b"");
    });
}

#[test]
fn over_tls_a_shutdown_sends_close_notify_before_the_linger() {
    on_each_runtime(|| async {
        let (listener, address) = support::listener().await;
        let proxy = Proxy::new(address, Last::Forward);
        let serving = tokio::spawn(async move {
            let mut server = support::server(Transport::Tls, &listener).await;
            let mut exchange = server.request().await.unwrap().expect("a request");
            server.shutdown(Clock.deadline(Duration::from_secs(5))).unwrap();
            exchange
                .respond_with(Status::OK, &[], &Lease::from(&b"ok"[..]))
                .await
                .unwrap();
            drop(exchange);
            assert!(server.request().await.unwrap().is_none());
            server.close().await.unwrap()
        });
        let mut client = support::client(Transport::Tls, proxy.address).await;
        client
            .send(&support::get(b"/"), Clock.deadline(PATIENCE))
            .await
            .unwrap();
        client.response().await.unwrap();
        let mut region = WriteLoan::new(Vec::with_capacity(64));
        client.collect(&mut region).await.unwrap();
        assert_eq!(region.filled(), b"ok");
        client.close().await.unwrap();
        assert_eq!(serving.await.unwrap().result, Ok(()));
        // The last record of the server before the end of its stream is an alert: close_notify.
        let (_, server_last) = proxy.last_records();
        assert_eq!(server_last, Some(ALERT_RECORD));
    });
}

/// How the client of the linger test ends.
#[derive(Clone, Copy, Debug)]
enum Late {
    /// It sends 600 bytes, and then the end of its stream.
    Ended,
    /// It sends 1001 bytes, more than the linger takes.
    Flooded,
    /// It sends 600 bytes, and then nothing.
    Slow,
}

#[test]
fn the_linger_discards_late_bytes_and_ends_at_the_end_of_input_its_bytes_or_its_time() {
    const LINGER: Linger = Linger {
        time: Duration::from_secs(1),
        bytes: 1000,
    };
    on_each_runtime(|| async {
        for late in [Late::Ended, Late::Flooded, Late::Slow] {
            let (listener, address) = support::listener().await;
            let (done, ended) = mpsc::channel::<()>();
            let client = thread::spawn(move || {
                let mut socket = TcpStream::connect(address).unwrap();
                socket
                    .write_all(b"POST / HTTP/1.1\r\nhost: a\r\ncontent-length: 100000\r\n\r\nfirst bytes")
                    .unwrap();
                // The server sends its response and the end of its stream, and then lingers.
                let response = read_to_end(&mut socket);
                socket.write_all(&[b'x'; 600]).unwrap();
                match late {
                    Late::Ended => socket.shutdown(std::net::Shutdown::Write).unwrap(),
                    // The server can close after the bytes of its limit, so this write can fail.
                    Late::Flooded => drop(socket.write_all(&[b'x'; 401])),
                    Late::Slow => {}
                }
                // The socket stays open until the server ended.
                ended.recv_timeout(PATIENCE).unwrap();
                response
            });
            let (stream, _) = listener.accept().await.unwrap();
            let limits = server::Limits {
                linger: LINGER,
                ..support::server_limits()
            };
            let core = server::Http::plain(limits, Clock.domain(), &support::budget()).unwrap();
            let mut server =
                rsnetwork_tokio::server::Http::new(core, stream, support::pools(&support::budget())).unwrap();
            let mut exchange = server.request().await.unwrap().expect("a request");
            let started = Instant::now();
            // The server does not read the body, which is longer than the drain.
            let too_large = Response {
                status: Status::new(413).unwrap(),
                fields: &[],
                length: Some(0),
            };
            exchange.respond(&too_large).await.unwrap();
            drop(exchange);
            assert!(server.request().await.unwrap().is_none());
            let closed = server.close().await.unwrap();
            let elapsed = started.elapsed();
            done.send(()).unwrap();
            assert_eq!(closed.result, Ok(()), "{late:?}");
            match late {
                Late::Ended | Late::Flooded => assert!(elapsed < LINGER.time, "{late:?}: {elapsed:?}"),
                Late::Slow => assert!(elapsed >= LINGER.time, "{late:?}: {elapsed:?}"),
            }
            let response = client.join().unwrap();
            assert!(response.starts_with(b"HTTP/1.1 413 "), "{}", response.escape_ascii());
            assert!(response.windows(17).any(|line| line == b"connection: close"));
        }
    });
}

#[test]
fn a_reset_inside_the_request_body_ends_it_reset_not_truncated() {
    on_each_runtime(|| async {
        let (listener, address) = support::listener().await;
        let (reset, resets) = mpsc::channel();
        let client = thread::spawn(move || {
            let socket = TcpStream::connect(address).unwrap();
            (&socket)
                .write_all(b"POST / HTTP/1.1\r\nhost: a\r\ncontent-length: 10\r\n\r\nfour")
                .unwrap();
            resets.recv_timeout(PATIENCE).unwrap();
            support::reset_at_close(&socket);
        });
        let mut server = support::server(Transport::Plain, &listener).await;
        let mut exchange = server.request().await.unwrap().expect("a request");
        let mut region = WriteLoan::new(Backing::from(Vec::with_capacity(16)));
        while region.filled().len() < 4 {
            assert!(matches!(exchange.read_into(&mut region).await.unwrap(), Read::Bytes(_)));
        }
        reset.send(()).unwrap();
        client.join().unwrap();
        let read = exchange.read_into(&mut region).await.unwrap();
        assert!(matches!(read, Read::Done(Outcome::Reset(None))), "{read:?}");
        drop(exchange);
        let closed = server.close().await.unwrap();
        assert!(
            matches!(closed, Closed { result: Err(error), .. } if error.kind() == Kind::Partial),
            "{closed:?}"
        );
    });
}

#[test]
fn over_tls_the_head_timeout_bounds_the_handshake() {
    on_each_runtime(|| async {
        let (listener, address) = support::listener().await;
        // A part of a record header, and then nothing.
        let client = thread::spawn(move || {
            let mut socket = TcpStream::connect(address).unwrap();
            socket.write_all(&[22, 3, 1]).unwrap();
            read_to_end(&mut socket)
        });
        let started = Instant::now();
        let mut server = support::server(Transport::Tls, &listener).await;
        assert!(server.request().await.unwrap().is_none());
        let closed = server.close().await.unwrap();
        assert!(started.elapsed() >= HEAD_TIMEOUT, "{:?}", started.elapsed());
        assert!(
            matches!(closed, Closed { result: Err(error), .. } if error.kind() == Kind::Deadline),
            "{closed:?}"
        );
        client.join().unwrap();
    });
}

/// The most parts of 1 MiB that a sender writes before its output queue is full: more than the
/// queue and the socket buffers of loopback hold, also when the kernel grows them.
const PARTS_MAX: usize = 256;

/// Over HTTP/1.1, trailers go after each byte of a body that filled the output queue and the
/// socket buffers, in each direction. The core tests of `tests/client.rs` and `tests/server.rs`
/// prove that a trailer call waits at a full queue. Here the kernel can free room between two
/// polls, so this test does not assert that wait.
#[test]
fn over_http1_trailers_follow_each_byte_of_a_body_that_filled_the_output_in_each_direction() {
    on_each_runtime(|| async {
        let (listener, address) = support::listener().await;
        let (client_waited, server_reads) = oneshot::channel();
        let (server_waited, client_reads) = oneshot::channel();
        let serving = tokio::spawn(async move {
            let mut server = support::server(Transport::Plain, &listener).await;
            let mut exchange = server.request().await.unwrap().expect("a request");
            let sent: usize = server_reads.await.unwrap();
            let mut region = WriteLoan::new(Vec::with_capacity(PART * sent));
            let request = exchange.collect(&mut region).await.unwrap();
            assert_eq!(region.filled().len(), PART * sent);
            assert!(region.filled().iter().all(|&byte| byte == b'c'));
            exchange.respond(&ok(None)).await.unwrap();
            // The client reads nothing, so a write waits when the output queue is full. A write
            // that waits queued nothing.
            let part = Lease::from(vec![b's'; PART]);
            let mut parts = 0;
            while let Some(written) = once(pin!(exchange.write(&part))).await {
                written.unwrap();
                parts += 1;
                assert!(parts < PARTS_MAX, "the output queue of the server is never full");
            }
            let trailer = [Field::new(b"x-response", b"done").unwrap()];
            let finish = exchange.finish_with_trailers(&trailer);
            server_waited.send(parts).unwrap();
            finish.await.unwrap();
            // Bytes move only inside calls: the next request moves the rest of the response, and
            // it ends at the close of the client.
            assert!(server.request().await.unwrap().is_none());
            trailer_fields(&request)
        });

        let mut client = support::client(Transport::Plain, address).await;
        let request = Request {
            method: Method::POST,
            target: Target::new(b"/trailers").unwrap(),
            authority: Authority::new(b"server.test").unwrap(),
            fields: &[],
            length: None,
        };
        client.send(&request, Clock.deadline(PATIENCE)).await.unwrap();
        // The server reads nothing yet, so a write waits when the output queue is full.
        let part = Lease::from(vec![b'c'; PART]);
        let mut parts = 0;
        while let Some(written) = once(pin!(client.write(&part))).await {
            written.unwrap();
            parts += 1;
            assert!(parts < PARTS_MAX, "the output queue of the client is never full");
        }
        let trailer = [Field::new(b"x-request", b"done").unwrap()];
        {
            let finish = client.finish_with_trailers(&trailer);
            client_waited.send(parts).unwrap();
            finish.await.unwrap();
        }
        client.response().await.unwrap();
        let sent = client_reads.await.unwrap();
        let mut region = WriteLoan::new(Vec::with_capacity(PART * sent));
        let response = client.collect(&mut region).await.unwrap();
        assert_eq!(trailer_fields(&response), [(b"x-response".to_vec(), b"done".to_vec())]);
        assert_eq!(region.filled().len(), PART * sent);
        assert!(region.filled().iter().all(|&byte| byte == b's'));
        client.close().await.unwrap();
        assert_eq!(serving.await.unwrap(), [(b"x-request".to_vec(), b"done".to_vec())]);
    });
}
