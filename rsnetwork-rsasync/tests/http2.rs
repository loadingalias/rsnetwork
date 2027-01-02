//! HTTP/2 on the rsasync binding (N209): the streams of one connection in tasks of their own, on
//! the local workers and on the movable pool. The client owns its driver and joins it at close.
//! The server joins each handler task. Includes stream deadlines, shutdown, the N203 floods, and the
//! wait of a server for its budget (N716, N717), on HTTP/1.1, on HTTP/2, and in a TLS handshake.
// Clippy applies `allow-unwrap-in-tests` and `allow-panic-in-tests` to the helpers of a test
// outside `tests/` of the workspace root only under `cfg(test)`.
#![cfg(test)]
// The proxy of the support resets a connection with `SO_LINGER` 0.
#![feature(tcp_linger)]
#![feature(future_join)]

#[expect(
    dead_code,
    reason = "the HTTP/2 cases use only the HTTP/2 helpers and the runtimes of the support"
)]
#[macro_use]
mod support;
#[path = "../../tests/binding/h2.rs"]
mod peer;
use peer::{
    C31, STARVED, STREAMS, answer_a_batch, answer_a_slow_client, cancel_a_wait, end_a_stalled_response, frame,
    hold_each_slot, preface, rapid_reset, raw, starve, starve_a_handshake,
};

use core::alloc::Layout;
use core::num::{NonZeroU32, NonZeroUsize};
use core::pin::pin;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::time::Duration;
use std::io::{Read as _, Write as _};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Instant;

use rsnetwork::body::{Collect, Outcome, Part, Read};
use rsnetwork::buffer::{Buffer as _, Lease, WriteLoan};
use rsnetwork::client::{Operation, Request};
use rsnetwork::drive::{Error, Kind};
use rsnetwork::h2;
use rsnetwork::host::Pools;
use rsnetwork::server::{self, Cleartext, Closed, Delivery};
use rsnetwork::tls::RECORD_BYTES_MAX;
use rsnetwork::value::{Field, Method, Status, Target};
use rsnetwork_rsasync::server::{Exchange, Http, Report};
use rsnetwork_rsasync::{Clock, Socket, Tcp, client};
use support::{ALERT_RECORD, Count, Last, PATIENCE, Proxy, Transport, get, ok, once, region, within};

/// The deadline of the exchanges whose peer stops.
const DEADLINE: Duration = Duration::from_millis(300);

/// The connections of each server of the cases.
const CONNECTIONS: NonZeroUsize = NonZeroUsize::new(4).unwrap();

/// A request with no body for `target`.
fn request(target: &'static [u8]) -> Request<'static> {
    Request {
        target: Target::new(target).unwrap(),
        ..get(b"/")
    }
}

/// Collects the body of `exchange`: whether it is complete with no trailers, and its bytes.
async fn collect<S: Tcp>(exchange: &mut client::Exchange<S>) -> (bool, Vec<u8>) {
    let mut region = WriteLoan::new(Vec::with_capacity(64));
    let collected = within(exchange.collect(&mut region)).await.unwrap();
    (matches!(collected, Collect::Complete(None)), region.filled().to_vec())
}

#[test]
fn a_full_worker_refuses_a_second_client_and_close_returns_the_driver_slot() {
    use support::local;

    let runtime = local::builder().task_slots(1).build().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    local::on(&runtime, async {
        let first = local::h2_client(Transport::Plain, address).await;
        let second = client::Http2::new(
            support::core_h2_client(Transport::Plain),
            local::connect(address).await,
            support::pools(),
        );
        let refused = second.unwrap_err().downcast::<Error>().unwrap();
        assert_eq!(refused.kind(), Kind::Overload);
        within(first.close()).await.unwrap();
        let next = local::h2_client(Transport::Plain, address).await;
        within(next.close()).await.unwrap();
    });
    assert!(!runtime.shutdown().expired());
}

/// The whole frames of `bytes`: the type, the flags, the stream, and the payload of each.
fn frames(mut bytes: &[u8]) -> Vec<(u8, u8, u32, Vec<u8>)> {
    let mut frames = Vec::new();
    while let Some((&[high, middle, low, kind, flags, a, b, c, d], rest)) = bytes.split_first_chunk::<9>()
        && let Some((payload, rest)) =
            rest.split_at_checked(usize::from(high) << 16 | usize::from(middle) << 8 | usize::from(low))
    {
        frames.push((kind, flags, u32::from_be_bytes([a, b, c, d]), payload.to_vec()));
        bytes = rest;
    }
    frames
}

/// The payload of the DATA frames of each stream of `bytes`, the frames of a client after its
/// preface, in the order of the first frame of each stream.
fn bodies(bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut bodies: Vec<(u32, Vec<u8>)> = Vec::new();
    for (_, _, stream, payload) in frames(bytes).into_iter().filter(|&(kind, ..)| kind == 0) {
        match bodies.iter_mut().find(|(known, _)| *known == stream) {
            Some((_, body)) => body.extend_from_slice(&payload),
            None => bodies.push((stream, payload)),
        }
    }
    bodies.into_iter().map(|(_, body)| body).collect()
}

/// The connections that `report` counts: accepted, refused, failed, and aborted.
fn counts(report: Report) -> (u64, u64, u64, u64) {
    (report.accepted, report.refused, report.failed, report.aborted)
}

each_mode! {
    #[test]
    fn two_tasks_share_one_connection_and_a_stalled_body_holds_back_only_its_own_stream() {
        for transport in [Transport::Plain, Transport::Tls] {
            let runtime = mode::runtime();
            let release = Count::new();
            let handler = {
                let release = Arc::clone(&release);
                move |mut exchange: Exchange<mode::Tcp>| {
                    let release = Arc::clone(&release);
                    async move {
                        if exchange.head().target().as_bytes() == b"/slow" {
                            exchange.respond(&ok(Some(8))).await?;
                            exchange.write(&Lease::from(&b"slow"[..])).await?;
                            release.reach(1).await;
                            exchange.write(&Lease::from(&b"rest"[..])).await?;
                        } else {
                            exchange.respond(&ok(Some(5))).await?;
                            exchange.write(&Lease::from(&b"quick"[..])).await?;
                        }
                        exchange.finish().await
                    }
                }
            };
            let make = move || Ok(support::core_h2_server(transport));
            let server = mode::serve_with(&runtime, CONNECTIONS, make, handler);
            let address = server.local_addr();
            mode::on(&runtime, async move {
                let client = mode::h2_client(transport, address).await;
                let read = Count::new();
                let slow = mode::spawn({
                    let (client, read) = (client.clone(), Arc::clone(&read));
                    async move {
                        let mut exchange = client
                            .send(&request(b"/slow"), Clock.deadline(PATIENCE))
                            .await
                            .unwrap();
                        exchange.response().await.unwrap();
                        let mut region = WriteLoan::new(Vec::with_capacity(64));
                        while region.filled().len() < 4 {
                            assert!(matches!(exchange.read_into(&mut region).await.unwrap(), Read::Bytes(_)));
                        }
                        read.raise();
                        // This read waits: the rest comes after the other stream completed.
                        let collected = exchange.collect(&mut region).await.unwrap();
                        (
                            matches!(collected, Collect::Complete(None)),
                            region.filled().to_vec(),
                        )
                    }
                });
                within(read.reach(1)).await;
                // The handler of the slow stream waits for the release, so the quick stream
                // completes while the slow one is in flight.
                let mut quick = within(client.send(&request(b"/quick"), Clock.deadline(PATIENCE)))
                    .await
                    .unwrap();
                within(quick.response()).await.unwrap();
                assert_eq!(collect(&mut quick).await, (true, b"quick".to_vec()), "{transport:?}");
                release.raise();
                assert_eq!(
                    within(slow).await.unwrap(),
                    (true, b"slowrest".to_vec()),
                    "{transport:?}"
                );
                drop(quick);
                within(client.close()).await.unwrap();
                let report = within(server.close(Clock.deadline(PATIENCE))).await;
                assert_eq!(counts(report), (1, 0, 0, 0), "{transport:?}");
            });
            assert!(
                !runtime.shutdown().expired(),
                "each operation ended in the grace period"
            );
        }
    }

    #[test]
    fn a_client_that_uploads_one_body_while_it_downloads_another_completes_both() {
        // Each end can send 8 MiB before the other one reads, more than the sockets hold.
        const TOTAL: usize = 32 << 20;
        const PART: usize = 256 << 10;
        const DUPLEX: h2::Limits = h2::Limits {
            settings: h2::Settings {
                initial_window_size: 8 << 20,
                ..support::H2.settings
            },
            connection_window: 8 << 20,
            ..support::H2
        };
        let runtime = mode::runtime();
        let handler = |mut exchange: Exchange<mode::Tcp>| async move {
            if exchange.head().target().as_bytes() == b"/down" {
                exchange.respond(&ok(Some(TOTAL as u64))).await?;
                let part = Lease::from(vec![b'd'; PART]);
                for _ in 0..TOTAL / PART {
                    exchange.write(&part).await?;
                }
            } else {
                let mut length = 0;
                while let Part::Data(data) = exchange.next().await? {
                    length += data.initialized();
                }
                assert_eq!(length, TOTAL, "the upload is complete");
                exchange.respond(&ok(Some(0))).await?;
            }
            exchange.finish().await
        };
        let make = || {
            let limits = server::Limits {
                h2: DUPLEX,
                cleartext: Cleartext::Http2,
                ..support::server_limits()
            };
            server::Http::plain(limits, Clock.domain(), &support::budget())
        };
        let server = mode::serve_with(&runtime, CONNECTIONS, make, handler);
        let address = server.local_addr();
        mode::on(&runtime, async move {
            let limits = rsnetwork::client::Limits {
                h2: DUPLEX,
                ..support::CLIENT
            };
            let core = rsnetwork::client::Http2::plain(limits, Clock.domain(), &support::budget()).unwrap();
            let client = client::Http2::new(core, mode::connect(address).await, support::pools()).unwrap();
            let upload = mode::spawn({
                let client = client.clone();
                async move {
                    let request = Request {
                        method: Method::POST,
                        length: Some(TOTAL as u64),
                        ..request(b"/up")
                    };
                    let mut exchange = client.send(&request, Clock.deadline(PATIENCE)).await?;
                    let part = Lease::from(vec![b'u'; PART]);
                    for _ in 0..TOTAL / PART {
                        exchange.write(&part).await?;
                    }
                    exchange.finish().await?;
                    exchange.response().await.map(|head| head.status().code())
                }
            });
            let mut download = client.send(&request(b"/down"), Clock.deadline(PATIENCE)).await.unwrap();
            download.response().await.unwrap();
            let mut length = 0;
            while let Part::Data(data) = download.next().await.unwrap() {
                length += data.initialized();
            }
            assert_eq!(length, TOTAL, "the download is complete");
            assert_eq!(upload.await.unwrap(), Ok(200));
        });
    }

    #[test]
    fn a_close_of_the_server_drains_accepted_streams_refuses_new_ones_and_joins_each_handler_task() {
        let runtime = mode::runtime();
        let (started, proceed) = (Count::new(), Count::new());
        // Each handler holds a copy until it ends.
        let alive = Arc::new(());
        let handler = {
            let (started, proceed, alive) = (Arc::clone(&started), Arc::clone(&proceed), Arc::clone(&alive));
            move |mut exchange: Exchange<mode::Tcp>| {
                let (started, proceed, alive) = (Arc::clone(&started), Arc::clone(&proceed), Arc::clone(&alive));
                async move {
                    let _alive = alive;
                    if exchange.head().target().as_bytes() != b"/late" {
                        started.raise();
                        proceed.reach(1).await;
                    }
                    exchange.respond_with(Status::OK, &[], &Lease::from(&b"ok"[..])).await
                }
            }
        };
        let make = || Ok(support::core_h2_server(Transport::Plain));
        let server = mode::serve_with(&runtime, CONNECTIONS, make, handler);
        let address = server.local_addr();
        mode::on(&runtime, async move {
            let client = mode::h2_client(Transport::Plain, address).await;
            let exchanges = [&b"/a"[..], b"/b"].map(|target| {
                let client = client.clone();
                mode::spawn(async move {
                    let mut exchange = client
                        .send(&request(target), Clock.deadline(PATIENCE))
                        .await
                        .unwrap();
                    exchange.response().await.unwrap();
                    collect(&mut exchange).await
                })
            });
            within(started.reach(2)).await;
            // The close waits for the two handlers.
            let mut closing = pin!(server.close(Clock.deadline(Duration::from_secs(5))));
            assert!(
                once(closing.as_mut()).await.is_none(),
                "the close waits for its tasks"
            );
            // A new request after the GOAWAY refuses: at the client when the GOAWAY arrived, else
            // at the server, which the client learns as a request that the server did not process.
            // The connection learns of the close one task step after its call, so a request that
            // comes before that completes, and a later one refuses.
            let refused = loop {
                let mut exchange = match within(client.send(&request(b"/late"), Clock.deadline(PATIENCE))).await {
                    Ok(exchange) => exchange,
                    Err(error) => break error,
                };
                match within(exchange.response()).await {
                    Ok(_) => assert_eq!(collect(&mut exchange).await, (true, b"ok".to_vec())),
                    Err(error) => break error,
                }
            };
            assert!(matches!(refused.kind(), Kind::Misuse | Kind::Overload), "{refused:?}");
            proceed.raise();
            for exchange in exchanges {
                assert_eq!(within(exchange).await.unwrap(), (true, b"ok".to_vec()));
            }
            let report = within(closing).await;
            assert_eq!(Arc::strong_count(&alive), 1, "the close joined each handler task");
            assert_eq!(counts(report), (1, 0, 0, 0));
        });
        assert!(
            !runtime.shutdown().expired(),
            "each operation ended in the grace period"
        );
    }

    #[test]
    fn a_close_at_its_deadline_cancels_and_joins_each_handler_task_before_it_returns() {
        let runtime = mode::runtime();
        let started = Count::new();
        // The handler holds a copy and its exchange, and waits with no end.
        let alive = Arc::new(());
        let handler = {
            let (started, alive) = (Arc::clone(&started), Arc::clone(&alive));
            move |exchange: Exchange<mode::Tcp>| {
                let (started, alive) = (Arc::clone(&started), Arc::clone(&alive));
                async move {
                    let _held = (alive, exchange);
                    started.raise();
                    core::future::pending::<Result<(), Error>>().await
                }
            }
        };
        let make = || Ok(support::core_h2_server(Transport::Plain));
        let server = mode::serve_with(&runtime, CONNECTIONS, make, handler);
        let address = server.local_addr();
        mode::on(&runtime, async move {
            let client = mode::h2_client(Transport::Plain, address).await;
            let waiting = mode::spawn({
                let client = client.clone();
                async move {
                    let mut exchange = client.send(&request(b"/"), Clock.deadline(PATIENCE)).await?;
                    exchange.response().await.map(drop)
                }
            });
            within(started.reach(1)).await;
            let report = within(server.close(Clock.deadline(Duration::from_millis(50)))).await;
            assert_eq!(
                Arc::strong_count(&alive),
                1,
                "the close joined the handler that it cancelled"
            );
            assert_eq!(counts(report), (1, 0, 0, 1));
            assert!(within(waiting).await.unwrap().is_err(), "the response did not come");
        });
        assert!(
            !runtime.shutdown().expired(),
            "each operation ended in the grace period"
        );
    }

    #[test]
    fn a_blocked_writer_resumes_when_the_driver_has_room_and_the_peer_gets_each_byte() {
        // The regions of the body are more than the kernel and the connection take while the peer
        // reads nothing, so a write waits for the chunk before it. Each region is one small frame.
        // Linux takes up to 4 MiB in the send buffer of a socket (`tcp_wmem`), so the body has
        // 16 MiB.
        const REGIONS: usize = 16 * 1024;
        const SIZE: usize = 1024;
        const PREFACE: usize = 24;
        // The peer gives each stream and the connection the largest window, so only the send
        // queue holds a write back. It reads nothing until the writes stopped, and then the body.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (stopped, resume) = mpsc::channel::<()>();
        let read = Count::new();
        let all = Arc::clone(&read);
        let peer = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket.set_read_timeout(Some(PATIENCE)).unwrap();
            let window = 0x7fff_ffff_u32;
            let settings = [&[0, 4][..], &window.to_be_bytes()].concat();
            let update = (window - 65_535).to_be_bytes();
            // It acknowledges the settings of the client first, whose deadline also runs while it reads nothing.
            let opening = [frame(4, 0, 0, &settings), frame(4, 1, 0, b""), frame(8, 0, 0, &update)];
            socket.write_all(&opening.concat()).unwrap();
            resume.recv_timeout(PATIENCE).unwrap();
            let (mut bytes, mut chunk) = (Vec::new(), vec![0; 256 * 1024]);
            loop {
                // A complete body has at least its regions, so a shorter read needs no parse.
                if bytes.len() >= PREFACE + REGIONS * SIZE {
                    let body = bodies(&bytes[PREFACE..]).pop();
                    if body.as_ref().is_some_and(|body| body.len() == REGIONS * SIZE) {
                        all.raise();
                        return body;
                    }
                }
                let count = socket.read(&mut chunk).unwrap();
                assert!(count > 0, "the stream ended after {} bytes", bytes.len());
                bytes.extend_from_slice(&chunk[..count]);
            }
        });
        let runtime = mode::runtime();
        mode::on(&runtime, async move {
            let client = client::Http2::new(
                support::core_h2_client(Transport::Plain),
                mode::connect(address).await,
                support::pools(),
            )
            .unwrap();
            // This task waits for a response that does not come.
            let waiting = mode::spawn({
                let client = client.clone();
                async move {
                    let mut exchange = client.send(&get(b"/"), Clock.deadline(PATIENCE)).await?;
                    exchange.response().await.map(drop)
                }
            });
            let request = Request {
                method: Method::POST,
                length: Some((REGIONS * SIZE) as u64),
                ..get(b"/")
            };
            let mut exchange = within(client.send(&request, Clock.deadline(PATIENCE)))
                .await
                .unwrap();
            let written = Count::new();
            let writing = mode::spawn({
                let written = Arc::clone(&written);
                async move {
                    for index in 0..REGIONS {
                        exchange.write(&Lease::from(region(index, SIZE))).await.unwrap();
                        written.raise();
                    }
                    exchange.finish().await.unwrap();
                    // The exchange stays until the close, so no reset follows its body.
                    exchange
                }
            });
            // The writes stop when the kernel takes no more bytes: no write returns in a pause.
            let mut before = usize::MAX;
            while before != written.count.load(Ordering::SeqCst) {
                before = written.count.load(Ordering::SeqCst);
                let pause = rsasync::task::timer(Clock.deadline(Duration::from_millis(100)));
                pause.unwrap().await.unwrap();
            }
            assert!(
                0 < before && before < REGIONS,
                "{before} writes returned while the peer read nothing"
            );
            // As the peer reads, the driver makes room for the next chunk.
            stopped.send(()).unwrap();
            let _exchange = within(writing).await.unwrap();
            assert_eq!(written.count.load(Ordering::SeqCst), REGIONS);
            // The peer has each byte, in its order, before the close ends the other exchange. A
            // join that waits would stop the driver of this thread.
            within(read.reach(1)).await;
            let body = peer.join().unwrap();
            let expected: Vec<u8> = (0..REGIONS).flat_map(|index| region(index, SIZE)).collect();
            assert!(body == Some(expected), "the stream carries its body");
            // The close ends the exchange with no response, and gives the end of the connection.
            let _end = within(client.close()).await;
            assert!(within(waiting).await.unwrap().is_err(), "the response did not come");
        });
        assert!(
            !runtime.shutdown().expired(),
            "each operation ended in the grace period"
        );
    }

    #[test]
    fn a_rapid_reset_flood_starts_no_more_handlers_than_the_stream_limit() {
        let runtime = mode::runtime();
        let (in_flight, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (started, gate) = (Count::new(), Count::new());
        let handler = {
            let (in_flight, most, started, gate) = (
                Arc::clone(&in_flight),
                Arc::clone(&most),
                Arc::clone(&started),
                Arc::clone(&gate),
            );
            move |exchange: Exchange<mode::Tcp>| {
                let (in_flight, most, started, gate) = (
                    Arc::clone(&in_flight),
                    Arc::clone(&most),
                    Arc::clone(&started),
                    Arc::clone(&gate),
                );
                async move {
                    most.fetch_max(in_flight.fetch_add(1, Ordering::AcqRel) + 1, Ordering::AcqRel);
                    // The handler holds its stream until the gate has a count for its start.
                    gate.reach(started.raise()).await;
                    in_flight.fetch_sub(1, Ordering::AcqRel);
                    drop(exchange);
                    Ok(())
                }
            }
        };
        let make = || Ok(support::core_h2_server(Transport::Plain));
        let server = mode::serve_with(&runtime, CONNECTIONS, make, handler);
        let mut client = TcpStream::connect(server.local_addr()).unwrap();
        mode::on(&runtime, async move {
            let [first, second] = rapid_reset();
            client.write_all(&first).unwrap();
            within(started.reach(STREAMS)).await;
            // The handlers of the reset streams still run, so each later start waits for the end of
            // one.
            client.write_all(&second).unwrap();
            for start in 1..=STREAMS {
                gate.raise();
                within(started.reach(STREAMS + start)).await;
            }
            for _ in 0..STREAMS {
                gate.raise();
            }
            assert_eq!(most.load(Ordering::Acquire), STREAMS);
            // The client answers no PING of a graceful close.
            drop(client);
            within(server.close(Clock.deadline(PATIENCE))).await;
        });
        assert!(
            !runtime.shutdown().expired(),
            "each operation ended in the grace period"
        );
    }

    #[test]
    fn a_continuation_flood_ends_the_connection_with_compression_error() {
        let runtime = mode::runtime();
        let make = || Ok(support::core_h2_server(Transport::Plain));
        let server = mode::serve_with(&runtime, CONNECTIONS, make, |_: Exchange<mode::Tcp>| async { Ok(()) });
        // A HEADERS frame with an empty fragment and no END_HEADERS, and empty CONTINUATION frames.
        let flood = [frame(0x1, 0, 1, b""), frame(0x9, 0, 1, b"").repeat(100_000)].concat();
        let received = raw(server.local_addr(), flood).join().unwrap();
        let goaway = frames(&received).into_iter().find(|&(kind, ..)| kind == 0x7);
        // GOAWAY with the last stream 0 and COMPRESSION_ERROR (RFC 9113, section 7).
        assert_eq!(goaway, Some((0x7, 0, 0, [0, 0, 0, 0, 0, 0, 0, 9].to_vec())));
        let report = mode::on(&runtime, async move { within(server.close(Clock.deadline(PATIENCE))).await });
        assert_eq!((report.accepted, report.failed), (1, 1));
        assert!(
            !runtime.shutdown().expired(),
            "each operation ended in the grace period"
        );
    }

    #[test]
    fn each_small_response_to_the_requests_of_one_receive_costs_no_task() {
        mode::run(|| async {
            let (mut listener, address) = mode::listener().await;
            let client = TcpStream::connect(address).unwrap();
            let stream = mode::accept(&mut listener).await;
            let slot = Layout::array::<u8>(16 * 1024).unwrap();
            let pools = Pools::new(&support::budget(), NonZeroU32::MIN, slot);
            let bind = |core| Http::new(core, stream, pools).unwrap();
            within(answer_a_batch(client, bind)).await;
        });
    }

    #[test]
    fn a_call_of_the_one_owner_refuses_while_reset_streams_hold_each_slot() {
        mode::run(|| async {
            let (mut listener, address) = mode::listener().await;
            let client = TcpStream::connect(address).unwrap();
            let stream = mode::accept(&mut listener).await;
            let bind = |core| Socket::new(core, stream, support::pools()).unwrap();
            within(hold_each_slot(client, bind)).await;
        });
    }

    #[test]
    fn a_response_whose_client_reads_nothing_ends_at_the_output_timeout() {
        mode::run(|| async {
            for cleartext in [Cleartext::Http1, Cleartext::Http2] {
                let (mut listener, address) = mode::listener().await;
                let client = TcpStream::connect(address).unwrap();
                let stream = mode::accept(&mut listener).await;
                let bind = |core| Http::new(core, stream, support::pools()).unwrap();
                within(end_a_stalled_response(cleartext, client, bind)).await;
            }
        });
    }

    #[test]
    fn a_slow_client_gets_its_whole_response_after_two_times_the_output_timeout() {
        mode::run(|| async {
            let (mut listener, address) = mode::listener().await;
            let client = TcpStream::connect(address).unwrap();
            let stream = mode::accept(&mut listener).await;
            let bind = |core| Http::new(core, stream, support::pools()).unwrap();
            within(answer_a_slow_client(client, bind)).await;
        });
    }

    #[test]
    fn a_head_that_meets_a_full_budget_gets_its_response_after_a_release() {
        mode::run(|| async {
            for case in STARVED {
                let (mut listener, address) = mode::listener().await;
                let client = TcpStream::connect(address).unwrap();
                let stream = mode::accept(&mut listener).await;
                let bind = |core| Http::new(core, stream, support::pools()).unwrap();
                within(starve(case, client, bind)).await;
            }
        });
    }

    #[test]
    fn a_tls_handshake_that_meets_a_full_budget_completes_after_a_release() {
        mode::run(|| async {
            let (mut listener, address) = mode::listener().await;
            let client = mode::client(Transport::Tls, address).await;
            let stream = mode::accept(&mut listener).await;
            let bind = |core| Http::new(core, stream, support::pools()).unwrap();
            within(starve_a_handshake(client, bind)).await;
        });
    }

    #[test]
    fn a_call_that_drops_in_its_wait_for_capacity_holds_back_no_other_connection() {
        mode::run(|| async {
            let (mut listener, address) = mode::listener().await;
            let clients = [(); 2].map(|()| TcpStream::connect(address).unwrap());
            let [shared, owned] = [mode::accept(&mut listener).await, mode::accept(&mut listener).await];
            let share = |core| Http::new(core, shared, support::pools()).unwrap();
            let own = |core| Socket::new(core, owned, support::pools()).unwrap();
            within(cancel_a_wait(clients, share, own)).await;
        });
    }

    #[test]
    fn a_ping_and_settings_flood_from_a_peer_that_reads_late_gets_each_answer_in_its_order() {
        const PINGS: u64 = 30_000;
        let runtime = mode::runtime();
        let make = || Ok(support::core_h2_server(Transport::Plain));
        let server = mode::serve_with(&runtime, CONNECTIONS, make, |_: Exchange<mode::Tcp>| async { Ok(()) });
        // Each PING has its number, and an empty SETTINGS frame follows it.
        let pings: Vec<u8> = (0..PINGS)
            .flat_map(|index| [frame(0x6, 0, 0, &index.to_be_bytes()), frame(0x4, 0, 0, b"")].concat())
            .collect();
        let socket = TcpStream::connect(server.local_addr()).unwrap();
        let mut writer = socket.try_clone().unwrap();
        let writing = thread::spawn(move || {
            writer.write_all(&[preface(), pings].concat()).unwrap();
            writer.shutdown(Shutdown::Write).unwrap();
        });
        // The peer reads nothing for a while, so the send queue of the server fills.
        thread::sleep(Duration::from_millis(100));
        let mut socket = socket;
        socket.set_read_timeout(Some(PATIENCE)).unwrap();
        let mut bytes = Vec::new();
        drop(socket.read_to_end(&mut bytes));
        writing.join().unwrap();
        let received = frames(&bytes);
        let answers: Vec<u64> = received
            .iter()
            .filter(|&&(kind, flags, ..)| kind == 0x6 && flags == 0x1)
            .map(|(.., payload)| u64::from_be_bytes(payload.as_slice().try_into().unwrap()))
            .collect();
        assert!(answers == (0..PINGS).collect::<Vec<_>>(), "each PING has its answer, in its order");
        // One acknowledgement for each SETTINGS frame, also the one of the preface.
        let acknowledged = received
            .iter()
            .filter(|&&(kind, flags, ..)| kind == 0x4 && flags == 0x1)
            .count();
        assert_eq!(acknowledged as u64, PINGS + 1);
        mode::on(&runtime, async move { within(server.close(Clock.deadline(PATIENCE))).await });
        assert!(
            !runtime.shutdown().expired(),
            "each operation ended in the grace period"
        );
    }

    #[test]
    fn a_slow_body_meets_its_deadline_on_its_stream_while_another_task_drives_the_connection() {
        for transport in [Transport::Plain, Transport::Tls] {
            // A body of 100 bytes, of which the server sends 10, and then nothing.
            let runtime = mode::runtime();
            let release = Count::new();
            let handler = {
                let release = Arc::clone(&release);
                move |mut exchange: Exchange<mode::Tcp>| {
                    let release = Arc::clone(&release);
                    async move {
                        if exchange.head().target().as_bytes() == b"/slow" {
                            exchange.respond(&ok(Some(100))).await?;
                            exchange.write(&Lease::from(&b"0123456789"[..])).await?;
                            release.reach(1).await;
                            return Ok(());
                        }
                        exchange.respond_with(Status::OK, &[], &Lease::from(&b"ok"[..])).await
                    }
                }
            };
            let make = move || Ok(support::core_h2_server(transport));
            let server = mode::serve_with(&runtime, CONNECTIONS, make, handler);
            let address = server.local_addr();
            mode::on(&runtime, async move {
                let client = mode::h2_client(transport, address).await;
                let started = Instant::now();
                let mut slow = client
                    .send(&request(b"/slow"), Clock.deadline(DEADLINE))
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
                    .send(&request(b"/quick"), Clock.deadline(PATIENCE))
                    .await
                    .unwrap();
                within(quick.response()).await.unwrap();
                assert_eq!(collect(&mut quick).await, (true, b"ok".to_vec()), "{transport:?}");
                drop(quick);
                release.raise();
                within(client.close()).await.unwrap();
                within(server.close(Clock.deadline(PATIENCE))).await;
            });
            assert!(
                !runtime.shutdown().expired(),
                "each operation ended in the grace period"
            );
        }
    }

    #[test]
    fn a_waiting_http2_request_keeps_its_lifetime_and_a_stream_keeps_its_own_idle_limit() {
        let runtime = mode::runtime();
        let hold = Count::new();
        let handler = {
            let hold = Arc::clone(&hold);
            move |mut exchange: Exchange<mode::Tcp>| {
                let hold = Arc::clone(&hold);
                async move {
                    if exchange.head().target().as_bytes() == b"/slow" {
                        exchange.respond(&ok(Some(3))).await?;
                        exchange.write(&Lease::from(&b"a"[..])).await?;
                        hold.reach(1).await;
                    } else {
                        exchange.respond(&ok(Some(0))).await?;
                        exchange.finish().await?;
                    }
                    Ok(())
                }
            }
        };
        let make = || Ok(support::core_h2_server(Transport::Plain));
        let server = mode::serve_with(&runtime, CONNECTIONS, make, handler);
        let address = server.local_addr();
        mode::on(&runtime, async move {
            // The client opens one stream at a time, so its second request waits for a stream.
            let mut limits = support::CLIENT;
            limits.h2.settings.max_concurrent_streams = 1;
            let core = rsnetwork::client::Http2::plain(limits, Clock.domain(), &support::budget()).unwrap();
            let client = client::Http2::new(core, mode::connect(address).await, support::pools()).unwrap();
            let slow_time = Operation::new(Clock.deadline(PATIENCE), NonZeroUsize::MIN)
                .with_body_idle(Duration::from_millis(300))
                .unwrap();
            let mut slow = client.send(&request(b"/slow"), &slow_time).await.unwrap();
            slow.response().await.unwrap();
            assert!(matches!(slow.next().await.unwrap(), Part::Data(data) if data.bytes() == b"a"));
            let waiting = Operation::new(Clock.deadline(Duration::from_millis(40)), NonZeroUsize::MIN);
            let error = within(client.send(&request(b"/waiting"), &waiting))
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
            hold.raise();
            let mut next = within(client.send(&request(b"/next"), Clock.deadline(PATIENCE)))
                .await
                .unwrap();
            assert_eq!(within(next.response()).await.unwrap().status().code(), 200);
            drop((next, client));
            within(server.close(Clock.deadline(PATIENCE))).await;
        });
        assert!(
            !runtime.shutdown().expired(),
            "each operation ended in the grace period"
        );
    }

    #[test]
    fn over_tls_the_deadline_covers_the_handshake() {
        // The server accepts the connection, and sends nothing.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let silent = thread::spawn(move || listener.accept().unwrap().0);
        mode::run(move || async move {
            let client = mode::h2_client(Transport::Tls, address).await;
            let started = Instant::now();
            let mut exchange = client.send(&request(b"/"), Clock.deadline(DEADLINE)).await.unwrap();
            let error = within(exchange.response()).await.unwrap_err();
            assert_eq!(error.kind(), Kind::Deadline, "{error:?}");
            assert!(started.elapsed() >= DEADLINE, "{:?}", started.elapsed());
        });
        drop(silent.join().unwrap());
    }

    #[test]
    fn a_close_after_the_exchange_sends_close_notify_and_releases_both_ends() {
        mode::run(|| async {
            let (mut listener, address) = mode::listener().await;
            let serving = mode::spawn(async move {
                let mut server = mode::h2_server(Transport::Tls, &mut listener).await;
                let mut exchange = server.request().await.unwrap().expect("a request");
                exchange.respond_with(Status::OK, &[], &Lease::from(&b"done"[..])).await.unwrap();
                drop(exchange);
                assert!(server.request().await.unwrap().is_none());
                server.close().await.unwrap()
            });
            let proxy = Proxy::new(address, Last::Forward);
            let client = mode::h2_client(Transport::Tls, proxy.address).await;
            let mut exchange = client.send(&request(b"/"), Clock.deadline(PATIENCE)).await.unwrap();
            exchange.response().await.unwrap();
            assert_eq!(collect(&mut exchange).await, (true, b"done".to_vec()));
            drop(exchange);
            assert_eq!(within(client.close()).await, Ok(()));
            assert_eq!(within(serving).await.unwrap().result, Ok(()));
            // The last record of the client before the end of its stream is an alert: close_notify.
            assert_eq!(proxy.last_records().0, Some(ALERT_RECORD));
        });
    }

    #[test]
    fn a_reset_of_the_transport_ends_each_body_in_flight_as_reset_not_complete() {
        mode::run(|| async {
            // The server resets the connection after 10 bytes of each of two bodies.
            let (mut listener, address) = mode::listener().await;
            let (read, reset) = (Count::new(), Count::new());
            let resetting = mode::spawn({
                let reset = Arc::clone(&reset);
                async move {
                    let mut server = mode::h2_server(Transport::Plain, &mut listener).await;
                    let mut exchanges = Vec::new();
                    for _ in 0..2 {
                        let mut exchange = server.request().await.unwrap().expect("a request");
                        exchange.respond(&ok(Some(100))).await.unwrap();
                        exchange.write(&Lease::from(&b"0123456789"[..])).await.unwrap();
                        exchanges.push(exchange);
                    }
                    {
                        // The connection goes on until each client read its part.
                        let mut request = core::pin::pin!(server.request());
                        let mut reset = core::pin::pin!(reset.reach(1));
                        core::future::poll_fn(|cx| {
                            assert!(request.as_mut().poll(cx).is_pending(), "the client sends no other request");
                            reset.as_mut().poll(cx)
                        })
                        .await;
                    }
                    // The last handle drops before the release of the connection: it resets.
                    drop((server, exchanges));
                }
            });
            let client = mode::h2_client(Transport::Plain, address).await;
            let readers = [&b"/a"[..], b"/b"].map(|target| {
                let (client, read) = (client.clone(), Arc::clone(&read));
                mode::spawn(async move {
                    let mut exchange = client
                        .send(&request(target), Clock.deadline(PATIENCE))
                        .await
                        .unwrap();
                    exchange.response().await.unwrap();
                    let mut region = WriteLoan::new(Vec::with_capacity(256));
                    while region.filled().len() < 10 {
                        assert!(matches!(exchange.read_into(&mut region).await.unwrap(), Read::Bytes(_)));
                    }
                    read.raise();
                    let end = exchange.read_into(&mut region).await.unwrap();
                    assert!(matches!(end, Read::Done(Outcome::Reset(None))), "client: {end:?}");
                })
            });
            within(read.reach(2)).await;
            reset.raise();
            for reader in readers {
                within(reader).await.unwrap();
            }
            within(resetting).await.unwrap();
            drop(client);

            // The client resets the connection inside each of two request bodies.
            let (mut listener, address) = mode::listener().await;
            let read = Count::new();
            let serving = mode::spawn({
                let read = Arc::clone(&read);
                async move {
                    let mut server = mode::h2_server(Transport::Plain, &mut listener).await;
                    let mut readers = Vec::new();
                    for _ in 0..2 {
                        let mut exchange = server.request().await.unwrap().expect("a request");
                        let read = Arc::clone(&read);
                        readers.push(mode::spawn(async move {
                            let mut region = WriteLoan::new(Vec::with_capacity(256));
                            while region.filled().len() < 4 {
                                assert!(matches!(exchange.read_into(&mut region).await.unwrap(), Read::Bytes(_)));
                            }
                            read.raise();
                            let end = exchange.read_into(&mut region).await.unwrap();
                            assert!(matches!(end, Read::Done(Outcome::Reset(None))), "server: {end:?}");
                        }));
                    }
                    for reader in readers {
                        reader.await.unwrap();
                    }
                    server.close().await.unwrap()
                }
            });
            let peer = peer::partial_requests(address);
            within(read.reach(2)).await;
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
        mode::run(|| async {
            // The client reads each byte: the delivery is complete.
            let (mut listener, address) = mode::listener().await;
            let collected = Count::new();
            let serving = mode::spawn({
                let collected = Arc::clone(&collected);
                async move {
                    let mut server = mode::h2_server(Transport::Plain, &mut listener).await;
                    let mut exchange = server.request().await.unwrap().expect("a request");
                    exchange.respond(&ok(None)).await.unwrap();
                    exchange.write(&Lease::from(&b"hello"[..])).await.unwrap();
                    exchange.finish().await.unwrap();
                    // The connection drives the rest of the delivery after the handler finished.
                    // On the movable pool, the connection can learn that the transport took the
                    // last bytes in a turn after the client read them: it drives until then.
                    let mut request = core::pin::pin!(server.request());
                    let mut collected = core::pin::pin!(collected.reach(1));
                    let mut read = false;
                    core::future::poll_fn(|cx| {
                        assert!(request.as_mut().poll(cx).is_pending(), "the client sends no other request");
                        read = read || collected.as_mut().poll(cx).is_ready();
                        match exchange.delivery() {
                            Some(Delivery::Complete { .. }) if read => core::task::Poll::Ready(()),
                            _ => core::task::Poll::Pending,
                        }
                    })
                    .await;
                    exchange.delivery()
                }
            });
            let client = mode::h2_client(Transport::Plain, address).await;
            let mut exchange = client.send(&request(b"/"), Clock.deadline(PATIENCE)).await.unwrap();
            exchange.response().await.unwrap();
            assert_eq!(collect(&mut exchange).await.1, b"hello");
            collected.raise();
            assert_eq!(within(serving).await.unwrap(), Some(Delivery::Complete { accepted: 5 }));
            drop((exchange, client));

            // The client reads nothing, so the stream window holds back the rest, and then the
            // client resets the connection after the handler finished.
            const TOTAL: u64 = 1 << 20;
            let (mut listener, address) = mode::listener().await;
            let finished = Count::new();
            let serving = mode::spawn({
                let finished = Arc::clone(&finished);
                async move {
                    let mut server = mode::h2_server(Transport::Plain, &mut listener).await;
                    let mut exchange = server.request().await.unwrap().expect("a request");
                    exchange.respond(&ok(Some(TOTAL))).await.unwrap();
                    exchange.write(&Lease::from(vec![b'x'; 1 << 20])).await.unwrap();
                    exchange.finish().await.unwrap();
                    let delivery = exchange.delivery();
                    assert!(
                        matches!(delivery, Some(Delivery::Sending { finished: true, accepted }) if accepted < TOTAL),
                        "{delivery:?}"
                    );
                    finished.raise();
                    let closed = server.close().await.unwrap();
                    (closed, exchange.delivery())
                }
            });
            let peer = peer::reset_peer(address, &frame(1, 5, 1, C31));
            within(finished.reach(1)).await;
            drop(peer);
            let (closed, delivery) = within(serving).await.unwrap();
            assert!(
                matches!(closed, Closed { result: Err(error), .. } if error.kind() == Kind::Partial),
                "{closed:?}"
            );
            assert!(
                matches!(
                    delivery,
                    Some(Delivery::Partial { finished: true, accepted, error })
                        if accepted < TOTAL && error.kind() == Kind::Partial
                ),
                "{delivery:?}"
            );
        });
    }

    #[test]
    fn a_connection_that_waits_only_for_input_gives_the_delivery_of_its_response_and_holds_no_slot() {
        mode::run(|| async {
            let (mut listener, address) = mode::listener().await;
            let collected = Count::new();
            let serving = mode::spawn({
                let collected = Arc::clone(&collected);
                async move {
                    let slot = Layout::array::<u8>(RECORD_BYTES_MAX).unwrap();
                    let pools = Pools::new(&support::budget(), NonZeroU32::MIN, slot);
                    let core = support::core_h2_server(Transport::Tls);
                    let mut server = Http::new(core, mode::accept(&mut listener).await, pools.clone()).unwrap();
                    server.own_io();
                    let mut exchange = server.request().await.unwrap().expect("a request");
                    exchange.respond(&ok(None)).await.unwrap();
                    exchange.write(&Lease::from(&b"hello"[..])).await.unwrap();
                    exchange.finish().await.unwrap();
                    // One poll of the owner sends the response. No later poll turns the connection.
                    let mut request = pin!(server.request());
                    assert!(once(request.as_mut()).await.is_none(), "the client sends no other request");
                    collected.reach(1).await;
                    // The home worker of a movable stream can report the bytes that the kernel took
                    // after the client read them. A read of the delivery turns no connection.
                    core::future::poll_fn(|cx| {
                        if exchange.delivery() == Some(Delivery::Complete { accepted: 5 }) {
                            return core::task::Poll::Ready(());
                        }
                        cx.waker().wake_by_ref();
                        core::task::Poll::Pending
                    })
                    .await;
                    // The local worker of the connection sealed the records in the slot of this thread.
                    pools.with(|pool| pool.acquire().is_ok()).unwrap()
                }
            });
            let client = mode::h2_client(Transport::Tls, address).await;
            let mut exchange = client.send(&request(b"/"), Clock.deadline(PATIENCE)).await.unwrap();
            exchange.response().await.unwrap();
            assert_eq!(collect(&mut exchange).await.1, b"hello");
            collected.raise();
            assert!(
                within(serving).await.unwrap(),
                "the connection holds the slot of its records after the kernel took them"
            );
        });
    }

    /// Two heads of 7,000 bytes fill the slot of 16 KiB for the frames of the connection, so a third
    /// one waits. The kernel takes the two heads, and other bytes of the client arrive, before the
    /// connection turns again. The third response goes then: a request with a slow handler and a frame
    /// with no answer do not hold it back.
    #[test]
    fn a_response_that_waits_for_a_slot_goes_when_the_slot_and_other_bytes_come_together() {
        let long = || [Field::new(b"x-long", &[b'~'; 7_000]).unwrap()];
        for bytes in [frame(1, 5, 7, C31), frame(8, 0, 0, &1_u32.to_be_bytes())] {
            mode::run(|| async move {
                let (mut listener, address) = mode::listener().await;
                let mut peer = TcpStream::connect(address).unwrap();
                let get = |stream| frame(1, 5, stream, C31);
                peer.write_all(&[preface(), get(1), get(3), get(5)].concat()).unwrap();
                let mut server = mode::h2_server(Transport::Plain, &mut listener).await;
                server.own_io();
                let mut exchanges = Vec::new();
                for _ in 0..3 {
                    exchanges.push(within(server.request()).await.unwrap().expect("a request"));
                }
                let mut last = exchanges.pop().unwrap();
                // The loop of the server. The handler of a fourth request never responds.
                let mut serving = pin!(async {
                    let _slow = server.request().await.unwrap();
                    server.request().await.unwrap()
                });
                assert!(once(serving.as_mut()).await.is_none(), "the client sent three requests");
                let fields = long();
                for exchange in &mut exchanges {
                    let response = server::Response {
                        fields: &fields,
                        ..ok(Some(0))
                    };
                    exchange.respond(&response).await.unwrap();
                }
                let waits = Count::new();
                let waiting = mode::spawn({
                    let waits = Arc::clone(&waits);
                    async move {
                        let fields = long();
                        let response = server::Response {
                            fields: &fields,
                            ..ok(Some(0))
                        };
                        let mut respond = pin!(last.respond(&response));
                        assert!(once(respond.as_mut()).await.is_none(), "two heads fill the slot");
                        waits.raise();
                        respond.await
                    }
                });
                within(waits.reach(1)).await;
                // One turn sends the two heads. In the pause, the kernel takes them and the bytes come.
                assert!(once(serving.as_mut()).await.is_none(), "the client keeps the connection");
                peer.write_all(&bytes).unwrap();
                let pause = rsasync::task::timer(Clock.deadline(Duration::from_millis(50)));
                pause.unwrap().await.unwrap();
                let mut waiting = pin!(waiting);
                let responded = within(core::future::poll_fn(|cx| {
                    assert!(serving.as_mut().poll(cx).is_pending(), "the client keeps the connection");
                    waiting.as_mut().poll(cx)
                }));
                assert_eq!(responded.await.unwrap(), Ok(()));
            });
        }
    }

    /// The loop of a server waits in one task, and then the same wait goes on in another task. The
    /// response of a handler wakes the task that has the loop now: the first task sends nothing.
    #[test]
    fn a_request_loop_that_moves_to_another_task_sends_the_next_response_there() {
        mode::run(|| async {
            let (mut listener, address) = mode::listener().await;
            let client = mode::h2_client(Transport::Plain, address).await;
            let calls = mode::spawn(async move {
                for target in [&b"/first"[..], b"/second"] {
                    let mut exchange = client.send(&request(target), Clock.deadline(PATIENCE)).await.unwrap();
                    assert_eq!(exchange.response().await.unwrap().status().code(), 200);
                }
                client.close().await.unwrap();
            });
            // The first exchange brings each frame of the start, and the server has no timeout. So
            // only the response of the second exchange can wake the loop.
            let limits = server::Limits {
                head_timeout: None,
                cleartext: Cleartext::Http2,
                ..support::server_limits()
            };
            let core = server::Http::plain(limits, Clock.domain(), &support::budget()).unwrap();
            let mut server = Http::new(core, mode::accept(&mut listener).await, support::pools()).unwrap();
            server.own_io();
            let mut first = within(server.request()).await.unwrap().expect("a request");
            first.respond(&ok(Some(0))).await.unwrap();
            drop(first);
            let mut second = within(server.request()).await.unwrap().expect("a request");
            let mut serving = Box::pin(async move { server.request().await.unwrap().is_none() });
            assert!(once(serving.as_mut()).await.is_none(), "the client waits for the response");
            let moved = Count::new();
            let serving = mode::spawn({
                let moved = Arc::clone(&moved);
                async move {
                    assert!(once(serving.as_mut()).await.is_none(), "the client waits for the response");
                    moved.raise();
                    serving.await
                }
            });
            within(moved.reach(1)).await;
            second.respond(&ok(Some(0))).await.unwrap();
            drop(second);
            within(calls).await.unwrap();
            assert!(within(serving).await.unwrap(), "the client closed the connection");
        });
    }

    #[cfg(feature = "grpc")]
    #[test]
    fn a_unary_and_a_bidirectional_grpc_call_get_their_messages_and_their_status() {
        for transport in [Transport::Plain, Transport::Tls] {
            let runtime = mode::runtime();
            let make = move || Ok(support::core_h2_server(transport));
            let handler = |exchange: Exchange<mode::Tcp>| support::grpc_server(exchange, drop);
            let server = mode::serve_with(&runtime, CONNECTIONS, make, handler);
            let address = server.local_addr();
            mode::on(&runtime, async move {
                let client = mode::h2_client(transport, address).await;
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
                let report = within(server.close(Clock.deadline(PATIENCE))).await;
                assert_eq!(counts(report), (1, 0, 0, 0), "{transport:?}");
            });
            assert!(!runtime.shutdown().expired(), "each operation ended in the grace period");
        }
    }

    #[cfg(feature = "grpc")]
    #[test]
    fn a_grpc_deadline_and_a_dropped_call_each_reset_the_stream_with_cancel() {
        use rsnetwork::grpc::Piece;
        use rsnetwork::h2::frame::ErrorCode;
        use std::assert_matches;
        use std::sync::Mutex;

        let runtime = mode::runtime();
        let (count, ended) = (Count::new(), Arc::new(Mutex::new(Vec::new())));
        let handler = {
            let (count, ended) = (Arc::clone(&count), Arc::clone(&ended));
            move |exchange: Exchange<mode::Tcp>| {
                let (count, ended) = (Arc::clone(&count), Arc::clone(&ended));
                support::grpc_server(exchange, move |outcome| {
                    ended.lock().unwrap().push(outcome);
                    count.raise();
                })
            }
        };
        let make = || Ok(support::core_h2_server(Transport::Plain));
        let server = mode::serve_with(&runtime, CONNECTIONS, make, handler);
        let address = server.local_addr();
        mode::on(&runtime, async move {
            let client = mode::h2_client(Transport::Plain, address).await;
            let hold = support::grpc_call(b"/test.Echo/Hold");
            let cancel = u64::from(ErrorCode::CANCEL.0);
            let reset = |index: usize| {
                matches!(ended.lock().unwrap()[index], Outcome::Reset(Some(code)) if code == cancel)
            };
            // The server holds the call after one message, and the deadline ends it.
            let mut call = within(client.call(&hold, Clock.deadline(DEADLINE))).await.unwrap();
            within(call.send(&Lease::from(&b"wait"[..]))).await.unwrap();
            assert_matches!(within(call.next()).await, Ok(Piece::Message { rest: 0, .. }));
            assert_eq!(within(call.next()).await.unwrap_err().kind(), Kind::Deadline);
            within(count.reach(1)).await;
            assert!(reset(0), "the deadline resets the stream with CANCEL");
            // A call that drops before its end resets its stream.
            let mut call = within(client.call(&hold, Clock.deadline(PATIENCE))).await.unwrap();
            within(call.send(&Lease::from(&b"wait"[..]))).await.unwrap();
            assert_matches!(within(call.next()).await, Ok(Piece::Message { rest: 0, .. }));
            drop(call);
            within(count.reach(2)).await;
            assert!(reset(1), "the drop resets the stream with CANCEL");
            within(client.close()).await.unwrap();
            let report = within(server.close(Clock.deadline(PATIENCE))).await;
            assert_eq!(counts(report), (1, 0, 0, 0));
        });
        assert!(!runtime.shutdown().expired(), "each operation ended in the grace period");
    }
}
