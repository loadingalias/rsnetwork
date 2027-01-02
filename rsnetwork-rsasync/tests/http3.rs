//! HTTP/3 over loopback on both rsasync runtimes.
#![cfg(test)]
#![feature(future_join, tcp_linger)]

#[path = "../../tests/binding/h3.rs"]
mod peer;
#[expect(dead_code, reason = "these cases use the runtimes, TLS fixtures and HTTP clients")]
#[macro_use]
mod support;

use core::future::join;
use core::net::SocketAddr;
use core::pin::pin;
use core::time::Duration;
use std::assert_matches;
use std::sync::Arc;

use rsnetwork::body::{Collect, Outcome, Part, Read};
use rsnetwork::buffer::{Lease, WriteLoan};
use rsnetwork::drive::{Error, Kind};
use rsnetwork::message::{ResponseHead, Version};
use rsnetwork::quic::{self, Limits};
use rsnetwork::server::Delivery;
use rsnetwork::value::Status;
use rsnetwork_rsasync::quic::{Endpoint, Http3, Http3Client, Settings};
use rsnetwork_rsasync::server::{AnyExchange, Http3Listener};
use rsnetwork_rsasync::{Clock, Tcp, Udp};
use support::datagrams::{bound, listeners, pools};
use support::{Count, PATIENCE, Transport, budget, get, ok, within};

fn settings() -> Settings {
    Settings {
        limits: Default::default(),
        body_bytes: 1 << 20,
    }
}

async fn connect<S: Udp>(address: SocketAddr) -> (Endpoint<S>, Http3Client<S>) {
    let endpoint = Endpoint::client(bound().await, pools()).unwrap();
    let path = endpoint.path(address).unwrap();
    let config = support::client_with(&[b"h3"]);
    let core = quic::Connection::client(&config, "server.test", path, Limits::DEFAULT, &budget(), Clock.now()).unwrap();
    let client = endpoint.connect_http3(core, settings()).await.unwrap();
    (endpoint, client)
}

async fn listening<S: Udp>() -> Endpoint<S> {
    let listener = listeners(&support::server_with(&[b"h3"]))(0).unwrap();
    Endpoint::http3_server(bound().await, listener, settings(), pools()).unwrap()
}

async fn pair<S: Udp>() -> (Endpoint<S>, Http3<S>, Endpoint<S>, Http3Client<S>) {
    let server = listening::<S>().await;
    let ((endpoint, client), incoming) = join!(connect::<S>(server.local_addr()), server.accept_http3()).await;
    (server, incoming.unwrap(), endpoint, client)
}

async fn deadline<S: Udp>() {
    let (server, mut connection, endpoint, client) = pair::<S>().await;
    let mut slow = client
        .send(&get(b"/"), Clock.deadline(Duration::from_millis(300)))
        .await
        .unwrap();
    let mut stalled = connection.request().await.unwrap().unwrap();
    stalled.respond(&ok(Some(10))).await.unwrap();
    stalled.write(&Lease::from(&b"four"[..])).await.unwrap();
    assert_eq!(slow.response().await.unwrap().version(), Version::Http3);
    let mut prefix = WriteLoan::new(Vec::with_capacity(16));
    assert_matches!(slow.read_into(&mut prefix).await.unwrap(), Read::Bytes(4));
    assert_eq!(prefix.filled(), b"four");

    let mut quick = client.send(&get(b"/"), Clock.deadline(PATIENCE)).await.unwrap();
    let mut whole = connection.request().await.unwrap().unwrap();
    whole
        .respond_with(Status::OK, &[], &Lease::from(&b"ok"[..]))
        .await
        .unwrap();
    assert_matches!(slow.read_into(&mut prefix).await, Err(error) if error.kind() == Kind::Deadline);
    assert_eq!(slow.delivered(), 4);
    assert_eq!(quick.response().await.unwrap().status().code(), 200);
    let mut reply = WriteLoan::new(Vec::with_capacity(16));
    assert_matches!(quick.collect(&mut reply).await.unwrap(), Collect::Complete(None));
    assert_eq!(reply.filled(), b"ok");

    // Wait for the peer's STOP_SENDING and the acknowledgement of the other stream.
    while matches!(stalled.delivery(), Some(Delivery::Sending { .. }))
        || matches!(whole.delivery(), Some(Delivery::Sending { .. }))
    {
        rsasync::task::timer(Clock.deadline(Duration::from_millis(5)))
            .unwrap()
            .await
            .unwrap();
    }
    assert_matches!(stalled.delivery(), Some(Delivery::Partial { finished: false, accepted, error })
                if accepted <= 4 && error.kind() == Kind::Partial);
    assert_eq!(whole.delivery(), Some(Delivery::Complete { accepted: 2 }));
    drop((slow, quick, stalled, whole));
    let (sent, received) = join!(client.close(), connection.close()).await;
    sent.unwrap();
    received.unwrap().result.unwrap();
    assert_eq!(join!(endpoint.close(0), server.close(0)).await, (Ok(()), Ok(())));
}

fn listener() -> Http3Listener<impl Fn(u64) -> Result<quic::Endpoint, Error> + Clone> {
    Http3Listener::new(settings(), pools(), listeners(&support::server_with(&[b"h3"])))
}

async fn answer<S: Tcp>(mut exchange: AnyExchange<S>) -> Result<(), Error> {
    let body: &'static [u8] = match exchange.head().version() {
        Version::Http3 => b"h3",
        Version::Http2 => b"h2",
        _ => b"h1",
    };
    assert_matches!(exchange.next().await?, Part::End(Outcome::Complete(None)));
    let clear = [rsnetwork::value::Field::new(b"alt-svc", b"clear").unwrap()];
    let fields = match exchange.head().target().as_bytes() {
        b"/clear" => &clear[..],
        _ => &[],
    };
    exchange.respond_with(Status::OK, fields, &Lease::from(body)).await
}

fn check(head: &ResponseHead, version: Version, advertisement: Option<&[u8]>) {
    assert_eq!(head.version(), version);
    let fields = head.fields().filter(|f| f.name().eq_ignore_ascii_case(b"alt-svc"));
    assert!(fields.map(|f| f.value()).eq(advertisement));
}

#[cfg(feature = "http")]
fn post(path: &'static [u8]) -> rsnetwork::client::Request<'static> {
    rsnetwork::client::Request {
        method: rsnetwork::value::Method::POST,
        target: rsnetwork::value::Target::new(path).unwrap(),
        length: None,
        ..get(b"/")
    }
}

#[cfg(feature = "http")]
async fn echo<S: Udp>(client: &Http3Client<S>) {
    let mut sent = client.send(&post(b"/echo"), Clock.deadline(PATIENCE)).await.unwrap();
    sent.write(&Lease::from(&b"stream"[..])).await.unwrap();
    // The response must start before the upload ends.
    assert_eq!(sent.response().await.unwrap().status().code(), 200);
    assert_matches!(sent.next().await.unwrap(), Part::Data(bytes) if bytes.as_ref() == b"stream");
    let trailers = [rsnetwork::value::Field::new(b"x-checksum", b"7").unwrap()];
    sent.finish_with_trailers(&trailers).await.unwrap();
    assert_matches!(sent.next().await.unwrap(), Part::End(Outcome::Complete(Some(fields))) if fields.fields().eq(trailers));
}

#[test]
fn a_worker_or_tcp_bind_failure_releases_every_udp_socket_before_returning() {
    use core::num::NonZeroUsize;
    use std::net::{TcpListener, UdpSocket};

    use rsnetwork_rsasync::local::{Accept, Server};
    use support::local as mode;

    let runtime = mode::builder().local_workers(2).build().unwrap();
    let mut handle = runtime.handle().unwrap();
    // The kernel gives a port that is free for TCP only: another test can hold the UDP port.
    let occupied = (0..16)
        .map(|_| TcpListener::bind(("127.0.0.1", 0)).unwrap())
        .find(|tcp| UdpSocket::bind(tcp.local_addr().unwrap()).is_ok())
        .expect("a port that is free for TCP and UDP");
    let address = occupied.local_addr().unwrap();
    let make = listeners(&support::server_with(&[b"h3"]));
    // Each worker has a listener on Linux. Elsewhere one socket on the first worker takes each connection.
    let last = u64::from(cfg!(target_os = "linux"));
    for failure in [Kind::Overload, Kind::Unsupported] {
        let make = make.clone();
        let udp = Http3Listener::new(settings(), pools(), move |worker| {
            if worker == last && failure == Kind::Overload {
                return Err(Error::new(Kind::Overload, "no room for this listener"));
            }
            make(worker)
        });
        let serve = Server::serve_all(
            &mut handle,
            address,
            Accept::new(NonZeroUsize::MIN),
            support::pools(),
            || Ok(support::core_server(Transport::Tls)),
            udp,
            answer::<mode::Tcp>,
        );
        assert_matches!(mode::on(&runtime, within(serve)), Err(error) if error.kind() == failure);
        // A reuse-port bind could succeed with a leaked socket. Use an exclusive bind.
        drop(UdpSocket::bind(address).unwrap());
    }
    drop(handle);
    assert!(!runtime.shutdown().expired());
}

each_mode! {
    #[test]
    fn a_body_deadline_stops_one_stream_and_the_peer_acknowledges_the_other() {
        mode::run(|| within(deadline::<mode::Udp>()));
    }

    #[test]
    fn a_response_whose_client_gives_no_credit_ends_at_the_output_timeout() {
        mode::run(|| within(async {
            let server = listening::<mode::Udp>().await;
            peer::end_a_stalled_response(&server, connect(server.local_addr())).await;
        }));
    }

    #[test]
    fn dropping_the_client_endpoint_wakes_a_request_waiting_for_a_response() {
        mode::run(|| within(async {
            let (_server, mut connection, endpoint, client) = pair::<mode::Udp>().await;
            let mut sent = client.send(&get(b"/"), Clock.deadline(PATIENCE)).await.unwrap();
            let _held = connection.request().await.unwrap().unwrap();
            let mut response = pin!(sent.response());
            assert!(support::once(response.as_mut()).await.is_none());
            drop(endpoint);
            assert_matches!(response.await, Err(error) if error.kind() == Kind::Cancelled);
        }));
    }

    #[test]
    fn one_handler_serves_three_versions_on_one_port_and_only_tcp_advertises_http3() {
        let (runtime, server) = mode::serve_all(listener(), answer::<mode::Tcp>);
        #[cfg(target_os = "linux")]
        for worker in runtime.report().workers() {
            assert_eq!(worker.driver().backend(), support::permitted_backend());
        }
        mode::on(&runtime, within(async move {
            let address = server.local_addr();
            let value = format!("h3=\":{}\"; ma=86400", address.port());
            let mut h1 = mode::client(Transport::Tls, address).await;
            h1.send(&get(b"/"), Clock.deadline(PATIENCE)).await.unwrap();
            check(&h1.response().await.unwrap(), Version::Http11, Some(value.as_bytes()));
            let mut body = WriteLoan::new(Vec::with_capacity(8));
            assert_matches!(h1.collect(&mut body).await.unwrap(), Collect::Complete(None));
            assert_eq!(body.filled(), b"h1");

            let h2 = mode::h2_client(Transport::Tls, address).await;
            let mut two = h2.send(&get(b"/"), Clock.deadline(PATIENCE)).await.unwrap();
            check(&two.response().await.unwrap(), Version::Http2, Some(value.as_bytes()));
            let mut body = WriteLoan::new(Vec::with_capacity(8));
            assert_matches!(two.collect(&mut body).await.unwrap(), Collect::Complete(None));
            assert_eq!(body.filled(), b"h2");
            let clear = rsnetwork::client::Request {
                target: rsnetwork::value::Target::new(b"/clear").unwrap(),
                ..get(b"/")
            };
            let mut override_field = h2.send(&clear, Clock.deadline(PATIENCE)).await.unwrap();
            check(&override_field.response().await.unwrap(), Version::Http2, Some(b"clear"));
            let mut body = WriteLoan::new(Vec::with_capacity(8));
            assert_matches!(override_field.collect(&mut body).await.unwrap(), Collect::Complete(None));
            drop(override_field);

            let (endpoint, h3) = connect::<mode::Udp>(address).await;
            let mut three = h3.send(&get(b"/"), Clock.deadline(PATIENCE)).await.unwrap();
            check(&three.response().await.unwrap(), Version::Http3, None);
            let mut body = WriteLoan::new(Vec::with_capacity(8));
            assert_matches!(three.collect(&mut body).await.unwrap(), Collect::Complete(None));
            assert_eq!(body.filled(), b"h3");
            drop((two, three));
            let (report, ..) = join!(server.close(Clock.deadline(PATIENCE)), h1.close(), h2.close(), h3.close()).await;
            assert_eq!((report.accepted, report.failed, report.aborted), (3, 0, 0));
            endpoint.close(0).await.unwrap();
        }));
        assert!(!runtime.shutdown().expired());
    }

    #[test]
    fn shutdown_withdraws_http3_from_a_pending_tcp_response() {
        let gate = Count::new();
        let wait = gate.clone();
        let (runtime, server) = mode::serve_all(listener(), move |exchange| {
            let wait = wait.clone();
            async move {
                wait.raise();
                wait.reach(2).await;
                answer::<mode::Tcp>(exchange).await
            }
        });
        mode::on(&runtime, within(async move {
            let mut client = mode::client(Transport::Tls, server.local_addr()).await;
            client.send(&get(b"/"), Clock.deadline(PATIENCE)).await.unwrap();
            gate.reach(1).await;
            let mut close = pin!(server.close(Clock.deadline(PATIENCE)));
            assert!(support::once(close.as_mut()).await.is_none());
            gate.raise();
            check(&client.response().await.unwrap(), Version::Http11, None);
            let mut body = WriteLoan::new(Vec::with_capacity(8));
            assert_matches!(client.collect(&mut body).await.unwrap(), Collect::Complete(None));
            assert_eq!(body.filled(), b"h1");
            let (report, _) = join!(close, client.close()).await;
            assert_eq!((report.accepted, report.failed, report.aborted), (1, 0, 0));
        }));
        assert!(!runtime.shutdown().expired());
    }

    #[test]
    fn the_deadline_cancels_and_joins_a_stalled_http3_handler() {
        let started = Count::new();
        let signal = started.clone();
        let (runtime, server) = mode::serve_all(listener(), move |exchange| {
            let signal = signal.clone();
            async move {
                let _held = exchange;
                signal.raise();
                core::future::pending().await
            }
        });
        mode::on(&runtime, within(async move {
            let (endpoint, client) = connect::<mode::Udp>(server.local_addr()).await;
            let sent = client.send(&get(b"/"), Clock.deadline(PATIENCE)).await.unwrap();
            started.reach(1).await;
            let report = server.close(Clock.deadline(Duration::from_millis(50))).await;
            assert_eq!((report.accepted, report.failed, report.aborted), (1, 0, 1));
            assert_eq!(Arc::strong_count(&started), 1);
            drop((sent, client));
            endpoint.close(0).await.unwrap();
        }));
        assert!(!runtime.shutdown().expired());
    }

    #[cfg(feature = "http")]
    #[test]
    fn the_http_mount_reads_the_reset_code_and_streams_a_sibling_with_trailers() {
        use rsnetwork::http::{Adapter, Body, Request, Response};
        use rsnetwork_rsasync::server::AnyIncoming;

        let progress = Count::new();
        let seen = progress.clone();
        let handler = move |request: Request<AnyIncoming<mode::Tcp>>| {
            let seen = seen.clone();
            async move {
                let reset = request.uri().path() == "/reset";
                let mut body = request.into_body();
                if reset {
                    assert_matches!(body.next().await?, Part::Data(bytes) if bytes.as_ref() == b"first");
                    seen.raise();
                    assert_matches!(body.next().await?, Part::End(Outcome::Reset(Some(0x10c))));
                    seen.raise();
                    return Err(Error::new(Kind::Partial, "the client cancelled the upload"));
                }
                Ok(Response::new(body))
            }
        };
        let adapter = Adapter::new(support::HEAD, &budget());
        let (runtime, server) = mode::serve_all(listener(), move |e| e.mount(&adapter, &handler));
        mode::on(&runtime, within(async move {
            let (endpoint, client) = connect::<mode::Udp>(server.local_addr()).await;
            let mut sent = client.send(&post(b"/reset"), Clock.deadline(PATIENCE)).await.unwrap();
            sent.write(&Lease::from(&b"first"[..])).await.unwrap();
            progress.reach(1).await;
            drop(sent);
            progress.reach(2).await;
            echo(&client).await;
            let (report, _) = join!(server.close(Clock.deadline(PATIENCE)), client.close()).await;
            assert_eq!((report.accepted, report.failed, report.aborted), (1, 1, 0));
            endpoint.close(0).await.unwrap();
        }));
        assert!(!runtime.shutdown().expired());
    }

    #[cfg(feature = "tower")]
    #[test]
    fn the_tower_service_streams_the_native_request_body_and_trailers_over_quic() {
        use rsnetwork_rsasync::server::TowerReader;

        let adapter = rsnetwork::http::Adapter::new(support::HEAD, &budget());
        let (runtime, server) = mode::serve_all(listener(), move |e| {
            e.mount_tower(&adapter, &support::Echo, TowerReader::from_body)
        });
        mode::on(&runtime, within(async move {
            let (endpoint, client) = connect::<mode::Udp>(server.local_addr()).await;
            echo(&client).await;
            let (report, _) = join!(server.close(Clock.deadline(PATIENCE)), client.close()).await;
            assert_eq!((report.accepted, report.failed, report.aborted), (1, 0, 0));
            endpoint.close(0).await.unwrap();
        }));
        assert!(!runtime.shutdown().expired());
    }
}
