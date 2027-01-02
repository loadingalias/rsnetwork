//! HTTP/3 on Tokio (N403): the client and the server of an endpoint, the server that serves each
//! version with one handler and advertises HTTP/3, and the mounts. Each case runs over loopback,
//! on a current-thread and on a multi-thread runtime.
#![cfg(test)]
#![feature(future_join)]

#[path = "../../tests/binding/h3.rs"]
mod peer;
#[expect(dead_code, reason = "these cases use the TLS fixtures, the limits, and the runtimes")]
mod support;

use core::future::join;
use core::net::SocketAddr;
use core::num::{NonZeroU64, NonZeroUsize};
use core::sync::atomic::{AtomicUsize, Ordering};
use core::time::Duration;
use std::assert_matches;
use std::net::UdpSocket;
use std::sync::Arc;

use rsnetwork::body::{Collect, Outcome, Part, Read};
use rsnetwork::buffer::{Backing, Lease, WriteLoan};
use rsnetwork::client::Request;
use rsnetwork::drive::{Error, Kind};
use rsnetwork::h3;
use rsnetwork::message::Version;
use rsnetwork::quic::{self, EndpointKeys, EndpointLimits, Limits, REDEEMED_BYTES_DEFAULT};
use rsnetwork::server::Delivery;
use rsnetwork::tls;
use rsnetwork::value::{Field, Status, Target};
use rsnetwork_tokio::Clock;
use rsnetwork_tokio::quic::{Endpoint, Http3, Http3Client, Settings};
use rsnetwork_tokio::server::{Exchange, Server};
use support::{PATIENCE, Transport, budget, datagram_pools as pools, ok, on_each_runtime};

const SETTINGS: Settings = Settings {
    limits: h3::Limits::DEFAULT,
    body_bytes: 1 << 20,
};

/// An HTTP/3 server endpoint on loopback.
fn endpoint() -> Endpoint {
    endpoint_with(16 << 20, SETTINGS).unwrap()
}

/// As [`endpoint`], with a budget of `bytes` for each connection, and `settings`.
fn endpoint_with(bytes: u64, settings: Settings) -> Result<Endpoint, Error> {
    let config = support::server_with(&[b"h3"], tls::KeyExchangeProfile::Default);
    let keys = Arc::new(EndpointKeys::generate(&config, 1, REDEEMED_BYTES_DEFAULT).unwrap());
    let limits = EndpointLimits {
        connection_bytes_max: NonZeroU64::new(bytes).unwrap(),
        ..EndpointLimits::default()
    };
    let listener = quic::Endpoint::new(&config, keys, 0, limits, Limits::DEFAULT, &budget())?;
    Endpoint::http3_server(UdpSocket::bind("127.0.0.1:0").unwrap(), listener, settings, pools())
}

/// A client endpoint on loopback, and its HTTP/3 connection to the server at `address`.
async fn connect(address: SocketAddr) -> (Endpoint, Http3Client) {
    let client = Endpoint::client(UdpSocket::bind("127.0.0.1:0").unwrap(), pools()).unwrap();
    let config = support::client_with(&[b"h3"], tls::KeyExchangeProfile::Default);
    let path = client.path(address).unwrap();
    let core = quic::Connection::client(&config, "server.test", path, Limits::DEFAULT, &budget(), Clock.now()).unwrap();
    let connection = tokio::time::timeout(PATIENCE, client.connect_http3(core, SETTINGS))
        .await
        .unwrap()
        .unwrap();
    (client, connection)
}

/// The server endpoint, a client endpoint, and one connection between them at each end.
async fn ends() -> (Endpoint, Endpoint, Http3Client, Http3) {
    let server = endpoint();
    let ((client, connection), accepted) = join!(connect(server.local_addr()), server.accept_http3()).await;
    (server, client, connection, accepted.unwrap())
}

fn get(target: &'static [u8]) -> Request<'static> {
    Request {
        target: Target::new(target).unwrap(),
        ..support::get(b"/")
    }
}

/// The wrong implementation that this test catches: a server that reports a complete delivery
/// when its handler finished, before the peer acknowledged the bytes.
#[test]
fn a_finished_response_completes_at_the_acknowledgement_and_a_cancel_of_the_client_makes_it_partial() {
    on_each_runtime(|| async {
        let (server, client, connection, mut accepted) = ends().await;
        let serving = tokio::spawn(async move {
            let mut whole = accepted.request().await.unwrap().unwrap();
            whole
                .respond_with(Status::OK, &[], &Lease::from(&b"hello"[..]))
                .await
                .unwrap();
            let mut cut = accepted.request().await.unwrap().unwrap();
            let length = 3 << 14;
            cut.respond(&ok(Some(length))).await.unwrap();
            cut.write(&Lease::from(vec![b'x'; 1 << 14])).await.unwrap();
            // The client stops the response: the handler learns it from its next writes.
            let (mut sent, mut written) = (1 << 14, Ok(()));
            for _ in 0..64 {
                written = cut.write(&Lease::from(vec![b'x'; 1])).await;
                if written.is_err() {
                    break;
                }
                sent += 1;
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_matches!(written, Err(error) if error.kind() == Kind::Partial);
            assert_matches!(
                cut.delivery(),
                Some(Delivery::Partial { finished: false, accepted, error })
                    if accepted <= sent && error.kind() == Kind::Partial
            );
            // The first delivery completed when the client acknowledged its bytes.
            assert_eq!(whole.delivery(), Some(Delivery::Complete { accepted: 5 }));
            drop((whole, cut));
            accepted
        });
        let mut whole = connection
            .send(&get(b"/whole"), Clock.deadline(PATIENCE))
            .await
            .unwrap();
        assert_eq!(whole.response().await.unwrap().version(), Version::Http3);
        let mut region = WriteLoan::new(Vec::with_capacity(64));
        assert_matches!(whole.collect(&mut region).await.unwrap(), Collect::Complete(None));
        assert_eq!(region.filled(), b"hello");
        let mut cut = connection.send(&get(b"/cut"), Clock.deadline(PATIENCE)).await.unwrap();
        cut.response().await.unwrap();
        assert_matches!(cut.next().await.unwrap(), Part::Data(_));
        drop(cut);
        let accepted = tokio::time::timeout(PATIENCE, serving).await.unwrap().unwrap();
        drop((whole, accepted, connection));
        let (client, server) = join!(client.close(0), server.close(0)).await;
        assert_eq!((client, server), (Ok(()), Ok(())));
    });
}

/// The head of each request takes two packets, and the second one gets its acknowledgement at once. The wrong
/// implementation that this test catches: a driver that sends before the handler that the request woke. Each
/// exchange then takes two datagrams of the server.
#[test]
fn a_whole_response_goes_in_one_datagram_with_the_acknowledgement_of_its_request() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let server = endpoint();
        let at_server = server.local_addr();
        // A path between the ends that counts the datagrams of the server.
        let path = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = path.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&count);
        tokio::spawn(async move {
            let (mut at_client, mut datagram) = (at_server, [0; 1500]);
            loop {
                let (len, from) = path.recv_from(&mut datagram).await.unwrap();
                let to = if from == at_server {
                    counted.fetch_add(1, Ordering::Relaxed);
                    at_client
                } else {
                    at_client = from;
                    at_server
                };
                path.send_to(&datagram[..len], to).await.unwrap();
            }
        });
        let ((_client, connection), accepted) = join!(connect(address), server.accept_http3()).await;
        let mut accepted = accepted.unwrap();
        tokio::spawn(async move {
            while let Some(mut exchange) = accepted.request().await.unwrap() {
                let body = Lease::from(&b"hello"[..]);
                exchange.respond_with(Status::OK, &[], &body).await.unwrap();
            }
        });
        let large = [b'x'; 1500];
        let fields = [Field::new(b"x-large", &large).unwrap().never_indexed()];
        let mut least = usize::MAX;
        for _ in 0..20 {
            let before = count.load(Ordering::Relaxed);
            let request = Request {
                fields: &fields,
                ..get(b"/")
            };
            let mut sent = connection.send(&request, Clock.deadline(PATIENCE)).await.unwrap();
            sent.response().await.unwrap();
            let mut region = WriteLoan::new(Vec::with_capacity(64));
            assert_matches!(sent.collect(&mut region).await.unwrap(), Collect::Complete(None));
            least = least.min(count.load(Ordering::Relaxed) - before);
        }
        assert_eq!(
            least, 1,
            "the timers of a loaded host can add a datagram to some exchanges"
        );
    });
}

/// The wrong implementation that this test catches: a client that stops the deadline at the
/// response head, so a body that stalls never ends.
#[test]
fn a_stalled_body_meets_its_deadline_and_another_request_of_the_connection_goes_on() {
    on_each_runtime(|| async {
        let (server, client, connection, mut accepted) = ends().await;
        let serving = tokio::spawn(async move {
            let mut stalled = accepted.request().await.unwrap().unwrap();
            stalled.respond(&ok(Some(10))).await.unwrap();
            stalled.write(&Lease::from(&b"four"[..])).await.unwrap();
            let mut other = accepted.request().await.unwrap().unwrap();
            other
                .respond_with(Status::OK, &[], &Lease::from(&b"ok"[..]))
                .await
                .unwrap();
            (accepted, stalled, other)
        });
        let deadline = Clock.deadline(Duration::from_millis(300));
        let mut slow = connection.send(&get(b"/slow"), deadline).await.unwrap();
        slow.response().await.unwrap();
        let mut region = WriteLoan::new(Backing::from(Vec::with_capacity(64)));
        assert_matches!(slow.read_into(&mut region).await.unwrap(), Read::Bytes(4));
        // The deadline covers each byte of the body: the read ends with its partial progress.
        assert_matches!(slow.read_into(&mut region).await, Err(error) if error.kind() == Kind::Deadline);
        assert_eq!(slow.delivered(), 4);
        let mut quick = connection
            .send(&get(b"/quick"), Clock.deadline(PATIENCE))
            .await
            .unwrap();
        quick.response().await.unwrap();
        let mut region = WriteLoan::new(Vec::with_capacity(64));
        assert_matches!(quick.collect(&mut region).await.unwrap(), Collect::Complete(None));
        assert_eq!(region.filled(), b"ok");
        let held = tokio::time::timeout(PATIENCE, serving).await.unwrap().unwrap();
        drop((slow, quick, held, connection));
        let (client, server) = join!(client.close(0), server.close(0)).await;
        assert_eq!((client, server), (Ok(()), Ok(())));
    });
}

/// The wrong implementation that this test catches: a check of the connection budget without the state of HTTP/3.
#[test]
fn an_endpoint_starts_only_with_a_connection_budget_and_settings_that_a_client_can_use() {
    on_each_runtime(|| async {
        let limits = h3::Limits {
            requests: 0,
            ..h3::Limits::DEFAULT
        };
        let refusal = endpoint_with(16 << 20, Settings { limits, ..SETTINGS });
        assert_eq!(refusal.unwrap_err().kind(), Kind::Misuse);
        let (mut refused, mut taken) = (1, 1 << 20);
        while refused + 1 < taken {
            let middle = u64::midpoint(refused, taken);
            match endpoint_with(middle, SETTINGS) {
                Ok(_) => taken = middle,
                Err(error) => {
                    assert_eq!(error.kind(), Kind::Misuse);
                    refused = middle;
                }
            }
        }
        let server = endpoint_with(taken, SETTINGS).unwrap();
        let (_client, accepted) = join!(connect(server.local_addr()), server.accept_http3()).await;
        accepted.unwrap();
    });
}

#[test]
fn a_response_whose_client_gives_no_credit_ends_at_the_output_timeout() {
    on_each_runtime(|| async {
        let server = endpoint();
        let case = peer::end_a_stalled_response(&server, connect(server.local_addr()));
        tokio::time::timeout(PATIENCE, case).await.unwrap();
    });
}

/// The wrong implementation that this test catches: a read that refuses after its connection left, so a
/// client that reads late loses a response that arrived whole.
#[test]
fn a_late_read_gives_the_whole_response_that_arrived_before_the_connection_left() {
    on_each_runtime(|| async {
        let (_server, client, connection, mut accepted) = ends().await;
        let mut sent = connection.send(&get(b"/"), Clock.deadline(PATIENCE)).await.unwrap();
        let mut exchange = accepted.request().await.unwrap().unwrap();
        let body = Lease::from(&b"whole"[..]);
        exchange.respond_with(Status::OK, &[], &body).await.unwrap();
        drop(exchange);
        // This close waits until the client acknowledged the response.
        accepted.close().await.unwrap();
        client.close(0).await.unwrap();
        assert_eq!(sent.response().await.unwrap().status(), Status::OK);
        let mut region = WriteLoan::new(Vec::with_capacity(16));
        assert_matches!(sent.collect(&mut region).await.unwrap(), Collect::Complete(None));
        assert_eq!(region.filled(), b"whole");
    });
}

/// The handler of each version: it answers with the version of the request, after it read the
/// request body.
async fn answer(mut exchange: Exchange) -> Result<(), Error> {
    let body: &'static [u8] = match exchange.head().version() {
        Version::Http3 => b"h3",
        Version::Http2 => b"h2",
        _ => b"h1",
    };
    assert_matches!(exchange.next().await?, Part::End(Outcome::Complete(None)));
    exchange.respond(&ok(Some(body.len() as u64))).await?;
    exchange.write(&Lease::from(body)).await?;
    exchange.finish().await
}

/// The `alt-svc` field of `head`, if it has one.
fn advertised(head: &rsnetwork::message::ResponseHead) -> Option<Vec<u8>> {
    head.fields()
        .find(|field| field.name().eq_ignore_ascii_case(b"alt-svc"))
        .map(|field| field.value().to_vec())
}

/// The wrong implementation that this test catches: a server that advertises HTTP/3 before its
/// QUIC endpoint accepts connections.
#[test]
fn a_server_serves_each_version_with_one_handler_and_advertises_http3_only_while_its_endpoint_accepts() {
    on_each_runtime(|| async {
        let (listener, address) = support::listener().await;
        let mut server = Server::serve(
            listener,
            NonZeroUsize::new(4).unwrap(),
            support::pools(&budget()),
            || Ok(support::core_server(Transport::Tls)),
            answer,
        );
        // Before the endpoint: no advertisement.
        let mut h1 = support::client(Transport::Tls, address).await;
        h1.send(&support::get(b"/"), Clock.deadline(PATIENCE)).await.unwrap();
        assert_eq!(advertised(&h1.response().await.unwrap()), None);
        let mut region = WriteLoan::new(Vec::with_capacity(64));
        assert_matches!(h1.collect(&mut region).await.unwrap(), Collect::Complete(None));
        assert_eq!(region.filled(), b"h1");
        let endpoint = endpoint();
        let port = endpoint.local_addr().port();
        server.serve_http3(endpoint.clone(), Duration::from_secs(60), answer);
        let value = format!("h3=\":{port}\"; ma=60").into_bytes();
        // Each later response over TCP advertises the endpoint: on the connection before it, too.
        h1.send(&support::get(b"/"), Clock.deadline(PATIENCE)).await.unwrap();
        assert_eq!(advertised(&h1.response().await.unwrap()), Some(value.clone()));
        let mut region = WriteLoan::new(Vec::with_capacity(64));
        assert_matches!(h1.collect(&mut region).await.unwrap(), Collect::Complete(None));
        let h2 = support::h2_client(Transport::Tls, address).await;
        let mut exchange = h2.send(&support::get(b"/"), Clock.deadline(PATIENCE)).await.unwrap();
        assert_eq!(advertised(&exchange.response().await.unwrap()), Some(value));
        let mut region = WriteLoan::new(Vec::with_capacity(64));
        assert_matches!(exchange.collect(&mut region).await.unwrap(), Collect::Complete(None));
        assert_eq!(region.filled(), b"h2");
        // The same handler serves HTTP/3 on the endpoint.
        let (client, connection) = connect(endpoint.local_addr()).await;
        let mut sent = connection.send(&get(b"/"), Clock.deadline(PATIENCE)).await.unwrap();
        assert_eq!(advertised(&sent.response().await.unwrap()), None);
        let mut region = WriteLoan::new(Vec::with_capacity(64));
        assert_matches!(sent.collect(&mut region).await.unwrap(), Collect::Complete(None));
        assert_eq!(region.filled(), b"h3");
        drop((sent, exchange));
        let (closed, ..) = join!(
            server.close(Clock.deadline(PATIENCE)),
            h1.close(),
            h2.close(),
            connection.close()
        )
        .await;
        assert_eq!(closed.failed, 0);
        assert_eq!(closed.accepted, 3);
        assert_eq!(client.close(0).await, Ok(()));
    });
}

#[cfg(feature = "http")]
mod mounts {
    use rsnetwork::http::{Adapter, Body, Response, StatusCode};
    use tokio::sync::Notify;

    use super::*;

    /// A response body of one region, and then, after the client read it, a reset of its source.
    struct Interrupted(Option<&'static [u8]>, Arc<Notify>);

    impl Body for Interrupted {
        async fn next(&mut self) -> Result<Part, Error> {
            if let Some(region) = self.0.take() {
                return Ok(Part::Data(Lease::from(region)));
            }
            self.1.notified().await;
            Ok(Part::End(Outcome::Reset(Some(0x17))))
        }
    }

    /// The response of the mounted handler: the request body with its trailers, or a body whose
    /// source resets.
    enum Answer {
        Echo(rsnetwork_tokio::server::Incoming),
        Reset(Interrupted),
    }

    impl Body for Answer {
        async fn next(&mut self) -> Result<Part, Error> {
            match self {
                Self::Echo(body) => body.next().await,
                Self::Reset(body) => body.next().await,
            }
        }
    }

    /// The parts of the body of `sent` until its end.
    async fn read(sent: &mut rsnetwork_tokio::quic::Http3Request) -> (Vec<u8>, Outcome) {
        let mut bytes = Vec::new();
        loop {
            match sent.next().await.unwrap() {
                Part::Data(data) => bytes.extend_from_slice(data.as_ref()),
                Part::End(outcome) => return (bytes, outcome),
            }
        }
    }

    #[test]
    fn a_mounted_handler_streams_trailers_over_http3_and_a_reset_stays_a_reset() {
        on_each_runtime(|| async {
            let (listener, _) = support::listener().await;
            let mut server = Server::serve(
                listener,
                NonZeroUsize::MIN,
                support::pools(&budget()),
                || Ok(support::core_server(Transport::Plain)),
                answer,
            );
            let adapter = Adapter::new(support::HEAD, &budget());
            let reset = Arc::new(Notify::new());
            let signal = Arc::clone(&reset);
            let handler = move |request: rsnetwork::http::Request<rsnetwork_tokio::server::Incoming>| {
                let answer = if request.uri().path() == "/reset" {
                    Answer::Reset(Interrupted(Some(b"stream"), Arc::clone(&signal)))
                } else {
                    Answer::Echo(request.into_body())
                };
                async move { Ok(Response::new(answer)) }
            };
            let endpoint = endpoint();
            server.serve_http3(endpoint.clone(), Duration::from_secs(60), move |exchange| {
                exchange.mount(&adapter, &handler)
            });
            let (client, connection) = connect(endpoint.local_addr()).await;
            let post = Request {
                method: rsnetwork::value::Method::POST,
                length: None,
                ..get(b"/trailers")
            };
            let mut sent = connection.send(&post, Clock.deadline(PATIENCE)).await.unwrap();
            sent.write(&Lease::from(&b"stream"[..])).await.unwrap();
            let trailers = [rsnetwork::value::Field::new(b"x-checksum", b"7").unwrap()];
            sent.finish_with_trailers(&trailers).await.unwrap();
            assert_eq!(sent.response().await.unwrap().status().code(), 200);
            let (bytes, outcome) = read(&mut sent).await;
            assert_eq!(bytes, b"stream");
            assert_matches!(
                outcome,
                Outcome::Complete(Some(received)) if received.fields().eq(trailers)
            );
            let mut sent = connection
                .send(&get(b"/reset"), Clock.deadline(PATIENCE))
                .await
                .unwrap();
            sent.response().await.unwrap();
            assert_matches!(sent.next().await.unwrap(), Part::Data(data) if data.as_ref() == b"stream");
            reset.notify_one();
            assert_matches!(sent.next().await.unwrap(), Part::End(Outcome::Reset(_)));
            drop(sent);
            let (closed, ..) = join!(server.close(Clock.deadline(PATIENCE)), connection.close()).await;
            assert_eq!(closed.failed, 1, "the handler whose body reset failed");
            assert_eq!(client.close(0).await, Ok(()));
        });
    }

    #[cfg(feature = "tower")]
    #[test]
    fn a_tower_service_streams_its_response_over_http3() {
        use axum::Router;
        use axum::routing::post;
        use rsnetwork_tokio::server::TowerReader;

        on_each_runtime(|| async {
            let (listener, _) = support::listener().await;
            let mut server = Server::serve(
                listener,
                NonZeroUsize::MIN,
                support::pools(&budget()),
                || Ok(support::core_server(Transport::Plain)),
                answer,
            );
            let app = Router::new().route(
                "/echo",
                post(|body: axum::body::Bytes| async move { (StatusCode::ACCEPTED, body) }),
            );
            let adapter = Adapter::new(support::HEAD, &budget());
            let endpoint = endpoint();
            server.serve_http3(endpoint.clone(), Duration::from_secs(60), move |exchange| {
                exchange.mount_tower(&adapter, &app, TowerReader::new)
            });
            let (client, connection) = connect(endpoint.local_addr()).await;
            let post = Request {
                method: rsnetwork::value::Method::POST,
                length: Some(4),
                ..get(b"/echo")
            };
            let mut sent = connection.send(&post, Clock.deadline(PATIENCE)).await.unwrap();
            sent.write(&Lease::from(&b"ping"[..])).await.unwrap();
            sent.finish().await.unwrap();
            assert_eq!(sent.response().await.unwrap().status().code(), 202);
            assert_matches!(read(&mut sent).await, (bytes, Outcome::Complete(None)) if bytes == b"ping");
            drop(sent);
            let (closed, ..) = join!(server.close(Clock.deadline(PATIENCE)), connection.close()).await;
            assert_eq!(closed.failed, 0);
            assert_eq!(client.close(0).await, Ok(()));
        });
    }
}
