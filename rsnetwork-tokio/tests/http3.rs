//! HTTP/3 on Tokio (N403): the client and the server of an endpoint, the server that serves each
//! version with one handler and advertises HTTP/3, and the mounts. Each case runs over loopback,
//! on a current-thread and on a multi-thread runtime.
#![cfg(test)]
#![cfg(any(
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
    all(target_os = "macos", target_arch = "aarch64")
))]
#![feature(future_join)]

#[expect(dead_code, reason = "these cases use the TLS fixtures, the limits, and the runtimes")]
mod support;

use core::alloc::Layout;
use core::future::join;
use core::num::{NonZeroU32, NonZeroUsize};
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
use rsnetwork::tls::{self, CertificateDer, Entropy, Identity, PrivateKeyDer, Resumption, ServerConfig, ServerOptions};
use rsnetwork::value::Target;
use rsnetwork_tokio::quic::{Endpoint, Http3, Http3Client, Settings};
use rsnetwork_tokio::server::{Exchange, Server};
use rsnetwork_tokio::{Clock, Pools};
use support::{At, PATIENCE, SERVER, Transport, budget, ok, on_each_runtime};

const SETTINGS: Settings = Settings {
    limits: h3::Limits {
        requests: 100,
        field_section_bytes: 64 << 10,
        blocked_bytes: 256 << 10,
        control_bytes: 4096,
        decoder: rsnetwork::qpack::Limits {
            table_bytes: 4096,
            blocked_streams: 16,
            list_bytes: 64 << 10,
            work: 64 << 10,
        },
        encoder: rsnetwork::qpack::EncoderLimits {
            table_bytes: 4096,
            sections: 100,
        },
    },
    body_bytes: 1 << 20,
};

/// Receive regions of 64 KiB, which hold the largest coalesced receive.
fn pools() -> Pools {
    Pools::new(
        &budget(),
        NonZeroU32::new(8).unwrap(),
        Layout::array::<u8>(64 * 1024).unwrap(),
    )
}

/// An HTTP/3 server endpoint on loopback.
fn endpoint() -> Endpoint {
    let config = ServerConfig::new(ServerOptions {
        profile: Default::default(),
        identity: Identity {
            chain: vec![CertificateDer::from(SERVER.0.to_vec())],
            key: PrivateKeyDer::try_from(SERVER.1.to_vec()).unwrap(),
        },
        client_roots: None,
        protocols: &[b"h3"],
        resumption: Resumption::Off,
        budget: &budget(),
        clock: Arc::new(At),
        entropy: Entropy::System,
        diagnostics: Default::default(),
    })
    .unwrap();
    let keys = Arc::new(EndpointKeys::generate(&config, 1, REDEEMED_BYTES_DEFAULT).unwrap());
    let limits = EndpointLimits::default();
    let listener = quic::Endpoint::new(&config, keys, 0, limits, Limits::DEFAULT, &budget()).unwrap();
    Endpoint::http3_server(UdpSocket::bind("127.0.0.1:0").unwrap(), listener, SETTINGS, pools()).unwrap()
}

/// A client endpoint on loopback, and its HTTP/3 connection to `server`.
async fn connect(server: &Endpoint) -> (Endpoint, Http3Client) {
    let client = Endpoint::client(UdpSocket::bind("127.0.0.1:0").unwrap(), pools()).unwrap();
    let config = support::client_with(&[b"h3"], tls::KeyExchangeProfile::Default);
    let path = client.path(server.local_addr()).unwrap();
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
    let ((client, connection), accepted) = join!(connect(&server), server.accept_http3()).await;
    (server, client, connection, accepted.unwrap())
}

fn get(target: &'static [u8]) -> Request<'static> {
    Request {
        target: Target::new(target).unwrap(),
        ..support::get()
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
            whole.respond(&ok(Some(5))).await.unwrap();
            whole.write(&Lease::from(&b"hello"[..])).await.unwrap();
            whole.finish().await.unwrap();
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
            other.respond(&ok(Some(2))).await.unwrap();
            other.write(&Lease::from(&b"ok"[..])).await.unwrap();
            other.finish().await.unwrap();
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
        h1.send(&support::get(), Clock.deadline(PATIENCE)).await.unwrap();
        assert_eq!(advertised(&h1.response().await.unwrap()), None);
        let mut region = WriteLoan::new(Vec::with_capacity(64));
        assert_matches!(h1.collect(&mut region).await.unwrap(), Collect::Complete(None));
        assert_eq!(region.filled(), b"h1");
        let endpoint = endpoint();
        let port = endpoint.local_addr().port();
        server.serve_http3(endpoint.clone(), Duration::from_secs(60), answer);
        let value = format!("h3=\":{port}\"; ma=60").into_bytes();
        // Each later response over TCP advertises the endpoint: on the connection before it, too.
        h1.send(&support::get(), Clock.deadline(PATIENCE)).await.unwrap();
        assert_eq!(advertised(&h1.response().await.unwrap()), Some(value.clone()));
        let mut region = WriteLoan::new(Vec::with_capacity(64));
        assert_matches!(h1.collect(&mut region).await.unwrap(), Collect::Complete(None));
        let h2 = support::h2_client(Transport::Tls, address).await;
        let mut exchange = h2.send(&support::get(), Clock.deadline(PATIENCE)).await.unwrap();
        assert_eq!(advertised(&exchange.response().await.unwrap()), Some(value));
        let mut region = WriteLoan::new(Vec::with_capacity(64));
        assert_matches!(exchange.collect(&mut region).await.unwrap(), Collect::Complete(None));
        assert_eq!(region.filled(), b"h2");
        // The same handler serves HTTP/3 on the endpoint.
        let (client, connection) = connect(&endpoint).await;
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
            let (client, connection) = connect(&endpoint).await;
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
            let (client, connection) = connect(&endpoint).await;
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
