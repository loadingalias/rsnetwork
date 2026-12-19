//! Loopback proxy and origin captures for the automatic client.

use core::num::NonZeroUsize;
use core::time::Duration;
use std::sync::Arc;

use rsnetwork::body::{Outcome, Part};
use rsnetwork::buffer::{Buffer as _, Lease};
use rsnetwork::client::follow::{Body, Follow, Next, Replay, Rules};
use rsnetwork::client::proxy::{AUTHENTICATION_REQUIRED, Basic, Proxy, SETUP_DEADLINE, Transport};
use rsnetwork::client::select::{Reason, Versions};
use rsnetwork::client::{Operation, Request};
use rsnetwork::drive::Kind;
use rsnetwork::message::Version;
use rsnetwork::tls::{self, StreamLimits};
use rsnetwork::value::{Authority, Field, Scheme};
use rsnetwork_tokio::Clock;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

use super::{LONG, PATIENCE, accepted, budget, client, get, on_each_runtime, pools, serve, support};

const BASIC: Basic<'_> = Basic::new(b"u", b"pq");

fn proxy(listener: &TcpListener) -> Proxy {
    let endpoint = listener.local_addr().unwrap().to_string();
    Proxy::new(
        Authority::new(endpoint.as_bytes()).unwrap(),
        Transport::Plain,
        Some(BASIC.allow_plaintext()),
        &budget(),
    )
    .unwrap()
}

fn connect_head(port: u16) -> String {
    format!(
        "CONNECT server.test:{port} HTTP/1.1\r\nhost: server.test:{port}\r\nproxy-authorization: Basic dTpwcQ==\r\n\r\n"
    )
}

async fn connect(listener: TcpListener, port: u16) -> TcpStream {
    let (mut wire, _) = listener.accept().await.unwrap();
    let expected = connect_head(port);
    let mut head = vec![0; expected.len()];
    wire.read_exact(&mut head).await.unwrap();
    assert_eq!(head, expected.as_bytes());
    wire
}

async fn relay(listener: TcpListener, port: u16) {
    let mut wire = connect(listener, port).await;
    let mut origin = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    wire.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
    // Stop at the first EOF. A second shutdown can race a peer that already closed.
    let (mut client_read, mut client_write) = wire.split();
    let (mut server_read, mut server_write) = origin.split();
    let forwarded = tokio::select! {
        result = tokio::io::copy(&mut client_read, &mut server_write) => result,
        result = tokio::io::copy(&mut server_read, &mut client_write) => result,
    };
    assert!(forwarded.unwrap() > 0);
}

const STREAM: StreamLimits = StreamLimits {
    tls: support::TLS,
    queue: support::QUEUE,
    handshake_timeout: Some(PATIENCE),
};

fn tls_proxy(listener: &TcpListener) -> Proxy {
    let endpoint = format!("server.test:{}", listener.local_addr().unwrap().port());
    Proxy::new(
        Authority::new(endpoint.as_bytes()).unwrap(),
        Transport::Tls(support::client_config()),
        Some(BASIC),
        &budget(),
    )
    .unwrap()
}

async fn accept_tls(listener: TcpListener) -> rsnetwork_tokio::tls::Stream {
    let (tcp, _) = listener.accept().await.unwrap();
    let stream = tls::Stream::accept(&support::server_config(), STREAM, Clock.domain(), &budget()).unwrap();
    rsnetwork_tokio::tls::Stream::new(stream, tcp, pools()).unwrap()
}

async fn tls_relay(listener: TcpListener, port: u16) {
    let mut wire = accept_tls(listener).await;
    let Part::Data(bytes) = wire.next().await.unwrap() else {
        panic!("the proxy did not get CONNECT")
    };
    assert_eq!(bytes.bytes(), connect_head(port).as_bytes());
    let mut origin = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    wire.write(&Lease::from(&b"HTTP/1.1 200 OK\r\n\r\n"[..])).await.unwrap();
    let mut buf = [0; 8192];
    let mut reading = true;
    for _ in 0..128 {
        tokio::select! {
            biased;
            part = wire.next() => match part.unwrap() {
                Part::Data(data) => origin.write_all(data.bytes()).await.unwrap(),
                Part::End(end) => {
                    assert!(matches!(end, Outcome::Complete(None)));
                    return;
                }
            },
            count = origin.read(&mut buf), if reading => {
                let n = count.unwrap();
                // The origin can close after its own close_notify reaches it.
                reading = n != 0;
                if reading {
                    wire.write(&Lease::from(buf[..n].to_vec())).await.unwrap();
                }
            }
        }
    }
    panic!("the TLS proxy did not close");
}

#[test]
fn a_tls_stream_through_a_tls_proxy_closes_both_layers_after_the_reply() {
    on_each_runtime(|| async {
        let (listener, address) = support::listener().await;
        let (gateway, endpoint) = support::listener().await;
        let proxy = tls_proxy(&gateway);
        let relay = tokio::spawn(tls_relay(gateway, address.port()));
        let origin = tokio::spawn(async move {
            let mut wire = accept_tls(listener).await;
            let Part::Data(data) = wire.next().await.unwrap() else {
                panic!("missing request")
            };
            assert_eq!(data.bytes(), b"hello");
            wire.write(&Lease::from(&b"ok"[..])).await.unwrap();
            assert!(matches!(wire.next().await.unwrap(), Part::End(Outcome::Complete(None))));
        });
        let name = format!("server.test:{}", address.port());
        let core = proxy
            .stream(
                (Authority::new(name.as_bytes()).unwrap(), None),
                &support::client_config(),
                (support::CLIENT, STREAM),
                Clock.deadline(PATIENCE),
                &budget(),
            )
            .unwrap();
        let tcp = TcpStream::connect(endpoint).await.unwrap();
        let mut stream = rsnetwork_tokio::tls::Stream::new(core, tcp, pools()).unwrap();
        stream.handshake().await.unwrap();
        stream.write(&Lease::from(&b"hello"[..])).await.unwrap();
        let Part::Data(data) = stream.next().await.unwrap() else {
            panic!("missing reply")
        };
        assert_eq!(data.bytes(), b"ok");
        stream.close().await.unwrap();
        for task in [origin, relay] {
            tokio::time::timeout(PATIENCE, task).await.unwrap().unwrap();
        }
    });
}

#[test]
fn one_origin_uses_separate_tunnels_and_reports_why_quic_is_absent_on_reuse() {
    on_each_runtime(|| async {
        for (versions, version) in [
            (Versions::ALL, Version::Http2),
            (Versions::only(Version::Http11), Version::Http11),
        ] {
            let origin = serve(None, Some(443)).await;
            let base = client(versions, false, LONG, PATIENCE);
            let (plain, _) = support::listener().await;
            let (secure, _) = support::listener().await;
            let routes = [proxy(&plain), tls_proxy(&secure)];
            let tasks = [
                tokio::spawn(relay(plain, origin.port)),
                tokio::spawn(tls_relay(secure, origin.port)),
            ];
            for proxy in routes {
                let routed = base
                    .clone()
                    .with_proxy_policy(Arc::new(move |_, _| Ok(Some(proxy.clone()))));
                for pooled in [false, true] {
                    assert_eq!(
                        get(&routed, origin.port, b"/").await,
                        Ok((version, Reason::Proxy, pooled))
                    );
                }
            }
            base.close(Clock.deadline(PATIENCE)).await.unwrap();
            assert_eq!(accepted(origin).await.accepted, 2);
            for task in tasks {
                tokio::time::timeout(PATIENCE, task).await.unwrap().unwrap();
            }
        }
    });
}

#[test]
fn a_redirect_from_a_tls_forward_proxy_rechecks_the_route_and_sends_no_proxy_credentials_to_the_origin() {
    on_each_runtime(|| async {
        let origin = serve(None, None).await;
        let (listener, _) = support::listener().await;
        let proxy = tls_proxy(&listener);
        let client = client(Versions::ALL, false, LONG, PATIENCE).with_proxy_policy(Arc::new(move |_, authority| {
            Ok((authority.as_bytes() == b"unresolved.invalid").then(|| proxy.clone()))
        }));
        let port = origin.port;
        let peer = tokio::spawn(async move {
            let mut wire = accept_tls(listener).await;
            let Part::Data(bytes) = wire.next().await.unwrap() else {
                panic!("the proxy did not get a request")
            };
            assert_eq!(bytes.bytes(), b"GET http://unresolved.invalid/ HTTP/1.1\r\nhost: unresolved.invalid\r\nproxy-authorization: Basic dTpwcQ==\r\n\r\n");
            let response =
                format!("HTTP/1.1 302 Found\r\nlocation: https://server.test:{port}/next\r\ncontent-length: 0\r\n\r\n");
            wire.write(&Lease::from(response.into_bytes())).await.unwrap();
            wire.finish().await.unwrap();
        });
        let request = Request {
            authority: Authority::new(b"unresolved.invalid").unwrap(),
            ..support::get()
        };
        let mut follow = Follow::new(
            Rules::default(),
            Scheme::HTTP,
            &request,
            (Body::Retained, Replay::Safe),
            &budget(),
        )
        .unwrap();
        let mut operation = Operation::new(Clock.deadline(PATIENCE), NonZeroUsize::new(8).unwrap());
        for (reason, next) in [(Reason::Proxy, Next::Redirect), (Reason::Only, Next::Done)] {
            let mut sent = client
                .send(follow.scheme(), &follow.request(), &mut operation)
                .await
                .unwrap();
            assert_eq!(sent.report().reason, reason);
            let head = sent.response().await.unwrap();
            assert_eq!(
                follow
                    .response(head.status(), head.fields(), &mut operation, Clock.now())
                    .unwrap(),
                next
            );
        }
        peer.await.unwrap();
        client.close(Clock.deadline(PATIENCE)).await.unwrap();
        assert_eq!(accepted(origin).await.accepted, 1);
    });
}

#[test]
fn tunnel_setup_honors_the_original_deadline_and_releases_the_attempt_on_refusal() {
    on_each_runtime(|| async {
        for status in [Some(AUTHENTICATION_REQUIRED), None] {
            let (listener, _) = support::listener().await;
            let proxy = proxy(&listener);
            let client = client(Versions::ALL, false, LONG, PATIENCE)
                .with_proxy_policy(Arc::new(move |_, _| Ok(Some(proxy.clone()))));
            let peer = tokio::spawn(async move {
                let mut wire = connect(listener, 443).await;
                if status.is_some() {
                    wire.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\ncontent-length: 0\r\n\r\n")
                        .await
                        .unwrap();
                }
                let mut byte = [0; 1];
                let read = wire.read(&mut byte).await;
                if status.is_some() {
                    assert_eq!(read.unwrap(), 0, "a refused tunnel sent origin bytes");
                } else {
                    assert_eq!(read.unwrap_err().kind(), std::io::ErrorKind::ConnectionReset);
                }
            });
            let duration = if status.is_some() {
                PATIENCE
            } else {
                Duration::from_millis(500)
            };
            let mut operation = Operation::new(Clock.deadline(duration), NonZeroUsize::new(2).unwrap());
            let error = client
                .send(Scheme::HTTPS, &support::get(), &mut operation)
                .await
                .unwrap_err();
            assert_eq!(error, status.unwrap_or(SETUP_DEADLINE));
            assert_eq!(operation.occupied(), 0);
            tokio::time::timeout(PATIENCE, peer).await.unwrap().unwrap();
            client.close(Clock.deadline(PATIENCE)).await.unwrap();
        }
    });
}

#[test]
fn an_application_cannot_send_proxy_authorization_in_tunneled_trailers() {
    on_each_runtime(|| async {
        let origin = serve(None, None).await;
        let (listener, _) = support::listener().await;
        let proxy = proxy(&listener);
        let peer = tokio::spawn(relay(listener, origin.port));
        let client = client(Versions::ALL, false, LONG, PATIENCE)
            .with_proxy_policy(Arc::new(move |_, _| Ok(Some(proxy.clone()))));
        let authority = format!("server.test:{}", origin.port);
        let request = Request {
            authority: Authority::new(authority.as_bytes()).unwrap(),
            length: None,
            ..support::get()
        };
        let mut operation = Operation::new(Clock.deadline(PATIENCE), NonZeroUsize::new(4).unwrap());
        let mut sent = client.send(Scheme::HTTPS, &request, &mut operation).await.unwrap();
        let fields = [Field::new(b"proxy-authorization", b"Basic forbidden").unwrap()];
        assert_eq!(
            sent.finish_with_trailers(&fields).await.unwrap_err().kind(),
            Kind::Misuse
        );
        sent.finish().await.unwrap();
        assert_eq!(sent.response().await.unwrap().status().code(), 200);
        drop(sent);
        client.close(Clock.deadline(PATIENCE)).await.unwrap();
        assert_eq!(accepted(origin).await.accepted, 1);
        tokio::time::timeout(PATIENCE, peer).await.unwrap().unwrap();
    });
}
