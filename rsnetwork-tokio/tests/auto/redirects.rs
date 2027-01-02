//! Redirects and new attempts of the automatic client (N526), on the wire of loopback servers.

use core::net::{Ipv4Addr, SocketAddr};
use core::num::NonZeroUsize;
use core::pin::pin;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::time::Duration;
use std::sync::{Arc, Mutex};

use rsnetwork::body::{Collect, Part};
use rsnetwork::buffer::{Lease, WriteLoan};
use rsnetwork::client::Request;
use rsnetwork::client::establish::Operation;
use rsnetwork::client::follow::{Body, Follow, Replay, Rules};
use rsnetwork::client::select::{Reason, Versions};
use rsnetwork::drive::Kind;
use rsnetwork::message::Version;
use rsnetwork::quic;
use rsnetwork::value::{Authority, Field, Method, Scheme, Status, Target};
use rsnetwork_tokio::Clock;
use rsnetwork_tokio::client::Client;
use rsnetwork_tokio::server::{Exchange, Server};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::{Notify, oneshot};

use super::{
    LONG, PATIENCE, accepted, budget, client, fetch, follow, get, limited, on_each_runtime, pools, send_under, serve,
    support,
};

/// A server over TLS on loopback whose handler records whether each request has `authorization`,
/// and answers each one with `location`, or with `ok`.
async fn origin(location: Option<String>, seen: Arc<Mutex<Vec<bool>>>) -> (Server, u16) {
    let (listener, address) = support::listener().await;
    let handler = move |mut exchange: Exchange| {
        let (location, seen) = (location.clone(), Arc::clone(&seen));
        async move {
            seen.lock()
                .unwrap()
                .push(exchange.head().fields().get(b"authorization").is_some());
            let field = location
                .as_ref()
                .map(|to| Field::new(b"location", to.as_bytes()).unwrap());
            let status = Status::new(if field.is_some() { 302 } else { 200 }).unwrap();
            let response = rsnetwork::server::Response {
                status,
                fields: field.as_slice(),
                length: Some(2),
            };
            exchange.respond(&response).await?;
            exchange.write(&Lease::from(&b"ok"[..])).await?;
            exchange.finish().await
        }
    };
    let make = || Ok(support::core_server(support::Transport::Tls));
    let server = Server::serve(listener, NonZeroUsize::new(4).unwrap(), pools(), make, handler);
    (server, address.port())
}

#[test]
fn a_redirect_to_another_origin_drops_authorization_on_the_wire() {
    on_each_runtime(|| async {
        let (to, from) = (Arc::default(), Arc::default());
        let (target, port) = origin(None, Arc::clone(&to)).await;
        let (source, start) = origin(Some(format!("https://server.test:{port}/to")), Arc::clone(&from)).await;
        let client = client(Versions::ALL, false, LONG, PATIENCE);
        let (authority, fields) = (
            format!("server.test:{start}"),
            [Field::new(b"authorization", b"Bearer secret").unwrap()],
        );
        let request = Request {
            authority: Authority::new(authority.as_bytes()).unwrap(),
            fields: &fields,
            ..support::get(b"/")
        };
        let mut operation = Operation::new(Clock.deadline(PATIENCE), NonZeroUsize::new(8).unwrap());
        let mut sent = client
            .send(follow(Scheme::HTTPS, &request), &mut operation)
            .await
            .unwrap();
        assert_eq!(sent.response().await.unwrap().status().code(), 200);
        let mut region = WriteLoan::new(Vec::with_capacity(16));
        assert!(matches!(
            sent.collect(&mut region).await.unwrap(),
            Collect::Complete(None)
        ));
        assert_eq!(region.filled(), b"ok");
        drop(sent);
        assert_eq!(
            (from.lock().unwrap().clone(), to.lock().unwrap().clone()),
            (vec![true], vec![false])
        );
        client.close(Clock.deadline(PATIENCE)).await.unwrap();
        for server in [source, target] {
            server.close(Clock.deadline(PATIENCE)).await;
        }
    });
}

#[test]
fn a_pooled_connection_serves_no_request_whose_egress_policy_refuses_its_address() {
    on_each_runtime(|| async {
        for (versions, version) in [
            (Versions::TCP, Version::Http2),
            (Versions::only(Version::Http11), Version::Http11),
        ] {
            let origin = serve(None, None).await;
            let client = client(versions, false, LONG, PATIENCE);
            // A request with no policy makes the connection.
            get(&client, origin.port, b"/").await.unwrap();
            let server = [SocketAddr::from((Ipv4Addr::LOCALHOST, origin.port))];
            let refused = send_under(&client, origin.port, &|_, _, addresses| addresses != server).await;
            assert_eq!(refused, Err(Kind::Trust), "{version:?}");
            // The refused request gave the connection back.
            assert_eq!(
                get(&client, origin.port, b"/").await,
                Ok((version, Reason::Pooled, true))
            );
            client.close(Clock.deadline(PATIENCE)).await.unwrap();
            assert_eq!(accepted(origin).await.accepted, 1);
        }
    });
}

#[test]
fn a_request_whose_stream_the_server_refused_goes_again_on_its_own() {
    on_each_runtime(|| async {
        let (listener, address) = support::listener().await;
        let client = client(Versions::TCP, false, LONG, PATIENCE);
        let serving = tokio::spawn(async move {
            let mut first = support::h2_server(support::Transport::Tls, &listener).await;
            let mut held = first.request().await.unwrap().unwrap();
            assert_eq!(held.head().target().as_bytes(), b"/a");
            // The second request arrives meanwhile. The shutdown refuses its stream.
            tokio::time::sleep(Duration::from_millis(300)).await;
            first.shutdown(Clock.deadline(PATIENCE)).unwrap();
            held.respond_with(Status::OK, &[], &Lease::from(&b"ok"[..]))
                .await
                .unwrap();
            assert!(
                first.request().await.unwrap().is_none(),
                "the application saw the refused request"
            );
            let mut second = support::h2_server(support::Transport::Tls, &listener).await;
            let mut again = second.request().await.unwrap().unwrap();
            assert_eq!(again.head().target().as_bytes(), b"/b");
            again
                .respond_with(Status::OK, &[], &Lease::from(&b"ok"[..]))
                .await
                .unwrap();
            drop(again);
            first.close().await.unwrap();
            second.close().await.unwrap();
        });
        let authority = format!("server.test:{}", address.port());
        let first = tokio::spawn({
            let (client, authority) = (client.clone(), authority.clone());
            async move { fetch(&client, &authority, b"/a").await }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        let (version, ..) = fetch(&client, &authority, b"/b").await.unwrap();
        assert_eq!(version, Version::Http2);
        first.await.unwrap().unwrap();
        tokio::time::timeout(PATIENCE, serving).await.unwrap().unwrap();
        client.close(Clock.deadline(PATIENCE)).await.unwrap();
    });
}

/// Serves `/held` on `$first`. After `$waits` it sends its GOAWAY and the first byte of the answer, and then
/// `$second` serves `/next` with `$body` before that answer ends.
macro_rules! goes_away {
    ($first:expr, $second:expr, $waits:expr, $body:expr) => {{
        let mut first = $first;
        let mut held = first.request().await.unwrap().unwrap();
        // The head comes after the SETTINGS, so the client knows the limit.
        held.respond(&support::ok(Some(2))).await.unwrap();
        $waits.await.unwrap();
        first.shutdown(Clock.deadline(PATIENCE)).unwrap();
        let drain = async {
            assert!(first.request().await.unwrap().is_none());
            first.close().await.unwrap();
        };
        let answer = async {
            held.write(&Lease::from(&b"o"[..])).await.unwrap();
            let mut second = $second;
            let mut next = second.request().await.unwrap().unwrap();
            assert_eq!(next.head().target().as_bytes(), b"/next");
            let mut body = WriteLoan::new(Vec::with_capacity(16));
            assert!(matches!(
                next.collect(&mut body).await.unwrap(),
                Collect::Complete(None)
            ));
            assert_eq!(body.filled(), $body);
            next.respond_with(Status::OK, &[], &Lease::from(&b"ok"[..]))
                .await
                .unwrap();
            held.write(&Lease::from(&b"k"[..])).await.unwrap();
            held.finish().await.unwrap();
            drop((held, next));
            second.close().await.unwrap();
        };
        tokio::join!(drain, answer);
    }};
}

/// Sends `/held` and then `/next` with a client of `version` to `port` on loopback. `/next` waits for the stream
/// of `/held`, or it is an `upload` whose stream the GOAWAY refuses between two parts of its body. `waiting` tells
/// that the GOAWAY can go. Each request gets its whole answer. Gives the closed client: the close frames of its
/// QUIC endpoint go out only while it lives.
async fn goes_on_after_a_goaway(version: Version, port: u16, upload: bool, waiting: oneshot::Sender<()>) -> Client {
    let client = client(Versions::only(version), version == Version::Http3, LONG, PATIENCE);
    let authority = format!("server.test:{port}");
    let request = |target| Request {
        authority: Authority::new(authority.as_bytes()).unwrap(),
        ..support::get(target)
    };
    let operation = |work| Operation::new(Clock.deadline(PATIENCE), NonZeroUsize::new(work).unwrap());
    let held = request(b"/held");
    let (method, length, work) = if upload {
        (Method::POST, 5, 2)
    } else {
        (Method::GET, 0, 1)
    };
    let next = Request {
        method,
        length: Some(length),
        ..request(b"/next")
    };
    let (mut of_held, mut of_next) = (operation(1), operation(work));
    let mut held = client.send(follow(Scheme::HTTPS, &held), &mut of_held).await.unwrap();
    held.response().await.unwrap();
    let mut sent = {
        let mut sent = pin!(client.send(follow(Scheme::HTTPS, &next), &mut of_next));
        if upload {
            let mut sent = sent.await.unwrap();
            sent.write(&Lease::from(&b"or"[..])).await.unwrap();
            waiting.send(()).unwrap();
            assert!(matches!(held.next().await.unwrap(), Part::Data(_)));
            sent.write(&Lease::from(&b"der"[..])).await.unwrap();
            sent.finish().await.unwrap();
            sent
        } else {
            assert!(
                support::once(sent.as_mut()).await.is_none(),
                "{version:?}: the request waits for a stream"
            );
            waiting.send(()).unwrap();
            sent.await.unwrap_or_else(|error| panic!("{version:?}: {error}"))
        }
    };
    for sent in [&mut sent, &mut held] {
        sent.response().await.unwrap();
        let mut region = WriteLoan::new(Vec::with_capacity(16));
        assert!(matches!(
            sent.collect(&mut region).await.unwrap(),
            Collect::Complete(None)
        ));
    }
    drop((sent, held));
    client.close(Clock.deadline(PATIENCE)).await.unwrap();
    client
}

/// Runs the two halves on HTTP/2 and on HTTP/3. The first connection has no stream more than its requests need.
async fn through_a_goaway(upload: bool) {
    let (streams, body) = if upload { (2, &b"order"[..]) } else { (1, &b""[..]) };
    let (listener, address) = support::listener().await;
    let (waiting, waits) = oneshot::channel();
    let serving = async {
        let mut limits = support::server_limits();
        limits.h2.settings.max_concurrent_streams = streams;
        let limits = (limits, support::TLS);
        let server = rsnetwork::server::Http::tls(&support::server_config(), limits, Clock.domain(), &budget());
        let (stream, _) = listener.accept().await.unwrap();
        goes_away!(
            rsnetwork_tokio::server::Http::new(server.unwrap(), stream, pools()).unwrap(),
            support::h2_server(support::Transport::Tls, &listener).await,
            waits,
            body
        );
    };
    let sending = goes_on_after_a_goaway(Version::Http2, address.port(), upload, waiting);
    let ((), _client) = tokio::join!(serving, sending);

    let limits = quic::Limits {
        streams_bidi_max: streams.into(),
        ..quic::Limits::DEFAULT
    };
    let endpoint = limited(support::SERVER, limits);
    let (waiting, waits) = oneshot::channel();
    let serving = async {
        goes_away!(
            endpoint.accept_http3().await.unwrap(),
            endpoint.accept_http3().await.unwrap(),
            waits,
            body
        );
    };
    let sending = goes_on_after_a_goaway(Version::Http3, endpoint.local_addr().port(), upload, waiting);
    let ((), _client) = tokio::join!(serving, sending);
}

#[test]
fn a_request_that_waits_for_a_stream_goes_on_another_connection_after_a_goaway() {
    on_each_runtime(|| through_a_goaway(false));
}

/// The wrong implementation that this test catches: a write that reads the refusal as an output with no room, and
/// waits for it until the deadline.
#[test]
fn an_upload_whose_stream_a_goaway_refuses_goes_on_another_connection() {
    on_each_runtime(|| through_a_goaway(true));
}

#[test]
fn a_post_after_the_server_closed_gives_uncertain_and_goes_again_only_with_the_mark() {
    on_each_runtime(|| async {
        for (replay, attempts, answer) in [(Replay::Never, 1, Err(Kind::Uncertain)), (Replay::Safe, 2, Ok(200))] {
            // The first connection closes after the whole request, or resets in its body. The next one answers.
            for cut in [&b"order"[..], b"or"] {
                posts_after_a_cut(cut, replay, attempts, answer).await;
            }
        }
    });
}

async fn posts_after_a_cut(cut: &'static [u8], replay: Replay, attempts: usize, answer: Result<u16, Kind>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(AtomicUsize::new(0));
    let gone = Arc::new(Notify::new());
    let peer = tokio::spawn({
        let (seen, gone) = (Arc::clone(&seen), Arc::clone(&gone));
        async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let first = seen.fetch_add(1, Ordering::Relaxed) == 0;
                let mut request = Vec::new();
                while !request.ends_with(if first { cut } else { b"order" }) {
                    let mut bytes = [0; 512];
                    let read = socket.read(&mut bytes).await.unwrap();
                    assert_ne!(read, 0, "the request ended early");
                    request.extend_from_slice(&bytes[..read]);
                }
                if first {
                    let socket = socket.into_std().unwrap();
                    if cut != b"order" {
                        support::reset_at_close(&socket);
                    }
                    drop(socket);
                    gone.notify_one();
                } else {
                    socket
                        .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
                        .await
                        .unwrap();
                }
            }
        }
    });
    let client = client(Versions::TCP, false, LONG, PATIENCE);
    let authority = format!("server.test:{port}");
    let request = Request {
        method: Method::POST,
        target: Target::new(b"/").unwrap(),
        authority: Authority::new(authority.as_bytes()).unwrap(),
        fields: &[],
        length: Some(5),
    };
    let follow = Follow::new(
        Rules::default(),
        Scheme::HTTP,
        &request,
        (Body::Retained, replay),
        &budget(),
    );
    let mut operation = Operation::new(Clock.deadline(PATIENCE), NonZeroUsize::new(8).unwrap());
    let mut sent = client.send(follow.unwrap(), &mut operation).await.unwrap();
    let head = async {
        sent.write(&Lease::from(&b"or"[..])).await?;
        if cut == b"or" {
            gone.notified().await;
        }
        sent.write(&Lease::from(&b"der"[..])).await?;
        sent.finish().await?;
        sent.response().await.map(|head| head.status().code())
    };
    assert_eq!(
        head.await.map_err(|error| error.kind()),
        answer,
        "{replay:?} after {cut:?}"
    );
    drop(sent);
    assert_eq!(seen.load(Ordering::Relaxed), attempts, "{replay:?}");
    client.close(Clock.deadline(PATIENCE)).await.unwrap();
    peer.abort();
}
