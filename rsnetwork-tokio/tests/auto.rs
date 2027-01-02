//! The automatic client on Tokio (N524): one request call over a pooled connection, HTTP/3, HTTP/2,
//! and HTTP/1.1, with real sockets over loopback. The server serves HTTP/1.1 and HTTP/2 over TLS,
//! and HTTP/3 on a QUIC endpoint when a case needs it. Its handler advertises the UDP port of the
//! case in `alt-svc`: the endpoint, a relay that delays each datagram, or a socket that never
//! answers.
#![cfg(test)]

#[path = "../../tests/binding/early.rs"]
mod early;
#[cfg(feature = "dns")]
#[path = "../../tests/fixtures/ech.rs"]
mod ech;
#[path = "auto/environment.rs"]
mod environment;
#[path = "auto/proxy.rs"]
mod proxy;
#[cfg(feature = "dns")]
#[path = "auto/records.rs"]
mod records;
#[path = "auto/redirects.rs"]
mod redirects;
#[path = "../../tests/binding/reuse.rs"]
mod reuse;
#[path = "auto/socks.rs"]
mod socks;
#[expect(dead_code, reason = "these cases use the TLS fixtures, the limits, and the runtimes")]
mod support;

use core::alloc::Layout;
use core::net::{Ipv4Addr, SocketAddr};
use core::num::{NonZeroU32, NonZeroUsize};
use core::time::Duration;
use std::sync::Arc;

use rsnetwork::bind::auto::Config;
use rsnetwork::body::Collect;
use rsnetwork::buffer::{Lease, WriteLoan};
use rsnetwork::client::Request;
use rsnetwork::client::establish::{Dial, Operation};
use rsnetwork::client::follow::{Body, Egress, Follow, Replay, Rules};
use rsnetwork::client::pool::{self, KeyExchange};
use rsnetwork::client::select::{self, Policy, Reason, Selected, Versions};
use rsnetwork::drive::{Error, Kind};
use rsnetwork::h1;
use rsnetwork::message::Version;
use rsnetwork::quic::{self, EndpointKeys, EndpointLimits, REDEEMED_BYTES_DEFAULT};
use rsnetwork::server::{self, Response};
use rsnetwork::tls::{self, ServerConfig, ServerOptions};
use rsnetwork::value::{Authority, Field, Scheme, Status};
use rsnetwork_tokio::client::{Client, Dialer};
use rsnetwork_tokio::quic::{Endpoint, Settings};
use rsnetwork_tokio::server::{Exchange, Report, Server};
use rsnetwork_tokio::{Blocking, Clock, Pools};
use support::{At, PATIENCE, SERVER, Transport, VALID, budget, identity, on_each_runtime};
use tokio::sync::Notify;

const ROTATED: (&[u8], &[u8]) = (
    include_bytes!("../../tests/tls/rotated.der"),
    include_bytes!("../../tests/tls/rotated.key.der"),
);

const SETTINGS: Settings = Settings {
    limits: rsnetwork::h3::Limits::DEFAULT,
    body_bytes: 1 << 20,
};

/// Receive regions of 64 KiB, which hold the largest coalesced receive.
fn pools() -> Pools {
    Pools::new(
        &budget(),
        NonZeroU32::new(16).unwrap(),
        Layout::array::<u8>(64 * 1024).unwrap(),
    )
}

/// An HTTP/3 server endpoint on loopback with the certificate and the key of `leaf`.
fn endpoint(leaf: (&[u8], &[u8])) -> Endpoint {
    limited(leaf, quic::Limits::DEFAULT)
}

/// An [`endpoint`] whose connections have `limits`.
fn limited(leaf: (&[u8], &[u8]), limits: quic::Limits) -> Endpoint {
    let config = ServerConfig::new(ServerOptions {
        clock: Arc::new(At(VALID)),
        ..ServerOptions::new(identity(leaf), &[b"h3"], &budget())
    })
    .unwrap();
    let keys = Arc::new(EndpointKeys::generate(&config, 1, REDEEMED_BYTES_DEFAULT).unwrap());
    let listener = quic::Endpoint::new(&config, keys, 0, EndpointLimits::default(), limits, &budget()).unwrap();
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    Endpoint::http3_server(socket, listener, SETTINGS, pools()).unwrap()
}

/// A relay on loopback that forwards each datagram between one client and `server` after
/// `delay`: a slow path.
async fn relay(server: SocketAddr, delay: Duration) -> u16 {
    let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let port = socket.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut client, mut bytes) = (None, vec![0; 65_536]);
        while let Ok((len, from)) = socket.recv_from(&mut bytes).await {
            let to = if from == server {
                client
            } else {
                client = Some(from);
                Some(server)
            };
            let (socket, datagram) = (Arc::clone(&socket), bytes[..len].to_vec());
            if let Some(to) = to {
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    let _sent = socket.send_to(&datagram, to).await;
                });
            }
        }
    });
    port
}

/// What a case serves.
struct Origin {
    server: Server,
    port: u16,
    hold: Arc<Notify>,
}

/// A server over TLS on loopback for HTTP/1.1 and HTTP/2, and for HTTP/3 on `h3`. Each response
/// has `ok`, and advertises `alt_svc`, a UDP port, when it has one. A request for `/hold` waits
/// for a notice of `hold`, and a response to `/pad/<n>` has a field of `n` bytes.
async fn serve(h3: Option<Endpoint>, alt_svc: Option<u16>) -> Origin {
    let (listener, address) = support::listener().await;
    let hold = Arc::new(Notify::new());
    let handler = {
        let hold = Arc::clone(&hold);
        move |mut exchange: Exchange| {
            let hold = Arc::clone(&hold);
            async move {
                assert!(
                    exchange.head().fields().get(b"proxy-authorization").is_none(),
                    "the origin received proxy credentials"
                );
                if exchange.head().target().as_bytes() == b"/hold" {
                    hold.notified().await;
                }
                let value = alt_svc.map(|port| format!("h3=\":{port}\""));
                let name = if exchange.head().version() == Version::Http11 {
                    b"Alt-Svc"
                } else {
                    b"alt-svc"
                };
                let pad = (exchange.head().target().as_bytes().strip_prefix(b"/pad/"))
                    .map(|bytes| vec![b'a'; core::str::from_utf8(bytes).unwrap().parse().unwrap()]);
                let mut fields: Vec<Field<'_>> = value
                    .iter()
                    .map(|value| Field::new(name, value.as_bytes()).unwrap())
                    .collect();
                fields.extend(pad.iter().map(|pad| Field::new(b"x-pad", pad).unwrap()));
                let response = Response {
                    status: Status::OK,
                    fields: &fields,
                    length: Some(2),
                };
                exchange.respond(&response).await?;
                exchange.write(&Lease::from(&b"ok"[..])).await?;
                exchange.finish().await
            }
        }
    };
    // Response heads up to 128 KiB, past the head limit of a default client.
    let make = || {
        let head = h1::Limits {
            head_bytes: 128 << 10,
            value_bytes: 128 << 10,
            ..support::HEAD
        };
        let limits = (
            server::Limits {
                head,
                ..support::server_limits()
            },
            support::TLS,
        );
        server::Http::tls(&support::server_config(), limits, Clock.domain(), &budget())
    };
    let mut server = Server::serve(listener, NonZeroUsize::new(16).unwrap(), pools(), make, handler.clone());
    if let Some(h3) = h3 {
        server.serve_http3(h3, Duration::from_secs(60), handler);
    }
    Origin {
        server,
        port: address.port(),
        hold,
    }
}

/// A server over plain TCP on loopback for HTTP/1.1, and its port. Each response has `ok`.
fn serve_plain(listener: tokio::net::TcpListener) -> Server {
    let ok = |mut exchange: Exchange| async move {
        assert!(
            exchange.head().fields().get(b"proxy-authorization").is_none(),
            "the origin received proxy credentials"
        );
        let response = Response {
            status: Status::OK,
            fields: &[],
            length: Some(2),
        };
        exchange.respond(&response).await?;
        exchange.write(&Lease::from(&b"ok"[..])).await?;
        exchange.finish().await
    };
    let make = || Ok(support::core_server(Transport::Plain));
    Server::serve(listener, NonZeroUsize::new(4).unwrap(), pools(), make, ok)
}

/// The configuration of a client that takes `versions`, and whose idle connections stay for
/// `idle`. QUIC gives up a handshake after `patience`. `server.test` resolves to loopback.
fn config(versions: Versions, idle: Duration, patience: Duration) -> Config {
    Config {
        tls: support::client_with(&[b"h3"], tls::KeyExchangeProfile::Default),
        limits: support::CLIENT,
        tls_limits: support::TLS,
        quic_limits: quic::Limits {
            handshake_timeout: patience,
            idle_timeout: Some(patience),
            ..quic::Limits::DEFAULT
        },
        http3: SETTINGS,
        pool: pool::Limits {
            idle,
            ..pool::Limits::default()
        },
        select: select::Limits::default(),
        dial: Dial::default(),
        policy: Policy {
            versions,
            need: KeyExchange::Classical,
        },
        partition: Vec::new(),
        resolve: vec![(
            b"server.test".to_vec(),
            vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))],
        )],
        budget: budget(),
    }
}

/// A client of `config`, with a QUIC endpoint on loopback when `quic` is true.
fn start(config: Config, quic: bool) -> Client {
    let endpoint = quic.then(|| Endpoint::client(std::net::UdpSocket::bind("127.0.0.1:0").unwrap(), pools()).unwrap());
    let dialer = Dialer::new(Blocking::new(NonZeroUsize::new(4).unwrap()), endpoint);
    Client::new(dialer, config, pools()).unwrap()
}

/// A client that takes `versions`, as [`config`] says.
fn client(versions: Versions, quic: bool, idle: Duration, patience: Duration) -> Client {
    start(config(versions, idle, patience), quic)
}

/// A GET of `target` to `server.test` at `port`: the version, the reason, and whether a pooled
/// connection took it.
async fn get<D: rsnetwork::bind::auto::Dialer>(
    client: &rsnetwork::bind::auto::Client<D>,
    port: u16,
    target: &[u8],
) -> Result<(Version, Reason, bool), Error> {
    fetch(client, &format!("server.test:{port}"), target).await
}

/// A GET of `target` to `authority`, as [`get`] gives it.
async fn fetch<D: rsnetwork::bind::auto::Dialer>(
    client: &rsnetwork::bind::auto::Client<D>,
    authority: &str,
    target: &[u8],
) -> Result<(Version, Reason, bool), Error> {
    ask(client, authority, target, |sent| {
        let report = sent.report();
        let pooled = matches!(report.selected, Selected::Pooled(_));
        (report.version, report.reason, pooled)
    })
    .await
}

/// A GET of `target` to `authority`, whose response has `ok`: what `read` gives for the request in
/// flight.
async fn ask<D: rsnetwork::bind::auto::Dialer, T>(
    client: &rsnetwork::bind::auto::Client<D>,
    authority: &str,
    target: &[u8],
    read: impl FnOnce(&mut rsnetwork::bind::auto::Sent<'_, D>) -> T,
) -> Result<T, Error> {
    let request = Request {
        authority: Authority::new(authority.as_bytes()).unwrap(),
        target: rsnetwork::value::Target::new(target).unwrap(),
        ..support::get(b"/")
    };
    let mut operation = Operation::new(Clock.deadline(PATIENCE), NonZeroUsize::new(16).unwrap());
    let mut sent = client.send(follow(Scheme::HTTPS, &request), &mut operation).await?;
    let found = read(&mut sent);
    sent.response().await?;
    let mut region = WriteLoan::new(Vec::with_capacity(16));
    assert!(matches!(sent.collect(&mut region).await?, Collect::Complete(None)));
    assert_eq!(region.filled(), b"ok");
    Ok(found)
}

/// Sends a GET to `server.test` at `port` under the egress policy `egress`, and drops its response.
async fn send_under<D: rsnetwork::bind::auto::Dialer>(
    client: &rsnetwork::bind::auto::Client<D>,
    port: u16,
    egress: Egress<'_>,
) -> Result<(), Kind> {
    let authority = format!("server.test:{port}");
    let request = Request {
        authority: Authority::new(authority.as_bytes()).unwrap(),
        ..support::get(b"/")
    };
    let rules = Rules {
        egress: Some(egress),
        ..Rules::default()
    };
    let marks = (Body::Retained, Replay::Never);
    let follow = Follow::new(rules, Scheme::HTTPS, &request, marks, &budget()).unwrap();
    let mut operation = Operation::new(Clock.deadline(PATIENCE), NonZeroUsize::new(4).unwrap());
    let sent = client.send(follow, &mut operation).await;
    sent.map(drop).map_err(|error| error.kind())
}

/// The rules of a request to the origin of `scheme`, with the default limits, whose body goes
/// again and which no failure sends again with an unknown outcome.
fn follow<'a>(scheme: Scheme<'_>, request: &Request<'a>) -> Follow<'a> {
    Follow::new(
        Rules::default(),
        scheme,
        request,
        (Body::Retained, Replay::Never),
        &budget(),
    )
    .unwrap()
}

/// The connections that the server accepted, after its close.
async fn accepted(origin: Origin) -> Report {
    origin.server.close(Clock.deadline(PATIENCE)).await
}

const IDLE: Duration = Duration::from_millis(100);
const LONG: Duration = Duration::from_secs(60);

/// A GOAWAY takes the connection out of the pool. Closing only the pool leaves the server
/// waiting for an acknowledgement of its last response until its shutdown deadline.
#[test]
fn closing_the_client_after_goaway_lets_the_server_finish() {
    on_each_runtime(|| async {
        let server = endpoint(SERVER);
        let port = server.local_addr().port();
        let request = tokio::spawn(async move {
            let client = client(Versions::only(Version::Http3), true, LONG, PATIENCE);
            get(&client, port, b"/").await.unwrap();
            client.close(Clock.deadline(PATIENCE)).await.unwrap();
        });
        let mut connection = server.accept_http3().await.unwrap();
        let mut exchange = connection.request().await.unwrap().unwrap();
        connection.shutdown(Clock.deadline(PATIENCE)).unwrap();
        exchange
            .respond_with(Status::OK, &[], &Lease::from(&b"ok"[..]))
            .await
            .unwrap();
        drop(exchange);
        request.await.unwrap();
        let ended = tokio::time::timeout(Duration::from_secs(1), connection.close()).await;
        ended.expect("the client closed its QUIC endpoint").unwrap();
        server.close(0).await.unwrap();
    });
}

#[test]
fn a_warm_connection_serves_with_no_handshake_and_a_new_one_takes_http3_after_alt_svc() {
    on_each_runtime(|| async {
        for (versions, tcp) in [
            (Versions::ALL, Version::Http2),
            (Versions::ALL.without(Version::Http2), Version::Http11),
        ] {
            let h3 = endpoint(SERVER);
            let port = h3.local_addr().port();
            let origin = serve(Some(h3), Some(port)).await;
            let client = client(versions, true, IDLE, PATIENCE);
            // The first request knows no HTTP/3 endpoint: TCP is the one transport.
            assert_eq!(get(&client, origin.port, b"/").await, Ok((tcp, Reason::Only, false)));
            // The warm connection serves the next one with no handshake.
            assert_eq!(get(&client, origin.port, b"/").await, Ok((tcp, Reason::Pooled, true)));
            // After its idle time, a new connection races QUIC first, as `alt-svc` taught.
            tokio::time::sleep(2 * IDLE).await;
            assert_eq!(
                get(&client, origin.port, b"/").await,
                Ok((Version::Http3, Reason::Unmeasured, false))
            );
            client.close(Clock.deadline(PATIENCE)).await.unwrap();
            let report = accepted(origin).await;
            assert_eq!((report.accepted, report.failed, report.aborted), (2, 0, 0));
        }
    });
}

#[test]
fn a_marked_request_goes_as_early_data_and_after_a_425_again() {
    on_each_runtime(|| async {
        let (tls, config) = early::configs();
        let taken = early::Taken::default();
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let h3 = Endpoint::http3_server(socket, early::listeners(config)(0).unwrap(), SETTINGS, pools()).unwrap();
        let port = h3.local_addr().port();
        let handler = {
            let taken = taken.clone();
            move |exchange| early::answer(exchange, taken.clone())
        };
        let mut server = serve_plain(support::listener().await.0);
        server.serve_http3(h3, Duration::from_secs(60), handler);
        let start = |config| core::future::ready(start(config, true));
        early::a_marked_request_goes_as_early_data_and_after_a_425_again(start, tls, port, &taken).await;
        server.close(Clock.deadline(PATIENCE)).await;
    });
}

#[test]
fn blocked_udp_gives_http2_with_the_reason_and_then_starts_no_quic() {
    on_each_runtime(|| async {
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let origin = serve(None, Some(silent.local_addr().unwrap().port())).await;
        let patience = Duration::from_millis(600);
        let client = client(Versions::ALL, true, IDLE, patience);
        assert_eq!(
            get(&client, origin.port, b"/").await,
            Ok((Version::Http2, Reason::Only, false))
        );
        tokio::time::sleep(2 * IDLE).await;
        // QUIC has no answer in its delay, and TCP wins.
        assert_eq!(
            get(&client, origin.port, b"/").await,
            Ok((Version::Http2, Reason::Raced, false))
        );
        // The QUIC attempt gives up after its patience: QUIC stays out.
        tokio::time::sleep(patience + 2 * IDLE).await;
        let (version, reason, pooled) = get(&client, origin.port, b"/").await.unwrap();
        assert_eq!((version, pooled), (Version::Http2, false));
        assert!(matches!(reason, Reason::Blocked { .. }), "{reason:?}");
        client.close(Clock.deadline(PATIENCE)).await.unwrap();
        accepted(origin).await;
    });
}

#[test]
fn a_quic_connection_that_completes_after_a_tcp_win_serves_a_later_request() {
    on_each_runtime(|| async {
        let h3 = endpoint(SERVER);
        let slow = relay(h3.local_addr(), Duration::from_millis(300)).await;
        let origin = serve(Some(h3), Some(slow)).await;
        let client = client(Versions::ALL, true, IDLE, Duration::from_secs(8));
        assert_eq!(
            get(&client, origin.port, b"/").await,
            Ok((Version::Http2, Reason::Only, false))
        );
        tokio::time::sleep(2 * IDLE).await;
        assert_eq!(
            get(&client, origin.port, b"/").await,
            Ok((Version::Http2, Reason::Raced, false))
        );
        // The QUIC attempt completes on its slow path, and joins the pool.
        tokio::time::sleep(Duration::from_millis(2500)).await;
        assert_eq!(
            get(&client, origin.port, b"/").await,
            Ok((Version::Http3, Reason::Pooled, true))
        );
        client.close(Clock.deadline(PATIENCE)).await.unwrap();
        accepted(origin).await;
    });
}

#[test]
fn a_quic_trust_failure_does_not_fall_back_to_tcp() {
    on_each_runtime(|| async {
        // The QUIC endpoint has a certificate for another name.
        let h3 = endpoint(ROTATED);
        let port = h3.local_addr().port();
        let origin = serve(Some(h3), Some(port)).await;
        let client = client(Versions::ALL, true, IDLE, PATIENCE);
        assert_eq!(
            get(&client, origin.port, b"/").await,
            Ok((Version::Http2, Reason::Only, false))
        );
        tokio::time::sleep(2 * IDLE).await;
        for _ in 0..2 {
            let refused = get(&client, origin.port, b"/").await.map_err(|error| error.kind());
            assert_eq!(refused, Err(Kind::Trust));
        }
        client.close(Clock.deadline(PATIENCE)).await.unwrap();
        // Only the first request made a TCP connection.
        assert_eq!(accepted(origin).await.accepted, 1);
    });
}

/// The root of the fixtures is no anchor of macOS, so its service refuses each chain, in a blocking
/// job. A binding that misses the verdict ends the request at a deadline.
#[cfg(target_os = "macos")]
#[test]
fn a_request_with_host_trust_ends_with_the_verdict_of_the_service_or_with_its_overload() {
    on_each_runtime(|| async {
        let h3 = endpoint(SERVER);
        let udp = h3.local_addr().port();
        let origin = serve(Some(h3), None).await;
        let (free, full) = (Blocking::new(NonZeroUsize::MIN), Blocking::new(NonZeroUsize::MIN));
        let (_release, released) = std::sync::mpsc::channel::<()>();
        let mut held = core::pin::pin!(full.run(move || released.recv()));
        let first = core::future::poll_fn(|cx| core::task::Poll::Ready(held.as_mut().poll(cx))).await;
        assert!(first.is_pending(), "the job holds the one place of its service");
        for (versions, port) in [(Versions::TCP, origin.port), (Versions::only(Version::Http3), udp)] {
            for (blocking, kind) in [(&free, Kind::Trust), (&full, Kind::Overload)] {
                let trust = blocking.host_trust().unwrap();
                let mut config = config(versions, LONG, PATIENCE);
                config.tls = support::client_trust(tls::Trust::Host(&trust), &[b"h3"], Default::default());
                let client = start(config, true);
                let refused = get(&client, port, b"/").await.map_err(|error| error.kind());
                assert_eq!(refused, Err(kind), "{versions:?}");
                client.close(Clock.deadline(PATIENCE)).await.unwrap();
            }
        }
        accepted(origin).await;
    });
}

#[test]
fn a_client_that_requires_http3_gets_a_typed_refusal_when_udp_is_blocked() {
    on_each_runtime(|| async {
        let origin = serve(None, None).await;
        let client = client(Versions::only(Version::Http3), true, IDLE, Duration::from_millis(600));
        let refused = get(&client, origin.port, b"/").await;
        assert!(
            matches!(refused, Err(ref error) if error.kind() == Kind::Deadline),
            "{refused:?}"
        );
        client.close(Clock.deadline(PATIENCE)).await.unwrap();
        assert_eq!(accepted(origin).await.accepted, 0);
    });
}

#[test]
fn a_request_at_the_stream_limit_waits_and_opens_no_second_connection() {
    on_each_runtime(|| async {
        let origin = serve(None, None).await;
        // The client keeps one stream for each HTTP/2 connection.
        let mut config = config(Versions::TCP, LONG, PATIENCE);
        config.limits.h2.settings.max_concurrent_streams = 1;
        let client = start(config, false);
        let port = origin.port;
        let first = tokio::spawn({
            let client = client.clone();
            async move { get(&client, port, b"/hold").await }
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        let second = tokio::spawn({
            let client = client.clone();
            async move { get(&client, port, b"/").await }
        });
        // The second request waits while the first holds the stream.
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!second.is_finished());
        origin.hold.notify_one();
        assert_eq!(first.await.unwrap(), Ok((Version::Http2, Reason::Only, false)));
        assert_eq!(second.await.unwrap(), Ok((Version::Http2, Reason::Pooled, true)));
        client.close(Clock.deadline(PATIENCE)).await.unwrap();
        assert_eq!(accepted(origin).await.accepted, 1);
    });
}

#[test]
fn a_request_to_a_new_origin_takes_the_place_of_the_oldest_idle_connection_of_a_full_pool() {
    on_each_runtime(|| async {
        let origins = [
            serve(None, None).await,
            serve(None, None).await,
            serve(None, None).await,
        ];
        let [first, second, third] = [0, 1, 2].map(|at: usize| origins[at].port);
        let mut config = config(Versions::TCP, LONG, PATIENCE);
        config.pool.connections_max = NonZeroUsize::new(2).unwrap();
        let client = start(config, false);
        for (port, pooled) in [
            (first, false),
            (second, false),
            (first, true),
            // The connection to the second origin leaves.
            (third, false),
            (first, true),
            (second, false),
        ] {
            assert_eq!(get(&client, port, b"/").await.map(|got| got.2), Ok(pooled));
        }
        client.close(Clock.deadline(PATIENCE)).await.unwrap();
        for origin in origins {
            accepted(origin).await;
        }
    });
}

#[test]
fn a_connection_that_the_peer_closed_while_idle_serves_no_request() {
    on_each_runtime(|| async {
        let origin = serve(None, None).await;
        let client = client(Versions::TCP.without(Version::Http2), false, LONG, PATIENCE);
        assert_eq!(
            get(&client, origin.port, b"/").await,
            Ok((Version::Http11, Reason::Only, false))
        );
        // The server closes the idle connection after its head timeout.
        tokio::time::sleep(support::HEAD_TIMEOUT * 2).await;
        assert_eq!(
            get(&client, origin.port, b"/").await,
            Ok((Version::Http11, Reason::Only, false))
        );
        client.close(Clock.deadline(PATIENCE)).await.unwrap();
        assert_eq!(accepted(origin).await.accepted, 2);
    });
}

#[test]
fn the_next_request_goes_one_time_after_each_early_end_of_an_exchange() {
    on_each_runtime(|| async {
        let client = client(Versions::TCP, false, LONG, PATIENCE);
        reuse::the_next_request_goes_one_time_after_each_early_end(client).await;
    });
}

#[test]
fn a_connection_serves_another_name_of_its_address_only_when_its_certificate_covers_that_name() {
    on_each_runtime(|| async {
        let origin = serve(None, None).await;
        let mut config = config(Versions::TCP, LONG, PATIENCE);
        let loopback = config.resolve[0].1.clone();
        config.resolve.push((b"rotated.test".to_vec(), loopback));
        let client = start(config, false);
        get(&client, origin.port, b"/").await.unwrap();
        // The certificate of `server.test` does not cover `rotated.test`: a new connection fails
        // its trust check.
        let other = fetch(&client, &format!("rotated.test:{}", origin.port), b"/").await;
        assert_eq!(other.map_err(|error| error.kind()), Err(Kind::Trust));
        client.close(Clock.deadline(PATIENCE)).await.unwrap();
        assert_eq!(accepted(origin).await.accepted, 2);
    });
}

#[test]
fn the_close_ends_each_connection_and_refuses_later_requests() {
    on_each_runtime(|| async {
        let h3 = endpoint(SERVER);
        let port = h3.local_addr().port();
        let origin = serve(Some(h3), Some(port)).await;
        let client = client(Versions::ALL, true, LONG, PATIENCE);
        get(&client, origin.port, b"/").await.unwrap();
        client.close(Clock.deadline(PATIENCE)).await.unwrap();
        let refused = get(&client, origin.port, b"/").await.map_err(|error| error.kind());
        assert_eq!(refused, Err(Kind::Misuse));
        let report = accepted(origin).await;
        assert_eq!((report.accepted, report.failed, report.aborted), (1, 0, 0));
    });
}

#[test]
fn the_default_client_takes_the_same_response_heads_in_each_version() {
    on_each_runtime(|| async {
        let h3 = endpoint(SERVER);
        let port = h3.local_addr().port();
        let origin = serve(Some(h3), Some(port)).await;
        // The default client takes a head of 64 KiB in each version.
        for (pad, takes) in [(60 << 10, true), (70 << 10, false)] {
            let target = format!("/pad/{pad}");
            for version in [Version::Http11, Version::Http2, Version::Http3] {
                let tls = support::client_with(&[b"h3"], tls::KeyExchangeProfile::Default);
                let config = Config {
                    policy: Policy {
                        versions: if version == Version::Http3 {
                            Versions::ALL
                        } else {
                            Versions::only(version)
                        },
                        need: KeyExchange::Classical,
                    },
                    pool: pool::Limits {
                        idle: IDLE,
                        ..pool::Limits::default()
                    },
                    resolve: vec![(
                        b"server.test".to_vec(),
                        vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))],
                    )],
                    ..Config::new(tls, budget())
                };
                let client = start(config, version == Version::Http3);
                if version == Version::Http3 {
                    // HTTP/2 learns HTTP/3 from `alt-svc`, and the next new connection takes it.
                    get(&client, origin.port, b"/").await.unwrap();
                    tokio::time::sleep(2 * IDLE).await;
                }
                // Over HTTP/3, the server does not send a field section over the limit that the
                // client sent in its SETTINGS (RFC 9114, section 4.2.2), and resets the stream.
                let refused = if version == Version::Http3 {
                    Kind::Uncertain
                } else {
                    Kind::Overload
                };
                let found = get(&client, origin.port, target.as_bytes()).await;
                let expected = if takes { Ok(version) } else { Err(refused) };
                assert_eq!(
                    found.map(|found| found.0).map_err(|error| error.kind()),
                    expected,
                    "{pad} bytes"
                );
                client.close(Clock.deadline(PATIENCE)).await.unwrap();
            }
        }
        accepted(origin).await;
    });
}
