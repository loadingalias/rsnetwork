//! The automatic client on rsasync (N527), in each mode: the cases of N524 that need no blocked
//! UDP, over loopback. One server of the mode serves HTTP/1.1 and HTTP/2 over TLS and HTTP/3 on one
//! port, and advertises it in `alt-svc`.
#![cfg(test)]
#![feature(tcp_linger)]

#[path = "../../tests/binding/early.rs"]
mod early;
#[path = "../../tests/binding/reuse.rs"]
mod reuse;
#[expect(dead_code, reason = "these cases use the runtimes, TLS fixtures and limits")]
#[macro_use]
mod support;

use core::net::{Ipv4Addr, SocketAddr};
use core::num::NonZeroUsize;
use core::sync::atomic::Ordering;
use core::time::Duration;
use std::sync::{Arc, OnceLock};
use std::thread;

use rsasync::runtime::Runtime;
use rsnetwork::bind::auto::Config;
use rsnetwork::body::Collect;
use rsnetwork::buffer::{Lease, WriteLoan};
use rsnetwork::client::Request;
use rsnetwork::client::establish::{Dial, Operation};
use rsnetwork::client::follow::{Body, Follow, Replay, Rules};
use rsnetwork::client::pool::{self, KeyExchange};
use rsnetwork::client::select::{self, Policy, Reason, Selected, Versions};
use rsnetwork::drive::{Error, Kind};
use rsnetwork::message::Version;
use rsnetwork::quic;
use rsnetwork::tls::ClientConfig;
use rsnetwork::value::{Authority, Field, Scheme, Status, Target};
use rsnetwork_rsasync::client::{Client, Dialer};
use rsnetwork_rsasync::quic::{Endpoint, Settings};
use rsnetwork_rsasync::server::{AnyExchange, Http3Listener};
use rsnetwork_rsasync::{Blocking, Clock, Tcp, Udp};
use support::datagrams::{bound, listeners};
use support::{Count, PATIENCE, SERVER, budget, pools, within};

const ROTATED: (&[u8], &[u8]) = (
    include_bytes!("../../tests/tls/rotated.der"),
    include_bytes!("../../tests/tls/rotated.key.der"),
);
const IDLE: Duration = Duration::from_millis(100);
const LONG: Duration = Duration::from_secs(60);
fn settings() -> Settings {
    Settings {
        limits: Default::default(),
        body_bytes: 1 << 20,
    }
}

async fn sleep(duration: Duration) {
    rsasync::task::timer(Clock.deadline(duration)).unwrap().await.unwrap();
}

/// The HTTP/3 listener of a server with the certificate and the key of `identity`.
fn http3(identity: (&[u8], &[u8])) -> Http3Listener<impl Fn(u64) -> Result<quic::Endpoint, Error> + Clone> {
    let config = support::server_as(identity, &[b"h3"]);
    Http3Listener::new(settings(), support::datagrams::pools(), listeners(&config))
}

/// What a server does: `ok` for each request, after a raise of `hold` for `/hold`, with `alt-svc`
/// to the UDP port `relay` when it has one. Each request raises `served`.
#[derive(Clone)]
struct Script {
    relay: Option<u16>,
    hold: Arc<Count>,
    served: Arc<Count>,
}

fn script(relay: Option<u16>) -> Script {
    Script {
        relay,
        hold: Count::new(),
        served: Count::new(),
    }
}

async fn answer<S: Tcp>(mut exchange: AnyExchange<S>, script: Script) -> Result<(), Error> {
    script.served.raise();
    if exchange.head().target().as_bytes() == b"/hold" {
        script.hold.reach(1).await;
    }
    let value = script.relay.map(|port| format!("h3=\":{port}\""));
    let field = value
        .as_ref()
        .map(|value| Field::new(b"alt-svc", value.as_bytes()).unwrap());
    let ok = Lease::from(&b"ok"[..]);
    exchange.respond_with(Status::OK, field.as_slice(), &ok).await
}

/// A relay on loopback that forwards each datagram between one client and the server that the
/// case sets after `delay`, on threads of its own: a slow path. It gives its port.
fn relay(delay: Duration) -> (u16, Arc<OnceLock<SocketAddr>>) {
    let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let (port, server) = (socket.local_addr().unwrap().port(), Arc::new(OnceLock::new()));
    let target = Arc::clone(&server);
    thread::spawn(move || {
        let (mut client, mut bytes) = (None, vec![0; 65_536]);
        while let Ok((len, from)) = socket.recv_from(&mut bytes) {
            let to = if Some(&from) == target.get() {
                client
            } else {
                client = Some(from);
                target.get().copied()
            };
            let (socket, datagram) = (socket.try_clone().unwrap(), bytes[..len].to_vec());
            if let Some(to) = to {
                thread::spawn(move || {
                    thread::sleep(delay);
                    let _sent = socket.send_to(&datagram, to);
                });
            }
        }
    });
    (port, server)
}

/// A client on `runtime` that takes `versions`, with a QUIC endpoint when `quic` is true. Its idle
/// connections stay for `idle`, and QUIC gives up a handshake after `patience`. `server.test`
/// resolves to loopback.
async fn client<S: Udp>(
    runtime: Blocking,
    versions: Versions,
    quic: bool,
    idle: Duration,
    patience: Duration,
) -> Client<S> {
    client_tls(runtime, support::client_with(&[b"h3"]), versions, quic, idle, patience).await
}

/// A client with `tls`, as [`client`] says.
async fn client_tls<S: Udp>(
    runtime: Blocking,
    tls: ClientConfig,
    versions: Versions,
    quic: bool,
    idle: Duration,
    patience: Duration,
) -> Client<S> {
    let endpoint = if quic {
        Some(Endpoint::client(bound::<S>().await, support::datagrams::pools()).unwrap())
    } else {
        None
    };
    let mut limits = support::CLIENT;
    limits.h2.settings.max_concurrent_streams = if versions == Versions::TCP { 1 } else { 100 };
    let config = Config {
        tls,
        limits,
        tls_limits: support::TLS,
        quic_limits: quic::Limits {
            handshake_timeout: patience,
            idle_timeout: Some(patience),
            ..quic::Limits::DEFAULT
        },
        http3: settings(),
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
    };
    Client::new(Dialer::new(runtime, endpoint), config, pools()).unwrap()
}

/// The blocking service of `runtime`.
fn blocking(runtime: &Runtime) -> Blocking {
    Blocking::new(runtime.handle().unwrap().blocking().unwrap().clone())
}

/// A GET of `target` to `server.test` at `port`: the version, the reason, and whether a pooled
/// connection took it.
async fn get<S: Udp>(client: &Client<S>, port: u16, target: &[u8]) -> Result<(Version, Reason, bool), Error> {
    let authority = format!("server.test:{port}");
    let request = Request {
        authority: Authority::new(authority.as_bytes()).unwrap(),
        target: Target::new(target).unwrap(),
        ..support::get(b"/")
    };
    let rules = (Body::Retained, Replay::Never);
    let follow = Follow::new(Rules::default(), Scheme::HTTPS, &request, rules, &budget())?;
    let mut operation = Operation::new(Clock.deadline(PATIENCE), NonZeroUsize::new(8).unwrap());
    let mut sent = client.send(follow, &mut operation).await?;
    let report = sent.report();
    let found = (
        report.version,
        report.reason,
        matches!(report.selected, Selected::Pooled(_)),
    );
    sent.response().await?;
    let mut region = WriteLoan::new(Vec::with_capacity(16));
    assert!(matches!(sent.collect(&mut region).await?, Collect::Complete(None)));
    assert_eq!(region.filled(), b"ok");
    Ok(found)
}

each_mode! {
    /// A server of the mode with the HTTP/3 certificate of `identity`, which follows `script`.
    fn serve(identity: (&'static [u8], &'static [u8]), script: &Script) -> (Runtime, mode::Server) {
        let script = script.clone();
        mode::serve_all(http3(identity), move |exchange| answer(exchange, script.clone()))
    }

    #[test]
    fn a_warm_connection_serves_with_no_handshake_and_a_new_one_takes_http3_after_alt_svc() {
        for (versions, tcp) in [
            (Versions::ALL, Version::Http2),
            (Versions::ALL.without(Version::Http2), Version::Http11),
        ] {
            let (runtime, server) = serve(SERVER, &script(None));
            let blocking = blocking(&runtime);
            mode::on(&runtime, within(async move {
                let client = client::<mode::Udp>(blocking, versions, true, IDLE, PATIENCE).await;
                let port = server.local_addr().port();
                assert_eq!(get(&client, port, b"/").await, Ok((tcp, Reason::Only, false)));
                assert_eq!(get(&client, port, b"/").await, Ok((tcp, Reason::Pooled, true)));
                // After its idle time, a new connection races QUIC first, as `alt-svc` taught.
                sleep(2 * IDLE).await;
                assert_eq!(get(&client, port, b"/").await, Ok((Version::Http3, Reason::Unmeasured, false)));
                client.close(Clock.deadline(PATIENCE)).await.unwrap();
                let report = server.close(Clock.deadline(PATIENCE)).await;
                assert_eq!((report.failed, report.aborted), (0, 0));
            }));
            assert!(!runtime.shutdown().expired());
        }
    }

    #[test]
    fn a_quic_connection_that_completes_after_a_tcp_win_serves_a_later_request() {
        let (slow, target) = relay(Duration::from_millis(300));
        let (runtime, server) = serve(SERVER, &script(Some(slow)));
        target.set(server.local_addr()).unwrap();
        let blocking = blocking(&runtime);
        mode::on(&runtime, async move {
            let client = client::<mode::Udp>(blocking, Versions::ALL, true, IDLE, Duration::from_secs(8)).await;
            let port = server.local_addr().port();
            assert_eq!(get(&client, port, b"/").await, Ok((Version::Http2, Reason::Only, false)));
            sleep(2 * IDLE).await;
            assert_eq!(get(&client, port, b"/").await, Ok((Version::Http2, Reason::Raced, false)));
            // The QUIC attempt completes on its slow path, and joins the pool.
            sleep(Duration::from_millis(2500)).await;
            assert_eq!(get(&client, port, b"/").await, Ok((Version::Http3, Reason::Pooled, true)));
            client.close(Clock.deadline(PATIENCE)).await.unwrap();
            server.close(Clock.deadline(PATIENCE)).await;
        });
        assert!(!runtime.shutdown().expired());
    }

    #[test]
    fn a_marked_request_goes_as_early_data_and_after_a_425_again() {
        let (tls, config) = early::configs();
        let taken = early::Taken::default();
        let (runtime, server) = {
            let taken = taken.clone();
            let http3 = Http3Listener::new(settings(), support::datagrams::pools(), early::listeners(config));
            mode::serve_all(http3, move |exchange| early::answer(exchange, taken.clone()))
        };
        let blocking = blocking(&runtime);
        mode::on(&runtime, within(async move {
            let start = |config| {
                let blocking = blocking.clone();
                async move {
                    let socket = bound::<mode::Udp>().await;
                    let endpoint = Endpoint::client(socket, support::datagrams::pools()).unwrap();
                    Client::new(Dialer::new(blocking, Some(endpoint)), config, pools()).unwrap()
                }
            };
            let port = server.local_addr().port();
            early::a_marked_request_goes_as_early_data_and_after_a_425_again(start, tls, port, &taken).await;
            server.close(Clock.deadline(PATIENCE)).await;
        }));
        assert!(!runtime.shutdown().expired());
    }

    #[test]
    fn a_quic_trust_failure_does_not_fall_back_to_tcp() {
        let script = script(None);
        // The QUIC endpoint has a certificate for another name.
        let (runtime, server) = serve(ROTATED, &script);
        let blocking = blocking(&runtime);
        mode::on(&runtime, within(async move {
            let client = client::<mode::Udp>(blocking, Versions::ALL, true, IDLE, PATIENCE).await;
            let port = server.local_addr().port();
            assert_eq!(get(&client, port, b"/").await, Ok((Version::Http2, Reason::Only, false)));
            sleep(2 * IDLE).await;
            for _ in 0..2 {
                assert_eq!(get(&client, port, b"/").await.map_err(|error| error.kind()), Err(Kind::Trust));
            }
            client.close(Clock.deadline(PATIENCE)).await.unwrap();
            server.close(Clock.deadline(PATIENCE)).await;
        }));
        assert!(!runtime.shutdown().expired());
        // Only the first request reached the server.
        assert_eq!(script.served.count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_request_refuses_as_overload_while_its_runtime_has_no_memory_for_a_connection() {
        let (host, server) = serve(SERVER, &script(None));
        let port = server.local_addr().port();
        let memory = budget();
        let runtime = mode::builder().budget(memory.clone()).build().unwrap();
        let blocking = blocking(&runtime);
        mode::on(&runtime, within(async move {
            // The bind of the QUIC endpoint starts the driver of the root, which needs memory too.
            let client = client::<mode::Udp>(blocking, Versions::TCP, true, LONG, PATIENCE).await;
            let full = memory.reserve(memory.available()).unwrap();
            let refused = get(&client, port, b"/").await.unwrap_err();
            assert_eq!(refused.kind(), Kind::Overload, "{refused}");
            drop(full);
            assert_eq!(get(&client, port, b"/").await, Ok((Version::Http2, Reason::Only, false)));
            client.close(Clock.deadline(PATIENCE)).await.unwrap();
        }));
        assert!(!runtime.shutdown().expired());
        mode::on(&host, async move { server.close(Clock.deadline(PATIENCE)).await });
        assert!(!host.shutdown().expired());
    }

    /// The root of the fixtures is no anchor of macOS, so its service refuses each chain, in a
    /// blocking job. A binding that misses the verdict ends the request at a deadline.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_request_with_host_trust_ends_with_the_verdict_of_the_service() {
        let (runtime, server) = serve(SERVER, &script(None));
        let blocking = blocking(&runtime);
        mode::on(&runtime, within(async move {
            let trust = blocking.host_trust().unwrap();
            let tls = support::client_trust(rsnetwork::tls::Trust::Host(&trust), &[b"h3"]);
            for versions in [Versions::TCP, Versions::only(Version::Http3)] {
                let client =
                    client_tls::<mode::Udp>(blocking.clone(), tls.clone(), versions, true, LONG, PATIENCE).await;
                let refused = get(&client, server.local_addr().port(), b"/").await;
                assert_eq!(refused.map_err(|error| error.kind()), Err(Kind::Trust), "{versions:?}");
                client.close(Clock.deadline(PATIENCE)).await.unwrap();
            }
            server.close(Clock.deadline(PATIENCE)).await;
        }));
        assert!(!runtime.shutdown().expired());
    }

    #[test]
    fn a_request_at_the_stream_limit_waits_and_opens_no_second_connection() {
        let script = script(None);
        let (runtime, server) = serve(SERVER, &script);
        let (hold, served) = (script.hold, script.served);
        let blocking = blocking(&runtime);
        mode::on(&runtime, within(async move {
            // The client keeps one stream for each HTTP/2 connection.
            let client = client::<mode::Udp>(blocking, Versions::TCP, false, LONG, PATIENCE).await;
            let port = server.local_addr().port();
            let first = mode::spawn({
                let client = client.clone();
                async move { get(&client, port, b"/hold").await }
            });
            served.reach(1).await;
            let second = mode::spawn({
                let client = client.clone();
                async move { get(&client, port, b"/").await }
            });
            // The second request waits while the first holds the stream.
            sleep(Duration::from_millis(200)).await;
            assert_eq!(served.count.load(Ordering::SeqCst), 1);
            hold.raise();
            assert_eq!(first.await.unwrap(), Ok((Version::Http2, Reason::Only, false)));
            assert_eq!(second.await.unwrap(), Ok((Version::Http2, Reason::Pooled, true)));
            client.close(Clock.deadline(PATIENCE)).await.unwrap();
            assert_eq!(server.close(Clock.deadline(PATIENCE)).await.accepted, 1);
        }));
        assert!(!runtime.shutdown().expired());
    }

    #[test]
    fn a_connection_that_the_peer_closed_while_idle_serves_no_request() {
        let (runtime, server) = serve(SERVER, &script(None));
        let blocking = blocking(&runtime);
        mode::on(&runtime, within(async move {
            let versions = Versions::TCP.without(Version::Http2);
            let client = client::<mode::Udp>(blocking, versions, false, LONG, PATIENCE).await;
            let port = server.local_addr().port();
            assert_eq!(get(&client, port, b"/").await, Ok((Version::Http11, Reason::Only, false)));
            // The server closes the idle connection after its head timeout.
            sleep(support::HEAD_TIMEOUT * 2).await;
            assert_eq!(get(&client, port, b"/").await, Ok((Version::Http11, Reason::Only, false)));
            client.close(Clock.deadline(PATIENCE)).await.unwrap();
            assert_eq!(server.close(Clock.deadline(PATIENCE)).await.accepted, 2);
        }));
        assert!(!runtime.shutdown().expired());
    }

    #[test]
    fn the_next_request_goes_one_time_after_each_early_end_of_an_exchange() {
        let runtime = mode::builder().build().unwrap();
        let blocking = blocking(&runtime);
        mode::on(&runtime, within(async move {
            let client = client::<mode::Udp>(blocking, Versions::TCP, false, LONG, PATIENCE).await;
            reuse::the_next_request_goes_one_time_after_each_early_end(client).await;
        }));
        assert!(!runtime.shutdown().expired());
    }

    #[test]
    fn the_close_ends_each_connection_and_refuses_later_requests() {
        let (runtime, server) = serve(SERVER, &script(None));
        let blocking = blocking(&runtime);
        mode::on(&runtime, within(async move {
            let client = client::<mode::Udp>(blocking, Versions::ALL, true, LONG, PATIENCE).await;
            let port = server.local_addr().port();
            get(&client, port, b"/").await.unwrap();
            client.close(Clock.deadline(PATIENCE)).await.unwrap();
            assert_eq!(get(&client, port, b"/").await.map_err(|error| error.kind()), Err(Kind::Misuse));
            let report = server.close(Clock.deadline(PATIENCE)).await;
            assert_eq!((report.accepted, report.failed, report.aborted), (1, 0, 0));
        }));
        assert!(!runtime.shutdown().expired());
    }
}
