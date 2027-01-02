//! WebSockets on Tokio (N610, N623) over loopback, on HTTP/1.1, HTTP/2, and HTTP/3: one handler serves
//! the sockets of each version, and the cases of `tests/binding/websocket.rs` hold on each one.
#![cfg(test)]
#![cfg(feature = "websocket")]
#![feature(future_join)]

#[path = "../../tests/binding/websocket.rs"]
mod sockets;
#[expect(dead_code, reason = "these cases use the TLS fixtures, the limits, and the runtimes")]
mod support;

use core::alloc::Layout;
use core::fmt::Debug;
use core::future::join;
use core::net::SocketAddr;
use core::num::{NonZeroU32, NonZeroUsize};
use core::pin::pin;
use core::time::Duration;
use std::io::ErrorKind;
use std::net::UdpSocket;
use std::rc::Rc;
use std::sync::Arc;

use rsnetwork::bind::websocket::{Answered, Duplex, Socket};
use rsnetwork::client::select::Versions;
use rsnetwork::drive::{Error, Kind};
use rsnetwork::message::Version::{Http2 as H2, Http3 as H3, Http11 as H1};
use rsnetwork::quic::{self, EndpointKeys, EndpointLimits, Limits, REDEEMED_BYTES_DEFAULT};
use rsnetwork::server::{Cleartext, Delivery};
use rsnetwork::value::{Authority, Target};
use rsnetwork::websocket::{self, Accept, Code, Message, Request};
use rsnetwork::{client, server, tls};
use rsnetwork_tokio::client::{Client, Dialer, Http1, Http2};
use rsnetwork_tokio::quic::{Endpoint, Http3Client, Settings};
use rsnetwork_tokio::server::{Exchange, Http, Server};
use rsnetwork_tokio::{Blocking, Clock, Pools};
use sockets::{ACCEPT, AWAY, open, settings};
use support::{PATIENCE, Transport, budget, on_each_runtime};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::LocalSet;

fn datagrams() -> Pools {
    let slot = Layout::array::<u8>(64 * 1024).unwrap();
    Pools::new(&budget(), NonZeroU32::new(8).unwrap(), slot)
}

fn udp() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0").unwrap()
}

fn http3_server(settings: Settings) -> Endpoint {
    let config = support::server_with(&[b"h3"], tls::KeyExchangeProfile::Default);
    let keys = Arc::new(EndpointKeys::generate(&config, 1, REDEEMED_BYTES_DEFAULT).unwrap());
    let limits = EndpointLimits::default();
    let core = quic::Endpoint::new(&config, keys, 0, limits, Limits::DEFAULT, &budget()).unwrap();
    Endpoint::http3_server(udp(), core, settings, datagrams()).unwrap()
}

async fn http3_client(address: SocketAddr, settings: Settings) -> (Endpoint, Http3Client) {
    let endpoint = Endpoint::client(udp(), datagrams()).unwrap();
    let config = support::client_with(&[b"h3"], tls::KeyExchangeProfile::Default);
    let path = endpoint.path(address).unwrap();
    let core = quic::Connection::client(&config, "server.test", path, Limits::DEFAULT, &budget(), Clock.now()).unwrap();
    let client = endpoint.connect_http3(core, settings).await.unwrap();
    (endpoint, client)
}

async fn connect(cleartext: Cleartext) -> (TcpStream, Http) {
    let (listener, address) = support::listener().await;
    let (stream, accepted) = join!(TcpStream::connect(address), listener.accept()).await;
    let server = Http::new(
        sockets::server(cleartext),
        accepted.unwrap().0,
        support::pools(&budget()),
    )
    .unwrap();
    (stream.unwrap(), server)
}

/// The two ends of a socket on HTTP/1.1.
async fn http1(accept: &Accept<'_>) -> (Socket<impl Duplex>, Socket<impl Duplex + 'static>) {
    let (stream, mut server) = connect(Cleartext::Http1).await;
    let core = client::Http1::plain(sockets::CLIENT, Clock.domain(), &budget()).unwrap();
    let client = Http1::new(core, stream, support::pools(&budget())).unwrap();
    open!(client, server, accept)
}

/// The two ends of a socket on one stream of HTTP/2.
async fn http2(accept: &Accept<'_>) -> (Socket<impl Duplex>, Socket<impl Duplex + 'static>) {
    let (stream, mut server) = connect(Cleartext::Http2).await;
    let core = client::Http2::plain(sockets::CLIENT, Clock.domain(), &budget()).unwrap();
    let client = Http2::new(core, stream, support::pools(&budget())).unwrap();
    open!(client, server, accept)
}

/// The two ends of a socket on one stream of HTTP/3, and the endpoints, whose drop closes it.
async fn http3(accept: &Accept<'_>) -> ((Socket<impl Duplex>, Socket<impl Duplex + 'static>), [Endpoint; 2]) {
    let endpoint = http3_server(settings(Settings::SERVER));
    let connecting = http3_client(endpoint.local_addr(), settings(Settings::CLIENT));
    let ((own, client), server) = join!(connecting, endpoint.accept_http3()).await;
    let mut server = server.unwrap();
    (open!(client, server, accept), [own, endpoint])
}

/// A peer that makes no call answers no ping and takes no byte. So the socket ends, and with it a
/// send of another task, which waits for room in the output.
async fn silent((client, server): (Socket<impl Duplex>, Socket<impl Duplex + 'static>)) {
    let (server, tasks) = (Rc::new(server), LocalSet::new());
    let sender = Rc::clone(&server);
    let sends = tasks.spawn_local(async move {
        let message = Message::binary(vec![0; 1 << 20]);
        loop {
            if let Err(error) = sender.send(&message).await {
                return error.kind();
            }
        }
    });
    let ended = tasks.run_until(async {
        assert_eq!(server.next().await.unwrap_err().kind(), Kind::Deadline);
        tokio::time::timeout(PATIENCE, sends).await
    });
    assert_eq!(ended.await.expect("the send wakes").unwrap(), Kind::Cancelled);
    drop(client);
}

macro_rules! on_each_version {
    ($case:path, $accept:expr) => {
        on_each_runtime(|| async {
            let http1 = async { $case(http1($accept).await).await };
            let http2 = async { $case(http2($accept).await).await };
            let http3 = async {
                let (ends, _endpoints) = http3($accept).await;
                $case(ends).await;
            };
            join!(http1, http2, http3).await;
        })
    };
}

#[test]
fn a_socket_has_no_deadline_and_no_body_limit_after_its_opening() {
    on_each_version!(sockets::echo, &ACCEPT);
}

#[test]
fn a_message_that_came_while_no_call_waited_is_no_silence() {
    on_each_version!(sockets::away, &AWAY);
}

#[test]
fn a_silent_peer_ends_the_socket_and_each_send_that_waits() {
    on_each_version!(silent, &AWAY);
}

/// The wrong implementation that this test catches: a socket over HTTP/3 that refuses each call after its
/// connection left, so a slow reader loses messages that arrived, and the code of the peer.
#[test]
fn a_late_reader_gets_each_message_and_the_close_that_arrived_before_the_connection_left() {
    on_each_runtime(|| async {
        let endpoint = http3_server(Settings::SERVER);
        let connecting = http3_client(endpoint.local_addr(), Settings::CLIENT);
        let ((own, client), server) = join!(connecting, endpoint.accept_http3()).await;
        let mut server = server.unwrap();
        let (client, server) = open!(client, server, &ACCEPT);
        server.send_text("last").await.unwrap();
        let mut closing = pin!(server.close(Code::NORMAL, "bye"));
        assert!(support::once(closing.as_mut()).await.is_none());
        // The client has both frames, with 6 and 7 bytes, when it acknowledged them.
        let arrived = async {
            while !matches!(
                server.exchange().delivery(),
                Some(Delivery::Sending { accepted: 13.., .. })
            ) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        tokio::time::timeout(PATIENCE, arrived).await.unwrap();
        own.close(0).await.unwrap();
        assert_eq!(client.next().await.unwrap().unwrap().as_text(), Some("last"));
        assert!(client.next().await.unwrap().is_none());
        assert_eq!(client.closed().unwrap().code, Code::NORMAL);
    });
}

async fn echo(exchange: Exchange) -> Result<(), Error> {
    sockets::reply(exchange.websocket(&ACCEPT).await?).await
}

async fn greet<X: Duplex, R: Debug>(answered: Result<Answered<X, R>, Error>) {
    let socket = answered.unwrap().1.unwrap();
    socket.send_text("hello").await.unwrap();
    assert_eq!(socket.next().await.unwrap().unwrap().as_text(), Some("hello"));
    socket.close(Code::NORMAL, "").await.unwrap();
}

/// Opens a socket over TLS on each version to a server that sends each message back. Gives the
/// connection of HTTP/3.
async fn greet_on_each_version(tcp: SocketAddr, udp: SocketAddr) -> (Endpoint, Http3Client) {
    let deadline = || Clock.deadline(PATIENCE);
    let http1 = support::client(Transport::Tls, tcp).await;
    greet(http1.websocket(sockets::request(), deadline()).await).await;
    let http2 = support::h2_client(Transport::Tls, tcp).await;
    greet(http2.websocket(sockets::request(), deadline()).await).await;
    let (endpoint, http3) = http3_client(udp, Settings::CLIENT).await;
    greet(http3.websocket(sockets::request(), deadline()).await).await;
    (endpoint, http3)
}

#[test]
fn one_handler_serves_the_sockets_of_each_version_over_tls() {
    on_each_runtime(|| async {
        let (listener, address) = support::listener().await;
        let make = || {
            let limits = (server::Limits::DEFAULT, support::TLS);
            server::Http::tls(&support::server_config(), limits, Clock.domain(), &budget())
        };
        let connections = NonZeroUsize::new(4).unwrap();
        let mut server = Server::serve(listener, connections, support::pools(&budget()), make, echo);
        let endpoint = http3_server(Settings::SERVER);
        let udp = endpoint.local_addr();
        server.serve_http3(endpoint, Duration::from_secs(60), echo);
        let (_endpoint, http3) = greet_on_each_version(address, udp).await;
        http3.close().await.unwrap();
        let report = server.close(Clock.deadline(PATIENCE)).await;
        assert_eq!((report.accepted, report.failed, report.aborted), (3, 0, 0));
    });
}

#[test]
fn one_call_of_the_automatic_client_opens_a_socket_on_each_server() {
    on_each_runtime(|| async {
        const BOTH: &[&[u8]] = &[b"h2", b"http/1.1"];
        for (protocols, connect, versions, took, accepted) in [
            (BOTH, true, Versions::TCP, [(H2, false), (H2, true), (H2, true)], 1),
            (BOTH, false, Versions::TCP, [(H2, false), (H1, false), (H2, true)], 3),
            (
                &BOTH[1..],
                true,
                Versions::TCP,
                [(H1, false), (H1, true), (H1, false)],
                2,
            ),
            (BOTH, true, Versions::only(H3), [(H3, false), (H3, true), (H3, true)], 1),
        ] {
            let make = move || {
                let mut limits = server::Limits::DEFAULT;
                limits.h2.settings.enable_connect_protocol = connect;
                let config = support::server_with(protocols, tls::KeyExchangeProfile::Default);
                server::Http::tls(&config, (limits, support::TLS), Clock.domain(), &budget())
            };
            // One port gives both servers. The kernel gives a port that is free for UDP only: another
            // process can hold the TCP port of the same number.
            let mut endpoint = http3_server(Settings::SERVER);
            let listener = loop {
                match TcpListener::bind(endpoint.local_addr()).await {
                    Err(error) if error.kind() == ErrorKind::AddrInUse => endpoint = http3_server(Settings::SERVER),
                    bound => break bound.unwrap(),
                }
            };
            let port = endpoint.local_addr().port();
            let connections = NonZeroUsize::new(4).unwrap();
            let mut server = Server::serve(listener, connections, support::pools(&budget()), make, echo);
            server.serve_http3(endpoint, Duration::from_secs(60), echo);
            let blocking = Blocking::new(NonZeroUsize::MIN);
            let dialer = Dialer::new(blocking, Some(Endpoint::client(udp(), datagrams()).unwrap()));
            let config = sockets::config(
                support::client_with(&[b"h3"], tls::KeyExchangeProfile::Default),
                versions,
            );
            let client = Client::new(dialer, config, support::pools(&budget())).unwrap();
            tokio::spawn(sockets::automatic(client, port, took)).await.unwrap();
            let report = server.close(Clock.deadline(PATIENCE)).await;
            assert_eq!((report.accepted, report.failed, report.aborted), (accepted, 0, 0));
        }
    });
}

/// The loopback address of a peer that `tests/websocket/run.sh` started.
fn peer(name: &str) -> SocketAddr {
    std::env::var(name).unwrap().parse().unwrap()
}

/// Hypercorn 0.18.0 fails with a `KeyError` when the client ends its stream after the server, as in
/// RFC 8441, section 5.1. So nothing uses a connection after its socket.
#[test]
#[ignore = "needs the peers of tests/websocket/run.sh"]
fn an_independent_server_answers_on_each_version() {
    let address = peer("HYPERCORN");
    let runtime = tokio::runtime::Runtime::new().unwrap();
    drop(runtime.block_on(greet_on_each_version(address, address)));
}

/// Runs each case of the Autobahn server, which judges it in the report that the script reads.
#[test]
#[ignore = "needs the peers of tests/websocket/run.sh"]
fn the_client_runs_each_case_of_autobahn() {
    let open = async |target: &str| {
        let address = peer("AUTOBAHN");
        let authority = address.to_string();
        let request = Request {
            authority: Authority::new(authority.as_bytes()).unwrap(),
            target: Target::new(target.as_bytes()).unwrap(),
            limits: websocket::Limits {
                message_bytes: 16 << 20,
                ..websocket::Limits::DEFAULT
            },
            ..sockets::request()
        };
        let client = support::client(Transport::Plain, address).await;
        client
            .websocket(request, Clock.deadline(PATIENCE))
            .await
            .unwrap()
            .1
            .unwrap()
    };
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let count = open("/getCaseCount").await.next().await.unwrap().unwrap();
        for case in 1..=count.as_text().unwrap().parse::<u32>().unwrap() {
            let socket = open(&format!("/runCase?case={case}&agent=rsnetwork")).await;
            // A case that breaks the protocol ends with an error.
            while let Ok(Some(message)) = socket.next().await
                && socket.send(&message).await.is_ok()
            {}
        }
        open("/updateReports?agent=rsnetwork").await.next().await.unwrap();
    });
}
