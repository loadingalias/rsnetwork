//! WebSockets on Tokio (N610) over loopback, on HTTP/1.1, HTTP/2, and HTTP/3: one handler serves the
//! sockets of each version, and the cases of `tests/binding/websocket.rs` hold on each one.
#![cfg(test)]
#![cfg(feature = "websocket")]
#![cfg(any(
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
    all(target_os = "macos", target_arch = "aarch64")
))]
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
use core::time::Duration;
use std::net::UdpSocket;
use std::rc::Rc;
use std::sync::Arc;

use rsnetwork::bind::websocket::{Answered, Duplex, Socket};
use rsnetwork::drive::{Error, Kind};
use rsnetwork::quic::{self, EndpointKeys, EndpointLimits, Limits, REDEEMED_BYTES_DEFAULT};
use rsnetwork::server::Cleartext;
use rsnetwork::value::{Authority, Target};
use rsnetwork::websocket::{self, Accept, Code, Message, Request};
use rsnetwork::{client, server, tls};
use rsnetwork_tokio::client::{Http1, Http2};
use rsnetwork_tokio::quic::{Endpoint, Http3Client, Settings};
use rsnetwork_tokio::server::{Exchange, Http, Server};
use rsnetwork_tokio::{Clock, Pools};
use sockets::{ACCEPT, AWAY, open, settings};
use support::{PATIENCE, Transport, budget, on_each_runtime};
use tokio::net::TcpStream;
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

/// Sends each message back until the client closes.
async fn echo(exchange: Exchange) -> Result<(), Error> {
    if let Some(socket) = exchange.websocket(&ACCEPT).await? {
        while let Some(message) = socket.next().await? {
            socket.send(&message).await?;
        }
    }
    Ok(())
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
