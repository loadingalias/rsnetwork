//! WebSockets on both rsasync runtimes (N610, N623) over loopback: the cases of
//! `tests/binding/websocket.rs` on HTTP/1.1, HTTP/2, and HTTP/3.
#![cfg(test)]
#![cfg(feature = "websocket")]
#![cfg(any(
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
    all(target_os = "macos", target_arch = "aarch64")
))]
#![feature(future_join, tcp_linger)]

#[path = "../../tests/binding/websocket.rs"]
mod sockets;
#[expect(dead_code, reason = "these cases use the runtimes, the TLS fixtures, and the limits")]
#[macro_use]
mod support;

use core::future::join;

use rsnetwork::client;
use rsnetwork::client::select::Versions;
use rsnetwork::message::Version::{Http2 as H2, Http3 as H3, Http11 as H1};
use rsnetwork::quic::{self, Limits};
use rsnetwork::server::Cleartext;
use rsnetwork_rsasync::client::{Client, Dialer, Http1, Http2};
use rsnetwork_rsasync::quic::{Endpoint, Http3, Http3Client, Settings};
use rsnetwork_rsasync::server::{Http, Http3Listener};
use rsnetwork_rsasync::{Blocking, Clock, Udp};
use sockets::{ACCEPT, AWAY, open, settings};
use support::datagrams::{bound, listeners, pools};
use support::{PATIENCE, budget, within};

/// The two ends of an HTTP/3 connection, and their endpoints, whose drop closes it.
async fn http3<S: Udp>() -> (Http3Client<S>, Http3<S>, [Endpoint<S>; 2]) {
    let core = listeners(&support::server_with(&[b"h3"]))(0).unwrap();
    let server = Endpoint::http3_server(bound().await, core, settings(Settings::SERVER), pools()).unwrap();
    let own = Endpoint::client(bound().await, pools()).unwrap();
    let (config, path) = (support::client_with(&[b"h3"]), own.path(server.local_addr()).unwrap());
    let core = quic::Connection::client(&config, "server.test", path, Limits::DEFAULT, &budget(), Clock.now()).unwrap();
    let connecting = own.connect_http3(core, settings(Settings::CLIENT));
    let (client, accepted) = join!(connecting, server.accept_http3()).await;
    (client.unwrap(), accepted.unwrap(), [own, server])
}

/// Runs `$case` on a socket of each version at the same time, on the runtime of `$mode`.
macro_rules! on_each_version {
    ($mode:ident, $case:path, $accept:expr) => {
        $mode::run(|| {
            within(async {
                let http1 = async {
                    let (stream, mut server) = connect(Cleartext::Http1).await;
                    let core = client::Http1::plain(sockets::CLIENT, Clock.domain(), &budget()).unwrap();
                    let client = Http1::new(core, stream, support::pools()).unwrap();
                    $case(open!(client, server, $accept)).await;
                };
                let http2 = async {
                    let (stream, mut server) = connect(Cleartext::Http2).await;
                    let core = client::Http2::plain(sockets::CLIENT, Clock.domain(), &budget()).unwrap();
                    let client = Http2::new(core, stream, support::pools()).unwrap();
                    $case(open!(client, server, $accept)).await;
                };
                let http3 = async {
                    let (client, mut server, _endpoints) = http3::<$mode::Udp>().await;
                    $case(open!(client, server, $accept)).await;
                };
                join!(http1, http2, http3).await;
            })
        })
    };
}

each_mode! {
    async fn connect(cleartext: Cleartext) -> (mode::Tcp, Http<mode::Tcp>) {
        let (mut listener, address) = mode::listener().await;
        let (stream, accepted) = join!(mode::connect(address), mode::accept(&mut listener)).await;
        (stream, Http::new(sockets::server(cleartext), accepted, support::pools()).unwrap())
    }

    #[test]
    fn a_socket_has_no_deadline_and_no_body_limit_after_its_opening() {
        on_each_version!(mode, sockets::echo, &ACCEPT);
    }

    #[test]
    fn a_message_that_came_while_no_call_waited_is_no_silence() {
        on_each_version!(mode, sockets::away, &AWAY);
    }

    /// The server does not enable extended CONNECT on HTTP/2.
    #[test]
    fn one_call_of_the_automatic_client_opens_a_socket_on_each_version() {
        let http3 = Http3Listener::new(Settings::SERVER, pools(), listeners(&support::server_with(&[b"h3"])));
        let (runtime, server) = mode::serve_all(http3, |exchange| async move {
            sockets::reply(exchange.websocket(&ACCEPT).await?).await
        });
        let blocking = Blocking::new(runtime.handle().unwrap().blocking().unwrap().clone());
        mode::on(&runtime, within(async move {
            for (versions, took) in [
                (Versions::TCP, [(H2, false), (H1, false), (H2, true)]),
                (Versions::only(H3), [(H3, false), (H3, true), (H3, true)]),
            ] {
                let endpoint = Endpoint::client(bound::<mode::Udp>().await, pools()).unwrap();
                let config = sockets::config(support::client_with(&[b"h3"]), versions);
                let dialer = Dialer::new(blocking.clone(), Some(endpoint));
                let client = Client::new(dialer, config, support::pools()).unwrap();
                sockets::automatic(client, server.local_addr().port(), took).await;
            }
            let report = server.close(Clock.deadline(PATIENCE)).await;
            assert_eq!((report.failed, report.aborted), (0, 0));
        }));
        assert!(!runtime.shutdown().expired());
    }
}
