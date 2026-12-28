//! What the WebSocket cases of both bindings share (N610, N623): the limits, the opening, the cases
//! on the two ends of a socket, and the one of the automatic client. Their calls are the same on each
//! version and each runtime.

use core::future::{join, poll_fn};
use core::net::{Ipv4Addr, SocketAddr};
use core::num::NonZeroUsize;
use core::pin::pin;
use core::time::Duration;

use rsnetwork::bind::auto::{Client, Config, Dialer};
use rsnetwork::bind::quic::http3::Settings;
use rsnetwork::bind::websocket::{Duplex, Socket};
use rsnetwork::body::Part;
use rsnetwork::client::establish::Operation;
use rsnetwork::client::follow::{Body, Egress, Follow, Replay, Rules};
use rsnetwork::client::pool::KeyExchange;
use rsnetwork::client::select::{Policy, Report, Selected, Versions};
use rsnetwork::drive::{Error, Kind};
use rsnetwork::h1::BodyLimits;
use rsnetwork::message::Version;
use rsnetwork::server::{self, Cleartext};
use rsnetwork::time::Deadline;
use rsnetwork::tls::ClientConfig;
use rsnetwork::value::{Authority, Field, Scheme, Target};
use rsnetwork::websocket::{Accept, ChaCha20Rng, Code, Limits, Request};
use rsnetwork::{client, h2};

use crate::Clock;
use crate::support::{self, H2, PATIENCE, budget, server_limits};

/// The deadline of each opening. It comes while the socket is open, and changes nothing then.
pub(crate) const OPENING: Duration = Duration::from_secs(1);

/// The idle time of [`AWAY`].
const IDLE: Duration = Duration::from_millis(400);

pub(crate) const ACCEPT: Accept<'static> = Accept {
    limits: Limits {
        message_bytes: 4 << 20,
        ..Limits::DEFAULT
    },
    protocols: &["echo.2", "echo.1"],
    ..Accept::DEFAULT
};

/// A server that takes a peer for silent after a short time.
pub(crate) const AWAY: Accept<'static> = Accept {
    limits: Limits {
        idle: IDLE,
        ..Limits::DEFAULT
    },
    ..ACCEPT
};

/// Each message is above this limit. It holds only before the opening.
const BODY: BodyLimits = BodyLimits {
    body_bytes: 1,
    ..support::BODY
};

pub(crate) const CLIENT: client::Limits = client::Limits {
    body: BODY,
    ..support::CLIENT
};

/// The settings of each end of HTTP/3: `ends` with a body limit that each message passes.
pub(crate) const fn settings(ends: Settings) -> Settings {
    Settings {
        body_bytes: BODY.body_bytes,
        ..ends
    }
}

/// A server of the core over TCP that opens sockets.
pub(crate) fn server(cleartext: Cleartext) -> server::Http {
    let limits = server::Limits {
        h2: h2::Limits {
            settings: h2::Settings {
                enable_connect_protocol: true,
                ..H2.settings
            },
            ..H2
        },
        body: BODY,
        cleartext,
        ..server_limits()
    };
    server::Http::plain(limits, Clock.domain(), &budget()).unwrap()
}

pub(crate) fn request() -> Request<'static> {
    Request {
        authority: Authority::new(b"server.test").unwrap(),
        target: Target::new(b"/echo").unwrap(),
        fields: &[],
        protocols: &["echo.1", "echo.2"],
        limits: ACCEPT.limits,
        entropy: ChaCha20Rng::from_seed([7; 32]),
    }
}

/// Opens a socket from the client `$client` to the server `$server`, and gives both ends.
macro_rules! open {
    ($client:expr, $server:expr, $accept:expr) => {{
        let deadline = Clock.deadline(sockets::OPENING);
        let opened = async {
            $client
                .websocket(sockets::request(), deadline)
                .await
                .unwrap()
                .1
                .unwrap()
        };
        let served = async {
            let exchange = $server.request().await.unwrap().unwrap();
            exchange.websocket($accept).await.unwrap().unwrap()
        };
        core::future::join!(opened, served).await
    }};
}
pub(crate) use open;

/// Waits for `time` with the timer of the binding of `X`.
async fn pause<X: Duplex>(time: Duration) {
    let deadline = Deadline::at(X::now().checked_add(time).unwrap());
    let mut timer = pin!(X::Timer::default());
    poll_fn(|cx| match X::expired(cx, deadline, timer.as_mut()) {
        Ok(true) => core::task::Poll::Ready(()),
        _ => core::task::Poll::Pending,
    })
    .await;
}

/// The socket stays open after the deadline of its opening. It carries a message above each window
/// of the transport and each body limit, and then sends that wait while a receive waits too.
pub(crate) async fn echo<X: Duplex, Y: Duplex>((client, server): (Socket<X>, Socket<Y>)) {
    assert_eq!((client.protocol(), server.protocol()), (Some("echo.2"), Some("echo.2")));
    pause::<X>(OPENING).await;
    let replies = async {
        while let Some(message) = server.next().await.unwrap() {
            server.send(&message).await.unwrap();
        }
    };
    let calls = async {
        let large = "é".repeat(600 << 10);
        client.send_text(&large).await.unwrap();
        assert!(client.next().await.unwrap().unwrap().as_text() == Some(&large));
        let part = |index: u8| vec![index; 16 << 10];
        let sends = async {
            for index in 0..32 {
                client.send_binary(part(index)).await.unwrap();
            }
        };
        let receives = async {
            for index in 0..32 {
                let message = client.next().await.unwrap().unwrap();
                assert!(message.as_text().is_none() && message.bytes() == part(index));
            }
        };
        join!(sends, receives).await;
        client.close(Code::NORMAL, "done").await.unwrap();
    };
    join!(replies, calls).await;
    let (answer, close) = (client.closed().unwrap(), server.closed().unwrap());
    assert_eq!(
        (answer.code, close.code, &*close.reason),
        (Code::NORMAL, Code::NORMAL, "done")
    );
}

/// The ping of the server goes out, and then its call drops. A message comes while no call waits for
/// longer than the idle time: the next call gives it.
///
/// The wrong implementation that this case catches: a call that takes the time of its caller for a
/// silence of the peer. On a completion runtime, its first polls only ask for the bytes.
pub(crate) async fn away<X: Duplex, Y: Duplex>((client, server): (Socket<X>, Socket<Y>)) {
    {
        let mut next = pin!(server.next());
        let mut pinged = pin!(pause::<Y>(IDLE * 5 / 8));
        poll_fn(|cx| {
            let pinged = pinged.as_mut().poll(cx);
            assert!(pinged.is_ready() || next.as_mut().poll(cx).is_pending());
            pinged
        })
        .await;
    }
    client.send_text("here").await.unwrap();
    pause::<Y>(IDLE).await;
    assert_eq!(server.next().await.unwrap().unwrap().as_text(), Some("here"));
}

/// Sends each message back until the client closes, for a server that accepted `socket`.
pub(crate) async fn reply<X: Duplex>(socket: Option<Socket<X>>) -> Result<(), Error> {
    if let Some(socket) = socket {
        while let Some(message) = socket.next().await? {
            socket.send(&message).await?;
        }
    }
    Ok(())
}

/// The configuration of an automatic client that takes `versions`. `server.test` resolves to
/// loopback.
pub(crate) fn config(tls: ClientConfig, versions: Versions) -> Config {
    let need = KeyExchange::Classical;
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    Config {
        policy: Policy { versions, need },
        resolve: vec![(b"server.test".to_vec(), vec![address])],
        ..Config::new(tls, budget())
    }
}

/// One call of the automatic client opens a socket on a server of [`reply`]. `took` has the version
/// of the connection of a request, of the socket, and of a request beside the socket, and whether the
/// pool gave that connection.
///
/// The wrong implementation that this case catches: a client whose own connection for the socket
/// offers `h2` gets a server with no extended CONNECT again, and opens no socket.
pub(crate) async fn automatic<D: Dialer>(client: Client<D>, port: u16, took: [(Version, bool); 3]) {
    let authority = format!("server.test:{port}");
    let operation = || Operation::new(Clock.deadline(PATIENCE), NonZeroUsize::new(8).unwrap());
    let opening = |fields| Request {
        authority: Authority::new(authority.as_bytes()).unwrap(),
        fields,
        ..request()
    };
    let from = |report: &Report| (report.version, matches!(report.selected, Selected::Pooled(_)));
    let get = async || {
        let request = client::Request {
            authority: opening(&[]).authority,
            ..support::get(b"/")
        };
        let marks = (Body::Retained, Replay::Never);
        let follow = Follow::new(Rules::default(), Scheme::HTTPS, &request, marks, &budget()).unwrap();
        let mut operation = operation();
        let mut sent = client.send(follow, &mut operation).await.unwrap();
        sent.response().await.unwrap();
        while !matches!(sent.next().await.unwrap(), Part::End(_)) {}
        from(sent.report())
    };
    // The case of a scheme has no meaning.
    let (wss, first) = (Scheme::new(b"WSS").unwrap(), get().await);
    {
        let mut operation = operation();
        let opened = client.websocket(wss, opening(&[]), None, &mut operation).await;
        let socket = opened.unwrap().1.unwrap();
        assert_eq!([first, from(socket.exchange().report()), get().await], took);
        socket.send_text("hello").await.unwrap();
        assert_eq!(socket.next().await.unwrap().unwrap().as_text(), Some("hello"));
        socket.close(Code::NORMAL, "").await.unwrap();
    }
    // The server refuses the page of another site, and the policy of the caller each address.
    let site = [Field::new(b"origin", b"https://other.example").unwrap()];
    for (fields, egress, answer) in [
        (&site[..], None, Ok(403)),
        (&[], Some::<Egress<'_>>(&|_, _, _| false), Err(Kind::Trust)),
    ] {
        let mut operation = operation();
        let opened = client.websocket(wss, opening(fields), egress, &mut operation).await;
        let refused = opened.map(|(head, socket)| (head.status().code(), socket.is_err()));
        assert_eq!(
            refused.map_err(|error| error.kind()),
            answer.map(|status| (status, true))
        );
    }
    client.close(Clock.deadline(PATIENCE)).await.unwrap();
}
