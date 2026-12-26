//! What the WebSocket cases of both bindings share (N610): the limits, the opening, and the cases on
//! the two ends of a socket. Their calls are the same on each version and each runtime.

use core::future::{join, poll_fn};
use core::pin::pin;
use core::time::Duration;

use rsnetwork::bind::quic::http3::Settings;
use rsnetwork::bind::websocket::{Duplex, Socket};
use rsnetwork::h1::BodyLimits;
use rsnetwork::server::{self, Cleartext};
use rsnetwork::time::Deadline;
use rsnetwork::value::{Authority, Target};
use rsnetwork::websocket::{Accept, ChaCha20Rng, Code, Limits, Request};
use rsnetwork::{client, h2};

use crate::Clock;
use crate::support::{self, H2, budget, server_limits};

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
