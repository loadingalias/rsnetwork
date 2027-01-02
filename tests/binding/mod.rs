//! What the tests of both bindings share: limits, the certificates of `tests/tls`, the request
//! and response of each case, and a proxy that forwards whole TLS records. Each binding includes
//! it from its `tests/support`.

use core::future::poll_fn;
use core::net::SocketAddr;
use core::num::{NonZeroU64, NonZeroUsize};
use core::pin::{Pin, pin};
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::io::{ErrorKind, Read as _, Write as _};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::{self, JoinHandle};
use std::time::Instant;

use rsnetwork::bind::client::{Http, Selected, Spawn};
use rsnetwork::body::Collect;
use rsnetwork::buffer::WriteLoan;
use rsnetwork::capacity::Budget;
use rsnetwork::client;
use rsnetwork::client::select::Versions;
use rsnetwork::h1::BodyLimits;
use rsnetwork::server::{self, Linger};

use super::{Clock, client_config, reset_at_close, server_config};

#[expect(dead_code, reason = "the bindings use some of the fixtures")]
#[path = "../fixtures/base.rs"]
mod base;
#[expect(dead_code, reason = "the bindings use some of the certificates")]
#[path = "../fixtures/tls.rs"]
mod certificates;
pub(crate) use base::*;
pub(crate) use certificates::*;

/// The bytes of a TLS 1.3 alert record: its header, the alert, the content type, and the tag.
pub(crate) const ALERT_RECORD: usize = 5 + 2 + 1 + 16;

/// The longest that a test waits for a peer: it shows a hang, also on a host with a heavy load.
pub(crate) const PATIENCE: Duration = Duration::from_secs(30);

/// A drain of 64 bytes: the rest of a body within it drains, and a longer rest closes.
pub(crate) const BODY: BodyLimits = BodyLimits {
    body_bytes: 1 << 26,
    ..base::BODY
};

pub(crate) const QUEUE: NonZeroUsize = NonZeroUsize::new(32).unwrap();

/// The time that a server waits for a request head, also over TLS.
pub(crate) const HEAD_TIMEOUT: Duration = Duration::from_millis(300);

/// The linger of a server: at most this time and 1000 bytes.
pub(crate) const LINGER: Linger = Linger {
    time: Duration::from_millis(300),
    bytes: 1000,
};

/// TCP, or TLS 1.3 to `server.test`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Transport {
    Plain,
    Tls,
}

pub(crate) fn budget() -> Budget {
    Budget::new(NonZeroU64::new(1 << 28).unwrap())
}

/// Whether a connection waits for `memory`, which has a free unit: a new wait for one unit ends at
/// once, except behind another wait. A thread of its own looks, because a task that used its poll
/// budget gives `Pending` with no look.
pub(crate) fn waits(memory: &Budget) -> bool {
    let look = || {
        pin!(memory.acquire(1))
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    };
    thread::scope(|scope| scope.spawn(look).join().unwrap())
}

/// Blocks until a connection waits for `memory`.
pub(crate) fn until_a_wait(memory: &Budget) {
    let started = Instant::now();
    while !waits(memory) {
        assert!(started.elapsed() < PATIENCE, "no connection waits for its budget");
        thread::sleep(Duration::from_millis(1));
    }
}

/// A client of the core over `transport`, on the clock of the binding.
pub(crate) fn core_client(transport: Transport) -> client::Http1 {
    match transport {
        Transport::Plain => client::Http1::plain(CLIENT, Clock.domain(), &budget()).unwrap(),
        Transport::Tls => client::Http1::tls(
            &client_config(),
            "server.test",
            (CLIENT, TLS),
            Clock.domain(),
            &budget(),
        )
        .unwrap(),
    }
}

/// A client of the core over TLS, on the clock of the binding, that offers the ALPN names of
/// `versions`: the server selects its version.
pub(crate) fn core_selecting(versions: Versions) -> client::Http {
    let deadline = Clock.deadline(PATIENCE);
    let (config, budget) = (client_config(), budget());
    client::Http::tls(
        &config,
        "server.test",
        versions,
        (CLIENT, TLS),
        deadline,
        Clock.domain(),
        &budget,
    )
    .unwrap()
}

/// Awaits the version that the server selects for `client`, sends one GET on it, reads the whole
/// body, and closes the client. Gives whether the version is HTTP/2, and the body.
pub(crate) async fn get_on_selected<B: Spawn<Connection = client::Http>>(client: Http<B>) -> (bool, Vec<u8>) {
    let mut region = WriteLoan::new(Vec::with_capacity(64));
    let deadline = Clock.deadline(PATIENCE);
    let h2 = match client.select().await.unwrap() {
        Selected::Http2(client) => {
            let mut exchange = client.send(&get(b"/"), deadline).await.unwrap();
            exchange.response().await.unwrap();
            assert!(matches!(
                exchange.collect(&mut region).await.unwrap(),
                Collect::Complete(None)
            ));
            drop(exchange);
            client.close().await.unwrap();
            true
        }
        Selected::Http1(mut client) => {
            client.send(&get(b"/"), deadline).await.unwrap();
            client.response().await.unwrap();
            assert!(matches!(
                client.collect(&mut region).await.unwrap(),
                Collect::Complete(None)
            ));
            client.close().await.unwrap();
            false
        }
    };
    (h2, region.filled().to_vec())
}

/// The limits of a client of the tests.
pub(crate) const CLIENT: client::Limits = client::Limits {
    body: BODY,
    queue: QUEUE,
    ..CLIENT_LIMITS
};

/// A server of the core over `transport` that serves HTTP/2: with prior knowledge over TCP, and
/// when ALPN selects `h2` over TLS.
pub(crate) fn core_h2_server(transport: Transport) -> server::Http {
    let limits = server::Limits {
        cleartext: server::Cleartext::Http2,
        ..server_limits()
    };
    match transport {
        Transport::Plain => server::Http::plain(limits, Clock.domain(), &budget()).unwrap(),
        Transport::Tls => server::Http::tls(&server_config(), (limits, TLS), Clock.domain(), &budget()).unwrap(),
    }
}

/// The limits of a server of the tests.
pub(crate) fn server_limits() -> server::Limits {
    server::Limits {
        body: BODY,
        queue: QUEUE,
        head_timeout: Some(HEAD_TIMEOUT),
        linger: LINGER,
        ..SERVER_LIMITS
    }
}

/// A server of the core over `transport`, on the clock of the binding.
pub(crate) fn core_server(transport: Transport) -> server::Http {
    let limits = server_limits();
    match transport {
        Transport::Plain => server::Http::plain(limits, Clock.domain(), &budget()).unwrap(),
        Transport::Tls => server::Http::tls(&server_config(), (limits, TLS), Clock.domain(), &budget()).unwrap(),
    }
}

/// Polls `call` one time, and gives its output, or `None` when it waits.
pub(crate) async fn once<F: Future>(mut call: Pin<&mut F>) -> Option<F::Output> {
    poll_fn(|cx| {
        Poll::Ready(match call.as_mut().poll(cx) {
            Poll::Ready(output) => Some(output),
            Poll::Pending => None,
        })
    })
    .await
}

/// What a [`Proxy`] does with the last record that the server sends before the end of its stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Last {
    /// Forwards it, and then the end of the stream.
    Forward,
    /// Holds it back, and forwards the end of the stream: the stream ends before that record.
    Cut,
    /// Holds it back, and resets the connection of the client when the test says so.
    Reset,
}

/// A TCP proxy between a TLS client and a TLS server, which forwards whole records. It records
/// the size of the last record of each side before the end of its stream.
pub(crate) struct Proxy {
    pub(crate) address: SocketAddr,
    /// The test tells the proxy to reset the client, in [`Last::Reset`].
    pub(crate) reset: Sender<()>,
    task: JoinHandle<(Option<usize>, Option<usize>)>,
}

impl Proxy {
    /// A proxy to `server` that does `last` with the last record of the server.
    pub(crate) fn new(server: SocketAddr, last: Last) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (reset, resets) = mpsc::channel();
        let task = thread::spawn(move || {
            let (client, _) = listener.accept().unwrap();
            let server = TcpStream::connect(server).unwrap();
            let upstream = {
                let (from, to) = (client.try_clone().unwrap(), server.try_clone().unwrap());
                thread::spawn(move || forward(from, to, Last::Forward, None))
            };
            let downstream = forward(server, client, last, Some(&resets));
            (upstream.join().unwrap(), downstream)
        });
        Self { address, reset, task }
    }

    /// The size of the last record of the client and of the server before the end of each
    /// stream, after both ended.
    pub(crate) fn last_records(self) -> (Option<usize>, Option<usize>) {
        self.task.join().unwrap()
    }
}

/// Forwards each whole record of `from` to `to` at once, until the end of `from`. In a cut and
/// in a reset, an alert record waits until the next record, so the last record, `close_notify`,
/// does not go. Gives the size of the last record.
fn forward(mut from: TcpStream, mut to: TcpStream, last: Last, resets: Option<&Receiver<()>>) -> Option<usize> {
    let (mut pending, mut held, mut size): (Vec<u8>, Option<Vec<u8>>, _) = (Vec::new(), None, None);
    let mut bytes = [0; 64 * 1024];
    loop {
        match from.read(&mut bytes) {
            Ok(0) | Err(_) => break,
            Ok(count) => pending.extend_from_slice(&bytes[..count]),
        }
        while let [_, _, _, high, low, ..] = pending[..] {
            let end = 5 + usize::from(u16::from_be_bytes([high, low]));
            if pending.len() < end {
                break;
            }
            let record: Vec<u8> = pending.drain(..end).collect();
            size = Some(record.len());
            let before = held.take();
            let wait = last != Last::Forward && record.len() == ALERT_RECORD;
            let sent = before
                .iter()
                .chain((!wait).then_some(&record))
                .try_for_each(|bytes| to.write_all(bytes));
            if sent.is_err() {
                return size;
            }
            if wait {
                held = Some(record);
            }
        }
    }
    match last {
        Last::Forward | Last::Cut => drop(to.shutdown(Shutdown::Write)),
        Last::Reset => {
            let resets = resets.expect("the server side can reset");
            resets.recv_timeout(PATIENCE).expect("the test resets the client");
            reset_at_close(&to);
            // The other direction holds a second handle of the socket: its read ends, so it drops
            // the handle, and the close of the last handle resets the connection.
            drop(to.shutdown(Shutdown::Read));
        }
    }
    size
}

/// Reads from `socket` until its end, and gives each byte.
pub(crate) fn read_to_end(socket: &mut TcpStream) -> Vec<u8> {
    // macOS refuses the option after a reset of the peer, and then the read ends at once.
    let _reset = socket.set_read_timeout(Some(PATIENCE));
    let mut bytes = Vec::new();
    match socket.read_to_end(&mut bytes) {
        Ok(_) => bytes,
        Err(error) if error.kind() == ErrorKind::ConnectionReset => bytes,
        Err(error) => panic!("the peer cannot read: {error}"),
    }
}

/// A gRPC call of `method` at `server.test`, which takes messages of at most 1 KiB.
#[cfg(feature = "grpc")]
pub(crate) fn grpc_call(method: &'static [u8]) -> rsnetwork::grpc::Request<'static> {
    use rsnetwork::value::{Authority, Target};

    rsnetwork::grpc::Request {
        authority: Authority::new(b"server.test").unwrap(),
        method: Target::new(method).unwrap(),
        metadata: &[],
        message_bytes: 1024,
    }
}

/// The gRPC server of the cases. `/test.Echo/Echo` sends each request byte back, so each message
/// comes back with its prefix, and ends with status 0 after the request. Another method sends
/// one message, `held`, and gives the end of the request body to `report`.
#[cfg(feature = "grpc")]
pub(crate) async fn grpc_server<B: rsnetwork::bind::Share<Connection = server::Http>>(
    mut exchange: rsnetwork::bind::server::Exchange<B>,
    report: impl FnOnce(rsnetwork::body::Outcome),
) -> Result<(), rsnetwork::drive::Error> {
    use rsnetwork::body::{Outcome, Part};
    use rsnetwork::buffer::Lease;
    use rsnetwork::server::Response;
    use rsnetwork::value::Field;

    let typed = [Field::new(b"content-type", b"application/grpc").unwrap()];
    let head = Response {
        fields: &typed,
        ..ok(None)
    };
    exchange.respond_streaming(&head).await?;
    let echo = exchange.head().target().as_bytes() == b"/test.Echo/Echo";
    if !echo {
        exchange.write(&Lease::from(&b"\0\0\0\0\x04held"[..])).await?;
    }
    loop {
        match exchange.next().await? {
            Part::Data(data) if echo => exchange.write(&data).await?,
            Part::Data(_) => {}
            Part::End(Outcome::Complete(_)) if echo => {
                let status = [Field::new(b"grpc-status", b"0").unwrap()];
                return exchange.finish_with_trailers(&status).await;
            }
            Part::End(outcome) => {
                report(outcome);
                return Ok(());
            }
        }
    }
}

/// The next message of `call`, or `None` when the call ended with status `OK`. The caller bounds
/// the wait with the timer of its runtime.
#[cfg(feature = "grpc")]
pub(crate) async fn grpc_reply<B: Spawn>(call: &mut rsnetwork::bind::grpc::Call<B>) -> Option<Vec<u8>> {
    let mut region = WriteLoan::new(Vec::with_capacity(64));
    match call.collect(&mut region).await.unwrap() {
        rsnetwork::grpc::Reply::Message => Some(region.filled().to_vec()),
        rsnetwork::grpc::Reply::End(status) => {
            assert_eq!(status.code(), rsnetwork::grpc::Code::OK);
            None
        }
    }
}
