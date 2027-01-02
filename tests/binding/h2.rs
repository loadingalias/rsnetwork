//! The loopback HTTP/2 peer for both runtime bindings, the batch of small responses, the client that reads
//! slowly or not at all, and the cases of a server that waits for its budget, on HTTP/1.1, on HTTP/2 and in a
//! TLS handshake, or for a stream slot.

use core::future::{join, pending, poll_fn};
use core::net::SocketAddr;
use core::pin::pin;
use core::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use core::task::Poll;
use core::time::Duration;
use std::io::{Read as _, Write as _};
use std::net::{Shutdown, TcpStream};
use std::thread;

use rsnetwork::bind::client::Http1;
use rsnetwork::bind::server::{Exchange, Http, Task, serve};
use rsnetwork::bind::{self, Share, Transport};
use rsnetwork::buffer::Lease;
use rsnetwork::capacity::Budget;
use rsnetwork::client;
use rsnetwork::drive::Kind;
use rsnetwork::server::{self, Cleartext};
use rsnetwork::value::Status;

use super::Clock;
use super::support::{
    H2, PATIENCE, TLS, budget, core_h2_server, get, ok, server_config, server_limits, until_a_wait, waits,
};

/// Encodes a frame header and its payload (RFC 9113, section 4.1).
pub(super) fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let length = u32::try_from(payload.len()).unwrap().to_be_bytes();
    [&length[1..], &[kind, flags], &stream.to_be_bytes(), payload].concat()
}

/// The connection preface of a client, with an empty SETTINGS frame.
pub(super) fn preface() -> Vec<u8> {
    [&b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"[..], &frame(0x4, 0, 0, b"")].concat()
}

/// Sends the client preface and `frames`. A second thread reads the reply until the stream ends.
pub(super) fn raw(address: SocketAddr, frames: Vec<u8>) -> thread::JoinHandle<Vec<u8>> {
    let socket = TcpStream::connect(address).unwrap();
    // The timeout is set before the first byte goes out: macOS refuses the call on a socket that
    // the server closed.
    socket.set_read_timeout(Some(PATIENCE)).unwrap();
    let mut reader = socket.try_clone().unwrap();
    let reading = thread::spawn(move || {
        let mut bytes = Vec::new();
        drop(reader.read_to_end(&mut bytes));
        bytes
    });
    thread::spawn(move || {
        let mut socket = socket;
        // The server can end the connection before the last frame, so a write can fail.
        drop(socket.write_all(&[preface(), frames].concat()));
        drop(socket.shutdown(Shutdown::Write));
        reading.join().unwrap()
    })
}

/// A GET of `/` at `www.example.com` (RFC 7541, C.3.1).
pub(super) const C31: &[u8] = b"\x82\x86\x84\x41\x0fwww.example.com";

/// The stream limit of the servers of the tests.
pub(super) const STREAMS: usize = H2.settings.max_concurrent_streams as usize;

/// The bytes of a client that opens [`STREAMS`] requests, and that then resets each one and opens as
/// many again (CVE-2023-44487). Send the second part when the server took each request of the first
/// one. The client acknowledges SETTINGS, so no deadline of the server runs while a slot is in use.
pub(super) fn rapid_reset() -> [Vec<u8>; 2] {
    let streams = |from: usize| (from..from + STREAMS).map(|index| u32::try_from(2 * index + 1).unwrap());
    let open = |from| streams(from).flat_map(|stream| frame(0x1, 0x5, stream, C31));
    let resets = streams(0).flat_map(|stream| frame(0x3, 0, stream, &8_u32.to_be_bytes()));
    [
        preface()
            .into_iter()
            .chain(frame(0x4, 0x1, 0, b""))
            .chain(open(0))
            .collect(),
        resets.chain(open(STREAMS)).collect(),
    ]
}

/// One task owns the server that `bind` makes, and the client reset each stream that the task has.
/// Only the task can free a slot, so its call for the next request refuses. After it closed a
/// stream, the call gives the request.
pub(super) async fn hold_each_slot<B: Transport<Connection = server::Http>>(
    mut client: TcpStream,
    bind: impl FnOnce(server::Http) -> B,
) {
    let mut server = bind(core_h2_server(super::support::Transport::Plain));
    let [first, second] = rapid_reset();
    client.write_all(&first).unwrap();
    let mut taken = Vec::new();
    for _ in 0..STREAMS {
        let (stream, _) = bind::until(&mut server, server::Http::request).await.unwrap().unwrap();
        taken.push(stream);
    }
    client.write_all(&second).unwrap();
    let refused = bind::until(&mut server, server::Http::request).await.unwrap_err();
    assert_eq!(refused.kind(), Kind::Overload);
    server.connection_mut().close(taken[0]);
    assert!(bind::until(&mut server, server::Http::request).await.unwrap().is_some());
}

/// The task of a handler that waits.
struct NoTask;

impl<F> Task<F> for NoTask {
    fn spawn(_: F) -> Result<Self, F> {
        panic!("a handler that sends 1 KiB waits");
    }

    fn cancel(&self) {}
}

/// Serves `client`, which sends 200 requests in one write, on the server that `bind` makes with the default
/// limits. Each handler sends its response of 1 KiB in its first poll, so none of them costs a task. No poll
/// of the connection runs more than 128 of them, so the other tasks of its thread run too.
pub(super) async fn answer_a_batch<B: Share<Connection = server::Http>>(
    mut client: TcpStream,
    bind: impl FnOnce(server::Http) -> Http<B>,
) {
    static BODY: [u8; 1024] = [b'k'; 1024];
    let streams = || (0..200).map(|index| 2 * index + 1);
    // The window of the connection holds each response.
    let window = frame(0x8, 0, 0, &(1_u32 << 20).to_be_bytes());
    let requests = streams().flat_map(|stream| frame(0x1, 0x5, stream, C31));
    let bytes: Vec<u8> = preface().into_iter().chain(window).chain(requests).collect();
    client.write_all(&bytes).unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    client.set_read_timeout(Some(PATIENCE)).unwrap();
    let reading = thread::spawn(move || {
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).unwrap();
        reply
    });
    let limits = server::Limits {
        cleartext: Cleartext::Http2,
        ..server::Limits::DEFAULT
    };
    let mut server = bind(server::Http::plain(limits, Clock.domain(), &budget()).unwrap());
    let handled = AtomicUsize::new(0);
    let handler = async |mut exchange: Exchange<B>| {
        handled.fetch_add(1, Relaxed);
        exchange.respond_with(Status::OK, &[], &Lease::from(&BODY[..])).await
    };
    let expiry = pin!(pending());
    let served = {
        let mut serving = pin!(serve::<B, NoTask, _, _, _>(&mut server, handler, expiry));
        poll_fn(|cx| {
            let served = serving.as_mut().poll(cx);
            let handled = handled.swap(0, Relaxed);
            assert!(handled <= 128, "{handled} handlers in one poll");
            served
        })
        .await
    };
    assert_eq!(served, Some(true));
    drop(server);
    let reply = reading.join().unwrap();
    let mut rest = &reply[..];
    for stream in streams() {
        let data = frame(0x0, 0x1, stream, &BODY);
        let at = rest.windows(data.len()).position(|part| part == data);
        rest = &rest[at.expect("each request gets its response") + data.len()..];
    }
}

/// Dropping an exchange can send RST_STREAM before TCP resets. This peer resets TCP only.
pub(super) fn reset_peer(address: SocketAddr, frames: &[u8]) -> TcpStream {
    let mut socket = TcpStream::connect_timeout(&address, PATIENCE).unwrap();
    super::support::reset_at_close(&socket);
    socket.set_write_timeout(Some(PATIENCE)).unwrap();
    socket.write_all(&preface()).unwrap();
    socket.write_all(frames).unwrap();
    socket
}

/// Two POST requests with a ten-byte content length and four bytes of DATA each.
pub(super) fn partial_requests(address: SocketAddr) -> TcpStream {
    let frames: Vec<_> = [1, 3]
        .into_iter()
        .flat_map(|stream| {
            let post = b"\x83\x86\x84\x01\x0bserver.test\x0f\x0d\x0210";
            [frame(1, 4, stream, post), frame(0, 0, stream, b"four")].concat()
        })
        .collect();
    reset_peer(address, &frames)
}

/// The version and the head timeout of each case of [`starve`]. With no timeout, only the release
/// of the budget can end the wait.
pub(super) const STARVED: [(Cleartext, Option<Duration>); 4] = [
    (Cleartext::Http1, Some(PATIENCE)),
    (Cleartext::Http1, None),
    (Cleartext::Http2, Some(PATIENCE)),
    (Cleartext::Http2, None),
];

/// Serves one request of `client` on the server that `bind` makes, while another owner holds the
/// budget of the server. The head comes in two parts, so it needs a join, which waits for the
/// budget. The client sends each byte before the release, so no input can wake the server. It
/// closes when it has the body of the response.
pub(super) async fn starve<B: Share<Connection = server::Http>>(
    (cleartext, head_timeout): (Cleartext, Option<Duration>),
    mut client: TcpStream,
    bind: impl FnOnce(server::Http) -> Http<B>,
) {
    const BODY: &[u8] = b"served";
    let [first, rest] = match cleartext {
        Cleartext::Http1 => [&b"GET / HTTP/1.1\r\n"[..], b"Host: server.test\r\n\r\n"].map(<[u8]>::to_vec),
        // HEADERS with END_STREAM and without END_HEADERS, and its CONTINUATION.
        Cleartext::Http2 => [
            [preface(), frame(0x1, 0x1, 1, &C31[..3])].concat(),
            frame(0x9, 0x4, 1, &C31[3..]),
        ],
    };
    let limits = server::Limits {
        cleartext,
        head_timeout,
        ..server_limits()
    };
    let memory = budget();
    let mut server = bind(server::Http::plain(limits, Clock.domain(), &memory).unwrap());
    let held = memory.reserve(memory.available() - 1).unwrap();
    client.set_read_timeout(Some(PATIENCE)).unwrap();
    let peer = thread::spawn(move || {
        client.write_all(&first).unwrap();
        until_a_wait(&memory);
        client.write_all(&rest).unwrap();
        drop(held);
        let (mut reply, mut bytes) = (Vec::new(), [0; 1024]);
        while !reply.windows(BODY.len()).any(|part| part == BODY) {
            let count = client.read(&mut bytes).unwrap();
            assert!(count > 0, "{cleartext:?}: the server closed after {reply:?}");
            reply.extend_from_slice(&bytes[..count]);
        }
    });
    let mut exchange = server.request().await.unwrap().expect("a request");
    exchange.respond(&ok(Some(BODY.len() as u64))).await.unwrap();
    exchange.write(&Lease::from(BODY)).await.unwrap();
    exchange.finish().await.unwrap();
    drop(exchange);
    // The connection sends the rest of the response, and ends when the client closes.
    drop(server.request().await);
    peer.join().unwrap();
}

/// The output timeout of the cases with a slow client.
const OUTPUT_TIMEOUT: Duration = Duration::from_secs(1);

/// A server of `cleartext` with [`OUTPUT_TIMEOUT`], charged to `memory`.
fn with_output_timeout(cleartext: Cleartext, memory: &Budget) -> server::Http {
    let limits = server::Limits {
        cleartext,
        ..server_limits()
    };
    let mut server = server::Http::plain(limits, Clock.domain(), memory).unwrap();
    server.output_timeout(Some(OUTPUT_TIMEOUT));
    server
}

/// Serves a response with no end to `client`, which reads nothing, on the server that `bind` makes. The write that
/// waits ends with [`Kind::Deadline`]: on HTTP/1.1 with the connection, and on HTTP/2 with its stream. Then the
/// budget of the server has each unit again.
pub(super) async fn end_a_stalled_response<B: Share<Connection = server::Http>>(
    cleartext: Cleartext,
    mut client: TcpStream,
    bind: impl FnOnce(server::Http) -> Http<B>,
) {
    let memory = budget();
    let mut server = bind(with_output_timeout(cleartext, &memory));
    let request = match cleartext {
        Cleartext::Http1 => b"GET / HTTP/1.1\r\nHost: server.test\r\n\r\n".to_vec(),
        Cleartext::Http2 => [preface(), frame(0x1, 0x5, 1, C31)].concat(),
    };
    client.write_all(&request).unwrap();
    let mut exchange = server.request().await.unwrap().expect("a request");
    let handler = async {
        exchange.respond(&ok(None)).await.unwrap();
        let part = Lease::from(vec![b'x'; 1 << 16]);
        let error = loop {
            if let Err(error) = exchange.write(&part).await {
                break error;
            }
        };
        // An HTTP/2 connection goes on until its client leaves.
        drop((exchange, client));
        error
    };
    let (_, error) = join!(server.request(), handler).await;
    assert_eq!(error.kind(), Kind::Deadline, "{cleartext:?}: {error}");
    drop(server);
    assert_eq!(memory.available(), memory.bound(), "{cleartext:?}");
}

/// Serves 16 MiB in one region to `client`, which reads a part of it 14 times in each [`OUTPUT_TIMEOUT`], on the
/// server that `bind` makes. The client gets each byte, after more than two times that timeout.
pub(super) async fn answer_a_slow_client<B: Share<Connection = server::Http>>(
    mut client: TcpStream,
    bind: impl FnOnce(server::Http) -> Http<B>,
) {
    const PARTS: usize = 32;
    const LARGE: usize = 1 << 24;
    let reading = thread::spawn(move || {
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: server.test\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut reply = vec![0; LARGE];
        for part in reply.chunks_mut(LARGE / PARTS) {
            thread::sleep(OUTPUT_TIMEOUT / 14);
            client.read_exact(part).unwrap();
        }
        client.read_to_end(&mut reply).unwrap();
        reply
    });
    let mut server = bind(with_output_timeout(Cleartext::Http1, &budget()));
    let mut exchange = server.request().await.unwrap().expect("a request");
    exchange.respond(&ok(Some(LARGE as u64))).await.unwrap();
    exchange.write(&Lease::from(vec![b'x'; LARGE])).await.unwrap();
    exchange.finish().await.unwrap();
    drop(exchange);
    assert_eq!(server.close().await.unwrap().result, Ok(()));
    let reply = reading.join().unwrap();
    let body = reply.windows(4).position(|end| end == b"\r\n\r\n").unwrap() + 4;
    assert_eq!(reply.len() - body, LARGE);
}

/// Completes the TLS handshake of `client`, and one exchange, with the server that `bind` makes, while
/// another owner holds the budget of the server. The server has no deadline, and the client sends
/// nothing after its ClientHello, so only the release can wake the server. The slots of the server
/// hold a whole record each, so no input region meets the full budget first.
pub(super) async fn starve_a_handshake<B, C>(mut client: Http1<C>, bind: impl FnOnce(server::Http) -> Http<B>)
where
    B: Share<Connection = server::Http>,
    C: Transport<Connection = client::Http1>,
{
    let limits = server::Limits {
        head_timeout: None,
        ..server_limits()
    };
    let memory = budget();
    let mut server = bind(server::Http::tls(&server_config(), (limits, TLS), Clock.domain(), &memory).unwrap());
    let held = memory.reserve(memory.available() - 1).unwrap();
    let release = thread::spawn(move || {
        until_a_wait(&memory);
        drop(held);
    });
    let serve = async {
        let mut exchange = server.request().await.unwrap().expect("a request");
        exchange.respond(&ok(Some(0))).await.unwrap();
        drop(exchange);
        // The connection sends the rest of the response, and ends when the client closes.
        drop(server.request().await);
    };
    let ask = async {
        client.send(&get(b"/"), Clock.deadline(PATIENCE)).await.unwrap();
        client.response().await.unwrap();
        client.close().await.unwrap();
    };
    join!(serve, ask).await;
    release.join().unwrap();
}

/// A call of a server meets the full budget in the middle of a request head, and drops. The server
/// stays, and no other connection waits behind it: first a server that many handles can share, and
/// then one that a task owns.
pub(super) async fn cancel_a_wait<S, O>(
    clients: [TcpStream; 2],
    share: impl FnOnce(server::Http) -> Http<S>,
    own: impl FnOnce(server::Http) -> O,
) where
    S: Share<Connection = server::Http>,
    O: Transport<Connection = server::Http>,
{
    let memory = budget();
    let core = || server::Http::plain(server_limits(), Clock.domain(), &memory).unwrap();
    let (mut shared, mut owned) = (share(core()), own(core()));
    let _held = memory.reserve(memory.available() - 1).unwrap();
    for mut client in &clients {
        client.write_all(b"GET / HTTP/1.1\r\n").unwrap();
    }
    drop_in_its_wait(&memory, shared.request()).await;
    drop_in_its_wait(&memory, bind::until(&mut owned, server::Http::request)).await;
}

async fn drop_in_its_wait(memory: &Budget, call: impl Future) {
    let mut call = Box::pin(call);
    poll_fn(|cx| {
        assert!(call.as_mut().poll(cx).is_pending());
        if waits(memory) { Poll::Ready(()) } else { Poll::Pending }
    })
    .await;
    drop(call);
    assert!(!waits(memory));
}
