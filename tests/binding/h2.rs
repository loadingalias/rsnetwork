//! The loopback HTTP/2 peer for both runtime bindings, and the case of a server that waits for its
//! budget, on HTTP/1.1 and on HTTP/2.

use core::net::SocketAddr;
use core::pin::pin;
use core::task::{Context, Waker};
use core::time::Duration;
use std::io::{Read as _, Write as _};
use std::net::{Shutdown, TcpStream};
use std::thread;
use std::time::Instant;

use rsnetwork::bind::Share;
use rsnetwork::bind::server::Http;
use rsnetwork::buffer::Lease;
use rsnetwork::server::{self, Cleartext};

use super::Clock;
use super::support::{PATIENCE, budget, ok, server_limits};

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

/// Dropping an exchange can send RST_STREAM before TCP resets. This peer resets TCP only.
pub(super) fn reset_peer(address: SocketAddr, frames: &[u8]) -> TcpStream {
    let mut socket = TcpStream::connect_timeout(&address, PATIENCE).unwrap();
    socket.set_linger(Some(Duration::ZERO)).unwrap();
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
    // One unit stays free: a new wait for it ends at once, except behind the wait of the server.
    let held = memory.reserve(memory.available() - 1).unwrap();
    client.set_read_timeout(Some(PATIENCE)).unwrap();
    let peer = thread::spawn(move || {
        client.write_all(&first).unwrap();
        let started = Instant::now();
        while pin!(memory.acquire(1))
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_ready()
        {
            assert!(started.elapsed() < PATIENCE, "the server does not wait for its budget");
            thread::sleep(Duration::from_millis(1));
        }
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
