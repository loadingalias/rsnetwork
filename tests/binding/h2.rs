//! The loopback HTTP/2 peer for both runtime bindings.

use core::net::SocketAddr;
use core::time::Duration;
use std::io::{Read as _, Write as _};
use std::net::{Shutdown, TcpStream};
use std::thread;

use super::support::PATIENCE;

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
