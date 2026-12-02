//! A raw HTTP/1.1 client that sends `expect: 100-continue`, and sends its body only after the
//! `100 Continue`, as curl does: a server that sends no `100` gets no body. The mount tests of each
//! binding include this file.

use core::net::SocketAddr;
use core::time::Duration;
use std::io::{Read as _, Write as _};
use std::net::TcpStream;

/// The interim response that asks for the body.
const CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";

/// The body of each upload.
pub(crate) const BODY: &[u8] = b"hello";

/// Sends a `PUT` of [`BODY`] to `target` at `address`, with `expect: 100-continue` and
/// `connection: close`, and sends the body only after a `100 Continue`. Gives whether the `100`
/// came, and the response after it, to the end of the connection. A read that waits longer than
/// `patience` panics.
pub(crate) fn send(address: SocketAddr, target: &str, patience: Duration) -> (bool, Vec<u8>) {
    let mut socket = TcpStream::connect(address).unwrap();
    socket.set_read_timeout(Some(patience)).unwrap();
    write!(
        socket,
        "PUT {target} HTTP/1.1\r\nhost: server.test\r\nexpect: 100-continue\r\nconnection: close\r\ncontent-length: {}\r\n\r\n",
        BODY.len()
    )
    .unwrap();
    let mut first = [0; CONTINUE.len()];
    socket.read_exact(&mut first).unwrap();
    let continued = first == CONTINUE;
    let mut response = if continued {
        socket.write_all(BODY).unwrap();
        Vec::new()
    } else {
        first.to_vec()
    };
    socket.read_to_end(&mut response).unwrap();
    (continued, response)
}

/// The body of `response`, with a length, or in chunks with no trailer.
pub(crate) fn body(response: &[u8]) -> Vec<u8> {
    let end = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("a whole head")
        + 4;
    let (head, mut rest) = response.split_at(end);
    if !head
        .windows(26)
        .any(|w| w.eq_ignore_ascii_case(b"transfer-encoding: chunked"))
    {
        return rest.to_vec();
    }
    let mut body = Vec::new();
    loop {
        let line = rest.windows(2).position(|w| w == b"\r\n").expect("a chunk-size line");
        let size = usize::from_str_radix(core::str::from_utf8(&rest[..line]).unwrap(), 16).unwrap();
        rest = &rest[line + 2..];
        if size == 0 {
            return body;
        }
        body.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
}
