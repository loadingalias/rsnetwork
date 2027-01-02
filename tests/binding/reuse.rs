//! The next request of the automatic client to an origin whose last HTTP/1.1 exchange ended early
//! (N534), for both runtime bindings.

use core::num::NonZeroUsize;
use core::pin::pin;
use std::io::{Read as _, Write as _};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;

use rsnetwork::bind::auto::{Client, Dialer};
use rsnetwork::buffer::Lease;
use rsnetwork::client::Request;
use rsnetwork::client::establish::Operation;
use rsnetwork::client::follow::{Body, Follow, Replay, Rules};
use rsnetwork::value::{Authority, Method, Scheme};

use super::Clock;
use super::support::{PATIENCE, budget, get, once, read_to_end};

/// How the first exchange ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    /// The server closes after the response, and the caller reads only the head.
    Closed,
    /// The caller reads only the head. The server closes while the next request waits for the rest
    /// of the body.
    Cut,
    /// The caller drops the request before the response head.
    NoHead,
    /// The caller drops the request before the end of the upload.
    NoUpload,
}

/// Reads `socket` until its bytes end with `end`.
fn read_until(socket: &mut TcpStream, end: &[u8]) {
    let mut bytes = Vec::new();
    while !bytes.ends_with(end) {
        let mut part = [0; 512];
        let read = socket.read(&mut part).unwrap();
        assert_ne!(read, 0, "the request ended early");
        bytes.extend_from_slice(&part[..read]);
    }
}

/// Sends an upload that can go only one time after each [`End`] of an exchange. It gets its answer
/// on a new connection, and the connection of that exchange gets no byte of it.
pub(super) async fn the_next_request_goes_one_time_after_each_early_end<D: Dialer>(client: Client<D>) {
    for end in [End::Closed, End::Cut, End::NoHead, End::NoUpload] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let authority = format!("server.test:{}", listener.local_addr().unwrap().port());
        let (close, closes) = mpsc::channel::<()>();
        let server = thread::spawn(move || {
            let (mut first, _) = listener.accept().unwrap();
            let (request, answer): (&[u8], &[u8]) = match end {
                End::Closed => (
                    b"order",
                    b"HTTP/1.1 404 Not Found\r\nconnection: close\r\ncontent-length: 4\r\n\r\ngone",
                ),
                End::Cut => (b"order", b"HTTP/1.1 404 Not Found\r\ncontent-length: 4\r\n\r\ngo"),
                End::NoHead => (b"\r\n\r\n", b""),
                End::NoUpload => (b"\r\n\r\n", b"HTTP/1.1 404 Not Found\r\ncontent-length: 4\r\n\r\ngone"),
            };
            read_until(&mut first, request);
            first.write_all(answer).unwrap();
            if end == End::Cut {
                closes.recv().unwrap();
            }
            if matches!(end, End::Closed | End::Cut) {
                first.shutdown(Shutdown::Write).unwrap();
            }
            assert_eq!(read_to_end(&mut first), b"", "{end:?}: the connection carried more");
            let (mut second, _) = listener.accept().unwrap();
            read_until(&mut second, b"order");
            second
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
                .unwrap();
        });
        let request = Request {
            method: Method::POST,
            authority: Authority::new(authority.as_bytes()).unwrap(),
            length: Some(5),
            ..get(b"/")
        };
        let follow = || {
            let marks = (Body::OneShot, Replay::Never);
            Follow::new(Rules::default(), Scheme::HTTP, &request, marks, &budget()).unwrap()
        };
        let operation = || Operation::new(Clock.deadline(PATIENCE), NonZeroUsize::new(1).unwrap());
        {
            let mut operation = operation();
            let mut sent = client.send(follow(), &mut operation).await.unwrap();
            if !matches!(end, End::NoHead | End::NoUpload) {
                sent.write(&Lease::from(&b"order"[..])).await.unwrap();
                sent.finish().await.unwrap();
            }
            if end != End::NoHead {
                assert_eq!(sent.response().await.unwrap().status().code(), 404);
            }
        }
        let mut operation = operation();
        let mut next = pin!(client.send(follow(), &mut operation));
        if end == End::Cut {
            assert!(once(next.as_mut()).await.is_none(), "the request waits for the body");
            close.send(()).unwrap();
        }
        let mut sent = next.await.unwrap_or_else(|error| panic!("{end:?}: {error}"));
        sent.write(&Lease::from(&b"order"[..])).await.unwrap();
        sent.finish().await.unwrap();
        assert_eq!(sent.response().await.unwrap().status().code(), 200, "{end:?}");
        drop(sent);
        server.join().unwrap();
    }
    client.close(Clock.deadline(PATIENCE)).await.unwrap();
}
