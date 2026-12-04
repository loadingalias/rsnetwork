//! TLS on the rsasync binding (N105 through N109): a stream carries bytes in each direction and
//! ends complete after the `close_notify` of the peer, and an engine opens each received buffer in
//! place, in each mode. Both ends of a connection derive the same exporter material (N501). On the
//! local workers, a runtime that ends before `close_notify` went gives the peer a cut.
// Clippy applies `allow-unwrap-in-tests` and `allow-panic-in-tests` to the helpers of a test
// outside `tests/` of the workspace root only under `cfg(test)`.
#![cfg(test)]
#![cfg(all(
    any(target_os = "linux", target_os = "macos"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
// The proxy of the support resets a connection with `SO_LINGER` 0.
#![feature(tcp_linger)]

#[expect(
    dead_code,
    reason = "these cases need only the runtimes and the configurations of the support"
)]
#[macro_use]
mod support;

use core::num::NonZeroUsize;

use rsnetwork::body::{Outcome, Part};
use rsnetwork::buffer::{Backing, Buffer as _, Lease};
use rsnetwork::client::Request;
use rsnetwork::drive::{Inbound, Outbound};
use rsnetwork::h1::{self, Framing, ServerEvent};
use rsnetwork::host::{Connection, Io as _};
use rsnetwork::tls::{self, Closure, ExportError, StreamLimits, Tls};
use rsnetwork::value::Status;
use rsnetwork_rsasync::tls::Stream;
use rsnetwork_rsasync::{Clock, Socket, Tcp};
use support::{PATIENCE, TLS, Transport};

const LIMITS: StreamLimits = StreamLimits {
    tls: TLS,
    queue: NonZeroUsize::new(16).unwrap(),
    handshake_timeout: Some(PATIENCE),
};

/// Reads from `stream` until it holds `length` bytes.
async fn read<S: Tcp>(stream: &mut Stream<S>, length: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    while bytes.len() < length {
        match stream.next().await.unwrap() {
            Part::Data(data) => bytes.extend_from_slice(data.bytes()),
            Part::End(outcome) => panic!("the stream ended with {outcome:?} after {bytes:?}"),
        }
    }
    bytes
}

/// The bytes of the request body of the copy case: four records of 16 KiB.
const BODY: usize = 64 * 1024;

/// The plaintext of one full TLS record.
const RECORD: usize = 16 * 1024;

#[test]
fn a_runtime_that_ends_before_close_notify_went_gives_the_peer_a_cut_not_a_clean_end() {
    use std::sync::mpsc;
    use std::thread;

    use rsasync::runtime::Runtime;

    /// The output of `future`, or `None` when it waits for half a second.
    async fn quiet<F: Future>(future: F) -> Option<F::Output> {
        use core::pin::{Pin, pin};
        use core::task::Poll;

        let mut future = pin!(future);
        let mut timer = rsasync::task::timer(Clock.deadline(core::time::Duration::from_millis(500))).unwrap();
        core::future::poll_fn(|cx| {
            if let Poll::Ready(output) = future.as_mut().poll(cx) {
                return Poll::Ready(Some(output));
            }
            Pin::new(&mut timer).poll(cx).map(|_| None)
        })
        .await
    }

    const RECORDS: usize = 32;
    // The peer, on a runtime of its own, reads nothing until the runtime of the writer ended.
    let (addresses, address) = mpsc::channel();
    let (ended, ends) = mpsc::channel::<()>();
    let peer = thread::spawn(move || {
        let mut outcome = None;
        support::local::run(|| async {
            let (mut listener, local) = support::local::listener().await;
            addresses.send(local).unwrap();
            let tcp = support::local::accept(&mut listener).await;
            let core =
                tls::Stream::accept(&support::server_config(), LIMITS, Clock.domain(), &support::budget()).unwrap();
            let mut stream = Stream::new(core, tcp, support::pools()).unwrap();
            stream.handshake().await.unwrap();
            support::within(async {
                while ends.try_recv().is_err() {
                    rsasync::task::timer(Clock.deadline(core::time::Duration::from_millis(5)))
                        .unwrap()
                        .await
                        .unwrap();
                }
            })
            .await;
            let mut bytes = 0;
            // macOS can lose the reset of the writer when it follows bytes that the peer did not
            // acknowledge yet: the peer answers it with a challenge ACK (RFC 5961), and the closed
            // port answers that with no second reset (N132). A write of the peer after a quiet
            // time draws a reset from the closed port. A writer that did not close draws none.
            let end = support::within(async {
                loop {
                    match quiet(stream.next()).await {
                        Some(part) => match part.unwrap() {
                            Part::Data(data) => bytes += data.initialized(),
                            Part::End(end) => break end,
                        },
                        None => {
                            let _reset = stream.write(&Lease::from(vec![0])).await;
                        }
                    }
                }
            })
            .await;
            outcome = Some((bytes, end, stream.closure()));
        });
        outcome.unwrap()
    });
    let address = address.recv_timeout(PATIENCE).unwrap();
    let runtime = Runtime::builder()
        .receive_buffers(Some(support::receive_buffers()))
        .build()
        .unwrap();
    runtime
        .block_on(async {
            let config = support::client_config();
            let core =
                tls::Stream::connect(&config, "server.test", LIMITS, Clock.domain(), &support::budget()).unwrap();
            let tcp = support::local::connect(address).await;
            let mut stream = Stream::new(core, tcp, support::pools()).unwrap();
            stream.handshake().await.unwrap();
            for _ in 0..RECORDS {
                stream.write(&Lease::from(vec![7; RECORD])).await.unwrap();
            }
            // The close waits behind the records that the peer did not read, and the end of the
            // `block_on` drops it with its stream.
            support::local::spawn(stream.close());
        })
        .unwrap_or_else(|_| panic!("the root of the writer ended"));
    drop(runtime.shutdown());
    ended.send(()).unwrap();
    let (bytes, end, closure) = peer.join().unwrap();
    assert!(bytes < RECORDS * RECORD, "each byte went before the end of the runtime");
    assert!(
        !matches!(end, Outcome::Complete(_)),
        "the peer read a clean end: {end:?}"
    );
    assert_ne!(closure, Some(Closure::Notified), "the peer read `close_notify`");
}

/// The material of `export`, a derivation into 32 bytes.
fn material(export: impl FnOnce(&mut [u8]) -> Result<(), ExportError>) -> Result<[u8; 32], ExportError> {
    let mut output = [0; 32];
    export(&mut output).map(|()| output)
}

/// Checks the material that the two ends of a connection over `transport` derived: the same
/// material over TLS, and none over TCP.
fn agree(transport: Transport, derived: Result<[u8; 32], ExportError>, expected: Result<[u8; 32], ExportError>) {
    match transport {
        Transport::Tls => assert!(derived.is_ok() && derived == expected, "{derived:?} {expected:?}"),
        Transport::Plain => assert_eq!(
            (derived, expected),
            (Err(ExportError::Unavailable), Err(ExportError::Unavailable))
        ),
    }
}

each_mode! {
    /// The server end of a TLS stream on the next connection of `listener`, before its handshake.
    async fn accept(listener: &mut mode::Listener) -> Stream<mode::Tcp> {
        let (tcp, budget) = (mode::accept(listener).await, support::budget());
        let core = tls::Stream::accept(&support::server_config(), LIMITS, Clock.domain(), &budget).unwrap();
        Stream::new(core, tcp, support::pools()).unwrap()
    }

    /// The client end of a TLS stream to `address`, before its handshake.
    async fn connect(address: core::net::SocketAddr) -> Stream<mode::Tcp> {
        let (tcp, budget, config) = (mode::connect(address).await, support::budget(), support::client_config());
        let core = tls::Stream::connect(&config, "server.test", LIMITS, Clock.domain(), &budget).unwrap();
        Stream::new(core, tcp, support::pools()).unwrap()
    }

    /// A client derives its proof, sends its request, and ends only its own bytes: it still
    /// reads. The server reads the request to that clean end, derives the proof of the connection
    /// after it, and sends the proof as its reply. The client reads the reply, which is its own
    /// proof, to the clean end of the server (rsauthnz A407).
    #[test]
    fn a_client_that_ended_its_bytes_reads_the_reply_that_the_server_derives_after_that_end() {
        const LABEL: &[u8] = b"EXPERIMENTAL-example-possession";
        mode::run(|| async {
            let (mut listener, address) = mode::listener().await;
            let serving = mode::spawn(async move {
                let mut stream = accept(&mut listener).await;
                assert_eq!(read(&mut stream, 4).await, b"ping");
                let end = stream.next().await.unwrap();
                assert!(matches!(end, Part::End(Outcome::Complete(None))), "{end:?}");
                let mut proof = [0; 32];
                stream.export(LABEL, b"instance 1", &mut proof).unwrap();
                stream.write(&Lease::from(proof.to_vec())).await.unwrap();
                stream.close().await.unwrap();
            });
            let mut stream = connect(address).await;
            stream.handshake().await.unwrap();
            let mut proof = [0; 32];
            stream.export(LABEL, b"instance 1", &mut proof).unwrap();
            stream.write(&Lease::from(&b"ping"[..])).await.unwrap();
            stream.finish().await.unwrap();
            assert_eq!(read(&mut stream, 32).await, proof);
            let end = stream.next().await.unwrap();
            assert!(matches!(end, Part::End(Outcome::Complete(None))), "{end:?}");
            stream.close().await.unwrap();
            assert!(matches!(serving.join().await, rsasync::task::Outcome::Completed(())));
        });
    }

    #[test]
    fn a_tls_stream_carries_bytes_each_way_and_ends_complete_after_close_notify() {
        mode::run(|| async {
            let (mut listener, address) = mode::listener().await;
            let serving = mode::spawn(async move {
                let mut stream = accept(&mut listener).await;
                assert_eq!(read(&mut stream, 4).await, b"ping");
                stream.write(&Lease::from(&b"pong"[..])).await.unwrap();
                let end = stream.next().await.unwrap();
                assert!(matches!(end, Part::End(Outcome::Complete(None))), "{end:?}");
                assert_eq!(stream.closure(), Some(Closure::Notified));
                stream.close().await.unwrap();
            });
            let mut stream = connect(address).await;
            assert!(stream.handshake().await.unwrap().peer.is_some());
            stream.write(&Lease::from(&b"ping"[..])).await.unwrap();
            assert_eq!(read(&mut stream, 4).await, b"pong");
            assert_eq!(stream.written(), 4);
            stream.close().await.unwrap();
            assert!(matches!(serving.join().await, rsasync::task::Outcome::Completed(())));
        });
    }

    #[test]
    fn both_ends_of_each_tls_connection_derive_the_same_material_and_tcp_has_none() {
        const LABEL: &[u8] = b"EXPERIMENTAL-example-possession";
        const CONTEXT: &[u8] = b"instance 1";
        mode::run(|| async {
            // HTTP/1.1: the server derives on the exchange, and the client on its connection. The
            // server keeps the connection until the client closed: a client that reads the end of
            // the connection refuses with `Closed`.
            for transport in [Transport::Plain, Transport::Tls] {
                let (mut listener, address) = mode::listener().await;
                let serving = mode::spawn(async move {
                    let mut server = mode::server(transport, &mut listener).await;
                    let mut exchange = server.request().await.unwrap().expect("a request");
                    let derived = material(|output| exchange.export(LABEL, CONTEXT, output));
                    exchange.respond(&support::ok(Some(0))).await.unwrap();
                    drop(exchange);
                    assert!(server.request().await.unwrap().is_none());
                    server.close().await.unwrap();
                    derived
                });
                let mut client = mode::client(transport, address).await;
                client.send(&support::get(), Clock.deadline(PATIENCE)).await.unwrap();
                client.response().await.unwrap();
                let derived = material(|output| client.export(LABEL, CONTEXT, output));
                client.close().await.unwrap();
                agree(transport, derived, support::join(serving).await);

                // HTTP/2: one connection, which a client handle and a server exchange share.
                let (mut listener, address) = mode::listener().await;
                let serving = mode::spawn(async move {
                    let mut server = mode::h2_server(transport, &mut listener).await;
                    let mut exchange = server.request().await.unwrap().expect("a request");
                    let derived = material(|output| exchange.export(LABEL, CONTEXT, output));
                    exchange.respond(&support::ok(Some(0))).await.unwrap();
                    drop(exchange);
                    assert!(server.request().await.unwrap().is_none());
                    server.close().await.unwrap();
                    derived
                });
                let client = mode::h2_client(transport, address).await;
                let mut exchange = client
                    .send(&support::get(), Clock.deadline(PATIENCE))
                    .await
                    .unwrap();
                exchange.response().await.unwrap();
                let derived = material(|output| client.export(LABEL, CONTEXT, output));
                drop(exchange);
                client.close().await.unwrap();
                agree(transport, derived, support::join(serving).await);
            }

            // A TLS stream for another protocol. The client closes after a byte that the server
            // writes after its derivation.
            let (mut listener, address) = mode::listener().await;
            let serving = mode::spawn(async move {
                let mut stream = accept(&mut listener).await;
                stream.handshake().await.unwrap();
                let derived = material(|output| stream.export(LABEL, CONTEXT, output));
                stream.write(&Lease::from(&b"."[..])).await.unwrap();
                assert!(matches!(stream.next().await, Ok(Part::End(_))));
                stream.close().await.unwrap();
                derived
            });
            let mut stream = connect(address).await;
            stream.handshake().await.unwrap();
            let derived = material(|output| stream.export(LABEL, CONTEXT, output));
            assert_eq!(read(&mut stream, 1).await, b".");
            stream.close().await.unwrap();
            let expected = support::join(serving).await;
            assert!(derived.is_ok() && derived == expected, "{derived:?} {expected:?}");
        });
    }

    #[test]
    fn a_tls_engine_opens_each_selected_buffer_in_place_with_no_copy() {
        mode::run(|| async {
            let (mut listener, address) = mode::listener().await;
            let serving = mode::spawn(async move {
                let stream = mode::accept(&mut listener).await;
                let budget = support::budget();
                let queues = || {
                    (
                        Inbound::new(support::QUEUE, &budget).unwrap(),
                        Outbound::new(support::QUEUE, &budget).unwrap(),
                    )
                };
                let (inbound, outbound) = queues();
                let engine = h1::Server::new(support::HEAD, support::BODY, support::TURN, &outbound, &budget).unwrap();
                let tls = Tls::server(&support::server_config(), engine, (inbound, outbound), TLS, &budget).unwrap();
                let (inbound, outbound) = queues();
                let connection = Connection::new(tls, inbound, outbound, Some(Clock.domain())).unwrap();
                let mut socket = Socket::new(connection, stream, support::pools()).unwrap();
                let mut received = 0;
                let released = socket.until(|connection, now| {
                    while let Some(event) = connection.drive(Some(now))? {
                        match event {
                            ServerEvent::Data(data) => received += data.initialized(),
                            ServerEvent::End(_) => {
                                let (server, plaintext) = connection.parts().0.parts();
                                let head = Backing::from(Vec::with_capacity(256));
                                server.respond(plaintext, Status::new(200).unwrap(), &[], Framing::Length(0), head)?;
                                server.finish(plaintext)?;
                            }
                            _ => {}
                        }
                    }
                    Ok(connection.release())
                });
                assert!(matches!(released.await, Ok(Some(Ok(())))));
                assert_eq!(received, BODY);
                let copies = socket.connection_mut().parts().0.copies();
                assert!(socket.close().await.is_empty());
                copies
            });
            let mut client = mode::client(Transport::Tls, address).await;
            let request = Request {
                length: Some(BODY as u64),
                ..support::get()
            };
            client.send(&request, Clock.deadline(PATIENCE)).await.unwrap();
            for _ in 0..BODY / RECORD {
                client.write(&Lease::from(vec![7; RECORD])).await.unwrap();
            }
            client.finish().await.unwrap();
            assert_eq!(client.response().await.unwrap().status(), Status::new(200).unwrap());
            client.close().await.unwrap();
            let rsasync::task::Outcome::Completed(copies) = serving.join().await else {
                panic!("the server ended");
            };
            // The engine opened each record in the buffer that the kernel selected: no received byte
            // moved to a writable region. Only a record that the handshake split moves, and the core
            // counts it.
            assert_eq!(copies.received, 0, "{copies:?}");
        });
    }
}
