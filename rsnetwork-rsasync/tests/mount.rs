//! The HTTP-typed handler and the Tower service on the local server of the rsasync binding (N124):
//! each streams the request body and its trailers back on the worker of its connection, and a
//! reset of the peer ends the request body as interrupted.
// Clippy applies `allow-unwrap-in-tests` and `allow-panic-in-tests` to the helpers of a test
// outside `tests/` of the workspace root only under `cfg(test)`.
#![cfg(test)]
#![cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
// The proxy of the support resets a connection with `SO_LINGER` 0.
#![feature(tcp_linger)]

#[expect(
    dead_code,
    reason = "these cases need only the limits, the runtime, and the clients of the support"
)]
mod support;

use core::future::{Ready, ready};
use core::num::NonZeroUsize;
use core::task::{Context, Poll};
use std::sync::mpsc;
use std::thread;

use rsasync::runtime::{Handle, Runtime};
use rsnetwork::body::{Outcome, Part};
use rsnetwork::buffer::Lease;
use rsnetwork::drive::Error;
use rsnetwork::http::{Adapter, Body as _, Request, Response};
use rsnetwork::tower::{RequestBody, Service};
use rsnetwork::value::{Field, Method, Target};
use rsnetwork_rsasync::Clock;
use rsnetwork_rsasync::local::client::Http1;
use rsnetwork_rsasync::local::server::{Server, TowerReader};
use support::{HEAD, PATIENCE, Transport};

/// A runtime with one local worker for the server, and its handle.
fn runtime() -> (Runtime, Handle) {
    let runtime = Runtime::builder()
        .local_workers(1)
        .receive_buffers(Some(support::receive_buffers()))
        .build()
        .unwrap();
    let handle = runtime.handle().unwrap();
    (runtime, handle)
}

/// Sends a chunked body with a trailer to `server`, and checks that each byte and the trailer
/// come back.
fn echo(runtime: &Runtime, server: Server) {
    runtime
        .block_on(async {
            let mut client = Http1::new(
                support::core_client(Transport::Plain),
                support::connect(server.local_addr()).await,
                support::pools(),
            )
            .unwrap();
            let head = rsnetwork::client::Request {
                method: Method::new(b"POST").unwrap(),
                target: Target::new(b"/echo").unwrap(),
                length: None,
                ..support::get()
            };
            client.send(&head, Clock.deadline(PATIENCE)).await.unwrap();
            client.write(&Lease::from(b"after the handler".to_vec())).await.unwrap();
            let trailer = [Field::new(b"x-final", b"yes").unwrap()];
            client.finish_with_trailers(&trailer).await.unwrap();
            assert_eq!(client.response().await.unwrap().status().code(), 200);
            let mut data = Vec::new();
            loop {
                match client.next().await.unwrap() {
                    Part::Data(bytes) => data.extend_from_slice(bytes.as_ref()),
                    Part::End(Outcome::Complete(Some(trailers))) => {
                        let fields: Vec<_> = trailers
                            .fields()
                            .map(|f| (f.name().to_vec(), f.value().to_vec()))
                            .collect();
                        assert_eq!(fields, [(b"x-final".to_vec(), b"yes".to_vec())]);
                        break;
                    }
                    end => panic!("the echo ended with {end:?}"),
                }
            }
            assert_eq!(data, b"after the handler");
            client.close().await.unwrap();
            let report = server.close(Clock.deadline(PATIENCE)).await;
            assert_eq!((report.accepted, report.failed), (1, 0));
        })
        .unwrap_or_else(|_| panic!("the client ended"));
}

#[test]
fn a_mounted_http_handler_streams_the_request_body_and_its_trailers_back_on_a_local_worker() {
    let (runtime, mut handle) = runtime();
    let (seen, sightings) = mpsc::channel();
    let serve = Server::serve_http(
        &mut handle,
        "127.0.0.1:0".parse().unwrap(),
        NonZeroUsize::MIN,
        support::pools(),
        || Ok(support::core_server(Transport::Plain)),
        Adapter::new(HEAD, &support::budget()),
        move |request: Request<_>| {
            seen.send(thread::current().id()).unwrap();
            async move { Ok(Response::new(request.into_body())) }
        },
    );
    let server = runtime.block_on(serve).unwrap().unwrap();
    echo(&runtime, server);
    let worker = sightings.recv_timeout(PATIENCE).unwrap();
    assert_ne!(
        worker,
        thread::current().id(),
        "the handler ran on the thread of the client"
    );
    drop(runtime.shutdown());
}

#[test]
fn a_reset_ends_the_request_body_of_a_mounted_handler_as_interrupted() {
    let (runtime, mut handle) = runtime();
    let (ends, ended) = mpsc::channel();
    let serve = Server::serve_http(
        &mut handle,
        "127.0.0.1:0".parse().unwrap(),
        NonZeroUsize::MIN,
        support::pools(),
        || Ok(support::core_server(Transport::Plain)),
        Adapter::new(HEAD, &support::budget()),
        move |request: Request<rsnetwork_rsasync::local::server::Incoming>| {
            let ends = ends.clone();
            async move {
                let mut body = request.into_body();
                let end = loop {
                    match body.next().await {
                        Ok(Part::Data(_)) => {}
                        Ok(Part::End(outcome)) => break Ok(outcome),
                        Err(error) => break Err(error.kind()),
                    }
                };
                ends.send(end).unwrap();
                Ok(Response::new(()))
            }
        },
    );
    let server = runtime.block_on(serve).unwrap().unwrap();
    // The client sends a part of a chunked body, and then resets the connection.
    let mut socket = std::net::TcpStream::connect(server.local_addr()).unwrap();
    std::io::Write::write_all(
        &mut socket,
        b"POST / HTTP/1.1\r\nhost: server.test\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n",
    )
    .unwrap();
    thread::sleep(core::time::Duration::from_millis(50));
    socket.set_linger(Some(core::time::Duration::ZERO)).unwrap();
    drop(socket);
    let end = ended.recv_timeout(PATIENCE).unwrap();
    assert!(matches!(end, Ok(Outcome::Reset(_))), "the body ended {end:?}");
    runtime
        .block_on(server.close(Clock.deadline(PATIENCE)))
        .unwrap_or_else(|_| panic!("the close ended"));
    drop(runtime.shutdown());
}

/// A Tower service of no runtime, which gives the request body back as the response body.
#[derive(Clone, Debug)]
struct Echo;

impl Service<Request<RequestBody<TowerReader>>> for Echo {
    type Response = Response<RequestBody<TowerReader>>;
    type Error = Error;
    type Future = Ready<Result<Self::Response, Error>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: Request<RequestBody<TowerReader>>) -> Self::Future {
        ready(Ok(Response::new(request.into_body())))
    }
}

#[test]
fn a_runtime_independent_tower_service_streams_its_native_body_back_on_a_local_worker() {
    let (runtime, mut handle) = runtime();
    let serve = Server::serve_tower(
        &mut handle,
        "127.0.0.1:0".parse().unwrap(),
        NonZeroUsize::MIN,
        support::pools(),
        || Ok(support::core_server(Transport::Plain)),
        Adapter::new(HEAD, &support::budget()),
        Echo,
    );
    let server = runtime.block_on(serve).unwrap().unwrap();
    echo(&runtime, server);
    drop(runtime.shutdown());
}
