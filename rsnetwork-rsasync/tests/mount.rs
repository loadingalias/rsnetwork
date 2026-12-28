//! The HTTP-typed handler and the Tower service on the servers of the rsasync binding (N124 on the
//! local workers, N109 on the movable pool): each streams the request body and its trailers back
//! on a worker of the runtime, and a reset of the peer ends the request body as interrupted. A
//! handler that holds the request body gets it after `100 Continue`, and one that drops it refuses
//! it (N129). On HTTP/2, each mount gives the code of a stream reset, and a sibling stream of the
//! connection completes (N209).
// Clippy applies `allow-unwrap-in-tests` and `allow-panic-in-tests` to the helpers of a test
// outside `tests/` of the workspace root only under `cfg(test)`.
#![cfg(test)]
#![cfg(feature = "tower")]
// The proxy of the support resets a connection with `SO_LINGER` 0.
#![feature(tcp_linger)]

#[expect(
    dead_code,
    unused_macros,
    reason = "these cases need only the limits, the runtime, and the clients of the support, and each one builds the server of its mode"
)]
mod support;

#[path = "../../tests/h1/expect.rs"]
mod expect;

use core::future::poll_fn;
use core::net::SocketAddr;
use core::num::NonZeroUsize;
use core::pin::{Pin, pin};
use core::task::{Context, Poll};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver};
use std::thread::{self, ThreadId};

use rsasync::runtime::Runtime;
use rsnetwork::body::{Outcome, Part};
use rsnetwork::buffer::Lease;
use rsnetwork::drive::Error;
use rsnetwork::http::{Adapter, Body, Request, Response, Version};
use rsnetwork::server::Http as Core;
use rsnetwork::tower::{Body as _, BodyError, RequestBody, Service};
use rsnetwork::value::{Field, Method, Target};
use rsnetwork_rsasync::server::{Report, TowerReader};
use rsnetwork_rsasync::{Clock, Tcp};
use support::{Count, Echo, HEAD, PATIENCE, Transport, within};

/// The server of the core of each connection.
fn make() -> Result<Core, Error> {
    Ok(support::core_server(Transport::Plain))
}

/// The server of the core of each HTTP/2 connection.
fn make_h2() -> Result<Core, Error> {
    Ok(support::core_h2_server(Transport::Plain))
}

fn adapter() -> Adapter {
    Adapter::new(HEAD, &support::budget())
}

/// The reset code of a stream that its client cancelled (RFC 9113, section 7).
const CANCEL: u64 = 8;

/// The upload of the reset cases: its handler raises `seen` after the prefix of the body, and
/// `ended` after the reset with its code.
#[derive(Clone)]
struct Upload {
    seen: Arc<Count>,
    ended: Arc<Count>,
}

impl Upload {
    fn new() -> Self {
        Self {
            seen: Count::new(),
            ended: Count::new(),
        }
    }

    /// The mounted HTTP handler. It reads the body of `/upload`, whose reset has a code on HTTP/2 only.
    async fn handle(self, request: Request<impl Body>) -> Result<Response<()>, Error> {
        if request.uri().path() == "/upload" {
            let cancelled = (request.version() == Version::HTTP_2).then_some(CANCEL);
            let mut body = request.into_body();
            assert!(matches!(body.next().await?, Part::Data(bytes) if bytes.as_ref() == b"prefix"));
            self.seen.raise();
            assert!(matches!(body.next().await?, Part::End(Outcome::Reset(code)) if code == cancelled));
            self.ended.raise();
        }
        Ok(Response::new(()))
    }

    /// Sends the prefix of a chunked upload to the server at `address`, and resets the HTTP/1.1
    /// connection when the handler read the prefix. Then the handler reads the reset.
    fn reset(self, runtime: &Runtime, address: SocketAddr) {
        let mut socket = std::net::TcpStream::connect(address).unwrap();
        std::io::Write::write_all(
            &mut socket,
            b"POST /upload HTTP/1.1\r\nhost: server.test\r\ntransfer-encoding: chunked\r\n\r\n6\r\nprefix\r\n",
        )
        .unwrap();
        runtime.block_on(within(self.seen.reach(1))).unwrap();
        support::reset_at_close(&socket);
        drop(socket);
        runtime.block_on(within(self.ended.reach(1))).unwrap();
    }

    /// Opens an HTTP/2 connection to the server at `address` from the root of `runtime`, sends the
    /// prefix of an upload, and resets its stream when the handler read the prefix. Then a
    /// second stream of the connection completes, and the handler reads the reset.
    fn interrupt(self, runtime: &Runtime, address: SocketAddr) {
        runtime
            .block_on(async move {
                let client = support::local::h2_client(Transport::Plain, address).await;
                let head = rsnetwork::client::Request {
                    method: Method::new(b"POST").unwrap(),
                    target: Target::new(b"/upload").unwrap(),
                    length: None,
                    ..support::get(b"/")
                };
                let mut upload = client.send(&head, Clock.deadline(PATIENCE)).await.unwrap();
                upload.write(&Lease::from(b"prefix".to_vec())).await.unwrap();
                {
                    // The call drives the connection until the handler read the prefix.
                    let mut waiting = pin!(upload.response());
                    let mut seen = pin!(within(self.seen.reach(1)));
                    poll_fn(|cx| {
                        if seen.as_mut().poll(cx).is_ready() {
                            return Poll::Ready(());
                        }
                        assert!(waiting.as_mut().poll(cx).is_pending());
                        Poll::Pending
                    })
                    .await;
                }
                drop(upload);
                let mut other = client
                    .send(&support::get(b"/"), Clock.deadline(PATIENCE))
                    .await
                    .unwrap();
                assert_eq!(within(other.response()).await.unwrap().status().code(), 200);
                assert!(matches!(
                    within(other.next()).await.unwrap(),
                    Part::End(Outcome::Complete(None))
                ));
                within(self.ended.reach(1)).await;
                drop(other);
                within(client.close()).await.unwrap();
            })
            .unwrap();
    }
}

/// The future of the Tower service of the reset cases: it reads its request body to the end, and
/// then gives it back as the empty response body.
struct Uploading<S: Tcp> {
    body: Option<RequestBody<TowerReader<S>>>,
    upload: Upload,
}

impl<S: Tcp> Future for Uploading<S>
where
    TowerReader<S>: Unpin,
{
    type Output = Result<Response<RequestBody<TowerReader<S>>>, Error>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let Self { body, upload } = &mut *self;
        loop {
            let reading = Pin::new(body.as_mut().expect("the body is there until the response"));
            match core::task::ready!(reading.poll_frame(cx)) {
                Some(Ok(frame)) => {
                    assert_eq!(frame.into_data().unwrap(), b"prefix"[..]);
                    upload.seen.raise();
                }
                Some(Err(error)) => {
                    assert!(matches!(error, BodyError::Reset(Some(CANCEL))), "{error:?}");
                    upload.ended.raise();
                }
                None => return Poll::Ready(Ok(Response::new(body.take().expect("the body is there")))),
            }
        }
    }
}

impl<S: Tcp> Service<Request<RequestBody<TowerReader<S>>>> for Upload
where
    TowerReader<S>: Unpin,
{
    type Response = Response<RequestBody<TowerReader<S>>>;
    type Error = Error;
    type Future = Uploading<S>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: Request<RequestBody<TowerReader<S>>>) -> Self::Future {
        Uploading {
            body: Some(request.into_body()),
            upload: self.clone(),
        }
    }
}

/// Sends a chunked body with a trailer to the server at `address`, from the root of `runtime`, and
/// checks that each byte and the trailer come back. Before that, a request that waits for
/// `100 Continue` gets it, because the handler holds its body, and its body comes back.
fn echo(runtime: &Runtime, address: SocketAddr) {
    let (continued, response) = expect::send(address, "/echo", PATIENCE);
    assert!(
        continued,
        "the handler holds the request body, so the server asks for it"
    );
    assert_eq!(expect::body(&response), expect::BODY);
    runtime
        .block_on(async {
            let mut client = support::local::client(Transport::Plain, address).await;
            let head = rsnetwork::client::Request {
                method: Method::new(b"POST").unwrap(),
                target: Target::new(b"/echo").unwrap(),
                length: None,
                ..support::get(b"/")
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
        })
        .unwrap();
}

/// Checks the report of the close of a server of [`echo`]: two connections, which did not fail.
fn served_two(report: Report) {
    assert_eq!((report.accepted, report.failed), (2, 0));
}

/// Checks that the handler ran on a worker: not on the thread of the client.
fn on_a_worker(sightings: &Receiver<ThreadId>) {
    let worker = sightings.recv_timeout(PATIENCE).unwrap();
    assert_ne!(
        worker,
        thread::current().id(),
        "the handler ran on the thread of the client"
    );
}

mod local {
    use rsnetwork_rsasync::local::{Accept, Server};
    use rsnetwork_rsasync::server::Incoming;

    use super::*;

    /// A server on the local worker of `runtime`, which `serve` makes with the handle of the
    /// runtime and a loopback address.
    fn server<F>(runtime: &Runtime, serve: impl FnOnce(rsasync::runtime::Handle, SocketAddr) -> F) -> Server
    where
        F: Future<Output = std::io::Result<Server>>,
    {
        let handle = runtime.handle().unwrap();
        runtime
            .block_on(serve(handle, "127.0.0.1:0".parse().unwrap()))
            .unwrap()
            .unwrap()
    }

    /// A server with the mounted HTTP handler of `upload`, on the connections that `make` makes.
    fn uploads(runtime: &Runtime, upload: &Upload, make: fn() -> Result<Core, Error>) -> Server {
        let upload = upload.clone();
        server(runtime, |mut handle, address| async move {
            let handler = move |request: Request<Incoming<support::local::Tcp>>| upload.clone().handle(request);
            let (accept, pools) = (Accept::new(NonZeroUsize::MIN), support::pools());
            Server::serve_http(&mut handle, address, accept, pools, make, adapter(), handler).await
        })
    }

    #[test]
    fn a_mounted_http_handler_streams_the_request_body_and_its_trailers_back_on_a_worker() {
        let runtime = support::local::runtime();
        let (seen, sightings) = mpsc::channel();
        let server = server(&runtime, |mut handle, address| async move {
            let handler = move |request: Request<Incoming<support::local::Tcp>>| {
                seen.send(thread::current().id()).unwrap();
                async move { Ok(Response::new(request.into_body())) }
            };
            let pools = support::pools();
            Server::serve_http(
                &mut handle,
                address,
                Accept::new(NonZeroUsize::MIN),
                pools,
                make,
                adapter(),
                handler,
            )
            .await
        });
        echo(&runtime, server.local_addr());
        served_two(runtime.block_on(server.close(Clock.deadline(PATIENCE))).unwrap());
        on_a_worker(&sightings);
        drop(runtime.shutdown());
    }

    #[test]
    fn a_handler_that_drops_the_request_body_refuses_it_with_no_100() {
        let runtime = support::local::runtime();
        let server = server(&runtime, |mut handle, address| async move {
            let handler = |request: Request<Incoming<support::local::Tcp>>| {
                drop(request);
                async { Ok(Response::new(Some(Lease::from(&b"stored"[..])))) }
            };
            let pools = support::pools();
            Server::serve_http(
                &mut handle,
                address,
                Accept::new(NonZeroUsize::MIN),
                pools,
                make,
                adapter(),
                handler,
            )
            .await
        });
        // The client sends no body byte before a 100, so the response comes with no body.
        let (continued, response) = expect::send(server.local_addr(), "/store", PATIENCE);
        assert!(
            !continued,
            "the handler dropped the request body, but the server asked for it"
        );
        assert!(response.starts_with(b"HTTP/1.1 200 "));
        assert_eq!(expect::body(&response), b"stored");
        runtime.block_on(server.close(Clock.deadline(PATIENCE))).unwrap();
        drop(runtime.shutdown());
    }

    #[test]
    fn a_reset_ends_the_request_body_of_a_mounted_handler_as_interrupted() {
        let runtime = support::local::runtime();
        let upload = Upload::new();
        let server = uploads(&runtime, &upload, make);
        upload.reset(&runtime, server.local_addr());
        runtime.block_on(server.close(Clock.deadline(PATIENCE))).unwrap();
        drop(runtime.shutdown());
    }

    #[test]
    fn a_runtime_independent_tower_service_streams_its_native_body_back_on_a_worker() {
        let runtime = support::local::runtime();
        let server = server(&runtime, |mut handle, address| async move {
            let pools = support::pools();
            Server::serve_tower(
                &mut handle,
                address,
                Accept::new(NonZeroUsize::MIN),
                pools,
                make,
                adapter(),
                Echo,
            )
            .await
        });
        echo(&runtime, server.local_addr());
        served_two(runtime.block_on(server.close(Clock.deadline(PATIENCE))).unwrap());
        drop(runtime.shutdown());
    }

    #[test]
    fn a_mounted_http_handler_reads_the_code_of_an_http2_reset_and_a_sibling_stream_completes() {
        let runtime = support::local::runtime();
        let upload = Upload::new();
        let server = uploads(&runtime, &upload, make_h2);
        upload.interrupt(&runtime, server.local_addr());
        runtime.block_on(server.close(Clock.deadline(PATIENCE))).unwrap();
        drop(runtime.shutdown());
    }

    #[test]
    fn a_mounted_tower_service_reads_the_code_of_an_http2_reset_and_a_sibling_stream_completes() {
        let runtime = support::local::runtime();
        let upload = Upload::new();
        let service = upload.clone();
        let server = server(&runtime, |mut handle, address| async move {
            let (accept, pools) = (Accept::new(NonZeroUsize::MIN), support::pools());
            Server::serve_tower(&mut handle, address, accept, pools, make_h2, adapter(), service).await
        });
        upload.interrupt(&runtime, server.local_addr());
        runtime.block_on(server.close(Clock.deadline(PATIENCE))).unwrap();
        drop(runtime.shutdown());
    }
}

mod movable {
    use rsnetwork_rsasync::movable::Server;
    use rsnetwork_rsasync::server::Incoming;

    use super::*;

    /// A server on the movable pool of `runtime`, which `serve` makes with a loopback listener.
    fn server(runtime: &Runtime, serve: impl FnOnce(support::movable::Listener) -> Result<Server, Error>) -> Server {
        runtime
            .block_on(async { serve(support::movable::listener().await.0).unwrap() })
            .unwrap()
    }

    /// A server with the mounted HTTP handler of `upload`, on the connections that `make` makes.
    fn uploads(runtime: &Runtime, upload: &Upload, make: fn() -> Result<Core, Error>) -> Server {
        let upload = upload.clone();
        let handler = move |request: Request<Incoming<support::movable::Tcp>>| upload.clone().handle(request);
        server(runtime, |listener| {
            Server::serve_http(listener, NonZeroUsize::MIN, support::pools(), make, adapter(), handler)
        })
    }

    #[test]
    fn a_mounted_http_handler_streams_the_request_body_and_its_trailers_back_on_a_worker() {
        let runtime = support::movable::runtime();
        let (seen, sightings) = mpsc::channel();
        let server = server(&runtime, |listener| {
            let handler = move |request: Request<Incoming<support::movable::Tcp>>| {
                seen.send(thread::current().id()).unwrap();
                async move { Ok(Response::new(request.into_body())) }
            };
            let pools = support::pools();
            Server::serve_http(listener, NonZeroUsize::MIN, pools, make, adapter(), handler)
        });
        echo(&runtime, server.local_addr());
        served_two(runtime.block_on(server.close(Clock.deadline(PATIENCE))).unwrap());
        on_a_worker(&sightings);
        drop(runtime.shutdown());
    }

    #[test]
    fn a_reset_ends_the_request_body_of_a_mounted_handler_as_interrupted() {
        let runtime = support::movable::runtime();
        let upload = Upload::new();
        let server = uploads(&runtime, &upload, make);
        upload.reset(&runtime, server.local_addr());
        runtime.block_on(server.close(Clock.deadline(PATIENCE))).unwrap();
        drop(runtime.shutdown());
    }

    #[test]
    fn a_runtime_independent_tower_service_streams_its_native_body_back_on_a_worker() {
        let runtime = support::movable::runtime();
        let server = server(&runtime, |listener| {
            Server::serve_tower(listener, NonZeroUsize::MIN, support::pools(), make, adapter(), Echo)
        });
        echo(&runtime, server.local_addr());
        served_two(runtime.block_on(server.close(Clock.deadline(PATIENCE))).unwrap());
        drop(runtime.shutdown());
    }

    #[test]
    fn a_mounted_http_handler_reads_the_code_of_an_http2_reset_and_a_sibling_stream_completes() {
        let runtime = support::movable::runtime();
        let upload = Upload::new();
        let server = uploads(&runtime, &upload, make_h2);
        upload.interrupt(&runtime, server.local_addr());
        runtime.block_on(server.close(Clock.deadline(PATIENCE))).unwrap();
        drop(runtime.shutdown());
    }

    #[test]
    fn a_mounted_tower_service_reads_the_code_of_an_http2_reset_and_a_sibling_stream_completes() {
        let runtime = support::movable::runtime();
        let upload = Upload::new();
        let service = upload.clone();
        let server = server(&runtime, |listener| {
            Server::serve_tower(
                listener,
                NonZeroUsize::MIN,
                support::pools(),
                make_h2,
                adapter(),
                service,
            )
        });
        upload.interrupt(&runtime, server.local_addr());
        runtime.block_on(server.close(Clock.deadline(PATIENCE))).unwrap();
        drop(runtime.shutdown());
    }
}
