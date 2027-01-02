//! The output timeout of an HTTP/3 server (N147), for both runtime bindings.

use core::future::join;
use core::time::Duration;
use std::assert_matches;

use rsnetwork::bind::quic::http3::Client;
use rsnetwork::bind::quic::{Endpoint, Socket};
use rsnetwork::body::Collect;
use rsnetwork::buffer::{Lease, WriteLoan};
use rsnetwork::drive::Kind;
use rsnetwork::value::Status;

use super::Clock;
use super::support::{PATIENCE, get, ok};

/// A client of `server` takes the head of a response and no byte of its body. The write that waits
/// for credit ends at the output timeout, and the next request of the connection gets its response.
pub(super) async fn end_a_stalled_response<S: Socket, E>(
    server: &Endpoint<S>,
    connect: impl Future<Output = (E, Client<S>)>,
) {
    server.output_timeout(Some(Duration::from_secs(1))).unwrap();
    let ((_endpoint, client), accepted) = join!(connect, server.accept_http3()).await;
    let mut accepted = accepted.unwrap();
    let mut stalled = client.send(&get(b"/"), Clock.deadline(PATIENCE)).await.unwrap();
    let mut exchange = accepted.request().await.unwrap().unwrap();
    exchange.respond(&ok(None)).await.unwrap();
    stalled.response().await.unwrap();
    let part = Lease::from(vec![b'x'; 1 << 14]);
    let error = loop {
        if let Err(error) = exchange.write(&part).await {
            break error;
        }
    };
    assert_eq!(error.kind(), Kind::Deadline);

    let mut next = client.send(&get(b"/"), Clock.deadline(PATIENCE)).await.unwrap();
    let mut exchange = accepted.request().await.unwrap().unwrap();
    let body = Lease::from(&b"ok"[..]);
    exchange.respond_with(Status::OK, &[], &body).await.unwrap();
    next.response().await.unwrap();
    let mut region = WriteLoan::new(Vec::with_capacity(16));
    assert_matches!(next.collect(&mut region).await.unwrap(), Collect::Complete(None));
    assert_eq!(region.filled(), b"ok");
}
