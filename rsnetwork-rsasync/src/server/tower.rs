//! Mounts a Tower service on a server, with the response loop of the core.

use core::fmt;
use core::pin::pin;
use core::task::{Context, Poll, ready};
use std::sync::Arc;

use rsnetwork::body::Part;
use rsnetwork::drive::Error;
use rsnetwork::http::{Adapter, Request, Response};
use rsnetwork::message::Stream;
use rsnetwork::server::Http as Core;
use rsnetwork::tower::{Body, ReadBody, RequestBody, Service, dispatch};

use super::{ENDED, Exchange};
use crate::shared::{Call, Shared, Waits};
use crate::tcp::Tcp;

/// The request reader of a mounted Tower service. Its exchange owns the connection.
pub struct TowerReader<S: Tcp> {
    shared: S::Weak<Shared<S, Core>>,
    stream: Stream,
    /// The read of one part that waits, which holds its place in the connection until it ends.
    wait: Option<Call<Part>>,
    /// One count of the token of its mount: the mount sees that the handler still holds the body.
    _held: Arc<()>,
}

impl<S: Tcp> fmt::Debug for TowerReader<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TowerReader")
            .field("stream", &self.stream)
            .field("waits", &self.wait.is_some())
            .finish_non_exhaustive()
    }
}

impl<S: Tcp> ReadBody for TowerReader<S> {
    fn poll_part(&mut self, cx: &mut Context<'_>) -> Poll<Result<Part, Error>> {
        let shared = S::upgrade(&self.shared).ok_or(ENDED)?;
        let stream = self.stream;
        let wait = self.wait.get_or_insert_with(|| shared.call(Waits::Stream(stream)));
        let part = ready!(shared.poll_until(cx, wait, &mut |server, now| server.next(stream, now)));
        self.wait = None;
        Poll::Ready(part?.ok_or(ENDED))
    }
}

impl<S: Tcp> Drop for TowerReader<S> {
    fn drop(&mut self) {
        if let Some(wait) = &self.wait
            && let Some(shared) = S::upgrade(&self.shared)
        {
            shared.leave(wait);
        }
    }
}

/// Serves `exchange` with the mounted `service`: the exchange polls the readiness of its own clone
/// of the service, calls it one time, and sends the response with the response loop of
/// [`Adapter::respond`].
pub(crate) fn mount<S, T, B>(
    adapter: &Adapter,
    service: &T,
    mut exchange: Exchange<S>,
) -> impl Future<Output = Result<(), Error>> + use<S, T, B>
where
    S: Tcp,
    T: Service<Request<RequestBody<TowerReader<S>>>, Response = Response<B>> + Clone,
    B: Body,
{
    let (adapter, mut service) = (adapter.clone(), service.clone());
    async move {
        let held = Arc::new(());
        let reader = TowerReader {
            shared: S::downgrade(&exchange.shared),
            stream: exchange.stream,
            wait: None,
            _held: Arc::clone(&held),
        };
        let request = adapter.tower_request(exchange.head(), reader)?;
        let (parts, body) = dispatch(&mut service, request).await?.into_parts();
        exchange.accept_held(&held).await?;
        let body = pin!(body);
        let response = Response::from_parts(parts, adapter.tower_body(body));
        adapter.respond(&mut exchange, response).await
    }
}
