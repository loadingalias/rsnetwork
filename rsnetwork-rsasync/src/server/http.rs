//! Mounts an HTTP-typed handler on a server, with the response loop of the core.

use core::fmt;
use core::future::poll_fn;
use core::task::Poll;
use std::sync::Arc;

use rsnetwork::body::Part;
use rsnetwork::buffer::Lease;
use rsnetwork::drive::Error;
use rsnetwork::http::{Adapter, Body, Request, Respond, Response};
use rsnetwork::message::{RequestHead, Stream};
use rsnetwork::server::{self, Http as Core};
use rsnetwork::value::Field;

use super::{ENDED, Exchange};
use crate::shared::Shared;
use crate::tcp::Tcp;

/// The regions of a response body that the response loop sends before it lets the other tasks of
/// the worker run.
const REGIONS_PER_YIELD: u32 = 32;

/// The streaming request body that a mounted handler reads. Its exchange owns the connection.
pub struct Incoming<S: Tcp> {
    shared: S::Weak<Shared<S, Core>>,
    stream: Stream,
    /// One count of the token of its mount: the mount sees that the handler still holds the body.
    _held: Arc<()>,
}

impl<S: Tcp> fmt::Debug for Incoming<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Incoming")
            .field("stream", &self.stream)
            .finish_non_exhaustive()
    }
}

impl<S: Tcp> Body for Incoming<S> {
    async fn next(&mut self) -> Result<Part, Error> {
        let shared = S::upgrade(&self.shared).ok_or(ENDED)?;
        let stream = self.stream;
        shared.until(|server, now| server.next(stream, now)).await?.ok_or(ENDED)
    }
}

/// Serves `exchange` with the mounted `handler`: the request runs `handler`, and the response loop
/// of [`Adapter::respond`] sends its response.
pub(crate) fn mount<S, H, F, B>(
    adapter: &Adapter,
    handler: &H,
    mut exchange: Exchange<S>,
) -> impl Future<Output = Result<(), Error>> + use<S, H, F, B>
where
    S: Tcp,
    H: Fn(Request<Incoming<S>>) -> F,
    F: Future<Output = Result<Response<B>, Error>>,
    B: Body,
{
    let held = Arc::new(());
    let body = Incoming {
        shared: S::downgrade(&exchange.shared),
        stream: exchange.stream,
        _held: Arc::clone(&held),
    };
    let result = adapter.handle(exchange.head(), body, handler);
    let adapter = adapter.clone();
    async move {
        let response = result?.await?;
        exchange.accept_held(&held).await?;
        adapter.respond(&mut exchange, response).await
    }
}

impl<S: Tcp> Respond for Exchange<S> {
    fn head(&self) -> &RequestHead {
        Self::head(self)
    }

    async fn respond(&mut self, response: &server::Response<'_>) -> Result<(), Error> {
        Self::respond(self, response).await
    }

    async fn respond_streaming(&mut self, response: &server::Response<'_>) -> Result<(), Error> {
        Self::respond_streaming(self, response).await
    }

    async fn write(&mut self, data: &Lease) -> Result<(), Error> {
        Self::write(self, data).await
    }

    async fn finish(&mut self) -> Result<(), Error> {
        Self::finish(self).await
    }

    async fn finish_with_trailers(&mut self, trailers: &[Field<'_>]) -> Result<(), Error> {
        Self::finish_with_trailers(self, trailers).await
    }

    // Lets the other tasks of the worker run after each `REGIONS_PER_YIELD` regions, so a body
    // whose regions are ready at once does not hold the worker.
    async fn yield_now(&mut self) {
        self.regions = self.regions.wrapping_add(1);
        if !self.regions.is_multiple_of(REGIONS_PER_YIELD) {
            return;
        }
        let mut yielded = false;
        poll_fn(|cx| {
            if yielded {
                return Poll::Ready(());
            }
            yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        })
        .await;
    }
}
