//! Mounts an HTTP-typed handler on the local server, with the response loop of the core.

use core::future::poll_fn;
use core::net::SocketAddr;
use core::num::NonZeroUsize;
use core::task::Poll;
use std::rc::{Rc, Weak};

use rsasync::runtime::{GroupError, Handle};
use rsnetwork::body::Part;
use rsnetwork::buffer::Lease;
use rsnetwork::drive::Error;
use rsnetwork::host::Pools;
use rsnetwork::http::{Adapter, Body, Request, Respond, Response};
use rsnetwork::message::{RequestHead, Stream};
use rsnetwork::server::{self, Http as Core};
use rsnetwork::value::Field;

use super::{ENDED, Exchange, Server};
use crate::local::shared::Shared;

/// The regions of a response body that the response loop sends before it lets the other tasks of
/// the worker run.
const REGIONS_PER_YIELD: u32 = 32;

/// The streaming request body that a mounted handler reads. Its exchange owns the connection.
#[derive(Debug)]
pub struct Incoming {
    shared: Weak<Shared<Core>>,
    stream: Stream,
}

impl Body for Incoming {
    async fn next(&mut self) -> Result<Part, Error> {
        let shared = self.shared.upgrade().ok_or(ENDED)?;
        let stream = self.stream;
        shared.until(|server, now| server.next(stream, now)).await?.ok_or(ENDED)
    }
}

impl Server {
    /// Serves an `http`-typed handler with the task and close rules of [`Server::serve`]: each
    /// request runs `handler` on the worker of its connection, and the response loop of
    /// [`Adapter::respond`] sends its response. A handler can return its request body, an empty
    /// body, a region, or its own streaming [`Body`], which can hold `!Send` state.
    ///
    /// Refuses as [`Server::serve`] does.
    pub async fn serve_http<M, H, F, B>(
        handle: &mut Handle,
        address: SocketAddr,
        connections_max: NonZeroUsize,
        pools: Pools,
        make: M,
        adapter: Adapter,
        handler: H,
    ) -> Result<Self, GroupError>
    where
        M: Fn() -> Result<Core, Error> + Clone + Send + 'static,
        H: Fn(Request<Incoming>) -> F + Clone + Send + 'static,
        F: Future<Output = Result<Response<B>, Error>> + 'static,
        B: Body + 'static,
    {
        let serve = move |mut exchange: Exchange| {
            let body = Incoming {
                shared: Rc::downgrade(&exchange.shared),
                stream: exchange.stream,
            };
            let result = adapter.handle(exchange.head(), body, &handler);
            let adapter = adapter.clone();
            async move {
                let response = result?.await?;
                adapter.respond(&mut exchange, response).await
            }
        };
        Self::serve(handle, address, connections_max, pools, make, serve).await
    }
}

impl Respond for Exchange {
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

    /// Lets the other tasks of the worker run after each [`REGIONS_PER_YIELD`] regions, so a body
    /// whose regions are ready at once does not hold the worker.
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
