//! Mounts an HTTP-typed handler on the existing Tokio server.

use core::num::NonZeroUsize;
use std::sync::{Arc, Weak};

use rsnetwork::body::Part;
use rsnetwork::buffer::Lease;
use rsnetwork::drive::Error;
use rsnetwork::http::{Adapter, Body, Request, Respond, Response};
use rsnetwork::message::{RequestHead, Stream};
use rsnetwork::server::{self, Http as Core};
use rsnetwork::value::Field;
use tokio::net::TcpListener;

use super::{ENDED, Exchange, Server, next_part};
use crate::Pools;
use crate::shared::Shared;

/// The streaming request body given to a mounted handler. Its exchange owns the connection.
#[derive(Debug)]
pub struct Incoming {
    shared: Weak<Shared<Core>>,
    stream: Stream,
    /// One count of the token of its mount: the mount sees that the handler still holds the body.
    _held: Arc<()>,
}

impl Body for Incoming {
    async fn next(&mut self) -> Result<Part, Error> {
        let shared = self.shared.upgrade().ok_or(ENDED)?;
        next_part(&shared, self.stream).await
    }
}

impl Server {
    /// Serves an `http`-typed handler with the task ownership and shutdown rules of [`Self::serve`].
    /// A handler can return its request body, an empty body, a region, or its own streaming [`Body`].
    pub fn serve_http<M, H, F, B>(
        listener: TcpListener,
        connections_max: NonZeroUsize,
        pools: Pools,
        make: M,
        adapter: Adapter,
        handler: H,
    ) -> Self
    where
        M: FnMut() -> Result<Core, Error> + Send + 'static,
        H: Fn(Request<Incoming>) -> F + Send + Sync + 'static,
        F: Future<Output = Result<Response<B>, Error>> + Send + 'static,
        B: Body<next(..): Send> + Send + 'static,
    {
        Self::serve(listener, connections_max, pools, make, move |mut exchange| {
            let held = Arc::new(());
            let body = Incoming {
                shared: Arc::downgrade(&exchange.shared),
                stream: exchange.stream,
                _held: Arc::clone(&held),
            };
            let result = adapter.handle(exchange.head(), body, &handler);
            let adapter = adapter.clone();
            async move {
                let response = result?.await?;
                exchange.accept_held(&held).await?;
                exchange.respond_http(&adapter, response).await
            }
        })
    }
}

impl Exchange {
    /// Sends the converted head and drives the response body until its terminal outcome, as
    /// [`Adapter::respond`] does. A failed body cancels the exchange. Only a complete body can send
    /// the end of the response.
    pub async fn respond_http<B: Body>(mut self, adapter: &Adapter, response: Response<B>) -> Result<(), Error> {
        adapter.respond(&mut self, response).await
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

    async fn yield_now(&mut self) {
        tokio::task::consume_budget().await;
    }
}
