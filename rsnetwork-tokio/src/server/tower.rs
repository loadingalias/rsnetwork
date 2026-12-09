//! Mounts a Tower service on the existing server and its runtime.

use core::num::NonZeroUsize;
use core::pin::Pin;
use core::task::{Context, Poll};

use rsnetwork::body::Part;
use rsnetwork::drive::Error;
use rsnetwork::http::{Adapter, Request, Response};
use rsnetwork::server::Http as Core;
use rsnetwork::tower::{Body, ReadBody, RequestBody, Service};
use tokio::net::TcpListener;
use tokio::time::Sleep;

use super::{Incoming, Server};
use crate::Pools;

/// The request reader used by [`Server::serve_tower`]. Its exchange owns the connection.
#[derive(Debug)]
pub struct TowerReader {
    body: Incoming,
    /// The timer of the read that waits, made at its first wait: a Tokio timer must not move.
    timer: Option<Pin<Box<Option<Sleep>>>>,
}

impl TowerReader {
    /// The reader of `body`, for [`Exchange::mount_tower`](super::Exchange::mount_tower) on a
    /// handler of [`Server::serve_http3`].
    pub fn new(body: Incoming) -> Self {
        Self { body, timer: None }
    }
}

impl ReadBody for TowerReader {
    fn poll_part(&mut self, cx: &mut Context<'_>) -> Poll<Result<Part, Error>> {
        let timer = self.timer.get_or_insert_with(|| Box::pin(None));
        self.body.poll_next(cx, timer.as_mut())
    }
}

impl Server {
    /// Serves a Tower service on the caller's Tokio runtime.
    /// Each exchange polls readiness on its own service clone and owns the response through the last frame.
    pub fn serve_tower<M, S, B>(
        listener: TcpListener,
        connections_max: NonZeroUsize,
        pools: Pools,
        make: M,
        adapter: Adapter,
        service: S,
    ) -> Self
    where
        M: FnMut() -> Result<Core, Error> + Send + 'static,
        S: Service<Request<RequestBody<TowerReader>>, Response = Response<B>> + Clone + Send + Sync + 'static,
        S::Future: Send,
        B: Body + Send + 'static,
    {
        Self::serve(listener, connections_max, pools, make, move |exchange| {
            exchange.mount_tower(&adapter, &service, TowerReader::new)
        })
    }
}
