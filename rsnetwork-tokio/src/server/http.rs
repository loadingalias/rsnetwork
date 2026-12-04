//! Mounts an HTTP-typed handler on the existing Tokio server.

use core::num::NonZeroUsize;

use rsnetwork::drive::Error;
use rsnetwork::http::{Adapter, Body, Request, Response};
use rsnetwork::server::Http as Core;
use tokio::net::TcpListener;

use super::Server;
use crate::{Pools, Socket};

/// The streaming request body given to a mounted handler. Its exchange owns the connection.
pub type Incoming = rsnetwork::bind::server::Incoming<Socket<Core>>;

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
        Self::serve(listener, connections_max, pools, make, move |exchange| {
            exchange.mount(&adapter, &handler)
        })
    }
}
