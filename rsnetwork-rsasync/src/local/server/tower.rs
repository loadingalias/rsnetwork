//! Mounts a Tower service on the local server, with the response loop of the core.

use core::fmt;
use core::net::SocketAddr;
use core::num::NonZeroUsize;
use core::pin::{Pin, pin};
use core::task::{Context, Poll, ready};
use std::rc::{Rc, Weak};

use rsasync::runtime::{GroupError, Handle};
use rsnetwork::body::Part;
use rsnetwork::drive::Error;
use rsnetwork::host::Pools;
use rsnetwork::http::{Adapter, Request, Response};
use rsnetwork::message::Stream;
use rsnetwork::server::Http as Core;
use rsnetwork::tower::{Body, ReadBody, RequestBody, Service, dispatch};

use super::{ENDED, Exchange, Server};
use crate::local::shared::Shared;

/// The read of one part that waits, and holds the call of the connection until it ends.
type Waiting = Pin<Box<dyn Future<Output = Result<Option<Part>, Error>>>>;

/// The request reader of [`Server::serve_tower`]. Its exchange owns the connection.
pub struct TowerReader {
    shared: Weak<Shared<Core>>,
    stream: Stream,
    wait: Option<Waiting>,
}

impl fmt::Debug for TowerReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TowerReader")
            .field("stream", &self.stream)
            .field("waits", &self.wait.is_some())
            .finish_non_exhaustive()
    }
}

impl ReadBody for TowerReader {
    fn poll_part(&mut self, cx: &mut Context<'_>) -> Poll<Result<Part, Error>> {
        if self.wait.is_none() {
            let shared = self.shared.upgrade().ok_or(ENDED)?;
            let stream = self.stream;
            self.wait = Some(Box::pin(async move {
                shared.until(|server, now| server.next(stream, now)).await
            }));
        }
        let wait = self.wait.as_mut().expect("the read waits");
        let part = ready!(wait.as_mut().poll(cx));
        self.wait = None;
        Poll::Ready(part.and_then(|part| part.ok_or(ENDED)))
    }
}

impl Server {
    /// Serves a Tower service with the task and close rules of [`Server::serve`]. Each exchange
    /// polls the readiness of its own clone of the service on the worker of its connection, calls
    /// it one time, and sends the response with the response loop of [`Adapter::respond`]. The
    /// service and its response body can hold `!Send` state.
    ///
    /// Refuses as [`Server::serve`] does.
    pub async fn serve_tower<M, S, B>(
        handle: &mut Handle,
        address: SocketAddr,
        connections_max: NonZeroUsize,
        pools: Pools,
        make: M,
        adapter: Adapter,
        service: S,
    ) -> Result<Self, GroupError>
    where
        M: Fn() -> Result<Core, Error> + Clone + Send + 'static,
        S: Service<Request<RequestBody<TowerReader>>, Response = Response<B>> + Clone + Send + 'static,
        B: Body + 'static,
    {
        let serve = move |mut exchange: Exchange| {
            let (adapter, mut service) = (adapter.clone(), service.clone());
            async move {
                let reader = TowerReader {
                    shared: Rc::downgrade(&exchange.shared),
                    stream: exchange.stream,
                    wait: None,
                };
                let request = adapter.tower_request(exchange.head(), reader)?;
                let (parts, body) = dispatch(&mut service, request).await?.into_parts();
                let body = pin!(body);
                let response = Response::from_parts(parts, adapter.tower_body(body));
                adapter.respond(&mut exchange, response).await
            }
        };
        Self::serve(handle, address, connections_max, pools, make, serve).await
    }
}
