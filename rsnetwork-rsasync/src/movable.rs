//! The server on the movable pool: one listener, and one movable task for each connection.
//!
//! A connection on an [`rsasync::movable::TcpStream`] is `Send`. Its task can move to each worker
//! of the pool, and the stream moves with it. Each operation of the stream ends at its home, the
//! worker that started it, while the task goes on at another worker. So the binding has no logic
//! of its own for a move.

use core::future::poll_fn;
use core::mem::DropGuard;
use core::net::SocketAddr;
use core::num::NonZeroUsize;
use core::pin::pin;
use core::task::Poll;
use std::io;
use std::sync::Arc;

use rsasync::movable::{TcpListener, TcpStream};
use rsasync::task::{JoinHandle, Reason, SpawnRefused, spawn_movable, spawn_movable_spread};
use rsnetwork::drive::{Error, Kind};
use rsnetwork::host::Pools;
use rsnetwork::server::Http as Core;
use rsnetwork::time::Deadline;

use crate::server::{self, Counts, Exchange, Http, Report, Signal, Tally, Topology};

/// A server on the movable pool of a runtime: one listener and one accept task, which serves each
/// connection in a movable task of its own, and runs the handler once for each request. Each idle
/// worker of the pool can take a task, so the connections spread over the workers, and a
/// connection and its handlers can move between them.
///
/// On HTTP/1.1, the connection task runs one handler at a time.
/// On HTTP/2 and HTTP/3, the connection task polls each handler one time. A handler that waits
/// gets a task in the pool.
/// If no task slot is free, the connection task runs that handler before it takes another request.
///
/// Use `serve` for TCP. Where QUIC is available, `serve_all` adds a UDP listener and its driver.
/// The limit of `connections_max` applies to each transport.
/// [`close`](Self::close) stops the accepts, drains each connection, and joins each task. A
/// server that drops before its close cancels each task, and each connection resets.
#[derive(Debug)]
pub struct Server {
    local_addr: SocketAddr,
    task: Option<JoinHandle<Counts>>,
    signal: Arc<Signal>,
    #[cfg(any(target_os = "linux", target_arch = "aarch64"))]
    pub(crate) http3: Option<server::all::Group>,
}

impl Server {
    /// Serves the connections of `listener` in movable tasks of the runtime of this thread, at
    /// most `connections_max` at a time. A connection over that waits in the backlog of the
    /// listener. Call it in a task of the runtime, or in the root of `Runtime::block_on`.
    ///
    /// For each accepted stream, `make` gives a server of the core, made with
    /// [`Clock::domain`](crate::Clock::domain). Each connection seals its TLS records into slots
    /// of `pools`. Then `handler` serves each request on its [`Exchange`], in the task of the
    /// connection, and the connection drives the rest of its delivery after the exchange drops.
    /// Each connection has its own copy of `handler`.
    ///
    /// Refuses when the accept task does not spawn, and the listener then closes: with
    /// [`Kind::Misuse`] on a thread whose runtime has no movable worker, [`Kind::Overload`] when
    /// the pool has no room for the task, and [`Kind::Cancelled`] when the runtime stops. Refuses
    /// with [`Kind::Overload`] also when the allocator refuses the places of `connections_max`
    /// connections.
    pub fn serve<M, H, F>(
        listener: TcpListener,
        connections_max: NonZeroUsize,
        pools: Pools,
        make: M,
        handler: H,
    ) -> Result<Self, Error>
    where
        M: FnMut() -> Result<Core, Error> + Send + 'static,
        H: Fn(Exchange<TcpStream>) -> F + Clone + Send + 'static,
        F: Future<Output = Result<(), Error>> + Send + 'static,
    {
        let local_addr = listener.local_addr();
        let tally = Tally::new(connections_max, None).ok_or_else(|| {
            Error::new(
                Kind::Overload,
                "the allocator refused the places of `connections_max` connections: serve with a smaller `connections_max`",
            )
        })?;
        let signal = Arc::new(Signal::new(1));
        let accepts = accept(listener, tally, (pools, make), handler, Arc::clone(&signal));
        let task = spawn_movable(accepts).map_err(|refused| spawn_refusal(refused.reason()))?;
        Ok(Self {
            local_addr,
            task: Some(task),
            #[cfg(any(target_os = "linux", target_arch = "aarch64"))]
            http3: None,
            signal,
        })
    }

    /// Serves an `http`-typed handler with the task and close rules of [`Server::serve`]: each
    /// request runs `handler` in the task of its connection, and the response loop of
    /// [`Adapter::respond`](rsnetwork::http::Adapter::respond) sends its response. A handler can
    /// return its request body, an empty body, a region, or its own streaming
    /// [`Body`](rsnetwork::http::Body).
    ///
    /// Refuses as [`Server::serve`] does.
    #[cfg(feature = "http")]
    pub fn serve_http<M, H, F, B>(
        listener: TcpListener,
        connections_max: NonZeroUsize,
        pools: Pools,
        make: M,
        adapter: rsnetwork::http::Adapter,
        handler: H,
    ) -> Result<Self, Error>
    where
        M: FnMut() -> Result<Core, Error> + Send + 'static,
        H: Fn(rsnetwork::http::Request<server::Incoming<TcpStream>>) -> F + Clone + Send + 'static,
        F: Future<Output = Result<rsnetwork::http::Response<B>, Error>> + Send + 'static,
        B: rsnetwork::http::Body<next(..): Send> + Send + 'static,
    {
        let handler = move |exchange: Exchange<TcpStream>| exchange.mount(&adapter, &handler);
        Self::serve(listener, connections_max, pools, make, handler)
    }

    /// Serves a Tower service with the task and close rules of [`Server::serve`]. Each exchange
    /// polls the readiness of its own clone of the service in the task of its connection, calls
    /// it one time, and sends the response with the response loop of
    /// [`Adapter::respond`](rsnetwork::http::Adapter::respond).
    ///
    /// Refuses as [`Server::serve`] does.
    #[cfg(feature = "tower")]
    pub fn serve_tower<M, T, B>(
        listener: TcpListener,
        connections_max: NonZeroUsize,
        pools: Pools,
        make: M,
        adapter: rsnetwork::http::Adapter,
        service: T,
    ) -> Result<Self, Error>
    where
        M: FnMut() -> Result<Core, Error> + Send + 'static,
        T: rsnetwork::tower::Service<
                rsnetwork::http::Request<rsnetwork::tower::RequestBody<server::TowerReader<TcpStream>>>,
                Response = rsnetwork::http::Response<B>,
            > + Clone
            + Send
            + 'static,
        T::Future: Send,
        B: rsnetwork::tower::Body + Send + 'static,
    {
        let handler =
            move |exchange: Exchange<TcpStream>| exchange.mount_tower(&adapter, &service, server::TowerReader::new);
        Self::serve(listener, connections_max, pools, make, handler)
    }

    /// The address of the listener.
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// How the server gives its connections to the workers: [`Topology::Pool`].
    pub const fn topology(&self) -> Topology {
        Topology::Pool
    }

    /// Closes the server: it stops the accepts, and each connection drains with `deadline`, as
    /// [`Http::shutdown`] says. Then it joins each task. At `deadline`, each connection that did
    /// not end drops with its handler, so it resets, and its task ends too. So when the close
    /// returns, no task of the server holds its state. A close that drops before it returns
    /// cancels each task, as a drop of the server does. Gives what the server did.
    pub async fn close(mut self, deadline: Deadline) -> Report {
        #[cfg(any(target_os = "linux", target_arch = "aarch64"))]
        if let Some(group) = &self.http3 {
            group.stop(deadline);
        }
        self.signal.send(deadline);
        let mut counts = Counts::default();
        if let Some(task) = self.task.take() {
            counts.join(task).await;
        }
        #[cfg(any(target_os = "linux", target_arch = "aarch64"))]
        if let Some(group) = &mut self.http3 {
            group.join(&mut counts).await;
        }
        counts.report(Topology::Pool)
    }
}

/// The cause of a refused task on a local or movable worker.
pub(crate) fn spawn_refusal(reason: Reason) -> Error {
    match reason {
        Reason::NoSlot | Reason::Budget(_) | Reason::Allocation => Error::new(
            Kind::Overload,
            "the runtime has no room for the task. Try again after other tasks end",
        ),
        Reason::Closed => Error::new(Kind::Cancelled, "the runtime stops: it spawns no more tasks"),
        _ => Error::new(
            Kind::Misuse,
            "start the task on a runtime worker that supports its mode",
        ),
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        // The accept task owns the tasks of the connections, so they end with it.
        if let Some(task) = &self.task {
            task.cancel_handle().cancel();
        }
    }
}

/// A refused spawn returns the handler to the connection task.
pub(crate) fn spawn_handler<F>(
    handler: F,
    token: server::Token<TcpStream>,
) -> Result<rsasync::task::CancelHandle, impl Future<Output = ()>>
where
    F: Future<Output = Result<(), Error>> + Send + 'static,
{
    spawn_movable(server::handle(handler, token))
        .map(|task| task.cancel_handle())
        .map_err(SpawnRefused::into_future)
}

/// What the accept task waits for.
enum Event {
    Accepted(io::Result<TcpStream>),
    /// The accept did not run: the listener refused it.
    Refused,
    Close,
}

/// Accepts the connections of `listener` with the places of `tally` until the close, and then
/// drains and joins them. It gives the close of `signal` to its connections. Gives the counts of
/// the server.
async fn accept<M, H, F>(
    mut listener: TcpListener,
    tally: Tally<TcpStream>,
    (pools, mut make): (Pools, M),
    handler: H,
    signal: Arc<Signal>,
) -> Counts
where
    M: FnMut() -> Result<Core, Error>,
    H: Fn(Exchange<TcpStream>) -> F + Clone + Send + 'static,
    F: Future<Output = Result<(), Error>> + Send + 'static,
{
    // A cancel of this task, as at the drop of the server, cancels the task of each connection.
    let tally = DropGuard::new(Arc::new(tally), |tally| tally.cancel());
    loop {
        let event = {
            let mut accepted = pin!(async {
                match listener.accept() {
                    Ok(accept) => match accept.await {
                        Ok(accepted) => Event::Accepted(accepted.map(|(stream, _peer)| stream)),
                        Err(_) => Event::Close,
                    },
                    Err(_) => Event::Refused,
                }
            });
            poll_fn(|cx| {
                if let Some(deadline) = signal.poll(0, cx) {
                    tally.close(deadline);
                    return Poll::Ready(Event::Close);
                }
                if tally.full(cx) {
                    return Poll::Pending;
                }
                accepted.as_mut().poll(cx)
            })
            .await
        };
        match event {
            Event::Close => break,
            Event::Refused | Event::Accepted(Err(_)) => tally.refused(),
            Event::Accepted(Ok(stream)) => {
                // A place that the connection does not take goes back at the drop of its ending,
                // which counts the connection as refused: when `make`, the stream, or the spawn
                // refuses.
                let Some(ending) = Tally::reserve(&*tally) else {
                    tally.refused();
                    continue;
                };
                let place = ending.place();
                let Some(mut connection) = make()
                    .ok()
                    .and_then(|server| Http::new(server, stream, pools.clone()).ok())
                else {
                    continue;
                };
                connection.own_io();
                // Start the connection on a parked worker when one is available.
                if let Ok(task) = spawn_movable_spread(server::run(connection, handler.clone(), spawn_handler, ending))
                {
                    tally.started(place, task.cancel_handle());
                }
            }
        }
    }
    // No more accepts: the listener closes. Each connection ends by the deadline of the close,
    // after its handler.
    if let Ok(close) = listener.close() {
        let _closed = close.await;
    }
    tally.drain(&signal, 0).await
}
