//! The server on Tokio: the calls of [`rsnetwork::server::Http`], each of which awaits the
//! progress that it needs, and a [`Server`] that accepts connections and owns their tasks. The
//! calls are those of [`rsnetwork::bind::server`] on the Tokio [`Socket`]. A server can also serve
//! HTTP/3 on a QUIC endpoint with the same handler, and then advertises it.

use core::future::{pending, poll_fn};
use core::mem::{replace, take};
use core::num::NonZeroUsize;
use core::pin::pin;
use core::task::Poll;
use core::time::Duration;
use std::panic;
use std::sync::Arc;

use rsnetwork::bind::server::{Serves, Task, serve};
use rsnetwork::drive::Error;
use rsnetwork::server::{Advertisement, AltSvc, Http as Core};
use rsnetwork::time::Deadline;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::{AbortHandle, JoinError, JoinHandle, JoinSet};

use crate::{Clock, Pools, Socket};

#[cfg(feature = "http")]
mod http;
#[cfg(feature = "http")]
pub use http::Incoming;
#[cfg(feature = "tower")]
mod tower;
#[cfg(feature = "tower")]
pub use tower::TowerReader;

/// The pause after an accept that the listener refused, for example at the limit of open files:
/// the next accept would refuse at once.
const ACCEPT_PAUSE: Duration = Duration::from_millis(50);

/// One server connection on a Tokio TCP socket, for HTTP/1.1 and HTTP/2.
///
/// It has the calls of [`rsnetwork::server::Http`], with its rules. Make it with
/// `Http::new(server, stream, pools)`: `server` is a server of the core made with
/// [`Clock::domain`], and `stream` is an accepted Tokio TCP socket. `request` gives each request
/// on its own [`Exchange`], which can go to a task of its own. The handle that awaits drives the
/// connection for each exchange, under a short lock. It wakes only the handles whose streams
/// changed: no task, no channel, and no copy. On HTTP/1.1, the next request comes after the
/// exchange before it dropped and the transport accepted its response. On HTTP/2, requests come
/// while the exchanges before them go on, at most `SETTINGS_MAX_CONCURRENT_STREAMS`.
///
/// A connection needs `close`: when its last handle drops before its release, it resets.
pub type Http = rsnetwork::bind::server::Http<Socket<Core>>;

/// One exchange of a server connection over TCP: a request and its response, on one stream.
///
/// It has the calls of [`rsnetwork::server::Http`] for its stream, with its rules: a delivery
/// goes on after the handler finished its response. An exchange that drops ends its handler: a
/// response that is not finished is cancelled, so the client sees it incomplete.
pub type StreamExchange = rsnetwork::bind::server::Exchange<Socket<Core>>;

/// One exchange of a [`Server`], which its handler serves: HTTP/1.1 or HTTP/2 over TCP, or
/// HTTP/3 over QUIC. Each call has the rules of the exchange of its version.
pub type Exchange = rsnetwork::bind::quic::http3::Any<Socket<Core>, crate::udp::Udp>;

/// A WebSocket that the handler of a server accepted with `Exchange::websocket`, over HTTP/1.1,
/// HTTP/2, or HTTP/3. This handler sends each message back:
///
/// ```
/// use rsnetwork::drive::Error;
/// use rsnetwork::websocket::Accept;
/// use rsnetwork_tokio::server::Exchange;
///
/// async fn echo(exchange: Exchange) -> Result<(), Error> {
///     // `None`: the request got its refusal.
///     let Some(socket) = exchange.websocket(&Accept::DEFAULT).await? else {
///         return Ok(());
///     };
///     while let Some(message) = socket.next().await? {
///         socket.send(&message).await?;
///     }
///     Ok(())
/// }
/// ```
#[cfg(feature = "websocket")]
pub type WebSocket = rsnetwork::bind::websocket::Socket<Exchange>;

/// The task of a handler that waits.
struct Handler(AbortHandle);

impl<F: Future<Output = ()> + Send + 'static> Task<F> for Handler {
    fn spawn(handler: F) -> Result<Self, F> {
        Ok(Self(tokio::spawn(handler).abort_handle()))
    }

    fn cancel(&self) {
        self.0.abort();
    }
}

/// What the close of a [`Server`] reports.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// The connections that the server accepted and served.
    pub accepted: u64,
    /// The accepts that failed, or whose connection could not start: the listener refused, the
    /// socket could not be set up, or `make` refused, for example with
    /// [`Kind::Overload`](rsnetwork::drive::Kind::Overload).
    pub refused: u64,
    /// The connections that ended with an error, whose handler gave an error, or whose handler
    /// panicked.
    pub failed: u64,
    /// The connections whose task the close stopped at its deadline.
    pub aborted: u64,
}

/// A server on a Tokio listener: it accepts each connection, drives it in a task of its own, on
/// the runtime of the caller, and runs the handler once for each request.
///
/// On HTTP/1.1, the handler runs in the task of its connection, one request at a time. On
/// HTTP/2, the connection polls each handler one time in its own task: a handler that completes
/// there costs no task, and a handler that waits gets a task of its own. A connection runs at
/// most `SETTINGS_MAX_CONCURRENT_STREAMS` handlers, because a stream keeps its place until its
/// exchange drops.
///
/// The server owns each task that it spawns: its accept task, one task for each connection, at
/// most `connections_max` at a time, and the handler tasks of each connection.
/// [`close`](Self::close) stops the accepts, drains each connection, and joins each task. A
/// server that drops before its close aborts each task, and each connection resets.
#[derive(Debug)]
pub struct Server {
    task: JoinHandle<Report>,
    close: watch::Sender<Option<Deadline>>,
    /// The HTTP/3 endpoint that each response over TCP advertises.
    advert: Arc<Advertisement>,
    /// The accept task of HTTP/3, and its endpoint, which the close of the server closes.
    http3: Option<(JoinHandle<Report>, crate::quic::Endpoint)>,
}

impl Server {
    /// Serves the connections of `listener` in tasks of the runtime of the caller, at most
    /// `connections_max` at a time. A connection over that waits in the backlog of the listener.
    ///
    /// For each accepted socket, `make` gives a server of the core, made with
    /// [`Clock::domain`]: over TCP or over TLS, charged to the budget that you select. Each
    /// connection takes its receive regions from `pools`. Then `handler` serves each request on its
    /// [`Exchange`], and the connection drives the rest of its delivery after the exchange drops.
    /// Call it in a task of the runtime.
    pub fn serve<M, H, F>(
        listener: TcpListener,
        connections_max: NonZeroUsize,
        pools: Pools,
        mut make: M,
        handler: H,
    ) -> Self
    where
        M: FnMut() -> Result<Core, Error> + Send + 'static,
        H: Fn(Exchange) -> F + Send + Sync + 'static,
        F: Future<Output = Result<(), Error>> + Send + 'static,
    {
        let (close, signal) = watch::channel(None);
        let advert = Arc::<Advertisement>::default();
        let (advertised, mut refused) = (Arc::clone(&advert), false);
        let next = async move || {
            if take(&mut refused) {
                tokio::time::sleep(ACCEPT_PAUSE).await;
            }
            let accepted = listener.accept().await;
            refused = accepted.is_err();
            let (stream, _) = accepted.ok()?;
            let mut core = make().ok()?;
            core.advertise(Arc::clone(&advertised));
            Http::new(core, stream, pools.clone()).ok()
        };
        let handler = Arc::new(handler);
        let serve = move |connection, signal| {
            let handler = Arc::clone(&handler);
            run(connection, move |exchange| handler(Exchange::Stream(exchange)), signal)
        };
        Self {
            task: tokio::spawn(accept(next, connections_max.get(), serve, signal)),
            close,
            advert,
            http3: None,
        }
    }

    /// Closes the server: it stops the accepts, and each connection drains with `deadline`, as
    /// [`Http::shutdown`] says. Then it joins each task. At `deadline`, it aborts the tasks that
    /// did not end, for example a handler that waits for another future, and joins them too. So
    /// when the close returns, no task of the server holds its state. A close that drops before
    /// it returns aborts each task, as a drop of the server does. Gives what the server did.
    pub async fn close(mut self, deadline: Deadline) -> Report {
        self.advert.set(None);
        self.close.send_replace(Some(deadline));
        // The handles stay in the server until the joins, so a drop of this future aborts the tasks.
        let mut report = join(&mut self.task).await;
        if let Some((task, endpoint)) = &mut self.http3 {
            let quic = join(task).await;
            // Each connection drained: the close ends the driver of the endpoint.
            let _closed = endpoint.close(rsnetwork::h3::Code::NoError as u64).await;
            report.accepted = report.accepted.saturating_add(quic.accepted);
            report.refused = report.refused.saturating_add(quic.refused);
            report.failed = report.failed.saturating_add(quic.failed);
            report.aborted = report.aborted.saturating_add(quic.aborted);
        }
        report
    }

    /// Serves HTTP/3 on `endpoint`, an endpoint that [`Endpoint::http3_server`] made, with
    /// `handler`, under the rules of [`serve`](Self::serve) for the handlers of HTTP/2.
    /// Then each later HTTP/1.1 and HTTP/2 response of the server advertises the endpoint in its
    /// `alt-svc` field, with `max_age`, until the endpoint ends. The close of the server drains the
    /// connections of the endpoint too, and closes it.
    ///
    /// [`Endpoint::http3_server`]: crate::quic::Endpoint::http3_server
    pub fn serve_http3<H, F>(&mut self, endpoint: crate::quic::Endpoint, max_age: Duration, handler: H)
    where
        H: Fn(Exchange) -> F + Send + Sync + 'static,
        F: Future<Output = Result<(), Error>> + Send + 'static,
    {
        let (accepting, advert) = (endpoint.clone(), Arc::clone(&self.advert));
        let next = async move || {
            if let Ok(connection) = accepting.accept_http3().await {
                return Some(connection);
            }
            // The endpoint ended, and takes no more connections.
            advert.set(None);
            pending().await
        };
        // The endpoint accepts now: the responses over TCP advertise it from here.
        self.advert.set(Some(AltSvc {
            port: endpoint.local_addr().port(),
            max_age,
        }));
        let handler = Arc::new(handler);
        let serve = move |connection, signal| {
            let handler = Arc::clone(&handler);
            run(connection, move |exchange| handler(Exchange::Quic(exchange)), signal)
        };
        let task = tokio::spawn(accept(next, usize::MAX, serve, self.close.subscribe()));
        self.http3 = Some((task, endpoint));
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        // Each accept task owns the tasks of its connections, so they abort with it.
        self.task.abort();
        if let Some((task, _)) = &self.http3 {
            task.abort();
        }
    }
}

/// The report of an accept task. A panic of the task goes on here.
async fn join(task: &mut JoinHandle<Report>) -> Report {
    task.await
        .unwrap_or_else(|error| panic::resume_unwind(error.into_panic()))
}

/// An event of the accept task.
enum Event<C> {
    /// The next connection, or `None` when it could not start.
    Accepted(Option<C>),
    Ended(Result<Option<bool>, JoinError>),
    Close,
}

/// Runs `serve` in a task of its own for each connection that `next` gives, until the close of the
/// server, which `signal` gives, and then drains and joins them. A server that dropped aborts this task,
/// and each connection aborts with it.
async fn accept<C, F>(
    mut next: impl AsyncFnMut() -> Option<C>,
    connections_max: usize,
    serve: impl Fn(C, watch::Receiver<Option<Deadline>>) -> F,
    mut signal: watch::Receiver<Option<Deadline>>,
) -> Report
where
    F: Future<Output = Option<bool>> + Send + 'static,
{
    let mut tasks = JoinSet::new();
    let mut report = Report::default();
    loop {
        let event = {
            let mut closed = pin!(signal.changed());
            let mut accepted = pin!(next());
            poll_fn(|cx| {
                if closed.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Event::Close);
                }
                if let Poll::Ready(Some(ended)) = tasks.poll_join_next(cx) {
                    return Poll::Ready(Event::Ended(ended));
                }
                if tasks.len() >= connections_max {
                    return Poll::Pending;
                }
                accepted.as_mut().poll(cx).map(Event::Accepted)
            })
            .await
        };
        match event {
            Event::Close => break,
            Event::Ended(ended) => record(&mut report, ended),
            Event::Accepted(None) => report.refused = report.refused.saturating_add(1),
            Event::Accepted(Some(connection)) => {
                report.accepted = report.accepted.saturating_add(1);
                tasks.spawn(serve(connection, signal.clone()));
            }
        }
    }
    // No more accepts: the listener closes, and each connection ends by the deadline, after its
    // handlers.
    drop(next);
    while let Some(ended) = tasks.join_next().await {
        record(&mut report, ended);
    }
    report
}

/// Serves `connection` until the deadline of the close of the server, which `signal` gives, as [`serve`]
/// says.
async fn run<C, H, F>(mut connection: C, handler: H, signal: watch::Receiver<Option<Deadline>>) -> Option<bool>
where
    C: Serves,
    H: Fn(C::Exchange) -> F,
    F: Future<Output = Result<(), Error>> + Send + 'static,
{
    let expiry = pin!(expiry(connection.clone(), signal));
    serve::<Socket<Core>, Handler, _, _, _>(&mut connection, handler, expiry).await
}

/// Starts the shutdown of `connection` at the close of the server, which `signal` gives, and waits for
/// its deadline. A server that drops gives none: its accept task then aborts this task.
async fn expiry(connection: impl Serves, signal: watch::Receiver<Option<Deadline>>) {
    let mut closes = signal.clone();
    let mut closed = pin!(closes.wait_for(Option::is_some));
    let mut waits = false;
    let deadline = poll_fn(|cx| {
        // A task keeps its waker, so the wait for the close needs one poll before the close: each one
        // takes a lock that all connections share.
        if replace(&mut waits, true) && !signal.has_changed().unwrap_or(true) {
            return Poll::Pending;
        }
        closed.as_mut().poll(cx).map(|deadline| *deadline.ok()?)
    })
    .await;
    let Some(deadline) = deadline else {
        return pending().await;
    };
    // A connection that ended refuses the shutdown, and its next request gives the end.
    let _refused = connection.shutdown(deadline);
    tokio::time::sleep_until(Clock.tokio(deadline)).await;
}

/// Adds the end of a connection task to `report`. A task that panicked failed.
fn record(report: &mut Report, ended: Result<Option<bool>, JoinError>) {
    match ended {
        Ok(Some(true)) => {}
        Ok(None) => report.aborted = report.aborted.saturating_add(1),
        Ok(Some(false)) | Err(_) => report.failed = report.failed.saturating_add(1),
    }
}
