//! The server on Tokio: the calls of [`rsnetwork::server::Http`], each of which awaits the
//! progress that it needs, and a [`Server`] that accepts connections and owns their tasks. The
//! calls are those of [`rsnetwork::bind::server`] on the Tokio [`Socket`].

use core::future::poll_fn;
use core::num::NonZeroUsize;
use core::pin::pin;
use core::task::Poll;
use core::time::Duration;
use std::io;
use std::panic;
use std::sync::Arc;

use rsnetwork::drive::Error;
use rsnetwork::message::Version;
use rsnetwork::server::Http as Core;
use rsnetwork::time::Deadline;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::{JoinError, JoinHandle, JoinSet};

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

/// One exchange of a server connection: a request and its response, on one stream.
///
/// It has the calls of [`rsnetwork::server::Http`] for its stream, with its rules: a delivery
/// goes on after the handler finished its response. An exchange that drops ends its handler: a
/// response that is not finished is cancelled, so the client sees it incomplete.
pub type Exchange = rsnetwork::bind::server::Exchange<Socket<Core>>;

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
/// HTTP/2, each request gets a handler task of its own, at most `SETTINGS_MAX_CONCURRENT_STREAMS`
/// for each connection, because a stream keeps its place until its exchange drops.
///
/// The server owns each task that it spawns: its accept task, one task for each connection, at
/// most `connections_max` at a time, and the handler tasks of each connection.
/// [`close`](Self::close) stops the accepts, drains each connection, and joins each task. A
/// server that drops before its close aborts each task, and each connection resets.
#[derive(Debug)]
pub struct Server {
    task: Option<JoinHandle<Report>>,
    close: watch::Sender<Option<Deadline>>,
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
        // The connection of an accepted socket, or `None` when `make` or the socket refused.
        let start = move |stream| Http::new(make().ok()?, stream, pools.clone()).ok();
        let task = tokio::spawn(accept(listener, connections_max, start, Arc::new(handler), signal));
        Self {
            task: Some(task),
            close,
        }
    }

    /// Closes the server: it stops the accepts, and each connection drains with `deadline`, as
    /// [`Http::shutdown`] says. Then it joins each task. At `deadline`, it aborts the tasks that
    /// did not end, for example a handler that waits for another future, and joins them too. So
    /// when the close returns, no task of the server holds its state. A close that drops before
    /// it returns aborts each task, as a drop of the server does. Gives what the server did.
    pub async fn close(mut self, deadline: Deadline) -> Report {
        self.close.send_replace(Some(deadline));
        let task = self.task.as_mut().expect("the accept task is there until the close");
        // The handle stays in the server until the join, so a drop of this future aborts the task.
        let joined = task.await;
        self.task = None;
        match joined {
            Ok(report) => report,
            Err(error) => panic::resume_unwind(error.into_panic()),
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        // The accept task owns the tasks of the connections, so they abort with it.
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// An event of the accept task.
enum Event {
    Accepted(io::Result<(TcpStream, core::net::SocketAddr)>),
    Ended(Result<Ended, JoinError>),
    /// The signal changed, or its server dropped (`false`).
    Close(bool),
}

/// Accepts the connections of `listener` until the close, and then drains and joins them.
async fn accept<M, H, F>(
    listener: TcpListener,
    connections_max: NonZeroUsize,
    mut start: M,
    handler: Arc<H>,
    mut signal: watch::Receiver<Option<Deadline>>,
) -> Report
where
    M: FnMut(TcpStream) -> Option<Http> + Send + 'static,
    H: Fn(Exchange) -> F + Send + Sync + 'static,
    F: Future<Output = Result<(), Error>> + Send + 'static,
{
    let mut tasks = JoinSet::new();
    let mut report = Report::default();
    let mut pause: Option<tokio::time::Instant> = None;
    loop {
        let event = {
            let mut changed = pin!(signal.changed());
            let mut paused = pin!(pause.map(tokio::time::sleep_until));
            poll_fn(|cx| {
                if let Poll::Ready(changed) = changed.as_mut().poll(cx) {
                    return Poll::Ready(Event::Close(changed.is_ok()));
                }
                if let Poll::Ready(Some(ended)) = tasks.poll_join_next(cx) {
                    return Poll::Ready(Event::Ended(ended));
                }
                if paused
                    .as_mut()
                    .as_pin_mut()
                    .is_some_and(|paused| paused.poll(cx).is_pending())
                {
                    return Poll::Pending;
                }
                if tasks.len() < connections_max.get()
                    && let Poll::Ready(accepted) = listener.poll_accept(cx)
                {
                    return Poll::Ready(Event::Accepted(accepted));
                }
                Poll::Pending
            })
            .await
        };
        pause = None;
        match event {
            Event::Close(true) => {
                if signal.borrow().is_some() {
                    break;
                }
            }
            // A dropped server aborts this task: its tasks abort with the set.
            Event::Close(false) => return report,
            Event::Ended(ended) => record(&mut report, ended),
            Event::Accepted(Ok((stream, _))) => match start(stream) {
                Some(connection) => {
                    report.accepted = report.accepted.saturating_add(1);
                    tasks.spawn(run(connection, Arc::clone(&handler), signal.clone()));
                }
                None => report.refused = report.refused.saturating_add(1),
            },
            Event::Accepted(Err(_)) => {
                report.refused = report.refused.saturating_add(1);
                pause = tokio::time::Instant::now().checked_add(ACCEPT_PAUSE);
            }
        }
    }
    // No more accepts: the listener closes, and each connection saw the signal in its wait. Each
    // connection ends by the deadline, after its handlers.
    drop(listener);
    while let Some(ended) = tasks.join_next().await {
        record(&mut report, ended);
    }
    report
}

/// What the task of a connection waits for.
enum Next {
    Request(Result<Option<Exchange>, Error>),
    Handled(Result<Result<(), Error>, JoinError>),
    /// The signal changed: the deadline of the close, or `None` when its server dropped.
    Close(Option<Deadline>),
}

/// How the task of a connection ended.
enum Ended {
    /// The connection and each of its handlers ended with no error.
    Served,
    /// The connection or a handler ended with an error, or a handler panicked.
    Failed,
    /// The deadline of the close of the server came first.
    Aborted,
}

/// Serves `connection` until the deadline of the close of the server. At that deadline, the
/// connection drops with its HTTP/1.1 handler, and each HTTP/2 handler aborts. The task ends
/// after each handler ended, so no handler outlives the close.
async fn run<H, F>(connection: Http, handler: Arc<H>, signal: watch::Receiver<Option<Deadline>>) -> Ended
where
    H: Fn(Exchange) -> F,
    F: Future<Output = Result<(), Error>> + Send + 'static,
{
    let mut handlers = JoinSet::new();
    let served = {
        let mut served = pin!(serve(connection, handler, signal.clone(), &mut handlers));
        let mut expired = pin!(expiry(signal));
        poll_fn(|cx| {
            if let Poll::Ready(clean) = served.as_mut().poll(cx) {
                return Poll::Ready(Some(clean));
            }
            expired.as_mut().poll(cx).map(|()| None)
        })
        .await
    };
    match served {
        Some(true) => Ended::Served,
        Some(false) => Ended::Failed,
        None => {
            handlers.abort_all();
            while handlers.join_next().await.is_some() {}
            Ended::Aborted
        }
    }
}

/// Waits for the deadline of the close of the server, which `signal` gives. A server that drops
/// gives no deadline: its accept task then aborts this task.
async fn expiry(mut signal: watch::Receiver<Option<Deadline>>) {
    let deadline = signal
        .wait_for(Option::is_some)
        .await
        .ok()
        .and_then(|deadline| *deadline);
    match deadline {
        Some(deadline) => tokio::time::sleep_until(Clock.tokio(deadline)).await,
        None => core::future::pending().await,
    }
}

/// Serves `connection`: it runs `handler` for each request, and then drives the rest of the
/// connection. Each HTTP/2 handler is a task of `handlers`. The close of the server,
/// which `signal` gives, starts its shutdown. Gives whether the connection and each handler ended
/// with no error.
async fn serve<H, F>(
    mut connection: Http,
    handler: Arc<H>,
    mut signal: watch::Receiver<Option<Deadline>>,
    handlers: &mut JoinSet<Result<(), Error>>,
) -> bool
where
    H: Fn(Exchange) -> F,
    F: Future<Output = Result<(), Error>> + Send + 'static,
{
    let (mut failed, mut closing) = (false, false);
    loop {
        let next = {
            let mut request = pin!(connection.request());
            let mut changed = pin!(closed(&mut signal));
            poll_fn(|cx| {
                if !closing && let Poll::Ready(deadline) = changed.as_mut().poll(cx) {
                    return Poll::Ready(Next::Close(deadline));
                }
                if let Poll::Ready(Some(handled)) = handlers.poll_join_next(cx) {
                    return Poll::Ready(Next::Handled(handled));
                }
                request.as_mut().poll(cx).map(Next::Request)
            })
            .await
        };
        match next {
            Next::Close(deadline) => {
                closing = true;
                shutdown(&connection, deadline);
            }
            Next::Handled(handled) => failed |= !matches!(handled, Ok(Ok(()))),
            Next::Request(Ok(Some(exchange))) if exchange.head().version() == Version::Http2 => {
                handlers.spawn(handler(exchange));
            }
            Next::Request(Ok(Some(exchange))) => {
                // An HTTP/1.1 handler runs in this task, and the close of the server reaches it.
                let mut handled = pin!(handler(exchange));
                let mut changed = pin!(closed(&mut signal));
                let handled = poll_fn(|cx| {
                    if !closing && let Poll::Ready(deadline) = changed.as_mut().poll(cx) {
                        closing = true;
                        shutdown(&connection, deadline);
                    }
                    handled.as_mut().poll(cx)
                })
                .await;
                failed |= handled.is_err();
            }
            Next::Request(Ok(None)) => break,
            Next::Request(Err(_)) => {
                failed = true;
                break;
            }
        }
    }
    // The connection takes no more requests: each handler ends, and then the connection releases.
    while let Some(handled) = handlers.join_next().await {
        failed |= !matches!(handled, Ok(Ok(())));
    }
    let closed = connection.close().await;
    !failed && closed.is_ok_and(|closed| closed.result.is_ok())
}

/// The deadline of the close of the server, when `signal` changes: `None` when the server dropped
/// its signal.
async fn closed(signal: &mut watch::Receiver<Option<Deadline>>) -> Option<Deadline> {
    signal.changed().await.ok().and_then(|()| *signal.borrow())
}

/// Starts the shutdown of `connection` at the close of the server, with its `deadline`: `None`
/// when the server dropped its signal, which then aborts the task.
fn shutdown(connection: &Http, deadline: Option<Deadline>) {
    if let Some(deadline) = deadline {
        // A connection that ended refuses the shutdown, and its next request gives the end.
        let _refused = connection.shutdown(deadline);
    }
}

/// Adds the end of a connection task to `report`. A task that panicked failed.
fn record(report: &mut Report, ended: Result<Ended, JoinError>) {
    match ended {
        Ok(Ended::Served) => {}
        Ok(Ended::Aborted) => report.aborted = report.aborted.saturating_add(1),
        Ok(Ended::Failed) | Err(_) => report.failed = report.failed.saturating_add(1),
    }
}
