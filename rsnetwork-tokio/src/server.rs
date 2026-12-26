//! The server on Tokio: the calls of [`rsnetwork::server::Http`], each of which awaits the
//! progress that it needs, and a [`Server`] that accepts connections and owns their tasks. The
//! calls are those of [`rsnetwork::bind::server`] on the Tokio [`Socket`]. A server can also serve
//! HTTP/3 on a QUIC endpoint with the same handler, and then advertises it.

use core::future::poll_fn;
use core::num::NonZeroUsize;
use core::pin::pin;
use core::task::{Poll, ready};
use core::time::Duration;
use std::io;
use std::panic;
use std::sync::Arc;

use rsnetwork::bind::server::{First, Polled};
use rsnetwork::capacity::Budget;
use rsnetwork::drive::Error;
use rsnetwork::message::Version;
use rsnetwork::server::{AltSvc, Http as Core};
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

/// One exchange of a server connection over TCP: a request and its response, on one stream.
///
/// It has the calls of [`rsnetwork::server::Http`] for its stream, with its rules: a delivery
/// goes on after the handler finished its response. An exchange that drops ends its handler: a
/// response that is not finished is cancelled, so the client sees it incomplete.
pub type StreamExchange = rsnetwork::bind::server::Exchange<Socket<Core>>;

/// One exchange of a [`Server`], which its handler serves: HTTP/1.1 or HTTP/2 over TCP, or
/// HTTP/3 over QUIC. Each call has the rules of the exchange of its version.
#[cfg(any(
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
    all(target_os = "macos", target_arch = "aarch64")
))]
pub type Exchange = rsnetwork::bind::quic::http3::Any<Socket<Core>, crate::udp::Udp>;

/// One exchange of a [`Server`], which its handler serves: HTTP/1.1 or HTTP/2 over TCP.
#[cfg(not(any(
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
    all(target_os = "macos", target_arch = "aarch64")
)))]
pub type Exchange = StreamExchange;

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

/// The exchange of `exchange` for the handler of a server.
fn any(exchange: StreamExchange) -> Exchange {
    cfg_select! {
        any(
            all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
            all(target_os = "macos", target_arch = "aarch64")
        ) => Exchange::Stream(exchange),
        _ => exchange,
    }
}

/// A server connection that the tasks of a [`Server`] serve: over TCP, or over QUIC.
trait Serves: Send + 'static {
    /// The next request, or `None` when the connection takes no more requests.
    fn next(&mut self) -> impl Future<Output = Result<Option<Exchange>, Error>> + Send;

    /// The budget that pays for the first polls of the handlers.
    fn budget(&self) -> Budget;

    /// Starts the shutdown with `deadline`. A connection that ended refuses it.
    fn shutdown(&self, deadline: Deadline);

    /// Advertises the HTTP/3 endpoint `alt_svc` on each later response.
    fn advertise(&self, alt_svc: Option<AltSvc>);

    /// Ends the connection, and gives whether it ended with no error.
    fn end(self) -> impl Future<Output = bool> + Send;
}

impl Serves for Http {
    async fn next(&mut self) -> Result<Option<Exchange>, Error> {
        Ok(self.request().await?.map(any))
    }

    fn budget(&self) -> Budget {
        Self::budget(self).clone()
    }

    fn shutdown(&self, deadline: Deadline) {
        // A connection that ended refuses the shutdown, and its next request gives the end.
        let _refused = Self::shutdown(self, deadline);
    }

    fn advertise(&self, alt_svc: Option<AltSvc>) {
        Self::advertise(self, alt_svc);
    }

    async fn end(self) -> bool {
        self.close().await.is_ok_and(|closed| closed.result.is_ok())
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
    task: Option<JoinHandle<Report>>,
    close: watch::Sender<Option<Deadline>>,
    /// The HTTP/3 endpoint that each response over TCP advertises. Where QUIC has no binding, the
    /// sender drops at once, so no response advertises.
    #[cfg(any(
        all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
        all(target_os = "macos", target_arch = "aarch64")
    ))]
    advert: Arc<watch::Sender<Option<AltSvc>>>,
    /// The accept task of HTTP/3, and its endpoint, which the close of the server closes.
    #[cfg(any(
        all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
        all(target_os = "macos", target_arch = "aarch64")
    ))]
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
        let advert = Arc::new(watch::Sender::new(None));
        // The connection of an accepted socket, or `None` when `make` or the socket refused.
        let start = move |stream| {
            let mut connection = Http::new(make().ok()?, stream, pools.clone()).ok()?;
            connection.own_io();
            Some(connection)
        };
        let signals = (signal, advert.subscribe());
        let task = tokio::spawn(accept(listener, connections_max, start, Arc::new(handler), signals));
        Self {
            task: Some(task),
            close,
            #[cfg(any(
                all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
                all(target_os = "macos", target_arch = "aarch64")
            ))]
            advert,
            #[cfg(any(
                all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
                all(target_os = "macos", target_arch = "aarch64")
            ))]
            http3: None,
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
        let report = match joined {
            Ok(report) => report,
            Err(error) => panic::resume_unwind(error.into_panic()),
        };
        cfg_select! {
            any(
                all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
                all(target_os = "macos", target_arch = "aarch64")
            ) => self.close_http3(report).await,
            _ => report,
        }
    }

    /// Joins the HTTP/3 accept task of the close, closes its endpoint after each connection
    /// drained, and adds its counts to `report`.
    #[cfg(any(
        all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
        all(target_os = "macos", target_arch = "aarch64")
    ))]
    async fn close_http3(&mut self, report: Report) -> Report {
        let Some((task, endpoint)) = &mut self.http3 else {
            return report;
        };
        let quic = match task.await {
            Ok(report) => report,
            Err(error) => panic::resume_unwind(error.into_panic()),
        };
        // Each connection drained: the close ends the driver of the endpoint.
        let _closed = endpoint.close(rsnetwork::h3::Code::NoError as u64).await;
        self.http3 = None;
        Report {
            accepted: report.accepted.saturating_add(quic.accepted),
            refused: report.refused.saturating_add(quic.refused),
            failed: report.failed.saturating_add(quic.failed),
            aborted: report.aborted.saturating_add(quic.aborted),
        }
    }

    /// Serves HTTP/3 on `endpoint`, an endpoint that [`Endpoint::http3_server`] made, with
    /// `handler`, under the rules of [`serve`](Self::serve) for the handlers of HTTP/2.
    /// Then each later HTTP/1.1 and HTTP/2 response of the server advertises the endpoint in its
    /// `alt-svc` field, with `max_age`, until the endpoint ends. The close of the server drains the
    /// connections of the endpoint too, and closes it.
    ///
    /// [`Endpoint::http3_server`]: crate::quic::Endpoint::http3_server
    #[cfg(any(
        all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
        all(target_os = "macos", target_arch = "aarch64")
    ))]
    pub fn serve_http3<H, F>(&mut self, endpoint: crate::quic::Endpoint, max_age: Duration, handler: H)
    where
        H: Fn(Exchange) -> F + Send + Sync + 'static,
        F: Future<Output = Result<(), Error>> + Send + 'static,
    {
        let advert = Arc::clone(&self.advert);
        let task = tokio::spawn(accept_http3(
            endpoint.clone(),
            Arc::new(handler),
            self.close.subscribe(),
            advert,
        ));
        // The endpoint accepts now: the responses over TCP advertise it from here.
        self.advert.send_replace(Some(AltSvc {
            port: endpoint.local_addr().port(),
            max_age,
        }));
        self.http3 = Some((task, endpoint));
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
    (mut signal, advert): (watch::Receiver<Option<Deadline>>, watch::Receiver<Option<AltSvc>>),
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
                    tasks.spawn(run(connection, Arc::clone(&handler), signal.clone(), advert.clone()));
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
enum Next<F: Future> {
    /// The handler of a request of HTTP/2 or HTTP/3 had its first poll.
    Polled(Polled<F, Exchange>),
    /// A request of HTTP/1.1, or the end of the requests.
    Request(Result<Option<Exchange>, Error>),
    /// The signal changed: the deadline of the close, or `None` when its server dropped.
    Close(Option<Deadline>),
    /// The HTTP/3 endpoint to advertise changed to this one, or `None` when the server dropped.
    Advert(Option<AltSvc>),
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
async fn run<C, H, F>(
    connection: C,
    handler: Arc<H>,
    signal: watch::Receiver<Option<Deadline>>,
    advert: watch::Receiver<Option<AltSvc>>,
) -> Ended
where
    C: Serves,
    H: Fn(Exchange) -> F,
    F: Future<Output = Result<(), Error>> + Send + 'static,
{
    let mut handlers = JoinSet::new();
    let served = {
        let mut served = pin!(serve(connection, handler, (signal.clone(), advert), &mut handlers));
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
/// connection. The first poll of each HTTP/2 and HTTP/3 handler runs here, and a handler that
/// waits is a task of `handlers`. The close of the server,
/// which `signal` gives, starts its shutdown. Gives whether the connection and each handler ended
/// with no error.
async fn serve<C, H, F>(
    mut connection: C,
    handler: Arc<H>,
    (mut signal, mut advert): (watch::Receiver<Option<Deadline>>, watch::Receiver<Option<AltSvc>>),
    handlers: &mut JoinSet<Result<(), Error>>,
) -> bool
where
    C: Serves,
    H: Fn(Exchange) -> F,
    F: Future<Output = Result<(), Error>> + Send + 'static,
{
    let (mut failed, mut closing) = (false, false);
    let mut first = First::new(&connection.budget());
    // The server keeps the sender of `advert` until its tasks end. A server that dropped stops
    // the advertisement.
    let mut advertising = true;
    connection.advertise(*advert.borrow_and_update());
    // The waits for the close and for the advertisement last across the loop, so a request adds
    // no wait of its own.
    let mut changed = pin!(closed(&mut signal));
    let mut advertised = pin!(advertisement(advert));
    loop {
        // An ended handler leaves the set here, so its end adds no turn of the loop.
        while let Some(handled) = handlers.try_join_next() {
            failed |= !matches!(handled, Ok(Ok(())));
        }
        let next = {
            let mut request = pin!(connection.next());
            poll_fn(|cx| {
                if !closing && let Poll::Ready(deadline) = changed.as_mut().poll(cx) {
                    return Poll::Ready(Next::Close(deadline));
                }
                if advertising && let Poll::Ready((advert, changed)) = advertised.as_mut().poll(cx) {
                    advertising = changed.is_some();
                    if advertising {
                        advertised.set(advertisement(advert));
                    }
                    return Poll::Ready(Next::Advert(changed.flatten()));
                }
                ready!(first.pace(cx));
                Poll::Ready(match request.as_mut().poll(cx) {
                    Poll::Ready(Ok(Some(exchange)))
                        if !matches!(exchange.head().version(), Version::Http10 | Version::Http11) =>
                    {
                        Next::Polled(first.poll(cx, &mut &*handler, exchange))
                    }
                    Poll::Ready(request) => Next::Request(request),
                    Poll::Pending => {
                        // A connection that waits holds no place for a handler.
                        first.rest();
                        return Poll::Pending;
                    }
                })
            })
            .await
        };
        match next {
            Next::Close(deadline) => {
                closing = true;
                shutdown(&connection, deadline);
            }
            Next::Advert(alt_svc) => connection.advertise(alt_svc),
            // A handler that completes in its first poll needs no task.
            Next::Polled(Polled::Done(handled)) => failed |= handled.is_err(),
            Next::Polled(Polled::Panicked) => failed = true,
            Next::Polled(Polled::Waiting(waiting)) => drop(handlers.spawn(waiting)),
            // With no place, the handler starts in its task.
            Next::Polled(Polled::Refused(exchange)) => drop(handlers.spawn(handler(exchange))),
            Next::Request(Ok(Some(exchange))) => {
                // An HTTP/1.1 handler runs in this task, and the close of the server reaches it.
                let mut handled = pin!(handler(exchange));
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
    !failed & connection.end().await
}

/// The next advertisement of `advert`, with the receiver for the wait after it: `None` when the
/// server dropped its sender.
async fn advertisement(
    mut advert: watch::Receiver<Option<AltSvc>>,
) -> (watch::Receiver<Option<AltSvc>>, Option<Option<AltSvc>>) {
    let changed = advert.changed().await.ok().map(|()| *advert.borrow_and_update());
    (advert, changed)
}

/// The deadline of the close of the server, when `signal` changes: `None` when the server dropped
/// its signal.
async fn closed(signal: &mut watch::Receiver<Option<Deadline>>) -> Option<Deadline> {
    signal.changed().await.ok().and_then(|()| *signal.borrow())
}

/// Starts the shutdown of `connection` at the close of the server, with its `deadline`: `None`
/// when the server dropped its signal, which then aborts the task.
fn shutdown(connection: &impl Serves, deadline: Option<Deadline>) {
    if let Some(deadline) = deadline {
        connection.shutdown(deadline);
    }
}

#[cfg(any(
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
    all(target_os = "macos", target_arch = "aarch64")
))]
impl Serves for crate::quic::Http3 {
    async fn next(&mut self) -> Result<Option<Exchange>, Error> {
        Ok(self.request().await?.map(Exchange::Quic))
    }

    fn budget(&self) -> Budget {
        Self::budget(self)
    }

    fn shutdown(&self, deadline: Deadline) {
        // A connection that ended refuses the shutdown, and its next request gives the end.
        let _refused = Self::shutdown(self, deadline);
    }

    /// HTTP/3 advertises nothing: the client is on the endpoint.
    fn advertise(&self, _: Option<AltSvc>) {}

    async fn end(self) -> bool {
        self.close().await.is_ok_and(|closed| closed.result.is_ok())
    }
}

/// An event of the HTTP/3 accept task.
#[cfg(any(
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
    all(target_os = "macos", target_arch = "aarch64")
))]
enum Arrival {
    Accepted(Result<crate::quic::Http3, Error>),
    Ended(Result<Ended, JoinError>),
    /// The signal changed, or its server dropped (`false`).
    Close(bool),
}

/// Accepts the HTTP/3 connections of `endpoint` until the close of the server, and then drains
/// and joins them. When the accepts end, the server advertises the endpoint no more.
#[cfg(any(
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
    all(target_os = "macos", target_arch = "aarch64")
))]
async fn accept_http3<H, F>(
    endpoint: crate::quic::Endpoint,
    handler: Arc<H>,
    mut signal: watch::Receiver<Option<Deadline>>,
    advert: Arc<watch::Sender<Option<AltSvc>>>,
) -> Report
where
    H: Fn(Exchange) -> F + Send + Sync + 'static,
    F: Future<Output = Result<(), Error>> + Send + 'static,
{
    let mut tasks = JoinSet::new();
    let mut report = Report::default();
    loop {
        let event = {
            let mut changed = pin!(signal.changed());
            let mut accepted = pin!(endpoint.accept_http3());
            poll_fn(|cx| {
                if let Poll::Ready(changed) = changed.as_mut().poll(cx) {
                    return Poll::Ready(Arrival::Close(changed.is_ok()));
                }
                if let Poll::Ready(Some(ended)) = tasks.poll_join_next(cx) {
                    return Poll::Ready(Arrival::Ended(ended));
                }
                accepted.as_mut().poll(cx).map(Arrival::Accepted)
            })
            .await
        };
        match event {
            Arrival::Close(true) => {
                if signal.borrow().is_some() {
                    break;
                }
            }
            // A dropped server aborts this task: its tasks abort with the set.
            Arrival::Close(false) => return report,
            Arrival::Ended(ended) => record(&mut report, ended),
            Arrival::Accepted(Ok(connection)) => {
                report.accepted = report.accepted.saturating_add(1);
                let run = run(connection, Arc::clone(&handler), signal.clone(), advert.subscribe());
                tasks.spawn(run);
            }
            // The endpoint ended, and takes no more connections.
            Arrival::Accepted(Err(_)) => {
                report.refused = report.refused.saturating_add(1);
                break;
            }
        }
    }
    advert.send_replace(None);
    while let Some(ended) = tasks.join_next().await {
        record(&mut report, ended);
    }
    report
}

/// Adds the end of a connection task to `report`. A task that panicked failed.
fn record(report: &mut Report, ended: Result<Ended, JoinError>) {
    match ended {
        Ok(Ended::Served) => {}
        Ok(Ended::Aborted) => report.aborted = report.aborted.saturating_add(1),
        Ok(Ended::Failed) | Err(_) => report.failed = report.failed.saturating_add(1),
    }
}
