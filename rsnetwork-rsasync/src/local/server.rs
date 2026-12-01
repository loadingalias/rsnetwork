//! The server on the local workers: the calls of [`rsnetwork::server::Http`], each of which awaits
//! the progress that it needs, and a [`Server`] with one listener on each worker.

use core::cell::{Cell, RefCell};
use core::future::poll_fn;
use core::mem::DropGuard;
use core::net::SocketAddr;
use core::num::NonZeroUsize;
use core::pin::{Pin, pin};
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::io;
use std::rc::Rc;
use std::sync::{Arc, Mutex, PoisonError};

use rsasync::driver::TcpOptions;
use rsasync::local::{TcpListener, TcpStream};
use rsasync::runtime::{GroupError, Handle, WorkerId};
use rsasync::task::{CancelHandle, JoinHandle, Outcome as TaskOutcome, spawn_local};
use rsnetwork::body::{Collect, Outcome, Part, Read};
use rsnetwork::buffer::{BufferMut, Lease, WriteLoan};
use rsnetwork::drive::{Error, Kind};
use rsnetwork::host::{Io as _, Pools, Wait};
use rsnetwork::message::{RequestHead, Stream};
use rsnetwork::priority::Priority;
use rsnetwork::server::{Closed, Delivery, Http as Core, Response};
use rsnetwork::time::Deadline;
use rsnetwork::tls::{ExportError, Negotiated};
use rsnetwork::value::Field;

use super::shared::Shared;
use super::socket;

#[cfg(feature = "http")]
mod http;
#[cfg(feature = "http")]
pub use http::Incoming;
#[cfg(feature = "tower")]
mod tower;
use crate::{Clock, Step, queued};
#[cfg(feature = "tower")]
pub use tower::TowerReader;

/// The refusal of a call after the connection ended.
const ENDED: Error = Error::new(Kind::Misuse, "the connection ended");

/// One server connection on a TCP stream of the local worker of this thread, for HTTP/1.1.
///
/// It has the calls of [`rsnetwork::server::Http`], with its rules. [`request`](Self::request)
/// gives each request on its own [`Exchange`]. The next request comes after the exchange before
/// it dropped and the stream accepted its response. The handles share the connection with no
/// lock and no atomic change: they stay on this worker.
///
/// A connection needs [`close`](Self::close): when its last handle drops before its release, it
/// resets.
#[derive(Debug)]
pub struct Http {
    shared: Rc<Shared<Core>>,
}

impl Http {
    /// Binds `server`, a server of the core made with [`Clock::domain`], to `stream`, an accepted
    /// TCP stream of this worker. `pools` give the regions that TLS seals its records into.
    /// Refuses with the error of the stream, as [`Socket::new`](super::Socket::new) does.
    pub fn new(server: Core, stream: TcpStream, pools: Pools) -> io::Result<Self> {
        Ok(Self {
            shared: Rc::new(Shared::new(server, stream, pools)?),
        })
    }

    /// Gives the next request on its own exchange when it arrives, or `None` when the connection
    /// takes no more requests: the client closed, the connection closes, or it ended. Refuses as
    /// [`Http::request`](rsnetwork::server::Http::request) does.
    pub async fn request(&mut self) -> Result<Option<Exchange>, Error> {
        let request = self.shared.until(|server, now| {
            Ok(match server.request(now)? {
                Some(request) => Some(Some(request)),
                None if matches!(server.wait(), Wait::Linger { .. } | Wait::Ended(_)) => Some(None),
                None => None,
            })
        });
        let request = request.await?.flatten();
        Ok(request.map(|(stream, head)| Exchange {
            shared: Rc::clone(&self.shared),
            stream,
            head,
            end: None,
            regions: 0,
        }))
    }

    /// Closes the connection with `deadline`, as
    /// [`Http::shutdown`](rsnetwork::server::Http::shutdown) does: it drains the exchange in
    /// flight, and tells the client which requests the server did not process.
    pub fn shutdown(&self, deadline: Deadline) -> Result<(), Error> {
        self.shared.change(|server| server.shutdown(deadline, Clock.now()))
    }

    /// Ends the connection, and drives it until its release: the delivery of each response, the
    /// close, and the linger. The client learns which later requests the server did not process,
    /// as [`shutdown`](Self::shutdown) says. The drain waits for the exchange in flight, so drop
    /// or finish it first. The delivery and the linger bound the close, and a close of the
    /// [`Server`] adds its deadline. Then it closes the stream. Gives the end of the connection.
    pub async fn close(self) -> Result<Closed, Error> {
        self.shared
            .change(|server| server.shutdown(Clock.deadline(Duration::MAX), Clock.now()))?;
        // Each call gives the time to the server, so its linger and its deadlines end.
        let released = self.shared.until(|server, now| {
            server.request(now)?;
            Ok(server.release())
        });
        let closed = released.await?.ok_or(ENDED)?;
        self.shared.close().await?;
        Ok(closed)
    }
}

/// One exchange of a server connection: a request and its response.
///
/// It has the calls of [`rsnetwork::server::Http`] for its stream, with its rules: a delivery
/// goes on after the handler finished its response. Each call awaits its own progress, and a
/// future that you drop changes nothing. An exchange that drops ends its handler, as
/// [`Http::close`](rsnetwork::server::Http::close) says: a response that is not finished is
/// cancelled, so the client sees it incomplete.
#[derive(Debug)]
pub struct Exchange {
    shared: Rc<Shared<Core>>,
    stream: Stream,
    head: RequestHead,
    /// The outcome of the request body, after the read that gave it.
    end: Option<Outcome>,
    /// The regions that the response loop of a mounted handler sent, which pace its yields.
    regions: u32,
}

impl Exchange {
    /// The head of the request.
    pub fn head(&self) -> &RequestHead {
        &self.head
    }

    /// Sends the head of `response`. It waits while the stream holds the heads before. Send a
    /// body with [`write`](Self::write), and end it with [`finish`](Self::finish).
    pub async fn respond(&mut self, response: &Response<'_>) -> Result<(), Error> {
        let stream = self.stream;
        let responded = self
            .shared
            .until(|server, now| Ok(server.respond(stream, response, now)?.then_some(())));
        responded.await?.ok_or(ENDED)
    }

    /// Sends a streaming head, as
    /// [`Http::respond_streaming`](rsnetwork::server::Http::respond_streaming) does: on HTTP/1.1,
    /// only chunked framing carries trailers.
    pub async fn respond_streaming(&mut self, response: &Response<'_>) -> Result<(), Error> {
        let stream = self.stream;
        let responded = self
            .shared
            .until(|server, now| Ok(server.respond_streaming(stream, response, now)?.then_some(())));
        responded.await?.ok_or(ENDED)
    }

    /// Queues `data` as the next bytes of the response body, with no copy. It waits while the
    /// output has no room for it.
    pub async fn write(&mut self, data: &Lease) -> Result<(), Error> {
        let stream = self.stream;
        let written = self.shared.until(|server, now| queued(server.write(stream, data, now)));
        written.await?.ok_or(ENDED)
    }

    /// Ends the response body: the handler is complete, and [`delivery`](Self::delivery) tracks
    /// the rest. It waits while the output has no room.
    pub async fn finish(&mut self) -> Result<(), Error> {
        let stream = self.stream;
        let finished = self.shared.until(|server, now| queued(server.finish(stream, now)));
        finished.await?.ok_or(ENDED)
    }

    /// Ends the response body with `trailers`, as [`finish`](Self::finish) does. On HTTP/1.1,
    /// only a chunked body carries them.
    pub async fn finish_with_trailers(&mut self, trailers: &[Field<'_>]) -> Result<(), Error> {
        let stream = self.stream;
        let finished = self
            .shared
            .until(|server, now| Ok(server.finish_with_trailers(stream, trailers, now)?.then_some(())));
        finished.await?.ok_or(ENDED)
    }

    /// Gives the next part of the request body as a view of its received region, with no copy,
    /// or its end with its outcome.
    pub async fn next(&mut self) -> Result<Part, Error> {
        let stream = self.stream;
        let part = self.shared.until(|server, now| server.next(stream, now));
        part.await?.ok_or(ENDED)
    }

    /// Copies the next bytes of the request body into the free capacity of `region`, or gives
    /// its outcome after its last byte. It waits until a byte arrives, so it never gives
    /// [`Read::Wait`].
    pub async fn read_into<B: BufferMut>(&mut self, region: &mut WriteLoan<B>) -> Result<Read<'_>, Error> {
        let (stream, end) = (self.stream, &mut self.end);
        let step = self.shared.until(|server, now| {
            let read = server.read_into(stream, now, region)?;
            if let Read::Done(outcome) = read {
                *end = Some(outcome.clone());
            }
            Ok(Step::of(&read))
        });
        Ok(match step.await?.ok_or(ENDED)? {
            Step::Bytes(count) => Read::Bytes(count),
            Step::Full => Read::Full,
            Step::Done => Read::Done(self.end.as_ref().expect("the read that ended kept the outcome")),
        })
    }

    /// Collects the request body into `region`, whose free capacity bounds it. It waits until the
    /// body ends or no longer fits, so it never gives [`Collect::More`].
    pub async fn collect<B: BufferMut>(&mut self, region: &mut WriteLoan<B>) -> Result<Collect, Error> {
        let stream = self.stream;
        let collected = self.shared.until(|server, now| {
            Ok(match server.collect(stream, now, region)? {
                Collect::More => None,
                collect => Some(collect),
            })
        });
        collected.await?.ok_or(ENDED)
    }

    /// Cancels the exchange, as [`Http::cancel`](rsnetwork::server::Http::cancel) does: the
    /// client sees an incomplete response, never a complete one.
    pub fn cancel(&mut self) {
        let stream = self.stream;
        self.shared.change(|server| server.cancel(stream));
    }

    /// Gives the response the priority `priority`, as
    /// [`Http::prioritize`](rsnetwork::server::Http::prioritize) does.
    pub fn prioritize(&mut self, priority: Priority) {
        let stream = self.stream;
        self.shared.change(|server| server.prioritize(stream, priority));
    }

    /// How much of the response the stream accepted, or `None` before the response.
    pub fn delivery(&self) -> Option<Delivery> {
        self.shared.look(|server| server.delivery(self.stream))
    }

    /// Gives `read` what the TLS handshake negotiated, or `None` over TCP, and gives what `read`
    /// gives. `read` must not call the connection or one of its exchanges.
    pub fn negotiated<T>(&self, read: impl FnOnce(Option<Negotiated<'_>>) -> T) -> T {
        self.shared.look(|server| read(server.negotiated()))
    }

    /// Derives `output.len()` bytes of keying material with `label` and `context` from the regular
    /// exporter of the connection of the exchange, as
    /// [`Http::export`](rsnetwork::server::Http::export) does.
    pub fn export(&self, label: &[u8], context: &[u8], output: &mut [u8]) -> Result<(), ExportError> {
        self.shared.look(|server| server.export(label, context, output))
    }
}

impl Drop for Exchange {
    fn drop(&mut self) {
        let stream = self.stream;
        self.shared.change(|server| server.close(stream));
    }
}

/// How a [`Server`] gives its connections to the workers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Topology {
    /// One listener on each of `workers` local workers, in one reuse-port group: the kernel
    /// spreads the connections, and each one stays on the worker that accepted it.
    ListenerGroup {
        /// The workers, each with its own listener.
        workers: u32,
    },
}

/// What the close of a [`Server`] reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Report {
    /// How the server gave its connections to the workers.
    pub topology: Topology,
    /// The connections that the server accepted and served.
    pub accepted: u64,
    /// The accepts that failed, or whose connection could not start: the listener refused, the
    /// stream could not be set up, or `make` refused, for example with [`Kind::Overload`].
    pub refused: u64,
    /// The connections that ended with an error, or whose handler gave an error.
    pub failed: u64,
    /// The connections whose task the close stopped at its deadline.
    pub aborted: u64,
}

/// A server on the local workers of a runtime: one listener on each worker, in one reuse-port
/// group. Each worker accepts its connections, drives each one in a task of its own, and runs
/// the handler once for each request in that task. So a connection, and each future of its
/// handler, stays on the worker that accepted it, and a handler can hold `!Send` state.
///
/// The server owns each task that it spawns: the accept task of each worker, and one task for
/// each connection, at most `connections_max` at a time on each worker.
/// [`close`](Self::close) stops the accepts, drains each connection, and joins each task. A
/// server that drops before its close cancels each task, and each connection resets.
#[derive(Debug)]
pub struct Server {
    local_addr: SocketAddr,
    topology: Topology,
    tasks: Vec<JoinHandle<Counts>>,
    signal: Arc<Signal>,
}

/// The counts of one worker.
#[derive(Clone, Copy, Debug, Default)]
struct Counts {
    accepted: u64,
    refused: u64,
    failed: u64,
    aborted: u64,
}

impl Server {
    /// Binds one listener on each local worker of the runtime of `handle`, at `address`, and
    /// serves the connections of each one on its worker, at most `connections_max` at a time on
    /// each worker. A connection over that waits in the backlog of its listener.
    ///
    /// For each accepted stream, `make` gives a server of the core, made with [`Clock::domain`].
    /// Each connection seals its TLS records into slots of `pools`. Then `handler` serves each
    /// request on its [`Exchange`], on the worker of the connection, and the connection drives
    /// the rest of its delivery after the exchange drops. Each worker has its own copy of `make`
    /// and of `handler`.
    ///
    /// Refuses with the [`GroupError`] of the bind: each listener that bound closed before the
    /// error.
    pub async fn serve<M, H, F>(
        handle: &mut Handle,
        address: SocketAddr,
        connections_max: NonZeroUsize,
        pools: Pools,
        make: M,
        handler: H,
    ) -> Result<Self, GroupError>
    where
        M: Fn() -> Result<Core, Error> + Clone + Send + 'static,
        H: Fn(Exchange) -> F + Clone + Send + 'static,
        F: Future<Output = Result<(), Error>> + 'static,
    {
        let signal = Arc::new(Signal::new(handle.workers()));
        let serve = {
            let signal = Arc::clone(&signal);
            move |worker: WorkerId, listener: TcpListener| {
                accept(
                    listener,
                    connections_max,
                    (pools.clone(), make.clone()),
                    handler.clone(),
                    (Arc::clone(&signal), worker.index() as usize),
                )
            }
        };
        let group = handle.tcp_group(address, TcpOptions::default(), serve).await?;
        Ok(Self {
            local_addr: group.local_addr(),
            topology: Topology::ListenerGroup {
                workers: handle.workers(),
            },
            tasks: group.into_tasks(),
            signal,
        })
    }

    /// The address of each listener: with port 0, the port that the bind of worker 0 got.
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// How the server gives its connections to the workers.
    pub const fn topology(&self) -> Topology {
        self.topology
    }

    /// Closes the server: it stops the accepts, and each connection drains with `deadline`, as
    /// [`Http::shutdown`] says. Then it joins each task. At `deadline`, each connection that did
    /// not end drops with its handler, so it resets, and its task ends too. So when the close
    /// returns, no task of the server holds its state. Gives what the server did.
    pub async fn close(mut self, deadline: Deadline) -> Report {
        self.signal.close(deadline);
        let tasks = core::mem::take(&mut self.tasks);
        // A close that drops before it returns cancels each task, as a drop of the server does:
        // the drop of a join handle does not cancel its task.
        let cancels: Vec<CancelHandle> = tasks.iter().map(JoinHandle::cancel_handle).collect();
        let cancel = DropGuard::new(cancels, |cancels| cancels.iter().for_each(CancelHandle::cancel));
        let mut counts = Counts::default();
        for task in tasks {
            match task.join().await {
                TaskOutcome::Completed(worker) => counts.add(worker),
                // A worker that stopped first, for example at the shutdown of the runtime, dropped
                // its connections with their tasks.
                _ => counts.failed = counts.failed.saturating_add(1),
            }
        }
        // Each task ended: nothing to cancel.
        drop(DropGuard::dismiss(cancel));
        Report {
            topology: self.topology,
            accepted: counts.accepted,
            refused: counts.refused,
            failed: counts.failed,
            aborted: counts.aborted,
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        // The accept task of each worker owns the tasks of its connections, so they end with it.
        for task in &self.tasks {
            task.cancel_handle().cancel();
        }
    }
}

impl Counts {
    fn add(&mut self, other: Self) {
        self.accepted = self.accepted.saturating_add(other.accepted);
        self.refused = self.refused.saturating_add(other.refused);
        self.failed = self.failed.saturating_add(other.failed);
        self.aborted = self.aborted.saturating_add(other.aborted);
    }
}

/// The close of a [`Server`], which the accept task of each worker waits for: its deadline, once
/// it is set. Only the accept tasks wait on it, so it has one waker place for each worker, and the
/// connections of a worker wait on its [`Tally`] with no lock.
#[derive(Debug)]
struct Signal {
    state: Mutex<(Option<Deadline>, Vec<Option<Waker>>)>,
}

impl Signal {
    /// The close of a server on `workers` workers, with no deadline yet.
    fn new(workers: u32) -> Self {
        Self {
            state: Mutex::new((None, (0..workers).map(|_| None).collect())),
        }
    }

    /// Sets the deadline of the close, and wakes each wait.
    fn close(&self, deadline: Deadline) {
        let wakers = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.0 = Some(deadline);
            core::mem::take(&mut state.1)
        };
        wakers.into_iter().flatten().for_each(Waker::wake);
    }

    /// The deadline of the close, or `None` before it: then `cx`, the accept task of the worker
    /// with the index `worker`, wakes at the close.
    fn poll(&self, worker: usize, cx: &Context<'_>) -> Option<Deadline> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let (deadline, wakers) = &mut *state;
        if deadline.is_none() {
            wake_at(&mut wakers[worker], cx);
        }
        *deadline
    }
}

/// Keeps the waker of `cx` in `place`, with no clone when it holds that waker already.
fn wake_at(place: &mut Option<Waker>, cx: &Context<'_>) {
    match place {
        Some(waker) => waker.clone_from(cx.waker()),
        None => *place = Some(cx.waker().clone()),
    }
}

/// The connections of one worker that run, and the counts of those that ended.
#[derive(Default)]
struct Tally {
    /// The place of each connection that runs, at most `connections_max`.
    places: RefCell<Vec<Place>>,
    live: Cell<usize>,
    counts: Cell<Counts>,
    /// The accept task, which waits for a free place or for the last connection.
    waiter: Cell<Option<Waker>>,
    /// The deadline of the close of the server, which the accept task gives on.
    close: Cell<Option<Deadline>>,
}

/// The place of one connection that runs.
#[derive(Default)]
struct Place {
    /// The cancel of its task. The drop of a join handle does not cancel its task, so the accept
    /// task keeps it until the connection ends.
    task: Option<CancelHandle>,
    /// Its task, which the close of the server wakes.
    waker: Option<Waker>,
}

impl core::fmt::Debug for Tally {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Tally")
            .field("live", &self.live)
            .finish_non_exhaustive()
    }
}

impl Tally {
    /// A free place for a connection, or `None` when `connections_max` connections run.
    fn place(&self) -> Option<usize> {
        self.places.borrow().iter().position(|place| place.task.is_none())
    }

    /// Cancels the task of each connection that runs.
    fn cancel(&self) {
        self.places
            .borrow()
            .iter()
            .filter_map(|place| place.task.as_ref())
            .for_each(CancelHandle::cancel);
    }

    /// Gives `deadline`, the close of the server, to each connection, one time, and wakes each one.
    fn close(&self, deadline: Deadline) {
        if self.close.replace(Some(deadline)).is_some() {
            return;
        }
        let count = self.places.borrow().len();
        for place in 0..count {
            // The borrow ends before the wake.
            let waker = self.places.borrow_mut()[place].waker.take();
            if let Some(waker) = waker {
                waker.wake();
            }
        }
    }

    /// The deadline of the close of the server, or `None` before it: then `cx`, the task of the
    /// connection at `place`, wakes at the close.
    fn poll_close(&self, place: usize, cx: &Context<'_>) -> Option<Deadline> {
        let deadline = self.close.get();
        if deadline.is_none() {
            wake_at(&mut self.places.borrow_mut()[place].waker, cx);
        }
        deadline
    }

    /// Records the end of the connection at `place`, and wakes the accept task.
    fn end(&self, place: usize, ended: Ended) {
        if let Some(place) = self.places.borrow_mut().get_mut(place) {
            *place = Place::default();
        }
        let mut counts = self.counts.get();
        match ended {
            Ended::Served => {}
            Ended::Failed => counts.failed = counts.failed.saturating_add(1),
            Ended::Aborted => counts.aborted = counts.aborted.saturating_add(1),
        }
        self.counts.set(counts);
        self.live.set(self.live.get().saturating_sub(1));
        if let Some(waker) = self.waiter.take() {
            waker.wake();
        }
    }

    /// Makes `cx` wake at the end of the next connection.
    fn wait(&self, cx: &Context<'_>) {
        self.waiter.set(Some(cx.waker().clone()));
    }
}

/// How the task of a connection ended.
#[derive(Clone, Copy)]
enum Ended {
    /// The connection and its handlers ended with no error.
    Served,
    /// The connection or a handler ended with an error.
    Failed,
    /// The deadline of the close of the server came first, or the task was cancelled.
    Aborted,
}

/// What the accept task of a worker waits for.
enum Event {
    Accepted(io::Result<TcpStream>),
    /// The accept did not run: the listener refused it.
    Refused,
    Close,
}

/// Accepts the connections of `listener` on this worker, the worker with the index `worker`,
/// until the close, and then drains and joins them. It gives the close of `signal` to its
/// connections. Gives the counts of the worker.
async fn accept<M, H, F>(
    mut listener: TcpListener,
    connections_max: NonZeroUsize,
    (pools, make): (Pools, M),
    handler: H,
    (signal, worker): (Arc<Signal>, usize),
) -> Counts
where
    M: Fn() -> Result<Core, Error>,
    H: Fn(Exchange) -> F + Clone + 'static,
    F: Future<Output = Result<(), Error>> + 'static,
{
    let tally = Rc::new(Tally::default());
    let mut counts = Counts::default();
    let mut places = Vec::new();
    if places.try_reserve_exact(connections_max.get()).is_err() {
        counts.refused = counts.refused.saturating_add(1);
        return counts;
    }
    places.resize_with(connections_max.get(), Place::default);
    *tally.places.borrow_mut() = places;
    // A cancel of this task, as at the drop of the server, cancels the task of each connection.
    let tally = DropGuard::new(tally, |tally| tally.cancel());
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
                if let Some(deadline) = signal.poll(worker, cx) {
                    tally.close(deadline);
                    return Poll::Ready(Event::Close);
                }
                if tally.live.get() >= connections_max.get() {
                    tally.wait(cx);
                    return Poll::Pending;
                }
                accepted.as_mut().poll(cx)
            })
            .await
        };
        match event {
            Event::Close => break,
            Event::Refused | Event::Accepted(Err(_)) => counts.refused = counts.refused.saturating_add(1),
            Event::Accepted(Ok(stream)) => {
                let started = tally.place().and_then(|place| {
                    let server = make().ok()?;
                    let connection = Http::new(server, stream, pools.clone()).ok()?;
                    let task = run(connection, handler.clone(), (Rc::clone(&tally), place));
                    let task = spawn_local(task).ok()?;
                    tally.places.borrow_mut()[place].task = Some(task.cancel_handle());
                    Some(())
                });
                match started {
                    Some(()) => {
                        tally.live.set(tally.live.get().saturating_add(1));
                        counts.accepted = counts.accepted.saturating_add(1);
                    }
                    None => counts.refused = counts.refused.saturating_add(1),
                }
            }
        }
    }
    // No more accepts: the listener closes. Each connection ends by the deadline of the close,
    // after its handler. A listener that failed ends the accepts before the close, so the drain
    // gives the close on when it comes.
    if let Ok(close) = listener.close() {
        let _closed = close.await;
    }
    poll_fn(|cx| {
        if let Some(deadline) = signal.poll(worker, cx) {
            tally.close(deadline);
        }
        if tally.live.get() == 0 {
            return Poll::Ready(());
        }
        tally.wait(cx);
        Poll::Pending
    })
    .await;
    counts.add(tally.counts.get());
    counts
}

/// Serves `connection`, at `place` of `tally`, until the deadline of the close of the server. At
/// that deadline, the connection drops with its handler. The end goes to `tally`, also when the
/// task is cancelled.
async fn run<H, F>(connection: Http, handler: H, (tally, place): (Rc<Tally>, usize))
where
    H: Fn(Exchange) -> F,
    F: Future<Output = Result<(), Error>>,
{
    let ended = DropGuard::new((Cell::new(Ended::Aborted), tally), |(ended, tally)| {
        tally.end(place, ended.get());
    });
    let tally = &ended.1;
    let mut served = pin!(serve(connection, handler, (tally, place)));
    let mut expiry: Option<rsasync::timer::Timer> = None;
    let clean = poll_fn(|cx| {
        if let Poll::Ready(clean) = served.as_mut().poll(cx) {
            return Poll::Ready(Some(clean));
        }
        let Some(deadline) = tally.poll_close(place, cx) else {
            return Poll::Pending;
        };
        // A timer after the range of the timers of the worker fires early, so each fire looks at
        // the clock, and arms again.
        loop {
            if Clock.now().as_nanos() >= deadline.instant().as_nanos() {
                return Poll::Ready(None);
            }
            let timer = match &mut expiry {
                Some(timer) => timer,
                None => match socket::arm(deadline) {
                    Ok(timer) => expiry.insert(timer),
                    // With no free timer, the connection ends now: the close cannot bound it.
                    Err(_) => return Poll::Ready(None),
                },
            };
            if Pin::new(timer).poll(cx).is_pending() {
                return Poll::Pending;
            }
            expiry = None;
        }
    })
    .await;
    ended.0.set(match clean {
        Some(true) => Ended::Served,
        Some(false) => Ended::Failed,
        None => Ended::Aborted,
    });
}

/// Serves `connection`: it runs `handler` for each request, and then drives the rest of the
/// connection. The close of the server, which `tally` gives at `place`, starts its shutdown.
/// Gives whether the connection and each handler ended with no error.
async fn serve<H, F>(mut connection: Http, handler: H, (tally, place): (&Tally, usize)) -> bool
where
    H: Fn(Exchange) -> F,
    F: Future<Output = Result<(), Error>>,
{
    let shared = Rc::clone(&connection.shared);
    let (mut failed, mut closing) = (false, false);
    // The close of the server starts the shutdown of the connection one time, in each wait.
    let mut close = |cx: &Context<'_>| {
        if !closing && let Some(deadline) = tally.poll_close(place, cx) {
            closing = true;
            // A connection that ended refuses the shutdown, and its next request gives the end.
            let _refused = shared.change(|server| server.shutdown(deadline, Clock.now()));
        }
    };
    loop {
        let request = {
            let mut request = pin!(connection.request());
            poll_fn(|cx| {
                close(cx);
                request.as_mut().poll(cx)
            })
            .await
        };
        match request {
            Ok(Some(exchange)) => {
                // The handler runs in this task, and the close of the server reaches it.
                let mut handled = pin!(handler(exchange));
                let handled = poll_fn(|cx| {
                    close(cx);
                    handled.as_mut().poll(cx)
                })
                .await;
                failed |= handled.is_err();
            }
            Ok(None) => break,
            Err(_) => {
                failed = true;
                break;
            }
        }
    }
    let closed = connection.close().await;
    !failed && closed.is_ok_and(|closed| closed.result.is_ok())
}
