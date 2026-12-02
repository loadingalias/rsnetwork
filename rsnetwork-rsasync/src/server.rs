//! The server connection: the calls of [`rsnetwork::server::Http`], each of which awaits the
//! progress that it needs, and the part of a server that runs each connection, which the
//! [`local`](crate::local) and the [`movable`](crate::movable) server share.

use core::fmt;
use core::future::poll_fn;
use core::num::NonZeroUsize;
use core::pin::{Pin, pin};
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::io;
use std::sync::{Arc, Mutex, PoisonError};

use rsasync::task::CancelHandle;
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

use crate::hand::Hand;
use crate::shared::Shared;
use crate::socket;
use crate::tcp::Tcp;
use crate::{Clock, Step, queued};

#[cfg(feature = "http")]
mod http;
#[cfg(feature = "http")]
pub use http::Incoming;
#[cfg(feature = "http")]
pub(crate) use http::mount as mount_http;
#[cfg(feature = "tower")]
mod tower;
#[cfg(feature = "tower")]
pub use tower::TowerReader;
#[cfg(feature = "tower")]
pub(crate) use tower::mount as mount_tower;

/// The refusal of a call after the connection ended.
const ENDED: Error = Error::new(Kind::Misuse, "the connection ended");

/// One server connection on a TCP stream of rsasync, for HTTP/1.1.
///
/// It has the calls of [`rsnetwork::server::Http`], with its rules. [`request`](Self::request)
/// gives each request on its own [`Exchange`]. The next request comes after the exchange before
/// it dropped and the stream accepted its response. On a local stream, the handles share the
/// connection with no lock and no atomic change: they stay on its worker. On a movable stream,
/// they are `Send`, and they share the connection through locks that only they take ([`Tcp`]).
///
/// A connection needs [`close`](Self::close): when its last handle drops before its release, it
/// resets.
pub struct Http<S: Tcp> {
    shared: S::Rc<Shared<S, Core>>,
}

impl<S: Tcp> fmt::Debug for Http<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Http").finish_non_exhaustive()
    }
}

impl<S: Tcp> Http<S> {
    /// Binds `server`, a server of the core made with [`Clock::domain`], to `stream`, an accepted
    /// TCP stream: of the local worker of this thread, or movable. `pools` give the regions that
    /// TLS seals its records into. Refuses with the error of the stream, as
    /// [`Socket::new`](crate::Socket::new) does.
    pub fn new(server: Core, stream: S, pools: Pools) -> io::Result<Self> {
        Ok(Self {
            shared: S::rc(Shared::new(server, stream, pools)?),
        })
    }

    /// Gives the next request on its own exchange when it arrives, or `None` when the connection
    /// takes no more requests: the client closed, the connection closes, or it ended. Refuses as
    /// [`Http::request`](rsnetwork::server::Http::request) does.
    pub async fn request(&mut self) -> Result<Option<Exchange<S>>, Error> {
        let request = self.shared.until(|server, now| {
            Ok(match server.request(now)? {
                Some(request) => Some(Some(request)),
                None if matches!(server.wait(), Wait::Linger { .. } | Wait::Ended(_)) => Some(None),
                None => None,
            })
        });
        let request = request.await?.flatten();
        Ok(request.map(|(stream, head)| Exchange {
            shared: self.shared.clone(),
            stream,
            head,
            end: None,
            #[cfg(feature = "http")]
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
    /// or finish it first. The delivery and the linger bound the close, and a close of a server
    /// adds its deadline. Then it closes the stream. Gives the end of the connection.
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
pub struct Exchange<S: Tcp> {
    shared: S::Rc<Shared<S, Core>>,
    stream: Stream,
    head: RequestHead,
    /// The outcome of the request body, after the read that gave it.
    end: Option<Outcome>,
    /// The regions that the response loop of a mounted handler sent, which pace its yields.
    #[cfg(feature = "http")]
    regions: u32,
}

impl<S: Tcp> fmt::Debug for Exchange<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Exchange")
            .field("stream", &self.stream)
            .field("head", &self.head)
            .finish_non_exhaustive()
    }
}

impl<S: Tcp> Exchange<S> {
    /// The head of the request.
    pub fn head(&self) -> &RequestHead {
        &self.head
    }

    /// Accepts the request body before the response head, under the rules of [`Core::accept`]: a
    /// request that waits for `100 Continue` gets it now. It waits while the output has no room.
    pub async fn accept(&mut self) -> Result<(), Error> {
        let stream = self.stream;
        let accepted = self
            .shared
            .until(|server, now| Ok(server.accept(stream, now)?.then_some(())));
        accepted.await?.ok_or(ENDED)
    }

    /// Accepts the request body before the head of a mounted handler that still holds it, as the
    /// count of `held` shows, so a body that waits for `100 Continue` comes, for example to an
    /// echo. A body that the handler dropped stays refused.
    #[cfg(feature = "http")]
    pub(crate) async fn accept_held(&mut self, held: &Arc<()>) -> Result<(), Error> {
        if Arc::strong_count(held) > 1 {
            self.accept().await
        } else {
            Ok(())
        }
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

/// The next part of the request body on `stream` of `shared`: one read of a Tower reader.
pub(crate) async fn next_part<S: Tcp>(shared: S::Rc<Shared<S, Core>>, stream: Stream) -> Result<Option<Part>, Error> {
    shared.until(|server, now| server.next(stream, now)).await
}

impl<S: Tcp> Drop for Exchange<S> {
    fn drop(&mut self) {
        let stream = self.stream;
        self.shared.change(|server| server.close(stream));
    }
}

/// How a server gives its connections to the workers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Topology {
    /// One listener on each of `workers` local workers, in one reuse-port group: the kernel
    /// spreads the connections, and each one stays on the worker that accepted it. Only on Linux.
    #[cfg(target_os = "linux")]
    ListenerGroup {
        /// The workers, each with its own listener.
        workers: u32,
    },
    /// One listener and one acceptor on the first of `workers` local workers. The acceptor gives
    /// each connection to the worker with the fewest live connections, where it stays.
    Acceptor {
        /// The workers that take connections from the acceptor.
        workers: u32,
    },
    /// One listener and one accept task in the movable pool. Each connection runs in a movable
    /// task of its own, and each idle worker of the pool can take it.
    Pool,
}

/// What the close of a server reports.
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

/// The counts of one accept task.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Counts {
    pub(crate) accepted: u64,
    pub(crate) refused: u64,
    pub(crate) failed: u64,
    pub(crate) aborted: u64,
}

impl Counts {
    pub(crate) fn add(&mut self, other: Self) {
        self.accepted = self.accepted.saturating_add(other.accepted);
        self.refused = self.refused.saturating_add(other.refused);
        self.failed = self.failed.saturating_add(other.failed);
        self.aborted = self.aborted.saturating_add(other.aborted);
    }

    pub(crate) const fn report(self, topology: Topology) -> Report {
        Report {
            topology,
            accepted: self.accepted,
            refused: self.refused,
            failed: self.failed,
            aborted: self.aborted,
        }
    }
}

/// The close of a server, which each of its accept tasks waits for: its deadline, once it is set.
/// Only the accept tasks wait on it, so it has one waker place for each one, and the connections
/// wait on their own [`Close`].
#[derive(Debug)]
pub(crate) struct Signal {
    state: Mutex<(Option<Deadline>, Vec<Option<Waker>>)>,
}

impl Signal {
    /// The close of a server with `tasks` accept tasks, with no deadline yet.
    pub(crate) fn new(tasks: u32) -> Self {
        Self {
            state: Mutex::new((None, (0..tasks).map(|_| None).collect())),
        }
    }

    /// Sets the deadline of the close, and wakes each wait.
    pub(crate) fn close(&self, deadline: Deadline) {
        let wakers = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.0 = Some(deadline);
            core::mem::take(&mut state.1)
        };
        wakers.into_iter().flatten().for_each(Waker::wake);
    }

    /// The deadline of the close, or `None` before it: then `cx`, the accept task with the index
    /// `task`, wakes at the close.
    pub(crate) fn poll(&self, task: usize, cx: &Context<'_>) -> Option<Deadline> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let (deadline, wakers) = &mut *state;
        if deadline.is_none() {
            wake_at(&mut wakers[task], cx);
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

/// The close of a server as one connection sees it: its deadline, once it is set, and the task of
/// the connection, which the close wakes. Only that task and its accept task reach it.
#[derive(Default)]
pub(crate) struct Close {
    deadline: Option<Deadline>,
    waker: Option<Waker>,
}

/// The close of one connection, shared by its task and its accept task.
type CloseRc<S> = <S as crate::tcp::sealed::Stream>::Rc<<S as crate::tcp::sealed::Stream>::Cell<Close>>;

/// The deadline of the close of the server, or `None` before it: then `cx`, the task of the
/// connection of `close`, wakes at the close.
fn poll_close<S: Tcp>(close: &CloseRc<S>, cx: &Context<'_>) -> Option<Deadline> {
    S::with(close, |close| {
        if close.deadline.is_none() {
            wake_at(&mut close.waker, cx);
        }
        close.deadline
    })
}

/// The connections of one accept task that run, and the counts of those that ended. The accept
/// task reaches it in each of its polls, and the task of a connection only at its end.
pub(crate) struct Tally<S: Tcp> {
    state: S::Cell<Places<S>>,
    /// The hand-off of the acceptor that gives the connections, and the index of this worker in
    /// it: the end of each connection gives its place back.
    handed: Option<(Arc<Hand>, usize)>,
}

struct Places<S: Tcp> {
    /// The place of each connection that runs, at most `connections_max`.
    places: Vec<Option<Place<S>>>,
    /// The index of each free place, the next one last. Its room holds each place, so a push
    /// never allocates.
    free: Vec<usize>,
    counts: Counts,
    /// The accept task, which waits for a free place or for the last connection.
    waiter: Option<Waker>,
    /// The deadline of the close of the server, which the accept task gives on.
    close: Option<Deadline>,
}

/// The place of one connection that runs.
struct Place<S: Tcp> {
    /// The cancel of its task, once it started. The drop of a join handle does not cancel its
    /// task, so the accept task keeps it until the connection ends.
    task: Option<CancelHandle>,
    close: CloseRc<S>,
}

/// The place of one connection in the tally of its accept task, and its close. Its drop frees the
/// place and counts how the connection ended, also when its task never started, or was cancelled.
pub(crate) struct Ending<S: Tcp> {
    tally: S::Rc<Tally<S>>,
    place: usize,
    close: CloseRc<S>,
    ended: Ended,
}

impl<S: Tcp> Ending<S> {
    /// The place of the connection.
    pub(crate) const fn place(&self) -> usize {
        self.place
    }
}

impl<S: Tcp> Drop for Ending<S> {
    fn drop(&mut self) {
        self.tally.end(self.place, self.ended);
    }
}

impl<S: Tcp> fmt::Debug for Tally<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tally").finish_non_exhaustive()
    }
}

impl<S: Tcp> Tally<S> {
    /// The tally of at most `connections_max` connections, or `None` when the allocator refuses
    /// its places. `handed` names the hand-off of the acceptor that gives them, if any.
    pub(crate) fn new(connections_max: NonZeroUsize, handed: Option<(Arc<Hand>, usize)>) -> Option<Self> {
        let mut places = Vec::new();
        places.try_reserve_exact(connections_max.get()).ok()?;
        places.resize_with(connections_max.get(), || None);
        let mut free = Vec::new();
        free.try_reserve_exact(connections_max.get()).ok()?;
        free.extend((0..connections_max.get()).rev());
        Some(Self {
            state: S::cell(Places {
                places,
                free,
                counts: Counts::default(),
                waiter: None,
                close: None,
            }),
            handed,
        })
    }

    /// Reserves a free place for a connection, with a close of its own, or gives `None` when
    /// `connections_max` connections run. The connection counts as accepted.
    pub(crate) fn reserve(tally: &S::Rc<Self>) -> Option<Ending<S>> {
        let close = S::rc(S::cell(Close::default()));
        let place = S::with(&tally.state, |state| {
            let place = state.free.pop()?;
            state.places[place] = Some(Place {
                task: None,
                close: close.clone(),
            });
            state.counts.accepted = state.counts.accepted.saturating_add(1);
            Some(place)
        })?;
        Some(Ending {
            tally: tally.clone(),
            place,
            close,
            ended: Ended::Unstarted,
        })
    }

    /// Records `task`, the task of the connection at `place`. A connection that ended already
    /// left its place.
    pub(crate) fn started(&self, place: usize, task: CancelHandle) {
        S::with(&self.state, |state| {
            if let Some(Some(place)) = state.places.get_mut(place) {
                place.task = Some(task);
            }
        });
    }

    /// Whether `connections_max` connections run: then `cx`, the accept task, wakes at the end of
    /// the next one.
    pub(crate) fn full(&self, cx: &Context<'_>) -> bool {
        S::with(&self.state, |state| {
            let full = state.free.is_empty();
            if full {
                wake_at(&mut state.waiter, cx);
            }
            full
        })
    }

    /// Whether no connection runs: else `cx`, the accept task, wakes at the end of the next one.
    pub(crate) fn drained(&self, cx: &Context<'_>) -> bool {
        S::with(&self.state, |state| {
            let drained = state.free.len() == state.places.len();
            if !drained {
                wake_at(&mut state.waiter, cx);
            }
            drained
        })
    }

    /// The counts of the connections.
    pub(crate) fn counts(&self) -> Counts {
        S::with(&self.state, |state| state.counts)
    }

    /// Cancels the task of each connection that runs.
    pub(crate) fn cancel(&self) {
        S::with(&self.state, |state| {
            state
                .places
                .iter()
                .flatten()
                .filter_map(|place| place.task.as_ref())
                .for_each(CancelHandle::cancel);
        });
    }

    /// Gives `deadline`, the close of the server, to each connection, one time, and wakes each one.
    pub(crate) fn close(&self, deadline: Deadline) {
        let count = S::with(&self.state, |state| {
            let first = state.close.replace(deadline).is_none();
            if first { state.places.len() } else { 0 }
        });
        for place in 0..count {
            // The cell of the tally is free before the wake.
            let close = S::with(&self.state, |state| {
                state.places[place].as_ref().map(|place| place.close.clone())
            });
            let waker = close.and_then(|close| {
                S::with(&close, |close| {
                    close.deadline = Some(deadline);
                    close.waker.take()
                })
            });
            if let Some(waker) = waker {
                waker.wake();
            }
        }
    }

    /// Records the end of the connection at `place`, and wakes the accept task.
    fn end(&self, place: usize, ended: Ended) {
        let waiter = S::with(&self.state, |state| {
            if let Some(taken) = state.places.get_mut(place)
                && taken.take().is_some()
            {
                state.free.push(place);
            }
            let counts = &mut state.counts;
            match ended {
                Ended::Unstarted => {
                    counts.accepted = counts.accepted.saturating_sub(1);
                    counts.refused = counts.refused.saturating_add(1);
                }
                Ended::Served => {}
                Ended::Failed => counts.failed = counts.failed.saturating_add(1),
                Ended::Aborted => counts.aborted = counts.aborted.saturating_add(1),
            }
            state.waiter.take()
        });
        if let Some(waker) = waiter {
            waker.wake();
        }
        if let Some((hand, worker)) = &self.handed {
            hand.release(*worker);
        }
    }

    /// Counts an accept that failed or that the listener refused.
    pub(crate) fn refused(&self) {
        S::with(&self.state, |state| {
            state.counts.refused = state.counts.refused.saturating_add(1)
        });
    }
}

/// How the task of a connection ended.
#[derive(Clone, Copy)]
enum Ended {
    /// The task did not start: the connection counts as refused.
    Unstarted,
    /// The connection and its handlers ended with no error.
    Served,
    /// The connection or a handler ended with an error.
    Failed,
    /// The deadline of the close of the server came first, or the task was cancelled.
    Aborted,
}

/// Serves `connection` until the deadline of the close of the server. At that deadline, the
/// connection drops with its handler. The end goes to the tally of `ending`, also when the task is
/// cancelled.
pub(crate) async fn run<S, H, F>(connection: Http<S>, handler: H, mut ending: Ending<S>)
where
    S: Tcp,
    H: Fn(Exchange<S>) -> F,
    F: Future<Output = Result<(), Error>>,
{
    ending.ended = Ended::Aborted;
    let close = &ending.close;
    let mut served = pin!(serve(connection, handler, close));
    let mut expiry: Option<rsasync::timer::Timer> = None;
    let clean = poll_fn(|cx| {
        if let Poll::Ready(clean) = served.as_mut().poll(cx) {
            return Poll::Ready(Some(clean));
        }
        let Some(deadline) = poll_close::<S>(close, cx) else {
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
    ending.ended = match clean {
        Some(true) => Ended::Served,
        Some(false) => Ended::Failed,
        None => Ended::Aborted,
    };
}

/// Serves `connection`: it runs `handler` for each request, and then drives the rest of the
/// connection. The close of the server, which `close` gives, starts its shutdown. Gives whether
/// the connection and each handler ended with no error.
async fn serve<S, H, F>(mut connection: Http<S>, handler: H, close: &CloseRc<S>) -> bool
where
    S: Tcp,
    H: Fn(Exchange<S>) -> F,
    F: Future<Output = Result<(), Error>>,
{
    let shared = connection.shared.clone();
    let (mut failed, mut closing) = (false, false);
    // The close of the server starts the shutdown of the connection one time, in each wait.
    let mut close = |cx: &Context<'_>| {
        if !closing && let Some(deadline) = poll_close::<S>(close, cx) {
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
