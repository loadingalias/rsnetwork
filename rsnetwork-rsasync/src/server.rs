//! The server connection: the calls of [`rsnetwork::server::Http`], each of which awaits the
//! progress that it needs, and the part of a server that runs each connection, which the
//! [`local`](crate::local) and the [`movable`](crate::movable) server share. The calls are those
//! of [`rsnetwork::bind::server`] on the rsasync [`Socket`].

use core::fmt;
use core::future::poll_fn;
use core::mem::{DropGuard, replace};
use core::net::SocketAddr;
use core::num::NonZeroUsize;
use core::pin::pin;
use core::task::{Context, Poll, Waker, ready};
use std::io;
use std::sync::{Arc, Mutex, PoisonError};

use rsasync::task::{CancelHandle, JoinError, JoinHandle};
use rsnetwork::bind::server::{First, Polled, Waiting};
use rsnetwork::capacity::Budget;
use rsnetwork::drive::Error;
use rsnetwork::message::Version;
use rsnetwork::server::{Closed, Http as Core};
use rsnetwork::time::Deadline;

use crate::hand::Hand;
use crate::tcp::Tcp;
use crate::{Socket, socket};

pub(crate) mod all;
#[cfg(feature = "http")]
pub use all::AnyIncoming;
pub use all::{AnyExchange, Http3Listener};

#[cfg(feature = "tower")]
mod tower;
#[cfg(feature = "tower")]
pub use tower::TowerReader;

/// One server connection on a TCP stream `S` of rsasync, for HTTP/1.1 and HTTP/2.
///
/// It has the calls of [`rsnetwork::server::Http`], with its rules. Make it with
/// `Http::new(server, stream, pools)`: `server` is a server of the core made with
/// [`Clock::domain`](crate::Clock::domain). `stream` is an accepted TCP stream: of the local
/// worker of this thread, or movable. `request` gives each request on its own [`Exchange`], which
/// can go to a task of its own. The handle that awaits drives the connection for each exchange.
/// It wakes only the handles whose streams changed: no task, no channel, and no copy. Each
/// handle puts its own output into the send queue of the stream. On HTTP/1.1, the next request
/// comes after the exchange before it dropped and the stream accepted its response. On HTTP/2,
/// requests come while the exchanges before them go on, at most `SETTINGS_MAX_CONCURRENT_STREAMS`.
///
/// On a local stream, the handles share the connection with no lock and no atomic change: they
/// stay on its worker. On a movable stream, they are `Send` ([`Tcp`]). They share the connection
/// through one lock that only they take, and that no wait holds.
///
/// A connection needs `close`: when its last handle drops before its release, it resets.
pub type Http<S> = rsnetwork::bind::server::Http<Socket<S, Core>>;

/// One exchange of a server connection: a request and its response, on one stream.
///
/// It has the calls of [`rsnetwork::server::Http`] for its stream, with its rules: a delivery
/// goes on after the handler finished its response. An exchange that drops ends its handler: a
/// response that is not finished is cancelled, so the client sees it incomplete.
pub type Exchange<S> = rsnetwork::bind::server::Exchange<Socket<S, Core>>;

/// A WebSocket that a handler accepted with [`Exchange::websocket`], over HTTP/1.1 or HTTP/2.
#[cfg(feature = "websocket")]
pub type WebSocket<S> = rsnetwork::bind::websocket::Socket<Exchange<S>>;

/// The streaming request body that a mounted handler reads. Its exchange owns the connection.
#[cfg(feature = "http")]
pub type Incoming<S> = rsnetwork::bind::server::Incoming<Socket<S, Core>>;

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
    /// stream could not be set up, or `make` refused, for example with
    /// [`Kind::Overload`](rsnetwork::drive::Kind::Overload).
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

/// A cancelled join must also cancel the task. Its handle alone would detach it. The cancel does
/// nothing to a task that ended.
pub(crate) async fn join<T>(task: JoinHandle<T>) -> Result<T, JoinError> {
    let mut task = DropGuard::new(task, |task| task.cancel());
    (&mut *task).await
}

impl Counts {
    pub(crate) async fn join(&mut self, task: JoinHandle<Self>) {
        match join(task).await {
            Ok(counts) => self.add(counts),
            Err(_) => self.failed = self.failed.saturating_add(1),
        }
    }

    fn add(&mut self, other: Self) {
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

/// One value for all accept tasks. Each task has one waker slot.
#[derive(Debug)]
pub(crate) struct Signal<T = Deadline> {
    state: Mutex<(Option<T>, Vec<Option<Waker>>)>,
}

impl<T: Clone> Signal<T> {
    /// A signal with room for `tasks` waiters.
    pub(crate) fn new(tasks: u32) -> Self {
        Self {
            state: Mutex::new((None, (0..tasks).map(|_| None).collect())),
        }
    }

    /// Set the value and wake each task.
    pub(crate) fn send(&self, value: T) {
        let wakers = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.0 = Some(value);
            core::mem::take(&mut state.1)
        };
        wakers.into_iter().flatten().for_each(Waker::wake);
    }

    /// Give the value, or register the task for the send.
    pub(crate) fn poll(&self, task: usize, cx: &Context<'_>) -> Option<T> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let (value, wakers) = &mut *state;
        if value.is_none() {
            wake_at(&mut wakers[task], cx);
        }
        value.clone()
    }
}

/// Keeps the waker of `cx` in `place`, with no clone when it holds that waker already.
pub(crate) fn wake_at(place: &mut Option<Waker>, cx: &Context<'_>) {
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
    fn reserve(tally: &S::Rc<Self>) -> Option<Ending<S>> {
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
    fn started(&self, place: usize, task: CancelHandle) {
        S::with(&self.state, |state| {
            if let Some(Some(place)) = state.places.get_mut(place) {
                place.task = Some(task);
            }
        });
    }

    /// Whether `connections_max` connections run: then `cx`, the accept task, wakes at the end of
    /// the next one.
    fn full(&self, cx: &Context<'_>) -> bool {
        S::with(&self.state, |state| {
            let full = state.free.is_empty();
            if full {
                wake_at(&mut state.waiter, cx);
            }
            full
        })
    }

    /// Wait for the last connection, also when the listener failed before the close.
    pub(crate) async fn drain(&self, signal: &Signal, worker: usize) -> Counts {
        poll_fn(|cx| {
            if let Some(deadline) = signal.poll(worker, cx) {
                self.close(deadline);
            }
            S::with(&self.state, |state| {
                if state.free.len() == state.places.len() {
                    Poll::Ready(state.counts)
                } else {
                    wake_at(&mut state.waiter, cx);
                    Poll::Pending
                }
            })
        })
        .await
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
    fn close(&self, deadline: Deadline) {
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

/// What an accept task waits for.
pub(crate) enum Event<T> {
    Accepted(T),
    /// The accept failed, or the listener or the stream refused it.
    Refused,
    /// The server closes, or the listener ended.
    Close,
}

/// The event of `accept`, one accept of a TCP listener.
pub(crate) async fn accepted<S, C, R>(
    accept: Result<impl Future<Output = Result<io::Result<(S, SocketAddr)>, C>>, R>,
) -> Event<S> {
    let Ok(accept) = accept else { return Event::Refused };
    match accept.await {
        Ok(Ok((stream, _peer))) => Event::Accepted(stream),
        Ok(Err(_)) => Event::Refused,
        Err(_) => Event::Close,
    }
}

/// Takes each connection that `next` gives from `source` while `tally` has a free place, until the
/// close of `signal`, whose task `index` calls this, and gives that close to the connections. `serve`
/// starts the task of each connection. When it refuses, the place goes back at the drop of its
/// ending, which counts the connection as refused.
pub(crate) async fn accept<S: Tcp, L, T>(
    tally: &S::Rc<Tally<S>>,
    (signal, index): (&Signal, usize),
    (source, next): (&mut L, impl AsyncFn(&mut L) -> Event<T>),
    mut serve: impl FnMut(T, Ending<S>) -> Option<CancelHandle>,
) {
    loop {
        let event = {
            let mut next = pin!(next(source));
            poll_fn(|cx| {
                if let Some(deadline) = signal.poll(index, cx) {
                    tally.close(deadline);
                    return Poll::Ready(Event::Close);
                }
                if tally.full(cx) {
                    return Poll::Pending;
                }
                next.as_mut().poll(cx)
            })
            .await
        };
        match event {
            Event::Close => return,
            Event::Refused => tally.refused(),
            Event::Accepted(connection) => match Tally::reserve(tally) {
                Some(ending) => {
                    let place = ending.place;
                    if let Some(task) = serve(connection, ending) {
                        tally.started(place, task);
                    }
                }
                None => tally.refused(),
            },
        }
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

/// The concurrent handlers of one connection that run, which the task of the connection and the task
/// of each handler reach.
#[derive(Default)]
pub(crate) struct Handlers {
    /// The place of each handler that runs, with the cancel of its task: `None` until its spawn
    /// returned, and for a handler that runs in the task of the connection.
    places: Vec<Option<Option<CancelHandle>>>,
    /// A handler gave an error, or its task ended before its result.
    failed: bool,
    /// The task of the connection, which waits for the end of each handler.
    waiter: Option<Waker>,
}

/// The handlers of one connection, shared by its task and the task of each handler.
type HandlersRc<S> = <S as crate::tcp::sealed::Stream>::Rc<<S as crate::tcp::sealed::Stream>::Cell<Handlers>>;

/// The place of one handler in the record of its connection. Its drop frees the place, also when
/// the task of the handler is cancelled or panics, which counts as a failure.
pub(crate) struct Token<S: Tcp> {
    handlers: HandlersRc<S>,
    place: usize,
    failed: bool,
}

impl<S: Tcp> Token<S> {
    /// Takes a place for one more handler, or gives `None` when the allocator refuses it.
    fn new(handlers: &HandlersRc<S>) -> Option<Self> {
        let place = S::with(handlers, |handlers| {
            let places = &mut handlers.places;
            let place = places.iter().position(Option::is_none).unwrap_or(places.len());
            if place == places.len() {
                places.try_reserve(1).ok()?;
                places.push(None);
            }
            places[place] = Some(None);
            Some(place)
        })?;
        Some(Self {
            handlers: handlers.clone(),
            place,
            failed: true,
        })
    }
}

impl<S: Tcp> Drop for Token<S> {
    fn drop(&mut self) {
        let waiter = S::with(&self.handlers, |handlers| {
            handlers.places[self.place] = None;
            handlers.failed |= self.failed;
            handlers.waiter.take()
        });
        if let Some(waker) = waiter {
            waker.wake();
        }
    }
}

/// Runs `handler`, the handler of one request, and records its end with `token`: the
/// future of a handler task.
pub(crate) async fn handle<S: Tcp>(handler: impl Future<Output = Result<(), Error>>, mut token: Token<S>) {
    token.failed = handler.await.is_err();
}

/// Cancels the task of each handler of `handlers` that runs.
fn cancel<S: Tcp>(handlers: &HandlersRc<S>) {
    S::with(handlers, |handlers| {
        handlers
            .places
            .iter()
            .flatten()
            .flatten()
            .for_each(CancelHandle::cancel);
    });
}

/// Whether each handler of `handlers` ended: else `cx`, the task of the connection, wakes at the
/// end of the next one.
fn drained<S: Tcp>(handlers: &HandlersRc<S>, cx: &Context<'_>) -> Poll<()> {
    S::with(handlers, |handlers| {
        if handlers.places.iter().all(Option::is_none) {
            return Poll::Ready(());
        }
        wake_at(&mut handlers.waiter, cx);
        Poll::Pending
    })
}

/// The lifetime of a server connection. Only the TCP request loop owns socket progress.
pub(crate) trait Serves: Clone {
    type Exchange;

    async fn next(&mut self) -> Result<Option<(Version, Self::Exchange)>, Error>;
    /// The budget that pays for the first polls of the handlers.
    fn budget(&self) -> Budget;
    fn yield_drive(&self) {}
    fn shutdown(&self, deadline: Deadline) -> Result<(), Error>;
    async fn close(self) -> Result<Closed, Error>;
}

impl<S: Tcp> Serves for Http<S> {
    type Exchange = Exchange<S>;

    async fn next(&mut self) -> Result<Option<(Version, Self::Exchange)>, Error> {
        Ok(self
            .request()
            .await?
            .map(|exchange| (exchange.head().version(), exchange)))
    }

    fn budget(&self) -> Budget {
        Self::budget(self).clone()
    }

    fn yield_drive(&self) {
        Self::yield_drive(self);
    }

    fn shutdown(&self, deadline: Deadline) -> Result<(), Error> {
        Self::shutdown(self, deadline)
    }

    async fn close(self) -> Result<Closed, Error> {
        Self::close(self).await
    }
}

/// Run HTTP/1 requests in order. The first poll of each concurrent handler runs here, and a
/// handler that waits gets a task, and keeps its place until its exchange drops.
/// At the deadline, cancel each handler and wait until all handlers end.
pub(crate) async fn run<S, C, H, F, P, R>(connection: C, handler: H, spawn: P, mut ending: Ending<S>)
where
    S: Tcp,
    C: Serves,
    H: Fn(C::Exchange) -> F,
    F: Future<Output = Result<(), Error>>,
    P: Fn(Waiting<F>, Token<S>) -> Result<CancelHandle, R>,
    R: Future<Output = ()>,
{
    ending.ended = Ended::Aborted;
    let handlers = DropGuard::new(S::rc(S::cell(Handlers::default())), |handlers| cancel::<S>(&handlers));
    let clean = {
        let control = connection.clone();
        let mut served = pin!(serve::<S, _, _, _, _, _>(connection, (handler, spawn), &handlers));
        let (mut closing, mut expiry) = (false, None);
        poll_fn(|cx| {
            // The close goes first, so no handler gets a request in a poll that starts after it.
            let close = poll_close::<S>(&ending.close, cx);
            if let Some(deadline) = close
                && !replace(&mut closing, true)
            {
                // A connection that ended refuses the shutdown, and its next request gives the end.
                let _refused = control.shutdown(deadline);
            }
            match (served.as_mut().poll(cx), close) {
                // With no free timer, the connection ends now: the close cannot bound it.
                (Poll::Pending, Some(deadline)) if socket::expired(cx, deadline, &mut expiry).unwrap_or(true) => {
                    Poll::Ready(None)
                }
                (served, _) => served.map(Some),
            }
        })
        .await
    };
    ending.ended = match clean {
        Some(true) => Ended::Served,
        Some(false) => Ended::Failed,
        None => {
            cancel::<S>(&handlers);
            poll_fn(|cx| drained::<S>(&handlers, cx)).await;
            Ended::Aborted
        }
    };
}

/// What a server connection does next.
enum Next<F: Future, E> {
    /// The handler of a request of HTTP/2 or HTTP/3 had its first poll.
    Polled(Polled<F, E>),
    /// A request of HTTP/1.1.
    Request(E),
    /// The connection takes no more requests: it ended, or it failed.
    End { failed: bool },
}

/// Serves `connection`: it runs `handler` for each request, as [`run`] says, and then drives the
/// rest of the connection. Gives whether the connection and each handler ended with no error.
async fn serve<S, C, H, F, P, R>(mut connection: C, (mut handler, spawn): (H, P), handlers: &HandlersRc<S>) -> bool
where
    S: Tcp,
    C: Serves,
    H: Fn(C::Exchange) -> F,
    F: Future<Output = Result<(), Error>>,
    P: Fn(Waiting<F>, Token<S>) -> Result<CancelHandle, R>,
    R: Future<Output = ()>,
{
    let mut failed = false;
    let mut first = First::new(&connection.budget());
    loop {
        let next = {
            let mut request = pin!(connection.next());
            poll_fn(|cx| {
                ready!(first.pace(cx));
                Poll::Ready(match request.as_mut().poll(cx) {
                    Poll::Ready(Ok(Some((Version::Http2 | Version::Http3, exchange)))) => {
                        Next::Polled(first.poll(cx, &mut handler, exchange))
                    }
                    Poll::Ready(Ok(Some((_, exchange)))) => Next::Request(exchange),
                    Poll::Ready(Ok(None)) => Next::End { failed: false },
                    Poll::Ready(Err(_)) => Next::End { failed: true },
                    Poll::Pending => {
                        // A connection that waits holds no place for a handler.
                        first.rest();
                        return Poll::Pending;
                    }
                })
            })
            .await
        };
        let exchange = match next {
            Next::End { failed: ended } => {
                failed |= ended;
                break;
            }
            // A handler that completes in its first poll needs no task and no place.
            Next::Polled(Polled::Done(handled)) => {
                failed |= handled.is_err();
                continue;
            }
            Next::Polled(Polled::Panicked) => {
                failed = true;
                continue;
            }
            Next::Polled(Polled::Waiting(waiting)) => {
                let Some(token) = Token::<S>::new(handlers) else {
                    connection.yield_drive();
                    failed |= waiting.await.is_err();
                    continue;
                };
                let place = token.place;
                match spawn(waiting, token) {
                    // A task that ended already left its place.
                    Ok(task) => S::with(handlers, |handlers| {
                        if let Some(held) = &mut handlers.places[place] {
                            *held = Some(task);
                        }
                    }),
                    // With no free task, the handler runs here, and moves its own bytes. The next
                    // request comes after it.
                    Err(handling) => {
                        connection.yield_drive();
                        handling.await;
                    }
                }
                continue;
            }
            // With no place, the handler runs here, and moves its own bytes.
            Next::Polled(Polled::Refused(exchange)) => {
                connection.yield_drive();
                exchange
            }
            Next::Request(exchange) => exchange,
        };
        failed |= handler(exchange).await.is_err();
    }
    // The connection takes no more requests: each handler ends, and then the connection releases.
    poll_fn(|cx| drained::<S>(handlers, cx)).await;
    failed |= S::with(handlers, |handlers| handlers.failed);
    let closed = connection.close().await;
    !failed && closed.is_ok_and(|closed| closed.result.is_ok())
}
