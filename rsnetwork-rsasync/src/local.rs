//! The thread-per-core server: the local workers of an rsasync runtime, with one listener on each
//! worker or one acceptor for all of them ([`Placement`]).
//!
//! A connection on an [`rsasync::local::TcpStream`] lives on the worker that made its stream, for
//! its whole life: the stream and the futures of its calls are not `Send`, so the compiler keeps
//! them there. A handler can hold `!Send` state, such as an `Rc`.

use core::future::poll_fn;
use core::mem::DropGuard;
use core::net::SocketAddr;
use core::num::NonZeroUsize;
use core::pin::pin;
use core::task::Poll;
use core::time::Duration;
use std::io;
use std::rc::Rc;
use std::sync::{Arc, Mutex, PoisonError};

use rsasync::driver::TcpOptions;
use rsasync::local::{TcpListener, TcpStream};
use rsasync::runtime::{GroupError, Handle, WorkerId};
use rsasync::task::{CancelHandle, JoinHandle, Outcome as TaskOutcome, SpawnRefused, spawn_local};
use rsnetwork::drive::Error;
use rsnetwork::host::Pools;
use rsnetwork::server::Http as Core;
use rsnetwork::time::Deadline;

use crate::Clock;
use crate::hand::Hand;
use crate::server::{self, Counts, Exchange, Http, Report, Signal, Tally, Topology};

/// How a local server accepts its connections.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Accept {
    /// How the server gives its connections to its workers.
    pub placement: Placement,
    /// The connections that run at a time on each worker. A connection over that waits in the
    /// backlog of its listener.
    pub connections_max: NonZeroUsize,
}

impl Accept {
    /// At most `connections_max` connections on each worker, with the default [`Placement`].
    pub fn new(connections_max: NonZeroUsize) -> Self {
        Self {
            placement: Placement::default(),
            connections_max,
        }
    }
}

/// How a local server gives its connections to its workers. Each connection stays on its worker
/// for its life with each placement.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Placement {
    /// One listener on each worker, in one reuse-port group: the kernel gives each connection to
    /// a worker by a hash of its addresses, with no step between threads. The default on Linux.
    /// macOS gives each connection of a reuse-port group to the last listener, so this placement
    /// is only on Linux.
    #[cfg(target_os = "linux")]
    #[default]
    ListenerGroup,
    /// One listener on worker 0. Its accept task gives each connection to the worker with the
    /// fewest live connections, which adopts its descriptor: one step between threads for each
    /// connection, and an even spread also of a few long connections. The default on macOS.
    #[cfg_attr(not(target_os = "linux"), default)]
    Acceptor,
}

/// A server on the local workers of a runtime. Each worker takes its connections, from its own
/// listener or from the acceptor ([`Placement`]), drives each one in a task of its own, and runs
/// the handler once for each request. So a connection, and each future of its handler, stays on
/// one worker, and a handler can hold `!Send` state.
///
/// On HTTP/1.1, the handler runs in the task of its connection, one request at a time. On HTTP/2,
/// each request gets a handler task of its own on the worker of its connection, at most
/// `SETTINGS_MAX_CONCURRENT_STREAMS` for each connection. When the worker has no free task, the
/// handler runs in the task of its connection, which takes its next request after it.
///
/// The server owns each task that it spawns: the accept task of each worker, the acceptor, one
/// task for each connection, at most `connections_max` at a time on each worker, and the handler
/// tasks of each connection.
/// [`close`](Self::close) stops the accepts, drains each connection, and joins each task. A
/// server that drops before its close cancels each task, and each connection resets.
#[derive(Debug)]
pub struct Server {
    local_addr: SocketAddr,
    topology: Topology,
    tasks: Vec<JoinHandle<Counts>>,
    signal: Arc<Signal>,
}

impl Server {
    /// Serves the connections of `address` on the local workers of the runtime of `handle`, as
    /// `accept` gives them: with its placement, and at most its `connections_max` at a time on
    /// each worker.
    ///
    /// For each accepted stream, `make` gives a server of the core, made with
    /// [`Clock::domain`](crate::Clock::domain). Each connection seals its TLS records into slots
    /// of `pools`. Then `handler` serves each request on its [`Exchange`], on the worker of the
    /// connection, and the connection drives the rest of its delivery after the exchange drops.
    /// Each worker has its own copy of `make` and of `handler`.
    ///
    /// Refuses with the [`GroupError`] of the bind, or of a spawn on a worker: each listener that
    /// bound closed before the error. Refuses with [`GroupError::Allocation`] when a worker cannot
    /// allocate the places of `connections_max` connections. Then no worker accepted a connection.
    pub async fn serve<M, H, F>(
        handle: &mut Handle,
        address: SocketAddr,
        accept: Accept,
        pools: Pools,
        make: M,
        handler: H,
    ) -> Result<Self, GroupError>
    where
        M: Fn() -> Result<Core, Error> + Clone + Send + 'static,
        H: Fn(Exchange<TcpStream>) -> F + Clone + Send + 'static,
        F: Future<Output = Result<(), Error>> + 'static,
    {
        let Accept {
            placement,
            connections_max,
        } = accept;
        match placement {
            #[cfg(target_os = "linux")]
            Placement::ListenerGroup => Self::group(handle, address, connections_max, (pools, make), handler).await,
            Placement::Acceptor => Self::acceptor(handle, address, connections_max, (pools, make), handler).await,
        }
    }

    /// Serves as [`serve`](Self::serve) does, with [`Placement::ListenerGroup`]: the accept task
    /// of each worker takes its connections from its own listener.
    #[cfg(target_os = "linux")]
    async fn group<M, H, F>(
        handle: &mut Handle,
        address: SocketAddr,
        connections_max: NonZeroUsize,
        (pools, make): (Pools, M),
        handler: H,
    ) -> Result<Self, GroupError>
    where
        M: Fn() -> Result<Core, Error> + Clone + Send + 'static,
        H: Fn(Exchange<TcpStream>) -> F + Clone + Send + 'static,
        F: Future<Output = Result<(), Error>> + 'static,
    {
        let workers = handle.workers();
        let signal = Arc::new(Signal::new(workers));
        let start = Arc::new(Start::new(workers));
        let serve = {
            let (signal, start) = (Arc::clone(&signal), Arc::clone(&start));
            move |worker: WorkerId, listener: TcpListener| {
                accepts(
                    Source::Listener(listener),
                    connections_max,
                    (pools.clone(), make.clone()),
                    handler.clone(),
                    (Arc::clone(&signal), Arc::clone(&start), worker.index() as usize),
                )
            }
        };
        let group = handle.tcp_group(address, TcpOptions::default(), serve).await?;
        let local_addr = group.local_addr();
        let tasks = group.into_tasks();
        // A call that drops before the start refuses it, so each task ends.
        let starting = DropGuard::new(Arc::clone(&start), |start| start.report(false));
        let started = start.wait().await;
        drop(DropGuard::dismiss(starting));
        if !started {
            // Each task ends at the refusal and drops its listener, so the address is free again
            // when the error comes.
            for task in tasks {
                let _outcome = task.join().await;
            }
            return Err(GroupError::Allocation);
        }
        Ok(Self {
            local_addr,
            topology: Topology::ListenerGroup { workers },
            tasks,
            signal,
        })
    }

    /// Serves as [`serve`](Self::serve) does, with [`Placement::Acceptor`]: the accept task of
    /// each worker takes its connections from the acceptor on worker 0.
    async fn acceptor<M, H, F>(
        handle: &mut Handle,
        address: SocketAddr,
        connections_max: NonZeroUsize,
        (pools, make): (Pools, M),
        handler: H,
    ) -> Result<Self, GroupError>
    where
        M: Fn() -> Result<Core, Error> + Clone + Send + 'static,
        H: Fn(Exchange<TcpStream>) -> F + Clone + Send + 'static,
        F: Future<Output = Result<(), Error>> + 'static,
    {
        let workers = handle.workers();
        let hand = Arc::new(Hand::new(workers, connections_max).ok_or(GroupError::Allocation)?);
        // The accept task of each worker, and then the acceptor.
        let signal = Arc::new(Signal::new(workers.saturating_add(1)));
        let start = Arc::new(Start::new(workers));
        // A refusal closes the tasks that started, so each one ends.
        let started = DropGuard::new((Arc::clone(&signal), Arc::clone(&start)), |(signal, start)| {
            start.report(false);
            signal.close(Clock.deadline(Duration::ZERO));
        });
        let mut tasks = Vec::new();
        tasks
            .try_reserve_exact(workers as usize + 1)
            .map_err(|_| GroupError::Allocation)?;
        for index in 0..workers {
            let worker = WorkerId::new(index);
            let (hand, signal, start) = (Arc::clone(&hand), Arc::clone(&signal), Arc::clone(&start));
            let (pools, make, handler) = (pools.clone(), make.clone(), handler.clone());
            let task = handle.spawn_on(worker, move || {
                accepts(
                    Source::Inbox(hand),
                    connections_max,
                    (pools, make),
                    handler,
                    (signal, start, index as usize),
                )
            });
            tasks.push(task.map_err(|refused| GroupError::Spawn(worker, refused.reason()))?);
        }
        // The acceptor binds only after each worker holds its places.
        if !start.wait().await {
            return Err(GroupError::Allocation);
        }
        let first = WorkerId::new(0);
        let (given, signal_given) = (Arc::clone(&hand), Arc::clone(&signal));
        // A factory or a task that drops before the bind tells the call that waits for it.
        let unbound = DropGuard::new(Arc::clone(&hand), move |hand: Arc<Hand>| {
            hand.bound(Err(GroupError::Ended(first)));
        });
        let task = handle.spawn_on(first, move || give(address, given, signal_given, unbound));
        tasks.push(task.map_err(|refused| GroupError::Spawn(first, refused.reason()))?);
        let local_addr = poll_fn(|cx| hand.poll_bound(cx)).await?;
        drop(DropGuard::dismiss(started));
        Ok(Self {
            local_addr,
            topology: Topology::Acceptor { workers },
            tasks,
            signal,
        })
    }

    /// Serves an `http`-typed handler with the task and close rules of [`Server::serve`]: each
    /// request runs `handler` on the worker of its connection, and the response loop of
    /// [`Adapter::respond`](rsnetwork::http::Adapter::respond) sends its response. A handler can
    /// return its request body, an empty body, a region, or its own streaming
    /// [`Body`](rsnetwork::http::Body), which can hold `!Send` state.
    ///
    /// Refuses as [`Server::serve`] does.
    #[cfg(feature = "http")]
    pub async fn serve_http<M, H, F, B>(
        handle: &mut Handle,
        address: SocketAddr,
        accept: Accept,
        pools: Pools,
        make: M,
        adapter: rsnetwork::http::Adapter,
        handler: H,
    ) -> Result<Self, GroupError>
    where
        M: Fn() -> Result<Core, Error> + Clone + Send + 'static,
        H: Fn(rsnetwork::http::Request<server::Incoming<TcpStream>>) -> F + Clone + Send + 'static,
        F: Future<Output = Result<rsnetwork::http::Response<B>, Error>> + 'static,
        B: rsnetwork::http::Body + 'static,
    {
        let handler = move |exchange: Exchange<TcpStream>| exchange.mount(&adapter, &handler);
        Self::serve(handle, address, accept, pools, make, handler).await
    }

    /// Serves a Tower service with the task and close rules of [`Server::serve`]. Each exchange
    /// polls the readiness of its own clone of the service on the worker of its connection, calls
    /// it one time, and sends the response with the response loop of
    /// [`Adapter::respond`](rsnetwork::http::Adapter::respond). The service and its response body
    /// can hold `!Send` state.
    ///
    /// Refuses as [`Server::serve`] does.
    #[cfg(feature = "tower")]
    pub async fn serve_tower<M, T, B>(
        handle: &mut Handle,
        address: SocketAddr,
        accept: Accept,
        pools: Pools,
        make: M,
        adapter: rsnetwork::http::Adapter,
        service: T,
    ) -> Result<Self, GroupError>
    where
        M: Fn() -> Result<Core, Error> + Clone + Send + 'static,
        T: rsnetwork::tower::Service<
                rsnetwork::http::Request<rsnetwork::tower::RequestBody<server::TowerReader<TcpStream>>>,
                Response = rsnetwork::http::Response<B>,
            > + Clone
            + Send
            + 'static,
        B: rsnetwork::tower::Body + 'static,
    {
        let handler =
            move |exchange: Exchange<TcpStream>| exchange.mount_tower(&adapter, &service, server::TowerReader::new);
        Self::serve(handle, address, accept, pools, make, handler).await
    }

    /// The address of each listener: with port 0, the port that the bind on worker 0 got.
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
        counts.report(self.topology)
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

/// Where the accept task of a worker takes its connections from.
enum Source {
    /// Its own listener in the reuse-port group.
    #[cfg(target_os = "linux")]
    Listener(TcpListener),
    /// The hand-off of the acceptor.
    Inbox(Arc<Hand>),
}

/// The start of the accept tasks of a server. Each task takes its places on its worker first, and
/// accepts only after each task holds them. So a server that cannot take them on one worker
/// accepts no connection on any worker.
pub(crate) struct Start {
    /// The tasks that do not hold their places yet, or `None` after a refusal of the start.
    taking: Mutex<Option<u32>>,
    /// Wakes each wait when the start settles.
    settled: rsasync::event::Event,
}

impl Start {
    pub(crate) fn new(tasks: u32) -> Self {
        Self {
            taking: Mutex::new(Some(tasks)),
            settled: rsasync::event::Event::new(),
        }
    }

    /// Counts a task that holds its places (`true`), or refuses the start (`false`): for a task
    /// that cannot take them, or for a call of `serve` that ends before the start.
    pub(crate) fn report(&self, held: bool) {
        let settled = {
            let mut taking = self.taking.lock().unwrap_or_else(PoisonError::into_inner);
            *taking = taking.filter(|_| held).map(|tasks| tasks.saturating_sub(1));
            matches!(*taking, None | Some(0))
        };
        if settled {
            self.settled.notify_all();
        }
    }

    /// Waits until the start settles. Gives `true` when each task holds its places, and `false`
    /// at a refusal. Each task reports in its first poll, and only the shutdown of the runtime
    /// stops one before it, which ends this wait too.
    pub(crate) async fn wait(&self) -> bool {
        loop {
            // The wait counts from its call, so a start that settles after the check ends it.
            let settled = self.settled.wait();
            let taking = *self.taking.lock().unwrap_or_else(PoisonError::into_inner);
            match taking {
                Some(0) => return true,
                None => return false,
                Some(_) => settled.await,
            }
        }
    }
}

/// What the accept task of a worker waits for.
enum Event {
    Accepted(io::Result<TcpStream>),
    /// The accept did not run: the listener refused it, or the stream refused its descriptor.
    Refused,
    Close,
}

/// The next connection of `listener`.
async fn accepted(listener: &mut TcpListener) -> Event {
    match listener.accept() {
        Ok(accept) => match accept.await {
            Ok(accepted) => Event::Accepted(accepted.map(|(stream, _peer)| stream)),
            Err(_) => Event::Close,
        },
        Err(_) => Event::Refused,
    }
}

/// The next connection of `source` for the worker with the index `worker`.
async fn next(source: &mut Source, worker: usize) -> Event {
    match source {
        #[cfg(target_os = "linux")]
        Source::Listener(listener) => accepted(listener).await,
        Source::Inbox(hand) => {
            let fd = poll_fn(|cx| hand.take(worker, cx)).await;
            match TcpStream::adopt(fd) {
                Ok(stream) => Event::Accepted(Ok(stream)),
                // A descriptor that the stream refused closes, and its place goes back.
                Err(_) => {
                    hand.release(worker);
                    Event::Refused
                }
            }
        }
    }
}

/// Accepts the connections of `source` on this worker, the worker with the index `worker`, after
/// the start, until the close, and then drains and joins them. It gives the close of `signal` to
/// its connections. Gives the counts of the worker.
async fn accepts<M, H, F>(
    mut source: Source,
    connections_max: NonZeroUsize,
    (pools, make): (Pools, M),
    handler: H,
    (signal, start, worker): (Arc<Signal>, Arc<Start>, usize),
) -> Counts
where
    M: Fn() -> Result<Core, Error>,
    H: Fn(Exchange<TcpStream>) -> F + Clone + 'static,
    F: Future<Output = Result<(), Error>> + 'static,
{
    let handed = match &source {
        Source::Inbox(hand) => Some((Arc::clone(hand), worker)),
        #[cfg(target_os = "linux")]
        Source::Listener(_) => None,
    };
    let tally = Tally::<TcpStream>::new(connections_max, handed);
    start.report(tally.is_some());
    // A task that does not start ends. A listener of the task closes at its drop.
    let (Some(tally), true) = (tally, start.wait().await) else {
        return Counts::default();
    };
    // A cancel of this task, as at the drop of the server, cancels the task of each connection.
    let tally = DropGuard::new(Rc::new(tally), |tally| tally.cancel());
    loop {
        let event = {
            let mut accepted = pin!(next(&mut source, worker));
            poll_fn(|cx| {
                if let Some(deadline) = signal.poll(worker, cx) {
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
                let Some(connection) = make()
                    .ok()
                    .and_then(|server| Http::new(server, stream, pools.clone()).ok())
                else {
                    continue;
                };
                // The handler of each HTTP/2 request is a task of this worker.
                let spawn = |handler, token| {
                    spawn_local(server::handle(handler, token))
                        .map(|task| task.cancel_handle())
                        .map_err(SpawnRefused::into_future)
                };
                if let Ok(task) = spawn_local(server::run(connection, handler.clone(), spawn, ending)) {
                    tally.started(place, task.cancel_handle());
                }
            }
        }
    }
    // No more accepts: the listener closes, or the connections that wait in the inbox close.
    // Each connection ends by the deadline of the close, after its handler. A listener that
    // failed ends the accepts before the close, so the drain gives the close on when it comes.
    match source {
        #[cfg(target_os = "linux")]
        Source::Listener(listener) => {
            if let Ok(close) = listener.close() {
                let _closed = close.await;
            }
        }
        Source::Inbox(hand) => {
            for _ in 0..hand.drain(worker) {
                tally.refused();
            }
        }
    }
    poll_fn(|cx| {
        if let Some(deadline) = signal.poll(worker, cx) {
            tally.close(deadline);
        }
        if tally.drained(cx) {
            return Poll::Ready(());
        }
        Poll::Pending
    })
    .await;
    tally.counts()
}

/// What the acceptor waits for.
enum Turn {
    /// A worker has a free place.
    Place,
    Close,
}

/// The acceptor: binds the listener of `address` on this worker, gives its result to `hand`, and
/// then, while a worker has a free place, accepts a connection and gives it to the worker with the
/// fewest live connections at that moment, until the close.
/// A connection over the limits waits in the backlog. Its task has the index of the last task of
/// `signal`. `unbound` tells the bind when this task drops before it. Gives the accepts that
/// failed.
async fn give(
    address: SocketAddr,
    hand: Arc<Hand>,
    signal: Arc<Signal>,
    unbound: DropGuard<Arc<Hand>, impl FnOnce(Arc<Hand>)>,
) -> Counts {
    let first = WorkerId::new(0);
    let bound = match TcpListener::bind(address, TcpOptions::default()) {
        Ok(bind) => match bind.await {
            Ok(Ok(listener)) => Ok(listener),
            Ok(Err(error)) => Err(GroupError::Bind(first, error)),
            Err(_) => Err(GroupError::Ended(first)),
        },
        Err(refused) => Err(GroupError::Refused(first, refused.reason())),
    };
    drop(DropGuard::dismiss(unbound));
    let mut listener = match bound {
        Ok(listener) => {
            hand.bound(Ok(listener.local_addr()));
            listener
        }
        Err(error) => {
            hand.bound(Err(error));
            return Counts::default();
        }
    };
    let task = hand.workers();
    let mut counts = Counts::default();
    // The first choice is worker 0.
    let mut last = task.saturating_sub(1);
    loop {
        let turn = poll_fn(|cx| {
            if signal.poll(task, cx).is_some() {
                return Poll::Ready(Turn::Close);
            }
            hand.poll_place(cx).map(|()| Turn::Place)
        })
        .await;
        let Turn::Place = turn else { break };
        let event = {
            let mut accept = pin!(accepted(&mut listener));
            poll_fn(|cx| {
                if signal.poll(task, cx).is_some() {
                    return Poll::Ready(Event::Close);
                }
                accept.as_mut().poll(cx)
            })
            .await
        };
        match event {
            Event::Accepted(Ok(stream)) => match stream.into_fd() {
                Ok(fd) => {
                    // The choice comes after the accept, so a connection that ended while the
                    // accept waited counts.
                    let worker = hand.reserve(last);
                    hand.give(worker, fd);
                    last = worker;
                }
                // A stream that ran no operation has no state, so this does not come: the
                // refused stream closes at its drop.
                Err(_) => counts.refused = counts.refused.saturating_add(1),
            },
            Event::Refused | Event::Accepted(Err(_)) => counts.refused = counts.refused.saturating_add(1),
            Event::Close => break,
        }
    }
    if let Ok(close) = listener.close() {
        let _closed = close.await;
    }
    // A connection given after its worker drained at the close waits in its inbox: it closes, and
    // counts as refused.
    for worker in 0..hand.workers() {
        counts.refused = counts.refused.saturating_add(hand.drain(worker));
    }
    counts
}
