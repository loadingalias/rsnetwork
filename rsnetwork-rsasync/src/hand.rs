//! The hand-off of the single acceptor of a local server: the accepted descriptors that wait for
//! each worker, and the live connections of each worker, which the acceptor reads to choose one.
//!
//! The acceptor accepts a connection only while a worker has a free place. Then it reserves a place
//! on the worker with the fewest live connections at that moment: a connection that ended while the
//! accept waited counts. Only the acceptor adds a connection, so the count of a worker never passes
//! its limit. A worker gives a place back at the end of each connection, and wakes the acceptor
//! when it waits for a place.

use core::net::SocketAddr;
use core::num::NonZeroUsize;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use std::collections::VecDeque;
use std::os::fd::OwnedFd;
use std::sync::{Mutex, PoisonError};

use rsasync::runtime::GroupError;

/// The result of the bind of the listener of the acceptor.
type Bound = Result<SocketAddr, GroupError>;

/// The hand-off between the acceptor and the workers of one local server.
pub(crate) struct Hand {
    inboxes: Box<[Inbox]>,
    /// The connections of each worker at most: `connections_max` of the server.
    places: usize,
    /// The acceptor, while it waits for a free place.
    acceptor: Mutex<Option<Waker>>,
    /// The result of the bind of the listener, and the call of `serve` that waits for it.
    bound: Mutex<(Option<Bound>, Option<Waker>)>,
}

/// What one worker takes from the acceptor.
struct Inbox {
    /// The descriptors that wait for the worker, and the waker of its accept task.
    queue: Mutex<(VecDeque<OwnedFd>, Option<Waker>)>,
    /// The connections of the worker: in the queue, and running.
    live: AtomicUsize,
}

/// Takes the lock of `mutex`. Only the binding takes it, in calls that do not panic.
fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Keeps the waker of `cx` in `place`, with no clone when it holds that waker already.
fn wake_at(place: &mut Option<Waker>, cx: &Context<'_>) {
    match place {
        Some(waker) => waker.clone_from(cx.waker()),
        None => *place = Some(cx.waker().clone()),
    }
}

impl Hand {
    /// The hand-off of `workers` workers with `places` connections each, or `None` when the
    /// allocator refuses its queues.
    pub(crate) fn new(workers: u32, places: NonZeroUsize) -> Option<Self> {
        let mut inboxes = Vec::new();
        inboxes.try_reserve_exact(usize::try_from(workers).ok()?).ok()?;
        for _ in 0..workers {
            let mut queue = VecDeque::new();
            queue.try_reserve_exact(places.get()).ok()?;
            inboxes.push(Inbox {
                queue: Mutex::new((queue, None)),
                live: AtomicUsize::new(0),
            });
        }
        Some(Self {
            inboxes: inboxes.into_boxed_slice(),
            places: places.get(),
            acceptor: Mutex::new(None),
            bound: Mutex::new((None, None)),
        })
    }

    /// Whether a worker has a free place. Else `cx`, the acceptor, wakes at the next one.
    pub(crate) fn poll_place(&self, cx: &Context<'_>) -> Poll<()> {
        let free = || {
            self.inboxes
                .iter()
                .any(|inbox| inbox.live.load(Ordering::Acquire) < self.places)
        };
        if free() {
            return Poll::Ready(());
        }
        wake_at(&mut lock(&self.acceptor), cx);
        // A place that a worker gave back before the waker was in place.
        if free() { Poll::Ready(()) } else { Poll::Pending }
    }

    /// Reserves a place on the worker with the fewest live connections now, the first of them
    /// after `last` in turn, and gives its index. Call it after [`poll_place`](Self::poll_place)
    /// gave a free place: only the acceptor adds, so that place is still free.
    pub(crate) fn reserve(&self, last: usize) -> usize {
        let count = self.inboxes.len();
        let chosen = (1..=count)
            .map(|step| (last + step) % count)
            .map(|index| (index, self.inboxes[index].live.load(Ordering::Acquire)))
            .filter(|&(_, live)| live < self.places)
            .min_by_key(|&(_, live)| live)
            .map(|(index, _)| index);
        let chosen = chosen.expect("a free place stays free until the acceptor reserves it");
        self.inboxes[chosen].live.fetch_add(1, Ordering::AcqRel);
        chosen
    }

    /// The workers of the hand-off.
    pub(crate) fn workers(&self) -> usize {
        self.inboxes.len()
    }

    /// Gives `fd`, a connection that holds a place reserved on `worker`, to that worker.
    pub(crate) fn give(&self, worker: usize, fd: OwnedFd) {
        let waker = {
            let mut queue = lock(&self.inboxes[worker].queue);
            // The reserved place is a place of the queue, which holds each place of the worker.
            queue.0.push_back(fd);
            queue.1.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// Takes the next connection of `worker`, or `Poll::Pending`: then `cx`, the accept task of
    /// the worker, wakes at the next one.
    pub(crate) fn take(&self, worker: usize, cx: &Context<'_>) -> Poll<OwnedFd> {
        let mut queue = lock(&self.inboxes[worker].queue);
        match queue.0.pop_front() {
            Some(fd) => Poll::Ready(fd),
            None => {
                wake_at(&mut queue.1, cx);
                Poll::Pending
            }
        }
    }

    /// Gives back a place of `worker` at the end of a connection, and wakes the acceptor.
    pub(crate) fn release(&self, worker: usize) {
        self.inboxes[worker].live.fetch_sub(1, Ordering::AcqRel);
        let waker = lock(&self.acceptor).take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// Closes each connection that waits for `worker`, at the close of the server, and gives back
    /// its place. Gives how many it closed. The queue keeps its room for each place.
    pub(crate) fn drain(&self, worker: usize) -> u64 {
        let mut closed = 0;
        loop {
            let waiting = lock(&self.inboxes[worker].queue).0.pop_front();
            let Some(fd) = waiting else { return closed };
            drop(fd);
            self.release(worker);
            closed += 1;
        }
    }

    /// Gives the result of the bind of the listener to the call that waits for it.
    pub(crate) fn bound(&self, result: Bound) {
        let waker = {
            let mut bound = lock(&self.bound);
            bound.0 = Some(result);
            bound.1.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// The result of the bind, when it came: else `cx` wakes when it comes.
    pub(crate) fn poll_bound(&self, cx: &Context<'_>) -> Poll<Bound> {
        let mut bound = lock(&self.bound);
        match bound.0.take() {
            Some(result) => Poll::Ready(result),
            None => {
                wake_at(&mut bound.1, cx);
                Poll::Pending
            }
        }
    }
}
