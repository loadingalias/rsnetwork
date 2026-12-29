//! The forward queues of the server endpoints of one set of [`EndpointKeys`]: the endpoint of
//! each worker gives each datagram of a connection of another worker to the driver of that
//! worker.

use core::num::NonZeroUsize;
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::{Context, Waker};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use rstypes::buffer::Backing;
use rstypes::capacity::{Budget, Permit};

use crate::drive::{Error, Kind};
use crate::host::shared::Wakes;
use crate::host::udp::Received;
use crate::quic::EndpointKeys;

const NO_ROOM: Error = Error::new(Kind::Overload, "the budget refused the forward queues of QUIC workers");
const NO_WORKER: Error = Error::new(
    Kind::Misuse,
    "the worker number of the listener has no queue in these QUIC workers",
);
const OTHER_KEYS: Error = Error::new(
    Kind::Misuse,
    "the endpoints of one set of QUIC workers have one set of keys",
);

/// The server endpoints of one set of [`EndpointKeys`], one for each worker number below the
/// number of workers of [`new`](Self::new), which give each other the datagrams of their
/// connections.
///
/// A server issues connection IDs that name its worker. When a client moves to another address,
/// the host can give its datagrams to the socket of another worker, for example to the socket of
/// another thread in a reuse-port group. The endpoint of that worker then gives each such receive
/// region to the queue of the worker of the connection, with no copy, and the driver of that
/// worker opens it. A queue holds at most `places` regions: a region that finds no place drops,
/// and the [`Forwards`] of the worker that dropped it count it. A region keeps its slot of the
/// pools of its worker until the other worker drops it. Clones share the queues.
#[derive(Clone)]
pub struct Workers(Arc<Group>);

struct Group {
    inboxes: Vec<Inbox>,
    places: usize,
    /// The keys of the endpoints of the group, which the first endpoint that joins sets.
    keys: Mutex<Option<Weak<EndpointKeys>>>,
    _charge: Permit,
}

/// The queue of one worker, and the counts of its driver.
struct Inbox {
    queue: Mutex<Queue>,
    forwarded: AtomicU64,
    dropped: AtomicU64,
    misrouted: AtomicU64,
}

struct Queue {
    regions: VecDeque<(Backing, Received)>,
    /// The driver of the worker, while it waits.
    driver: Option<Waker>,
    /// No driver takes the regions: each region that comes drops.
    closed: bool,
}

/// What the endpoint of one worker of [`Workers`] did with the datagrams of the connections of
/// other workers. The connection of a dropped datagram counts a loss on its path. These counts
/// show that the drop was local.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Forwards {
    /// Receive regions that this worker gave to the queue of the worker of their connection.
    pub forwarded: u64,
    /// Receive regions that this worker dropped, because the queue of their worker had no place
    /// or no endpoint.
    pub dropped: u64,
    /// Datagrams of a connection of another worker that this worker dropped, because it could not
    /// forward them: a datagram after the first one of a coalesced receive, or a datagram in a
    /// region that another worker forwarded here.
    pub misrouted: u64,
}

fn lock<X>(mutex: &Mutex<X>) -> MutexGuard<'_, X> {
    // Only this module holds the locks, in calls that do not panic.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl core::fmt::Debug for Workers {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Workers")
            .field("workers", &self.0.inboxes.len())
            .field("places", &self.0.places)
            .finish_non_exhaustive()
    }
}

impl Workers {
    /// The queues of `workers` endpoints, the worker numbers 0 to `workers - 1`, each with
    /// `places` places, charged to `budget`.
    ///
    /// Refuses with [`Kind::Overload`] when the budget or the allocator refuses them.
    pub fn new(workers: NonZeroUsize, places: NonZeroUsize, budget: &Budget) -> Result<Self, Error> {
        let each = size_of::<Inbox>() + places.get().saturating_mul(size_of::<(Backing, Received)>());
        let bytes = workers.get().saturating_mul(each) as u64;
        let allocations = (workers.get() as u64).saturating_add(2) * Budget::ALLOCATION_BYTES;
        let charge = budget.reserve(bytes.saturating_add(allocations)).map_err(|_| NO_ROOM)?;
        let mut inboxes = Vec::new();
        inboxes.try_reserve_exact(workers.get()).map_err(|_| NO_ROOM)?;
        for _ in 0..workers.get() {
            let mut regions = VecDeque::new();
            regions.try_reserve_exact(places.get()).map_err(|_| NO_ROOM)?;
            inboxes.push(Inbox {
                queue: Mutex::new(Queue {
                    regions,
                    driver: None,
                    closed: true,
                }),
                forwarded: AtomicU64::new(0),
                dropped: AtomicU64::new(0),
                misrouted: AtomicU64::new(0),
            });
        }
        let group = Group {
            inboxes,
            places: places.get(),
            keys: Mutex::new(None),
            _charge: charge,
        };
        Arc::try_new(group).map(Self).map_err(|_| NO_ROOM)
    }

    /// The number of workers: each worker number of the group is below it.
    fn len(&self) -> usize {
        self.0.inboxes.len()
    }

    /// What the endpoint of `worker` did with the datagrams of other workers, or `None` for a
    /// worker number of no queue.
    pub fn report(&self, worker: usize) -> Option<Forwards> {
        let inbox = self.0.inboxes.get(worker)?;
        Some(Forwards {
            forwarded: inbox.forwarded.load(Ordering::Relaxed),
            dropped: inbox.dropped.load(Ordering::Relaxed),
            misrouted: inbox.misrouted.load(Ordering::Relaxed),
        })
    }

    /// Opens the queue of `worker` for the endpoint of a listener with `keys`. Gives the index of
    /// the queue. Refuses a worker number of no queue, and keys other than those of the group.
    pub(super) fn join(&self, worker: u64, keys: &Arc<EndpointKeys>) -> Result<usize, Error> {
        let index = usize::try_from(worker)
            .ok()
            .filter(|&index| index < self.len())
            .ok_or(NO_WORKER)?;
        {
            let mut group = lock(&self.0.keys);
            match group.as_ref().and_then(Weak::upgrade) {
                Some(known) if !Arc::ptr_eq(&known, keys) => return Err(OTHER_KEYS),
                Some(_) => {}
                None => *group = Some(Arc::downgrade(keys)),
            }
        }
        // The keys give each worker number to one live listener, so no other driver takes this
        // queue.
        lock(&self.0.inboxes[index].queue).closed = false;
        Ok(index)
    }

    /// Gives `region` from the worker `from` to the queue of the worker `to`, and puts the waker
    /// of its driver in `wakes`. Counts it as forwarded by `from`, or as dropped when the queue
    /// has no place or no driver, or `to` has no queue.
    pub(super) fn give(&self, from: usize, to: u64, region: Backing, received: Received, wakes: &mut Wakes) {
        let inbox = usize::try_from(to).ok().and_then(|to| self.0.inboxes.get(to));
        let refused = match inbox {
            Some(inbox) => {
                let mut queue = lock(&inbox.queue);
                if queue.closed || queue.regions.len() >= self.0.places {
                    Some(region)
                } else {
                    queue.regions.push_back((region, received));
                    wakes.extend(queue.driver.take());
                    None
                }
            }
            None => Some(region),
        };
        let from = &self.0.inboxes[from];
        let count = if refused.is_some() {
            &from.dropped
        } else {
            &from.forwarded
        };
        count.fetch_add(1, Ordering::Relaxed);
        // A refused region drops after the lock, and goes back to the pool of its worker.
        drop(refused);
    }

    /// Counts a datagram that the worker `worker` could not forward.
    pub(super) fn misrouted(&self, worker: usize) {
        self.0.inboxes[worker].misrouted.fetch_add(1, Ordering::Relaxed);
    }

    /// Takes the next region of the queue of `worker`, or makes `cx` wake at the next one.
    pub(super) fn take(&self, worker: usize, cx: &Context<'_>) -> Option<(Backing, Received)> {
        let mut queue = lock(&self.0.inboxes[worker].queue);
        let next = queue.regions.pop_front();
        if next.is_none() && !queue.driver.as_ref().is_some_and(|known| known.will_wake(cx.waker())) {
            queue.driver = Some(cx.waker().clone());
        }
        next
    }

    /// Closes the queue of `worker`, whose driver ended: its regions drop, and so does each later
    /// one.
    pub(super) fn close(&self, worker: usize) {
        let mut queue = lock(&self.0.inboxes[worker].queue);
        queue.closed = true;
        queue.driver = None;
        // The queue keeps its room for the next endpoint of the worker.
        queue.regions.clear();
    }
}
