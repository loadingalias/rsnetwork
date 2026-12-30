//! The receive and output regions of a binding: one pool for each thread that uses it.
//!
//! The home of each slot is a thread. A call takes the slots of the pool of its current thread,
//! with no lock. A slot that drops on another thread goes back to its own pool. A call that finds
//! no free slot takes a region of its own, which the budget pays for. When the budget cannot pay,
//! the call waits in the queue of its thread, and holds no slot while it waits. The next return
//! wakes the first call of the queue, and that call passes the turn on after its next pump.

use core::alloc::Layout;
use core::cell::RefCell;
use core::fmt;
use core::num::NonZeroU32;
use core::ptr;
use core::task::{Context, Waker};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::task::Wake;

use rstypes::buffer::{Arm, Pool, PoolError};
use rstypes::capacity::Budget;

use crate::drive::{Error, Kind};

/// The receive regions and the output regions of the connections of a binding: one [`Pool`]
/// for each thread, which the thread makes at its first use.
///
/// Give one `Pools` to the connections that share a budget, for example each connection of a
/// server. Each thread that drives one of them charges a pool of `slots` slots of `slot` to the
/// budget at its first use, and keeps it while both the thread and the `Pools` live. A call takes
/// the slots of the pool of its current thread, with no lock. A slot comes back when the last view
/// of its bytes drops, on any thread. A read that gives no byte gives back its slot, so an idle
/// connection holds none.
///
/// A binding gives each call the pool of its thread with [`with`](Self::with) or
/// [`pump`](Self::pump). The views that your code keeps also keep their slots, and so does a slow
/// peer that sends a part of a TLS record. So a connection that finds no free slot takes a region
/// of its own of the size `slot` from [`poll_slot`](Self::poll_slot), with an allocation. The
/// budget pays for it until the last view of its bytes drops. When the budget cannot pay, the
/// connection waits until a slot returns to the pool of its thread. It holds no slot while it
/// waits, and it loses no byte. Thus `slots` sets the speed, and the budget sets the limit.
///
/// A TLS connection decrypts in place in a slot of at least `tls::RECORD_BYTES_MAX` bytes, and
/// seals its records into slots. With smaller slots, it uses regions of its own. An HTTP/2 server
/// over TCP writes its responses into slots when its frame slot is full.
///
/// When the budget or the allocator refuses the pool of a thread, each call on that thread
/// refuses with [`Kind::Overload`], until a later call can make the pool. A `slot` that a
/// [`Pool`] refuses, for example a size of zero, refuses each call with [`Kind::Misuse`].
#[derive(Clone)]
pub struct Pools(Arc<Group>);

/// The pools of one [`Pools`] and their settings.
struct Group {
    budget: Budget,
    slots: NonZeroU32,
    slot: Layout,
    /// The home of each thread that used the group. A home drops with the group or at the exit of
    /// its thread, whichever comes first.
    homes: Mutex<Vec<Arc<Home>>>,
}

/// The pool of one thread, and the calls that wait for its slots.
struct Home {
    /// Only the thread of the home borrows its pool.
    pool: RefCell<Pool>,
    queue: Arc<Queue>,
    /// The waker that the pool wakes at its next return: the queue.
    waker: Waker,
}

#[expect(unsafe_code, reason = "only the thread of a home borrows its pool")]
// SAFETY: a home is in its group, which each thread reaches, and in the thread-local list of the
// thread that made it. Only that list gives `pool`, so only that thread borrows it. The group only
// keeps and drops the home. A drop has no other reference, and a `Pool` can drop on any thread.
// The other fields are `Sync`.
unsafe impl Sync for Home {}

/// The calls that wait for a slot of the pool of one home, in their order.
#[derive(Debug, Default)]
struct Queue(Mutex<Calls>);

#[derive(Debug, Default)]
struct Calls {
    /// The key of the next call. The keys in `waiting` increase from front to back.
    next: u64,
    waiting: VecDeque<(u64, Waker)>,
    /// A return woke no call: the next call that waits has the turn at once.
    turn: bool,
}

impl Wake for Queue {
    fn wake(self: Arc<Self>) {
        self.pass();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.pass();
    }
}

impl Queue {
    fn lock(&self) -> MutexGuard<'_, Calls> {
        // Each change of the calls is one push, pop, or remove, so a panic leaves them whole.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Gives the turn to the first call that waits, or else to the next call that comes.
    fn pass(&self) {
        let first = {
            let mut calls = self.lock();
            let first = calls.waiting.pop_front();
            calls.turn = first.is_none();
            first
        };
        if let Some((_, waker)) = first {
            waker.wake();
        }
    }

    /// Puts a call in the queue with `waker`, or keeps the place `key` of the call and takes its
    /// new waker. Gives the key of its place, or `None` when the call has the turn: a return took
    /// it out of the queue, or found no call.
    fn wait(&self, key: Option<u64>, waker: &Waker) -> Result<Option<u64>, Error> {
        let mut calls = self.lock();
        if let Some(key) = key {
            let place = calls.waiting.binary_search_by_key(&key, |&(call, _)| call);
            return Ok(place.ok().map(|place| {
                calls.waiting[place].1.clone_from(waker);
                key
            }));
        }
        if calls.turn {
            calls.turn = false;
            return Ok(None);
        }
        calls.waiting.try_reserve(1).map_err(|_| QUEUE)?;
        let key = calls.next;
        calls.next = key.wrapping_add(1);
        calls.waiting.push_back((key, waker.clone()));
        Ok(Some(key))
    }

    /// Takes the call `key` out of the queue. Gives `true` when a return took it out before.
    fn leave(&self, key: u64) -> bool {
        let mut calls = self.lock();
        let place = calls.waiting.binary_search_by_key(&key, |&(call, _)| call);
        place.map(|place| calls.waiting.remove(place)).is_err()
    }
}

/// The refusal of a call whose queue cannot grow.
const QUEUE: Error = Error::new(Kind::Overload, "the allocator refused a place in the queue of the pool");

/// The refusal of a call whose thread cannot record its pool.
const HOME: Error = Error::new(
    Kind::Overload,
    "the allocator refused the record of the pool of this thread",
);

/// The home of a group on the current thread.
struct Entry {
    group: Weak<Group>,
    home: Weak<Home>,
}

/// The homes of the current thread. At the exit of the thread, each home leaves its group.
struct Homes(Vec<Entry>);

impl Drop for Homes {
    fn drop(&mut self) {
        for entry in self.0.drain(..) {
            if let Some(group) = entry.group.upgrade() {
                group
                    .lock()
                    .retain(|home| !ptr::eq(Arc::as_ptr(home), entry.home.as_ptr()));
            }
        }
    }
}

thread_local! {
    static HOMES: RefCell<Homes> = const { RefCell::new(Homes(Vec::new())) };
}

/// The wait of one call for a slot of the pool of its thread: its place in the queue of the
/// thread, or its turn after a return. Keep one for each call that waits, and drop it at the end
/// of the call: a call that ends gives its turn to the next call of the queue.
#[derive(Debug, Default)]
pub struct SlotWait {
    /// The queue that the call is in, with its key.
    queued: Option<(Arc<Queue>, u64)>,
    /// The queue whose turn the call has. The call passes the turn on after its next pump, or at
    /// its drop.
    turn: Option<Arc<Queue>>,
    /// The region of its own for the next pump of the call: a pool of one slot.
    own: Option<Pool>,
}

impl SlotWait {
    /// Takes the call out of its queue. A call that a return took out has the turn.
    fn leave(&mut self) {
        if let Some((queue, key)) = self.queued.take()
            && queue.leave(key)
        {
            self.turn = Some(queue);
        }
    }

    /// Ends the wait: the call leaves its queue, and gives its turn to the next call of the queue.
    /// Call it when the call waits for no slot.
    pub fn end(&mut self) {
        self.leave();
        if let Some(queue) = self.turn.take() {
            queue.pass();
        }
    }
}

impl Drop for SlotWait {
    fn drop(&mut self) {
        // A call that ends before its pump gives its turn on.
        self.end();
    }
}

impl Pools {
    /// Gives each thread that drives a connection of these pools a pool of `slots` slots of
    /// `slot`, charged to `budget` at its first use. Makes no pool.
    pub fn new(budget: &Budget, slots: NonZeroU32, slot: Layout) -> Self {
        Self(Arc::new(Group {
            budget: budget.clone(),
            slots,
            slot,
            homes: Mutex::new(Vec::new()),
        }))
    }

    /// The home of the group on the current thread. Makes it at the first use.
    fn home(&self) -> Result<Arc<Home>, Error> {
        let found = HOMES.try_with(|homes| {
            let Homes(entries) = &mut *homes.borrow_mut();
            let group = Arc::as_ptr(&self.0);
            if let Some(home) = entries
                .iter()
                .find(|entry| ptr::eq(entry.group.as_ptr(), group))
                .and_then(|entry| entry.home.upgrade())
            {
                return Ok(home);
            }
            // The entry of a group that dropped keeps the memory of the group: drop it.
            entries.retain(|entry| entry.group.strong_count() > 0);
            entries.try_reserve(1).map_err(|_| HOME)?;
            let home = self.0.make()?;
            let mut homes = self.0.lock();
            homes.try_reserve(1).map_err(|_| HOME)?;
            homes.push(Arc::clone(&home));
            entries.push(Entry {
                group: Arc::downgrade(&self.0),
                home: Arc::downgrade(&home),
            });
            Ok(home)
        });
        found.map_err(|_| Error::new(Kind::Misuse, "the thread exits: it has no pool"))?
    }

    /// The budget that the pools charge, which the QUIC endpoints of a binding and their forward
    /// queues charge too.
    pub fn budget(&self) -> &Budget {
        &self.0.budget
    }

    /// Calls `f` with the pool of the current thread, for a call that waits for no slot, such as
    /// the output of a TLS connection. Refuses when the thread cannot make its pool.
    pub fn with<T>(&self, f: impl FnOnce(&mut Pool) -> T) -> Result<T, Error> {
        Ok(f(&mut self.home()?.pool.borrow_mut()))
    }

    /// Whether the pool of the current thread has a free slot.
    pub(crate) fn spare(&self) -> bool {
        self.with(|pool| pool.acquire().is_ok()).unwrap_or(false)
    }

    /// Calls `f`, the pump of the call of `wait`, with the region that the call took from
    /// [`poll_slot`](Self::poll_slot), or else with the pool of the current thread. A call
    /// that has the turn of a queue then passes it on: it arms the pool of its thread again for
    /// the next call, or wakes that call when a slot is free or the queue is of another thread.
    pub fn pump<T>(&self, wait: &mut SlotWait, f: impl FnOnce(&mut Pool) -> T) -> Result<T, Error> {
        if let Some(mut own) = wait.own.take() {
            return Ok(f(&mut own));
        }
        let home = self.home()?;
        let mut pool = home.pool.borrow_mut();
        let pumped = f(&mut pool);
        if let Some(queue) = wait.turn.take()
            && (!Arc::ptr_eq(&queue, &home.queue) || pool.arm(&home.waker) == Arm::Returned)
        {
            queue.pass();
        }
        Ok(pumped)
    }

    /// Gets a region for a call whose last pump found no free slot. Gives whether the call has one:
    /// then pump again with [`pump`](Self::pump). The region is one of its own when the budget pays
    /// for it. Else the call waits for a slot of the pool of the current thread: it puts the call of
    /// `cx` in the queue of the thread, and arms the pool. A return under way can still give no slot
    /// at the next pump, so a host that pumps again at once also lets its other work run, as the
    /// cooperative budget of Tokio does.
    pub fn poll_slot(&self, cx: &Context<'_>, wait: &mut SlotWait) -> Result<bool, Error> {
        let home = self.home()?;
        // A call that moved to another thread leaves the queue of its old thread, and gives a turn
        // there to the next call at once.
        if wait
            .queued
            .as_ref()
            .is_some_and(|(queue, _)| !Arc::ptr_eq(queue, &home.queue))
        {
            wait.leave();
        }
        if let Some(queue) = wait.turn.take_if(|queue| !Arc::ptr_eq(queue, &home.queue)) {
            queue.pass();
        }
        if wait.turn.is_some() || wait.own.is_some() {
            return Ok(true);
        }
        if let Ok(own) = Pool::new(&self.0.budget, NonZeroU32::MIN, self.0.slot) {
            wait.end();
            wait.own = Some(own);
            return Ok(true);
        }
        let key = wait.queued.take().map(|(_, key)| key);
        // The call takes its place before the arm, so no return between them is lost.
        if let Some(key) = home.queue.wait(key, cx.waker())? {
            if home.pool.borrow_mut().arm(&home.waker) == Arm::Armed {
                wait.queued = Some((Arc::clone(&home.queue), key));
                return Ok(false);
            }
            // A slot is free, or comes in a moment: the call leaves the queue. A return that took
            // it out first gave it the turn.
            if !home.queue.leave(key) {
                return Ok(true);
            }
        }
        wait.turn = Some(Arc::clone(&home.queue));
        Ok(true)
    }
}

impl Group {
    /// The pool of the group on the current thread, as a new home.
    fn make(&self) -> Result<Arc<Home>, Error> {
        let pool = Pool::new(&self.budget, self.slots, self.slot).map_err(|refused| match refused {
            PoolError::Layout => Error::new(Kind::Misuse, "the slot layout of the pools makes no pool"),
            PoolError::Budget(_) => Error::new(Kind::Overload, "the budget cannot charge the pool of this thread"),
            _ => Error::new(Kind::Overload, "the allocator refused the pool of this thread"),
        })?;
        let queue = Arc::new(Queue::default());
        let waker = Waker::from(Arc::clone(&queue));
        Ok(Arc::new(Home {
            pool: RefCell::new(pool),
            queue,
            waker,
        }))
    }

    fn lock(&self) -> MutexGuard<'_, Vec<Arc<Home>>> {
        // The list changes in one push or one retain, so a panic leaves it whole.
        self.homes.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl fmt::Debug for Pools {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pools")
            .field("slots", &self.0.slots)
            .field("slot", &self.0.slot)
            .finish_non_exhaustive()
    }
}
