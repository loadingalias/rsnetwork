//! One connection of the core that many handles share: for example the exchanges of the streams
//! of an HTTP/2 connection, each in a task of its own.
//!
//! [`Shared`] holds the transport of a binding with its connection, and a record of each handle
//! that waits: for a change of its stream, for a place, or for a change of the connection. One of
//! the handles that wait, the driver, also waits for the transport and the clock. After each turn,
//! only handles of streams that changed wake. A new request of a server wakes its request loop one
//! time. Until the loop takes the request, it costs the other handles no turn. Another handle can
//! give the connection an earlier deadline or output for the transport. Then the driver wakes and
//! checks which events to wait for. A connection can have an owner of its I/O ([`Shared::own`]),
//! such as the request loop of a server: it keeps the drive while it runs, so the calls of the
//! other handles move no bytes. Its next turn moves them, and wakes the handles of the streams that
//! those calls changed. A handle that waits for a place of the connection waits in its
//! order: one order for a new stream, and one for the calls of a stream, such as room for a head.
//! When the connection moves, only the first handle of each order wakes. A call of a stream that
//! cannot take its place gives the wake to the next one, because its stream can hold it back while
//! the place is free.
//!
//! A binding keeps a [`Shared`] under its lock: none when the handles stay on one thread, or a
//! mutex when they run on several threads. Each call of a handle turns the connection under the
//! lock with [`Shared::turn`], and wakes the handles of the turn after it releases the lock, with
//! [`waking`]: a waker can call the connection. The binding gives only its [`Transport`]: the turn
//! that moves the bytes, and the wait of the driver for the events of its [`Interest`].

use core::cell::Cell;
use core::task::Waker;
use std::collections::VecDeque;

use crate::drive::{Error, Kind};
use crate::host::{Io, Wait, leave_order};
use crate::message::Stream;

/// A connection of the core that many handles can share: each client, and [`server::Http`].
///
/// [`server::Http`]: crate::server::Http
pub trait Streams: Io + sealed::Sealed {
    /// The refusal of a call after the connection ended.
    const ENDED: Error = Error::new(Kind::Misuse, "the connection ended: make a new client");

    /// Gives each stream that changed since the last call. An HTTP/1.1 client has no stream.
    fn changed(&mut self, _each: impl FnMut(Stream)) {}

    /// Whether the connection ended or lingers: then no stream waits for a change, and each
    /// handle wakes.
    fn ended(&self) -> bool {
        matches!(self.wait(), Wait::Ended(_) | Wait::Linger { .. })
    }
}

/// What the driver waits for: the events of the transport of a binding, and a deadline. The default
/// has no event.
pub trait Interest: Copy + Default {
    /// Whether a wait for `self` wakes at each event of `other`, or before it.
    fn covers(self, other: Self) -> bool;
}

/// The transport of a binding, with the connection whose bytes it moves.
pub trait Transport {
    /// The connection.
    type Connection: Streams;
    /// What the driver waits for.
    type Interest: Interest;

    /// The connection, for a turn and for a change.
    fn connection_mut(&mut self) -> &mut Self::Connection;
}

/// What the call of a handle waits for when it gives `None`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Waits {
    /// A change of its stream.
    Stream(Stream),
    /// A place that the handles take in their order. With no stream, it is a new stream, and the
    /// first call that cannot take it holds back each later one. With a stream, it is a place for
    /// a call of that stream, such as room in the output, or a change of the stream.
    Place(Option<Stream>),
    /// A response head needs connection capacity. Only a change of the connection or its
    /// stream can help. A failed attempt does not wake the next stream.
    Head(Stream),
    /// A change of the connection: a new request, a release, or its end.
    Connection,
}

/// The record of one call of a handle, from its first turn to its end. Give it to each turn of
/// the call, and to [`Shared::leave`] when the call ends with no value, for example at the drop of
/// its future.
#[derive(Debug)]
pub struct Registration {
    key: u64,
    waits: Waits,
    /// The call took its place in the order of the places: a wake takes it out again. A call that
    /// ends after that wake, without the place, gives the wake on.
    queued: bool,
    /// The calls of the owner of the I/O of the connection: see [`Shared::own`].
    pub(crate) owner: bool,
}

/// What one turn of the transport did for a call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Turn<T, I> {
    /// The call gave its value, or `None` after the release of the connection. Then the
    /// connection waits for the interest, or it has more work now (`None`).
    Done(Option<T>, Option<I>),
    /// Turn again now: bytes moved, or the connection has more work.
    Now,
    /// Turn again at an event of the interest.
    Wait(I),
}

/// What the binding does after a turn of a call.
#[derive(Debug)]
pub enum Step<T, I> {
    /// The call ends with this result. It left the record.
    Ready(Result<Option<T>, Error>),
    /// Turn again, after the cooperative budget of the task, if the binding has one.
    Now,
    /// The call drives the connection: make its task wake at each event of the interest, and
    /// turn again when one is ready now. Else the call waits for a wake. When the wait fails,
    /// call [`Shared::leave`], and end the call with the error.
    Drive(I),
    /// The call waits for a wake.
    Pending,
}

/// One connection of the core on the transport of a binding, which many handles share, and the
/// handles that wait for it.
#[derive(Debug)]
pub struct Shared<T: Transport> {
    transport: T,
    /// The wait that also waits for the transport and the clock.
    driver: Option<Driver<T::Interest>>,
    /// The key of the last registration.
    next: u64,
    /// The waits for a change of their stream, with their keys. A read and a send can wait for one
    /// stream at the same time.
    streams: Vec<(Stream, u64, Waker)>,
    /// The waits for a place, in the order of their calls: for a new stream, and of a stream.
    places: [VecDeque<(u64, Waker)>; 2],
    /// The waits for a change of the connection.
    watchers: Vec<(u64, Waker)>,
    /// The connection moved, and the calls that wait for it did not wake: the next turn that waits
    /// wakes them.
    owes_wake: bool,
    /// The connection ended, and each wait woke.
    ended: bool,
}

/// The wait that also waits for the transport and the clock.
#[derive(Debug)]
struct Driver<I> {
    key: u64,
    waker: Waker,
    /// What its last turn waits for, or `None` after a wake that makes it turn again.
    armed: Option<I>,
    /// The driver is the owner of the I/O, which keeps the drive while it runs.
    owner: bool,
}

impl<T: Transport> Shared<T> {
    /// The shared connection on `transport`, with no handle that waits.
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            driver: None,
            next: 0,
            streams: Vec::new(),
            places: [VecDeque::new(), VecDeque::new()],
            watchers: Vec::new(),
            owes_wake: false,
            ended: false,
        }
    }

    /// The transport, for a call that does not wait, for example a read of the negotiated
    /// protocol.
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// The transport, for the wait of the driver after [`Step::Drive`].
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    /// Records a new call that waits for `waits` when it gives `None`.
    pub fn register(&mut self, waits: Waits) -> Registration {
        self.next = self.next.wrapping_add(1);
        Registration {
            key: self.next,
            waits,
            queued: false,
            owner: false,
        }
    }

    /// Records the owner of the I/O of the connection: one task whose calls wait for a change of
    /// the connection and turn again after each value, such as the request loop of a server. It
    /// keeps the drive between its calls, so each other call gives its value at once and leaves
    /// its bytes to the owner. A blocked handle waits for the owner.
    /// A binding that calls [`turn`](Self::turn) directly can take the drive while the owner runs.
    /// Give the registration to each call of the owner. Call [`leave`](Self::leave) before the
    /// owner stops or runs a handler in its task.
    pub fn own(&mut self) -> Registration {
        Registration {
            owner: true,
            ..self.register(Waits::Connection)
        }
    }

    /// Reserves the drive before a new client returns its first handle. The runtime schedules
    /// the first poll. Only that poll can arm a wait that needs a waker.
    pub(crate) fn start(&mut self) -> Registration {
        let owner = self.own();
        self.driver = Some(Driver {
            key: owner.key,
            waker: Waker::noop().clone(),
            armed: None,
            owner: true,
        });
        owner
    }

    /// Whether no call other than that of `registration` waits, and no owner keeps the drive. Then
    /// no other call moves the bytes of the connection after this one ends. So a binding whose transport sends with no
    /// call can hold the value of this call until the transport took its output.
    pub fn alone(&self, registration: &Registration) -> bool {
        let mine = |waiter: u64| waiter == registration.key;
        self.driver.as_ref().is_none_or(|driver| mine(driver.key))
            && self.streams.iter().all(|&(_, waiter, _)| mine(waiter))
            && self.places.iter().flatten().all(|&(waiter, _)| mine(waiter))
            && self.watchers.iter().all(|&(waiter, _)| mine(waiter))
    }

    /// Takes what the call of `registration` waits for since its last turn, when it drives and no
    /// other call woke it.
    pub(crate) fn take_interest(&mut self, registration: &Registration) -> Option<T::Interest> {
        let driver = self.driver.as_mut()?;
        driver.armed.take_if(|_| driver.key == registration.key)
    }

    /// An event of the transport came for the call that drives, so it turns again now. The event
    /// can have moved the connection, as [`owe_wake`](Self::owe_wake) says.
    pub(crate) fn event(&mut self) {
        self.owe_wake();
        if let Some(driver) = &mut self.driver {
            driver.armed = None;
        }
    }

    /// Records that the transport moved the connection outside a turn, for example with the bytes
    /// that it received. The next turn that waits wakes the calls that wait for the connection.
    pub(crate) fn owe_wake(&mut self) {
        self.owes_wake = true;
    }

    /// Runs `change`, a call that changes the connection with no wait, such as a cancel, a close,
    /// or a shutdown. Then it puts in `wakes` the handle of each stream that changed, each handle
    /// that waits for the connection, the first one of each order that waits for a place, and the
    /// driver: the change can leave work for the transport, for example a reset to send. While the
    /// owner of the I/O runs and no handle waits for a place, its next turn does all of this.
    pub fn change<R>(&mut self, change: impl FnOnce(&mut T::Connection) -> R, wakes: &mut Wakes) -> R {
        let result = change(self.transport.connection_mut());
        if self.defers() {
            self.owes_wake = true;
            return result;
        }
        // No registration has the key 0.
        self.changes(0, wakes);
        self.moved(None, wakes);
        self.vacate(wakes);
        self.rearm(None, wakes);
        result
    }

    /// The transport, for a call of the owner of the I/O that needs no turn, while it keeps the drive and
    /// runs.
    pub(crate) fn owned(&mut self, owner: &Registration) -> Option<&mut T> {
        let runs = |driver: &Driver<_>| driver.key == owner.key && driver.armed.is_none();
        self.driver.as_ref().is_some_and(runs).then_some(&mut self.transport)
    }

    /// Calls the core alone while another handle owns the I/O. Even a call that needs room
    /// leaves the socket to the owner. Without an owner the binding must turn the transport.
    pub(crate) fn follow<V>(
        &mut self,
        registration: &mut Registration,
        waker: &Waker,
        call: impl FnOnce(&mut T::Connection) -> Result<Option<V>, Error>,
        wakes: &mut Wakes,
    ) -> Option<Step<V, T::Interest>> {
        let driver = self.driver.as_ref()?;
        if !driver.owner || driver.key == registration.key {
            return None;
        }
        let result = call(self.transport.connection_mut());
        if matches!(result, Ok(None)) {
            if self.changes(registration.key, wakes) {
                self.moved(Some(registration.key), wakes);
            }
            self.enter(registration, waker, wakes);
            self.rearm(None, wakes);
            return Some(Step::Pending);
        }
        Some(self.turn(
            registration,
            waker,
            |_| result.map(|value| Turn::Done(value, None)),
            wakes,
        ))
    }

    /// Calls the core alone, with no registration, while an owner keeps the drive, as
    /// [`follow`](Self::follow) does, and gives the value or the error of the call. Gives `None`,
    /// and keeps nothing, when the call must wait: then it registers and waits as usual. So a call
    /// that queues a response costs no place, no wait, and no leave.
    pub(crate) fn settled<V>(
        &mut self,
        waits: Waits,
        call: impl FnOnce(&mut T::Connection) -> Result<Option<V>, Error>,
        wakes: &mut Wakes,
    ) -> Option<Result<V, Error>> {
        if !self.driver.as_ref().is_some_and(|driver| driver.owner) {
            return None;
        }
        let result = call(self.transport.connection_mut()).transpose();
        if self.defers() {
            return result;
        }
        // No registration has the key 0.
        let changed = self.changes(0, wakes);
        if result.is_none() && changed {
            self.moved(None, wakes);
        } else if result.is_some() && waits != Waits::Connection {
            // The end of an exchange, or its error, can free its place.
            self.wake_place(None, wakes);
        }
        self.rearm(None, wakes);
        result
    }

    /// One turn of the call of `registration`: `turn` calls the connection and moves its bytes.
    /// `waker` wakes the task of the call. Puts in `wakes` each other handle that the turn wakes,
    /// and gives what the binding does next.
    pub fn turn<V>(
        &mut self,
        registration: &mut Registration,
        waker: &Waker,
        turn: impl FnOnce(&mut T) -> Result<Turn<V, T::Interest>, Error>,
        wakes: &mut Wakes,
    ) -> Step<V, T::Interest> {
        let (key, waits) = (registration.key, registration.waits);
        let turn = turn(&mut self.transport);
        let changed = self.changes(key, wakes);
        match turn {
            Err(error) => {
                // A transport can move bytes before it refuses.
                self.owes_wake = true;
                // The error can end the exchange, and free its place.
                self.wake_place(Some(key), wakes);
                registration.queued = false;
                self.leave(registration, wakes);
                Step::Ready(Err(error))
            }
            Ok(Turn::Done(value, after)) => {
                // A place that a handle took can leave room for the next, and a stream that ended
                // can free a place. A request takes no place, but its turn can bring room that the
                // transport gave back. The next requests come first, and then the wake.
                if value.is_some() {
                    if waits == Waits::Connection {
                        self.owes_wake = true;
                    } else {
                        self.wake_place(Some(key), wakes);
                        registration.queued = false;
                    }
                }
                if registration.owner && value.is_some() {
                    // The owner turns again soon, and its next turn moves the bytes of each call
                    // before it: it keeps the drive, and needs no wake while it runs.
                    self.watchers.retain(|&(waiter, _)| waiter != key);
                    let driver = self.driver.get_or_insert_with(|| Driver {
                        key,
                        waker: waker.clone(),
                        armed: None,
                        owner: true,
                    });
                    if driver.key == key {
                        driver.armed = None;
                        return Step::Ready(Ok(value));
                    }
                } else {
                    self.leave(registration, wakes);
                }
                self.rearm(after, wakes);
                Step::Ready(Ok(value))
            }
            Ok(Turn::Now) => {
                self.moved(Some(key), wakes);
                Step::Now
            }
            Ok(Turn::Wait(interest)) => {
                if changed || self.owes_wake {
                    self.moved(Some(key), wakes);
                }
                self.enter(registration, waker, wakes);
                // An owner that runs can be busy with other work, so a call that waits takes its
                // drive. The owner takes it back when no call drives.
                if self
                    .driver
                    .as_ref()
                    .is_some_and(|driver| driver.key != key && !(driver.owner && driver.armed.is_none()))
                {
                    self.rearm(Some(interest), wakes);
                    return Step::Pending;
                }
                self.driver = Some(Driver {
                    key,
                    waker: waker.clone(),
                    armed: Some(interest),
                    owner: registration.owner,
                });
                Step::Drive(interest)
            }
        }
    }

    /// The call of `registration` ends: it leaves each list, and its drive. When it was in a list
    /// or drove the connection, and no call drives it then, the next call that waits wakes to
    /// drive it. When it woke for a place that it did not take, the next call that waits for one
    /// wakes.
    pub fn leave(&mut self, registration: &Registration, wakes: &mut Wakes) {
        let key = registration.key;
        let waits = self.waits();
        self.streams.retain(|&(_, waiter, _)| waiter != key);
        let placed = self.waits();
        for order in &mut self.places {
            order.retain(|&(waiter, _)| waiter != key);
        }
        if registration.queued && self.waits() == placed {
            self.wake_place(None, wakes);
        }
        self.watchers.retain(|&(waiter, _)| waiter != key);
        let had = waits != self.waits();
        let drove = self.driver.as_ref().is_some_and(|driver| driver.key == key);
        if drove {
            self.driver = None;
        }
        if had || drove {
            self.vacate(wakes);
        }
    }

    /// Whether a call of another handle can leave each wake to the owner of the I/O. The owner runs,
    /// or woke and runs next, and its next turn wakes the handle of each stream that changed. No
    /// handle waits for a place: else each call that can free one wakes one handle, so the requests
    /// that end before that turn start as many others.
    fn defers(&self) -> bool {
        self.driver
            .as_ref()
            .is_some_and(|driver| driver.owner && driver.armed.is_none())
            && self.places.iter().all(VecDeque::is_empty)
    }

    /// The count of the waits in each list.
    fn waits(&self) -> usize {
        self.streams.len() + self.places[0].len() + self.places[1].len() + self.watchers.len()
    }

    /// Wakes the handle of each stream that changed, other than `key`, and each handle at the end
    /// of the connection. Gives whether a stream changed.
    fn changes(&mut self, key: u64, wakes: &mut Wakes) -> bool {
        let mut changed = false;
        let streams = &mut self.streams;
        self.transport.connection_mut().changed(|stream| {
            changed = true;
            let mut index = 0;
            while let Some(found) = streams[index..].iter().position(|&(waits, ..)| waits == stream) {
                index += found;
                let (_, waiter, waker) = streams.swap_remove(index);
                if waiter != key {
                    wakes.push(waker);
                }
            }
        });
        if !self.ended && self.transport.connection_mut().ended() {
            self.ended = true;
            wakes.extend(self.streams.drain(..).map(|(.., waker)| waker));
            for order in &mut self.places {
                wakes.extend(order.drain(..).map(|(_, waker)| waker));
            }
            wakes.extend(self.watchers.drain(..).map(|(_, waker)| waker));
            changed = true;
        }
        changed
    }

    /// The connection moved: wakes each handle that waits for the connection, and the first one
    /// of each order that waits for a place, other than `key`.
    fn moved(&mut self, key: Option<u64>, wakes: &mut Wakes) {
        self.owes_wake = false;
        self.transport.connection_mut().woke();
        wakes.extend(
            self.watchers
                .extract_if(.., |&mut (waiter, _)| Some(waiter) != key)
                .map(|(_, waker)| waker),
        );
        self.wake_place(key, wakes);
    }

    /// Wakes the first handle of each order that waits for a place, other than `key`.
    fn wake_place(&mut self, key: Option<u64>, wakes: &mut Wakes) {
        for order in &mut self.places {
            if let Some(index) = order.iter().position(|&(waiter, _)| Some(waiter) != key)
                && let Some((_, waker)) = order.remove(index)
            {
                wakes.push(waker);
            }
        }
    }

    /// Records that the call of `registration` waits, with `waker`. A wait for a place that woke
    /// keeps its turn: it goes back to the place of its call in the order.
    fn enter(&mut self, registration: &mut Registration, waker: &Waker, wakes: &mut Wakes) {
        let key = registration.key;
        let stream = match registration.waits {
            Waits::Stream(stream) | Waits::Head(stream) => Some(stream),
            Waits::Place(stream) => stream,
            Waits::Connection => {
                match self.watchers.iter_mut().find(|(waiter, _)| *waiter == key) {
                    Some((_, known)) => known.clone_from(waker),
                    None => self.watchers.push((key, waker.clone())),
                }
                None
            }
        };
        if matches!(registration.waits, Waits::Place(_) | Waits::Head(_)) {
            let order = &mut self.places[usize::from(stream.is_some())];
            // The keys grow with the calls, so the order of the keys is the order of the calls.
            let index = order.partition_point(|&(waiter, _)| waiter < key);
            match order.get_mut(index) {
                Some((waiter, known)) if *waiter == key => known.clone_from(waker),
                _ => {
                    order.insert(index, (key, waker.clone()));
                    // Trailers can wait on one stream. A full head pool blocks every response,
                    // so passing that wake would run the entire queue without progress.
                    if core::mem::replace(&mut registration.queued, true)
                        && matches!(registration.waits, Waits::Place(Some(_)))
                        && let Some((_, next)) = order.remove(index + 1)
                    {
                        wakes.push(next);
                    }
                }
            }
        }
        if let Some(stream) = stream {
            match self.streams.iter_mut().find(|(_, waiter, _)| *waiter == key) {
                Some((.., known)) => known.clone_from(waker),
                None => self.streams.push((stream, key, waker.clone())),
            }
        }
    }

    /// Wakes the driver when the connection waits for an event that its last turn does not wait
    /// for, or has more work now (`None`). Its next turn waits for each event again.
    fn rearm(&mut self, interest: Option<T::Interest>, wakes: &mut Wakes) {
        if let Some(driver) = &mut self.driver
            && let Some(armed) = driver.armed
            && interest.is_none_or(|interest| !armed.covers(interest))
        {
            driver.armed = None;
            wakes.push(driver.waker.clone());
        }
    }

    /// Wakes one call to drive the connection, when none drives it. The call keeps its place, so
    /// a call that drops before it drives wakes the next one. With no call that waits, the
    /// connection leaves the order of its budget.
    fn vacate(&mut self, wakes: &mut Wakes) {
        if self.driver.is_some() {
            return;
        }
        let next = self
            .streams
            .last()
            .map(|(.., waker)| waker)
            .or_else(|| self.watchers.last().map(|(_, waker)| waker))
            .or_else(|| {
                self.places
                    .iter()
                    .find_map(|order| order.front())
                    .map(|(_, waker)| waker)
            });
        match next {
            Some(waker) => wakes.push(waker.clone()),
            None => leave_order(self.transport.connection_mut()),
        }
    }
}

thread_local! {
    /// The list of [`Wakes`] on the current thread. It keeps its capacity, so a steady exchange allocates no
    /// list.
    static WAKES: Cell<Vec<Waker>> = const { Cell::new(Vec::new()) };
}

/// The wakers of the handles that a turn wakes. The first one takes the list of the thread, so a turn that
/// wakes no handle costs nothing.
#[derive(Debug, Default)]
pub struct Wakes(Option<Vec<Waker>>);

impl Wakes {
    /// Adds the waker of one more handle.
    pub fn push(&mut self, waker: Waker) {
        // A thread that exits has no list: it takes a new one.
        let list = self
            .0
            .get_or_insert_with(|| WAKES.try_with(Cell::take).unwrap_or_default());
        list.push(waker);
    }

    /// The number of the handles.
    pub fn count(&self) -> usize {
        self.0.as_ref().map_or(0, Vec::len)
    }
}

impl Extend<Waker> for Wakes {
    fn extend<I: IntoIterator<Item = Waker>>(&mut self, wakers: I) {
        wakers.into_iter().for_each(|waker| self.push(waker));
    }
}

/// Runs `collect`, which puts the handles to wake in the list and releases the lock of the
/// connection before it returns, and then wakes them: a waker can call the connection.
pub fn waking<R>(collect: impl FnOnce(&mut Wakes) -> R) -> R {
    let mut wakes = Wakes::default();
    let result = collect(&mut wakes);
    if let Some(mut list) = wakes.0 {
        list.drain(..).for_each(Waker::wake);
        // A waker that ran a turn of its own put its list back: this one takes its place.
        let _replaced = WAKES.try_with(|kept| kept.set(list));
    }
    result
}

/// Only the connections of this crate give their changed streams.
mod sealed {
    use crate::time::Instant;

    pub trait Sealed {
        fn wake_time(&self, _waits: super::Waits) -> Option<Instant> {
            None
        }

        /// The record woke each call that waits for the connection.
        fn woke(&mut self) {}
    }

    impl Sealed for crate::client::Http1 {}
    impl Sealed for crate::client::Http2 {}
    #[cfg(feature = "tls")]
    impl Sealed for crate::client::Http {}
    impl Sealed for crate::server::Http {
        fn wake_time(&self, waits: super::Waits) -> Option<Instant> {
            self.h2_time()
                .filter(|_| waits != super::Waits::Connection || self.ready())
        }

        fn woke(&mut self) {
            Self::woke(self);
        }
    }
}

pub(crate) use sealed::Sealed;

impl Streams for crate::client::Http1 {}

impl Streams for crate::client::Http2 {
    fn changed(&mut self, each: impl FnMut(Stream)) {
        Self::changed(self, each);
    }
}

/// Before the selection and on HTTP/1.1, no stream changes.
#[cfg(feature = "tls")]
impl Streams for crate::client::Http {
    fn changed(&mut self, each: impl FnMut(Stream)) {
        if let Some(client) = self.http2_mut() {
            client.changed(each);
        }
    }
}

impl Streams for crate::server::Http {
    const ENDED: Error = Error::new(Kind::Misuse, "the connection ended");

    fn changed(&mut self, each: impl FnMut(Stream)) {
        Self::changed(self, each);
    }

    fn ended(&self) -> bool {
        Self::ended(self)
    }
}
