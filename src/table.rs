//! The exchanges of one connection, each on its stream, and the ones that the next turn visits.

use core::mem;
use core::ops::{Deref, DerefMut};
use std::collections::VecDeque;

use rstypes::capacity::{Budget, Permit};

use crate::drive::{Error, NO_PLACE, grow, place, places, rest};
use crate::message::Stream;

/// An exchange of a [`Table`].
pub(crate) trait Entry {
    /// The least difference of the identifiers of two streams.
    const STEP: u64;

    fn stream(&self) -> Stream;

    fn listed(&mut self) -> &mut Listed;
}

/// The lists of the table that have the stream of an exchange.
#[derive(Debug, Default)]
pub(crate) struct Listed {
    work: bool,
    changed: bool,
}

/// The exchanges of one connection, in the order of their streams.
///
/// A turn visits only the exchanges that a call or an event marked, so its work grows with what changed, and not
/// with the exchanges that wait.
#[derive(Debug)]
pub(crate) struct Table<T> {
    exchanges: VecDeque<T>,
    /// The streams that can have work before the next drive, the oldest mark first.
    work: VecDeque<Stream>,
    /// The streams that changed since the last [`changed`](Self::changed).
    changes: VecDeque<Stream>,
    /// The most exchanges. The charge pays for the place of each one in each list.
    limit: usize,
    _charge: Permit,
}

impl<T: Entry> Table<T> {
    /// Makes a table of at most `limit` exchanges, charged to `budget`.
    pub(crate) fn new(limit: usize, budget: &Budget) -> Result<Self, Error> {
        Ok(Self {
            exchanges: VecDeque::new(),
            work: VecDeque::new(),
            changes: VecDeque::new(),
            limit,
            _charge: places::<(T, [Stream; 2])>(limit, budget).ok_or(NO_PLACE)?,
        })
    }

    /// Whether the table has the place for one more exchange.
    pub(crate) fn room(&mut self) -> bool {
        let (count, limit) = (self.exchanges.len() + 1, self.limit);
        grow(&mut self.exchanges, count, limit)
            && grow(&mut self.work, count, limit)
            && grow(&mut self.changes, count, limit)
    }

    /// Adds `exchange` in the place that [`room`](Self::room) found, and gives its index.
    pub(crate) fn insert(&mut self, exchange: T) -> usize {
        let (Ok(index) | Err(index)) = self.place(exchange.stream());
        self.exchanges.insert(index, exchange);
        index
    }

    /// Takes the exchange at `index` out of the table, after [`next_marked`](Self::next_marked) took its mark.
    pub(crate) fn remove(&mut self, index: usize) -> Option<T> {
        let mut exchange = self.exchanges.remove(index)?;
        if exchange.listed().changed {
            self.changes.retain(|&other| other != exchange.stream());
        }
        Some(exchange)
    }

    /// The index of the exchange of `stream`.
    pub(crate) fn find(&self, stream: Stream) -> Option<usize> {
        self.place(stream).ok()
    }

    fn place(&self, stream: Stream) -> Result<usize, usize> {
        place(&self.exchanges, stream.0, T::STEP, |exchange| exchange.stream().0)
    }

    /// Records that the exchange at `index` can have work before the next drive.
    pub(crate) fn mark(&mut self, index: usize) {
        let exchange = &mut self.exchanges[index];
        if !mem::replace(&mut exchange.listed().work, true) {
            self.work.push_back(exchange.stream());
        }
    }

    /// [Marks](Self::mark) the exchange at `index` again, before each other one: its work found no room.
    pub(crate) fn retry(&mut self, index: usize) {
        self.mark(index);
        self.work.rotate_right(1);
    }

    /// Records that the exchange at `index` changed, for [`changed`](Self::changed) and for the next drive.
    pub(crate) fn touch(&mut self, index: usize) {
        self.mark(index);
        let exchange = &mut self.exchanges[index];
        if !mem::replace(&mut exchange.listed().changed, true) {
            self.changes.push_back(exchange.stream());
        }
    }

    /// Calls `change` with each exchange, and [touches](Self::touch) each one that it changed.
    pub(crate) fn update(&mut self, mut change: impl FnMut(&mut T) -> bool) {
        for index in 0..self.exchanges.len() {
            if change(&mut self.exchanges[index]) {
                self.touch(index);
            }
        }
    }

    /// The count of the exchanges that can have work.
    #[cfg(feature = "tls")]
    pub(crate) fn marked(&self) -> usize {
        self.work.len()
    }

    /// Takes the mark of the exchange that has it for the longest time, and gives its index.
    pub(crate) fn next_marked(&mut self) -> Option<usize> {
        let stream = self.work.pop_front()?;
        let index = self.find(stream)?;
        self.exchanges[index].listed().work = false;
        Some(index)
    }

    /// Gives each stream that changed since the last call.
    pub(crate) fn changed(&mut self, mut each: impl FnMut(Stream)) {
        while let Some(stream) = self.changes.pop_front() {
            if let Some(index) = self.find(stream) {
                self.exchanges[index].listed().changed = false;
                each(stream);
            }
        }
    }

    /// Gives the free space of the lists back.
    pub(crate) fn rest(&mut self) {
        rest(&mut self.exchanges);
        rest(&mut self.work);
        rest(&mut self.changes);
    }
}

impl<T> Deref for Table<T> {
    type Target = VecDeque<T>;

    fn deref(&self) -> &Self::Target {
        &self.exchanges
    }
}

impl<T> DerefMut for Table<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.exchanges
    }
}
