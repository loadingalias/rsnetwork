//! The bounded cache of the resolver: positive answers with their whole message, and negative
//! answers (RFC 2308), each until its TTL ends.

use core::cmp::Ordering;
use core::num::NonZeroUsize;

use super::wire::{NameBuf, Type};
use crate::capacity::{Budget, Permit};
use crate::drive::{Error, Kind};
use crate::time::Instant;

/// An answer to keep: the bytes of a response, or a negative answer.
#[derive(Clone, Copy, Debug)]
pub(super) enum Stored<'a> {
    /// The response, which holds the records of the question and the aliases before them.
    Records(&'a [u8]),
    /// The name exists, and has no record of the type (RFC 2308, section 2.2).
    NoData,
    /// The name does not exist (RFC 2308, section 2.1).
    NoName,
}

/// A kept answer.
#[derive(Debug)]
pub(super) enum Answer {
    /// The response, which the parse checked when it arrived.
    Records(Box<[u8]>),
    /// The name has no record of the type.
    NoData,
    /// The name does not exist.
    NoName,
}

#[derive(Debug)]
struct Entry {
    name: NameBuf,
    kind: Type,
    expires: Instant,
    answer: Answer,
    /// The charge of the bytes of the answer.
    _charge: Permit,
}

/// The entries of the cache: at most a fixed number, which the cache charges when it is made, with
/// at most a fixed sum of message bytes, which each entry charges before it allocates.
#[derive(Debug)]
pub(super) struct Cache {
    entries: Vec<Entry>,
    bytes: usize,
    bytes_max: usize,
    budget: Budget,
    _slots: Permit,
}

impl Cache {
    /// A cache of at most `entries` answers and `bytes` bytes of messages, charged to `budget`.
    pub(super) fn new(entries: NonZeroUsize, bytes: NonZeroUsize, budget: &Budget) -> Result<Self, Error> {
        let slots = entries
            .get()
            .checked_mul(size_of::<Entry>())
            .and_then(|bytes| u64::try_from(bytes).ok())
            .ok_or(Error::new(Kind::Overload, "the DNS cache is too large"))?;
        let charge = budget
            .reserve(slots)
            .map_err(|_| Error::new(Kind::Overload, "the budget refused the DNS cache"))?;
        let mut list = Vec::new();
        list.try_reserve_exact(entries.get())
            .map_err(|_| Error::new(Kind::Overload, "the memory for the DNS cache is not available"))?;
        Ok(Self {
            entries: list,
            bytes: 0,
            bytes_max: bytes.get(),
            budget: budget.clone(),
            _slots: charge,
        })
    }

    /// The live answer for `name` and `kind` at `now`, and the time at which it expires. An entry
    /// is gone at its expiry and after it, and in another clock domain.
    pub(super) fn get(&mut self, name: &NameBuf, kind: Type, now: Instant) -> Option<(&Answer, Instant)> {
        let index = self.position(name, kind)?;
        if !live(self.entries[index].expires, now) {
            self.remove(index);
            return None;
        }
        let entry = &self.entries[index];
        Some((&entry.answer, entry.expires))
    }

    /// Keeps `stored` for `name` and `kind` until `expires`, in place of an older answer. A full
    /// cache drops its expired entries, then the entries that expire first, until the new one
    /// fits. An answer larger than the whole cache, or that the budget cannot pay, is not kept.
    pub(super) fn insert(&mut self, name: &NameBuf, kind: Type, stored: Stored<'_>, expires: Instant, now: Instant) {
        if let Some(index) = self.position(name, kind) {
            self.remove(index);
        }
        let len = match stored {
            Stored::Records(bytes) => bytes.len(),
            Stored::NoData | Stored::NoName => 0,
        };
        if len > self.bytes_max || !live(expires, now) {
            return;
        }
        let mut index = 0;
        while index < self.entries.len() {
            if live(self.entries[index].expires, now) {
                index += 1;
            } else {
                self.remove(index);
            }
        }
        while self.entries.len() == self.entries.capacity() || self.bytes + len > self.bytes_max {
            let Some(soonest) = (0..self.entries.len()).min_by(|a, b| {
                let (a, b) = (self.entries[*a].expires, self.entries[*b].expires);
                a.compare(b).unwrap_or(Ordering::Equal)
            }) else {
                return;
            };
            self.remove(soonest);
        }
        let Ok(charge) = u64::try_from(len)
            .map_err(|_| ())
            .and_then(|len| self.budget.reserve(len).map_err(|_| ()))
        else {
            return;
        };
        let answer = match stored {
            Stored::Records(bytes) => {
                let mut copy = Vec::new();
                if copy.try_reserve_exact(bytes.len()).is_err() {
                    return;
                }
                copy.extend_from_slice(bytes);
                Answer::Records(copy.into_boxed_slice())
            }
            Stored::NoData => Answer::NoData,
            Stored::NoName => Answer::NoName,
        };
        self.bytes += len;
        self.entries.push(Entry {
            name: name.clone(),
            kind,
            expires,
            answer,
            _charge: charge,
        });
    }

    fn position(&self, name: &NameBuf, kind: Type) -> Option<usize> {
        self.entries
            .iter()
            .position(|entry| entry.kind == kind && entry.name == *name)
    }

    fn remove(&mut self, index: usize) {
        let entry = self.entries.swap_remove(index);
        if let Answer::Records(bytes) = &entry.answer {
            self.bytes -= bytes.len();
        }
    }
}

/// Whether an entry that expires at `expires` is live at `now`: before its expiry, in one clock
/// domain.
fn live(expires: Instant, now: Instant) -> bool {
    now.compare(expires) == Ok(Ordering::Less)
}
