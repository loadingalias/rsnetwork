//! The bounded cache of the resolver. Each positive or negative answer expires at its TTL.

#[cfg(test)]
mod tests;

use core::cmp::Ordering;
use core::hash::BuildHasher as _;
use core::net::IpAddr;
use core::num::NonZeroUsize;

use rscrypto::{ChaCha20Rng, SipRandomState};

use super::wire::{NameBuf, Type};
use crate::capacity::{Budget, Permit};
use crate::drive::{Error, Kind, storage};
use crate::host::try_copy;
use crate::time::Instant;

/// An answer to keep until its TTL ends.
#[derive(Clone, Copy, Debug)]
pub(super) enum Stored<'a> {
    /// The response, which holds the records of the question and the aliases before them.
    Records(&'a [u8]),
    /// A complete set of addresses and the size of its original response.
    Addresses(&'a [IpAddr], usize),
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
    /// The addresses in record order, ready for a lookup.
    Addresses(Box<[IpAddr]>),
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
    charge: Permit,
}

/// The end of a bucket chain. A vector cannot have this index.
const END: usize = usize::MAX;

/// At small limits, a scan costs less than the hash and the heap maintenance.
const LINEAR_MAX: usize = 16;

/// Links follow the dense entries when the last one fills a gap.
#[derive(Debug)]
struct Link {
    bucket: usize,
    next: usize,
    rank: usize,
}

#[derive(Debug)]
struct Index {
    key: SipRandomState,
    buckets: Vec<usize>,
    links: Vec<Link>,
    /// A minimum heap of entry indices. Each link holds its position in the heap.
    expiry: Vec<usize>,
    _storage: [Permit; 3],
}

/// The entries of the cache: at most a fixed number, which the cache charges when it is made, with
/// at most a fixed sum of message bytes, which each entry charges before it allocates.
#[derive(Debug)]
pub(super) struct Cache {
    entries: Vec<Entry>,
    limit: usize,
    index: Option<Index>,
    bytes: usize,
    bytes_max: usize,
    budget: Budget,
    _slots: Permit,
}

impl Cache {
    /// A cache of at most `entries` answers and `bytes` bytes of messages, charged to `budget`.
    pub(super) fn new(
        entries: NonZeroUsize,
        bytes: NonZeroUsize,
        budget: &Budget,
        entropy: &ChaCha20Rng,
    ) -> Result<Self, Error> {
        let full = Error::new(Kind::Overload, "the budget or the memory refused the DNS cache");
        let n = entries.get();
        let (list, rows) = storage(n, budget).ok_or(full)?;
        let index = if n <= LINEAR_MAX {
            None
        } else {
            let (mut buckets, heads) = storage(n, budget).ok_or(full)?;
            buckets.resize(n, END);
            let (links, chains) = storage(n, budget).ok_or(full)?;
            let (expiry, heap) = storage(n, budget).ok_or(full)?;
            let Ok(key) = SipRandomState::try_new_with(|out| {
                entropy.child(b"dnscache", 0).fill_bytes(out);
                Ok::<_, !>(())
            });
            Some(Index {
                key,
                buckets,
                links,
                expiry,
                _storage: [heads, chains, heap],
            })
        };
        Ok(Self {
            entries: list,
            limit: n,
            index,
            bytes: 0,
            bytes_max: bytes.get(),
            budget: budget.clone(),
            _slots: rows,
        })
    }

    /// The live answer for `name` and `kind` at `now`, and the time at which it expires. An entry
    /// is gone at its expiry and after it, and in another clock domain.
    pub(super) fn get(&mut self, name: &NameBuf, kind: Type, now: Instant) -> Option<(&Answer, Instant)> {
        let index = self.position(name, kind).0?;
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
        let (existing, bucket) = self.position(name, kind);
        if let Some(index) = existing {
            self.remove(index);
        }
        let len = match stored {
            Stored::Records(bytes) => bytes.len(),
            Stored::Addresses(_, len) => len,
            Stored::NoData | Stored::NoName => 0,
        };
        if len > self.bytes_max || !live(expires, now) {
            return;
        }
        while let Some(soonest) = self.soonest() {
            if self.entries.len() < self.limit
                && self.bytes <= self.bytes_max - len
                && live(self.entries[soonest].expires, now)
            {
                break;
            }
            self.remove(soonest);
        }
        let Ok(charge) = u64::try_from(len)
            .map_err(|_| ())
            .and_then(|len| self.budget.reserve(len).map_err(|_| ()))
        else {
            return;
        };
        let answer = match stored {
            Stored::Addresses(addresses, _) => {
                assert!(size_of_val(addresses) <= len);
                let Ok(copy) = try_copy(addresses) else {
                    return;
                };
                Answer::Addresses(copy.into_boxed_slice())
            }
            Stored::Records(bytes) => {
                let Ok(copy) = try_copy(bytes) else {
                    return;
                };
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
            charge,
        });
        if let Some(index) = &mut self.index {
            let rank = index.links.len();
            index.links.push(Link {
                bucket,
                next: core::mem::replace(&mut index.buckets[bucket], rank),
                rank,
            });
            index.expiry.push(rank);
            index.repair(&self.entries, rank);
        }
    }

    /// The matching entry and the bucket for an insertion. A small cache has no buckets.
    fn position(&self, name: &NameBuf, kind: Type) -> (Option<usize>, usize) {
        let matches = |entry: &Entry| entry.kind == kind && entry.name.as_wire() == name.as_wire();
        let Some(index) = &self.index else {
            return (self.entries.iter().position(matches), END);
        };
        let hash = index.key.hash_one((name.as_wire(), kind));
        let bucket = usize::try_from(hash % self.limit as u64).expect("a bucket index fits");
        let mut i = index.buckets[bucket];
        while i != END {
            if matches(&self.entries[i]) {
                return (Some(i), bucket);
            }
            i = index.links[i].next;
        }
        (None, bucket)
    }

    /// All entries share a clock domain. A change of domain expires the whole cache.
    fn soonest(&self) -> Option<usize> {
        match &self.index {
            Some(index) => index.expiry.first().copied(),
            None => (0..self.entries.len()).min_by_key(|&i| self.entries[i].expires.as_nanos()),
        }
    }

    fn remove(&mut self, i: usize) {
        if let Some(index) = &mut self.index {
            index.unlink(i, &self.entries);
        }
        let entry = self.entries.swap_remove(i);
        if let Some(index) = &mut self.index
            && i < self.entries.len()
        {
            let rank = index.links[i].rank;
            index.expiry[rank] = i;
            index.repair(&self.entries, rank);
        }
        self.bytes -= usize::try_from(entry.charge.amount()).expect("the message size came from a slice");
    }
}

impl Index {
    /// Change the one link to an entry before removing or moving it.
    fn redirect(&mut self, from: usize, to: usize) {
        let mut link = &mut self.buckets[self.links[from].bucket];
        while *link != from {
            let index = *link;
            link = &mut self.links[index].next;
        }
        *link = to;
    }

    /// When expiry times tie, evict the first dense entry. Each step moves one heap level.
    fn repair(&mut self, entries: &[Entry], mut rank: usize) {
        for _ in 0..usize::BITS {
            let earlier = |a: usize, b: usize| {
                let (i, j) = (self.expiry[a], self.expiry[b]);
                (entries[i].expires.as_nanos(), i) < (entries[j].expires.as_nanos(), j)
            };
            let left = rank * 2 + 1;
            let next = if rank > 0 && earlier(rank, (rank - 1) / 2) {
                (rank - 1) / 2
            } else if left < self.expiry.len() {
                let child = left + usize::from(left + 1 < self.expiry.len() && earlier(left + 1, left));
                if !earlier(child, rank) {
                    break;
                }
                child
            } else {
                break;
            };
            self.expiry.swap(rank, next);
            self.links[self.expiry[rank]].rank = rank;
            self.links[self.expiry[next]].rank = next;
            rank = next;
        }
    }

    /// Remove the old heap position before its entry moves. The caller repairs the moved entry.
    fn unlink(&mut self, i: usize, entries: &[Entry]) {
        self.redirect(i, self.links[i].next);
        let rank = self.links[i].rank;
        self.expiry.swap_remove(rank);
        if let Some(&moved) = self.expiry.get(rank) {
            self.links[moved].rank = rank;
            self.repair(entries, rank);
        }
        let last = self.expiry.len();
        if i != last {
            self.redirect(last, i);
        }
        self.links.swap_remove(i);
    }
}

/// Whether an entry that expires at `expires` is live at `now`: before its expiry, in one clock
/// domain.
fn live(expires: Instant, now: Instant) -> bool {
    now.compare(expires) == Ok(Ordering::Less)
}
