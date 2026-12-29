//! A fixed-capacity routing table. It has 8 bytes for each place, because the connection holds the route.
//! Deletion closes the probe chain, so churn leaves no tombstones.

#[cfg(test)]
mod tests;

use core::hash::{BuildHasher as _, Hash};

use rscrypto::SipRandomState;
use rstypes::capacity::{Budget, Permit};

use super::NO_ROOM;
use crate::drive::{Error, storage};

pub(super) fn array<T>(
    length: usize,
    budget: &Budget,
    make: impl FnMut(usize) -> T,
) -> Result<(Vec<T>, Permit), Error> {
    let (mut entries, permit) = storage(length, budget).ok_or(NO_ROOM)?;
    entries.extend((0..length).map(make));
    Ok((entries, permit))
}

/// The place of one route: a part of its hash, and the slot of its connection. An empty place has no slot.
#[derive(Clone, Copy, Default)]
struct Place {
    hash: u32,
    slot: Option<u16>,
}

pub(super) struct Table {
    places: Vec<Place>,
    key: SipRandomState,
    _storage: Permit,
}

impl Table {
    /// A table for `max` routes: at least half of its places stay empty.
    pub(super) fn new(
        max: usize,
        fill: impl FnOnce(&mut [u8]) -> Result<(), rustls::crypto::GetRandomFailed>,
        budget: &Budget,
    ) -> Result<Self, Error> {
        let key = SipRandomState::try_new_with(fill).map_err(|_| super::RANDOM)?;
        let size = max
            .checked_mul(2)
            .and_then(usize::checked_next_power_of_two)
            .ok_or(NO_ROOM)?;
        let (places, storage) = array(size, budget, |_| Place::default())?;
        Ok(Self {
            places,
            key,
            _storage: storage,
        })
    }

    fn hash(&self, route: &impl Hash) -> u32 {
        (self.key.hash_one(route) >> 32) as u32
    }

    fn home(&self, hash: u32) -> usize {
        hash as usize & (self.places.len() - 1)
    }

    /// The first place of the chain of `hash` that is empty, or that has this hash and a slot that `ends` the search.
    fn seek(&self, hash: u32, ends: impl Fn(u16) -> bool) -> usize {
        let (home, mask) = (self.home(hash), self.places.len() - 1);
        (0..self.places.len())
            .map(|distance| home.wrapping_add(distance) & mask)
            .find(|&at| {
                let place = self.places[at];
                place.slot.is_none_or(|slot| place.hash == hash && ends(slot))
            })
            .expect("the table has two places for each route")
    }

    /// The slot of the connection that `has` this route.
    pub(super) fn find(&self, route: &impl Hash, has: impl Fn(u16) -> bool) -> Option<u16> {
        self.places[self.seek(self.hash(route), has)].slot
    }

    /// Adds a route of the connection in `slot`. No connection has this route.
    pub(super) fn insert(&mut self, route: &impl Hash, slot: u16) {
        let hash = self.hash(route);
        let at = self.seek(hash, |_| false);
        self.places[at] = Place { hash, slot: Some(slot) };
    }

    /// Removes a route of the connection in `slot`.
    pub(super) fn remove(&mut self, route: &impl Hash, slot: u16) {
        let mask = self.places.len() - 1;
        let mut hole = self.seek(self.hash(route), |found| found == slot);
        let mut at = hole;
        for _ in 0..mask {
            at = at.wrapping_add(1) & mask;
            let next = self.places[at];
            if next.slot.is_none() {
                break;
            }
            let home = self.home(next.hash);
            if (hole.wrapping_sub(home) & mask) < (at.wrapping_sub(home) & mask) {
                self.places[hole] = next;
                hole = at;
            }
        }
        self.places[hole] = Place::default();
    }
}
