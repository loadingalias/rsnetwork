//! The lines of an encoder whose dynamic table has no room (N221).
//!
//! While the table has no room, a line that no static entry holds is a literal, and its bytes
//! depend only on its name and its value. A sender often sends the same lines in each block, so
//! the encoder keeps the bytes of each of the first lines of a block, and the next block copies
//! them after it compares the name and the value.
//!
//! The kept bytes are in a store of their own. The encoder takes the store and the places at the
//! first line that it keeps, and frees them at its [`rest`](Kept::rest): when its connection had no
//! open stream for the rest delay, and when the table gets room. Each line keeps its place, and a
//! line that needs more room than its place gets a new place after the places in use, while the
//! store has room. A line that the caller marks, or that the sensitive-field rule selects, is never
//! kept, so the encoder holds no copy of its value.

use super::index::{PREDICTED, zeros};
use super::table::same;

/// The bytes of the kept lines.
const KEPT: usize = 2048;

/// The place of a kept line in the store, and the lengths of its name, its value, and its bytes,
/// one after the other. A line with no bytes is not kept.
#[derive(Clone, Copy, Default)]
struct Place {
    start: u16,
    room: u16,
    name: u16,
    value: u16,
    wire: u16,
}

/// The kept lines of an encoder.
pub(crate) struct Kept {
    /// The place of each of the first lines of a block, or none before the first kept line and
    /// after a rest.
    places: Vec<Place>,
    /// The store of the kept bytes, which the encoder holds with the places.
    store: Vec<u8>,
    /// The bytes at the start of the store that places use.
    used: usize,
}

impl Kept {
    /// The memory of the kept lines of a table whose ring holds `limit` bytes. A table with no
    /// room holds no ring, so the charge of a ring of [`KEPT`] bytes or more pays for the store.
    pub(crate) fn memory(limit: usize) -> usize {
        PREDICTED * size_of::<Place>() + if limit < KEPT { KEPT } else { 0 }
    }

    /// Makes the kept lines of an encoder, with no memory. Charge [`memory`](Self::memory) first.
    pub(crate) const fn new() -> Self {
        Self {
            places: Vec::new(),
            store: Vec::new(),
            used: 0,
        }
    }

    /// Whether the kept lines hold memory, which a [`rest`](Self::rest) frees.
    pub(crate) fn holds(&self) -> bool {
        !self.places.is_empty()
    }

    /// Frees the places and the store. The next line that the encoder keeps takes them again.
    pub(crate) fn rest(&mut self) {
        *self = Self::new();
    }

    /// Takes the places and the store, and gives whether the memory was available.
    #[cold]
    fn take(&mut self) -> bool {
        let (Some(places), Some(store)) = (zeros(PREDICTED), zeros(KEPT)) else {
            return false;
        };
        (self.places, self.store) = (places, store);
        true
    }

    /// The bytes of line `line` of a block before, when it had `name` and `value`. Each caller
    /// first tests that the table has no room, and the call is out of line, so the path of an
    /// encoder whose table has room stays short.
    #[inline(never)]
    pub(crate) fn recall(&self, line: usize, name: &[u8], value: &[u8]) -> Option<&[u8]> {
        let place = self.places.get(line)?;
        if usize::from(place.name) != name.len() || usize::from(place.value) != value.len() {
            return None;
        }
        let kept = self
            .store
            .get(usize::from(place.start)..)?
            .get(..usize::from(place.room))?;
        let (kept_name, rest) = kept.split_at_checked(name.len())?;
        let (kept_value, rest) = rest.split_at_checked(value.len())?;
        let wire = rest.get(..usize::from(place.wire)).filter(|wire| !wire.is_empty())?;
        (same(kept_name, name) && same(kept_value, value)).then_some(wire)
    }

    /// Keeps `wire`, the bytes of line `line` of this block, whose name is `name` and whose value
    /// is `value`. The first kept line takes the places and the store: when the memory is not
    /// available, the encoder keeps no line. Out of line, as [`recall`](Self::recall) is.
    #[inline(never)]
    #[expect(
        clippy::cast_possible_truncation,
        reason = "each place and each length is at most KEPT, 2048"
    )]
    pub(crate) fn keep(&mut self, line: usize, name: &[u8], value: &[u8], wire: &[u8]) {
        if line >= PREDICTED || (self.places.is_empty() && !self.take()) {
            return;
        }
        let (place, store) = (&mut self.places[line], &mut self.store);
        let need = name.len().saturating_add(value.len()).saturating_add(wire.len());
        if need > usize::from(place.room) {
            if need > KEPT - self.used {
                *place = Place::default();
                return;
            }
            place.start = self.used as u16;
            place.room = need as u16;
            self.used += need;
        }
        let kept = &mut store[usize::from(place.start)..][..need];
        let (kept_name, rest) = kept.split_at_mut(name.len());
        let (kept_value, kept_wire) = rest.split_at_mut(value.len());
        kept_name.copy_from_slice(name);
        kept_value.copy_from_slice(value);
        kept_wire.copy_from_slice(wire);
        (place.name, place.value, place.wire) = (name.len() as u16, value.len() as u16, wire.len() as u16);
    }
}
