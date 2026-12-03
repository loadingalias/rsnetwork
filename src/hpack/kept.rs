//! The lines of an encoder whose dynamic table has no room (N221).
//!
//! While the table has no room, a line that no static entry holds is a literal, and its bytes
//! depend only on its name and its value. A sender often sends the same lines in each block, so
//! the encoder keeps the bytes of each of the first lines of a block, and the next block copies
//! them after it compares the name and the value.
//!
//! The kept bytes are in the ring of the table, which holds no entry while the table has no room,
//! or in a store of their own when the limit of the table is smaller than [`KEPT`]. The kept lines
//! take their memory only when the table has no room: when the codec is made with no room, or when
//! a setting of the peer takes it, never in a field line. A change of the maximum size
//! forgets each line, because the entries can then fill the ring. Each line keeps its place, and
//! a line that needs more room than its place gets a new place after the places in use, while the
//! store has room. A line that the caller marks, or that the sensitive-field rule selects, is never
//! kept, so the encoder holds no copy of its value.

use super::index::{PREDICTED, zeros};
use super::table::{Table, same};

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
    /// The place of each of the first lines of a block, or none before [`ready`](Self::ready).
    places: Vec<Place>,
    /// The store of a table whose limit is smaller than [`KEPT`], else empty.
    own: Vec<u8>,
    /// The bytes at the start of the store that places use.
    used: usize,
}

impl Kept {
    /// The memory of the kept lines of a table whose ring holds `limit` bytes.
    pub(crate) fn memory(limit: usize) -> usize {
        PREDICTED * size_of::<Place>() + if limit < KEPT { KEPT } else { 0 }
    }

    /// Makes the kept lines of an encoder, with no memory. Charge [`memory`](Self::memory) first.
    pub(crate) const fn new() -> Self {
        Self {
            places: Vec::new(),
            own: Vec::new(),
            used: 0,
        }
    }

    /// Takes the memory of the kept lines, when `table` has no room: the places, and the store, in
    /// the idle ring of `table` or in a store of their own. When the memory is not available, the
    /// encoder keeps fewer lines, or none.
    pub(crate) fn ready(&mut self, table: &mut Table) {
        if self.places.is_empty()
            && let Some(places) = zeros(PREDICTED)
        {
            self.places = places;
        }
        if table.limit() < KEPT {
            if self.own.is_empty()
                && let Some(own) = zeros(KEPT)
            {
                self.own = own;
            }
        } else {
            // A ring that does not grow keeps fewer lines.
            let _grown = table.spare_room(KEPT);
        }
    }

    /// The bytes of line `line` of a block before, when it had `name` and `value`, while `table`
    /// has no room. Each caller first tests that the table has no room, and the call is out of
    /// line, so the path of an encoder whose table has room stays short.
    #[inline(never)]
    pub(crate) fn recall<'a>(&'a self, table: &'a Table, line: usize, name: &[u8], value: &[u8]) -> Option<&'a [u8]> {
        let place = self.places.get(line)?;
        let ring = table.spare()?;
        let store = if self.own.is_empty() { ring } else { &self.own[..] };
        if usize::from(place.name) != name.len() || usize::from(place.value) != value.len() {
            return None;
        }
        let kept = store.get(usize::from(place.start)..)?.get(..usize::from(place.room))?;
        let (kept_name, rest) = kept.split_at_checked(name.len())?;
        let (kept_value, rest) = rest.split_at_checked(value.len())?;
        let wire = rest.get(..usize::from(place.wire)).filter(|wire| !wire.is_empty())?;
        (same(kept_name, name) && same(kept_value, value)).then_some(wire)
    }

    /// Keeps `wire`, the bytes of line `line` of this block, whose name is `name` and whose value
    /// is `value`, while `table` has no room. Out of line, as [`recall`](Self::recall) is.
    #[inline(never)]
    #[expect(
        clippy::cast_possible_truncation,
        reason = "each place and each length is at most KEPT, 2048"
    )]
    pub(crate) fn keep(&mut self, table: &mut Table, line: usize, name: &[u8], value: &[u8], wire: &[u8]) {
        let (Some(place), Some(ring)) = (self.places.get_mut(line), table.spare_mut()) else {
            return;
        };
        let store = if self.own.is_empty() { ring } else { &mut self.own[..] };
        let need = name.len().saturating_add(value.len()).saturating_add(wire.len());
        if need > usize::from(place.room) {
            if need > store.len().min(KEPT).saturating_sub(self.used) {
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

    /// Forgets each kept line: the maximum size of the table changed, so its entries can fill the
    /// ring.
    pub(crate) fn forget(&mut self) {
        self.places.fill(Place::default());
        self.used = 0;
    }
}
