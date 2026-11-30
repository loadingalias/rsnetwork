//! The indexes of an encoder (N221): a static table by the hash of each name, and the dynamic
//! table by the hash of the name, and of the name and the value, of each entry. A field line
//! hashes its name once for both.
//!
//! An entry of the dynamic table goes in the slot of its insertion count modulo the slots, which
//! are as many as the entries that the table can hold. The live entries are the newest ones, so a
//! slot is live when its count falls in their range, and an eviction changes no index. Each map
//! keeps the slot of the newest entry of each hash, and the maps are made again from the live
//! entries after half as many insertions as slots. So each map holds at most one and a half times
//! as many slots as the table can hold, in twice as much room, and each probe ends.

use rscrypto::RapidHash64;

use super::table::{Bytes, OVERHEAD, Table};

/// The longest name with an uppercase letter that a lookup puts into lowercase on the stack. A
/// longer one has no keys, and its lookup scans the tables.
const FOLDED: usize = 256;

/// The slots of a static index: more than twice as many as the names of a static table.
const STATIC_SLOTS: usize = 256;

/// The hashes of one field line.
#[derive(Clone, Copy)]
pub(crate) struct Keys {
    /// The hash of the name, in lowercase.
    name: u64,
    /// The hash of the name and the value.
    field: u32,
    /// The name has an uppercase letter, so a match needs a comparison with no regard to case.
    upper: bool,
}

impl Keys {
    /// The hashes of `name` and `value`, for a table whose names match exactly.
    pub(crate) fn exact(name: &[u8], value: &[u8]) -> Self {
        Self::with(RapidHash64::hash(name), value, false)
    }

    /// The hashes of `name` in lowercase and `value`, for a table whose names match with no
    /// regard to case. `None` for a name with an uppercase letter that is longer than [`FOLDED`].
    pub(crate) fn folded(name: &[u8], value: &[u8]) -> Option<Self> {
        if !name.iter().any(u8::is_ascii_uppercase) {
            return Some(Self::exact(name, value));
        }
        let mut lower = [0; FOLDED];
        let lower = lower.get_mut(..name.len())?;
        lower.copy_from_slice(name);
        lower.make_ascii_lowercase();
        Some(Self::with(RapidHash64::hash(lower), value, true))
    }

    fn with(name: u64, value: &[u8], upper: bool) -> Self {
        Self {
            name,
            field: low(RapidHash64::hash_with_seed(name, value)),
            upper,
        }
    }

    /// Whether the bytes of a name in lowercase are `name`, the name of these keys.
    pub(crate) fn named(&self, bytes: Bytes<'_>, name: &[u8]) -> bool {
        if self.upper {
            bytes.is_folded(name)
        } else {
            bytes.is(name)
        }
    }
}

/// The low 32 bits of a hash.
#[expect(clippy::cast_possible_truncation, reason = "an index keeps 32 bits of each hash")]
const fn low(hash: u64) -> u32 {
    hash as u32
}

const fn same(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// The index of a static table, made at compile time: the first entry of each name by the hash of
/// the name, and for each entry the next entry with its name.
pub(crate) struct Static<const N: usize> {
    table: &'static [(&'static [u8], &'static [u8]); N],
    /// Open addressing: the index + 1 of the first entry of a name, 0 for an empty slot.
    slots: [u8; STATIC_SLOTS],
    /// The index of the next entry with the same name, `N` after the last.
    next: [u8; N],
}

impl<const N: usize> Static<N> {
    /// Indexes `table`, whose names are in lowercase.
    #[expect(clippy::cast_possible_truncation, reason = "the assertion keeps each index in a u8")]
    pub(crate) const fn new(table: &'static [(&'static [u8], &'static [u8]); N]) -> Self {
        assert!(2 * N < STATIC_SLOTS);
        let mut slots = [0; STATIC_SLOTS];
        let mut next = [N as u8; N];
        let mut entry = 0;
        while entry < N {
            let name = table[entry].0;
            let mut later = entry + 1;
            while later < N && !same(table[later].0, name) {
                later += 1;
            }
            next[entry] = later as u8;
            let mut earlier = 0;
            while earlier < entry && !same(table[earlier].0, name) {
                earlier += 1;
            }
            if earlier == entry {
                let mut at = RapidHash64::hash(name).to_le_bytes()[0] as usize;
                while slots[at] != 0 {
                    at = (at + 1) % STATIC_SLOTS;
                }
                slots[at] = entry as u8 + 1;
            }
            entry += 1;
        }
        Self { table, slots, next }
    }

    /// The index of the entry with `name` and `value`, and of the first entry with `name`, the
    /// name of `keys`.
    pub(crate) fn find(&self, keys: Keys, name: &[u8], value: &[u8]) -> (Option<usize>, Option<usize>) {
        let named = |entry: &[u8]| keys.named(Bytes(entry, &[]), name);
        let mut at = usize::from(keys.name.to_le_bytes()[0]);
        for _ in 0..STATIC_SLOTS {
            let Some(first) = usize::from(self.slots[at]).checked_sub(1) else {
                break;
            };
            if named(self.table[first].0) {
                let mut entry = first;
                while let Some(&(_, entry_value)) = self.table.get(entry) {
                    if entry_value == value {
                        return (Some(entry), Some(first));
                    }
                    entry = usize::from(self.next[entry]);
                }
                return (None, Some(first));
            }
            at = (at + 1) % STATIC_SLOTS;
        }
        (None, None)
    }
}

/// The index of the dynamic table of an encoder.
pub(crate) struct Entries {
    /// The low bits of the hash of the name of the entry in each slot, odd, or 0 for an entry with
    /// no keys.
    names: Vec<u32>,
    /// The hash of the name and the value of the entry in each slot, odd, or 0.
    fields: Vec<u32>,
    /// Open addressing over a power of two of at least twice the slots: the slot + 1 of the newest
    /// entry of a hash, 0 for an empty place.
    name_map: Vec<u16>,
    field_map: Vec<u16>,
    /// The entries that the table took since the index was made.
    inserted: u64,
    /// The insertions since the maps were made.
    puts: usize,
}

impl Entries {
    /// The slots and the room of each map for a table whose maximum size can reach `limit`, or
    /// `None` if a `u16` cannot name each slot.
    fn sizes(limit: usize) -> Option<(usize, usize)> {
        let slots = limit / OVERHEAD;
        (slots < usize::from(u16::MAX)).then_some((slots, slots.checked_mul(2)?.max(1).checked_next_power_of_two()?))
    }

    /// The memory of the index of a table whose maximum size can reach `limit`.
    pub(crate) fn memory(limit: usize) -> Option<usize> {
        let (slots, room) = Self::sizes(limit)?;
        slots
            .checked_mul(2 * size_of::<u32>())?
            .checked_add(room.checked_mul(2 * size_of::<u16>())?)
    }

    /// Makes the index of an empty table, with its memory, or `None` if the memory is not
    /// available. Charge [`memory`](Self::memory) first.
    pub(crate) fn new(limit: usize) -> Option<Self> {
        let (slots, room) = Self::sizes(limit)?;
        Some(Self {
            names: zeros(slots)?,
            fields: zeros(slots)?,
            name_map: zeros(room)?,
            field_map: zeros(room)?,
            inserted: 0,
            puts: 0,
        })
    }

    /// The slot of the entry with the insertion count `count`.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the remainder is less than the slots, a usize"
    )]
    fn slot(&self, count: u64) -> usize {
        (count % self.names.len() as u64) as usize
    }

    /// The position in `table` of the entry in `slot`, 0 for the newest, if the entry is live.
    fn live(&self, table: &Table, slot: usize) -> Option<usize> {
        let len = table.len();
        assert!(
            len as u64 <= self.inserted && len <= self.names.len(),
            "the index counts each entry of the table"
        );
        let oldest = self.slot(self.inserted - len as u64);
        let offset = (slot + self.names.len() - oldest) % self.names.len();
        (offset < len).then(|| len - 1 - offset)
    }

    /// The position of the newest entry whose hashes give `hash` in `map` and that `matches`.
    fn find(
        &self,
        table: &Table,
        map: &[u16],
        hashes: &[u32],
        hash: u32,
        matches: impl Fn(usize) -> bool,
    ) -> Option<usize> {
        let mask = map.len() - 1;
        let mut at = hash as usize & mask;
        for _ in 0..map.len() {
            let slot = usize::from(map[at]).checked_sub(1)?;
            if hashes[slot] == hash
                && let Some(position) = self.live(table, slot)
                && matches(position)
            {
                return Some(position);
            }
            at = (at + 1) & mask;
        }
        None
    }

    /// The position of the newest entry of `table` with the name and the value of `keys` that
    /// `matches`.
    pub(crate) fn field(
        &self,
        table: &Table,
        keys: Keys,
        matches: impl Fn(Bytes<'_>, Bytes<'_>) -> bool,
    ) -> Option<usize> {
        let get = |position| table.get(position).is_some_and(|(name, value)| matches(name, value));
        self.find(table, &self.field_map, &self.fields, keys.field | 1, get)
    }

    /// The position of the newest entry of `table` with the name of `keys` that `matches`.
    pub(crate) fn name(&self, table: &Table, keys: Keys, matches: impl Fn(Bytes<'_>) -> bool) -> Option<usize> {
        let get = |position| table.get(position).is_some_and(|(name, _)| matches(name));
        self.find(table, &self.name_map, &self.names, low(keys.name) | 1, get)
    }

    /// Indexes the entry that `table` took last, with `keys`. An entry with no keys is in no map.
    pub(crate) fn insert(&mut self, table: &Table, keys: Option<Keys>) {
        let slots = self.names.len();
        if slots == 0 {
            return;
        }
        let slot = self.slot(self.inserted);
        self.inserted += 1;
        (self.names[slot], self.fields[slot]) = keys.map_or((0, 0), |keys| (low(keys.name) | 1, keys.field | 1));
        self.puts += 1;
        if self.puts >= (slots / 2).max(1) {
            self.rebuild(table);
        } else if self.names[slot] != 0 {
            put(&mut self.name_map, &self.names, slot);
            put(&mut self.field_map, &self.fields, slot);
        }
    }

    /// Makes the maps again from the live entries, oldest first, so that the newest of a hash
    /// stays.
    fn rebuild(&mut self, table: &Table) {
        self.name_map.fill(0);
        self.field_map.fill(0);
        for count in self.inserted - table.len() as u64..self.inserted {
            let slot = self.slot(count);
            if self.names[slot] != 0 {
                put(&mut self.name_map, &self.names, slot);
                put(&mut self.field_map, &self.fields, slot);
            }
        }
        self.puts = 0;
    }
}

/// `len` zeros, or `None` if the memory is not available.
fn zeros<T: Clone + Default>(len: usize) -> Option<Vec<T>> {
    let mut values = Vec::new();
    values.try_reserve_exact(len).ok()?;
    values.resize(len, T::default());
    Some(values)
}

/// Puts `slot` in `map` at the place of its hash: an empty place, or one of an entry with the same
/// hash or in the same slot, which the newer entry replaces.
#[expect(
    clippy::cast_possible_truncation,
    reason = "`Entries::sizes` keeps each slot below u16::MAX"
)]
fn put(map: &mut [u16], hashes: &[u32], slot: usize) {
    let mask = map.len() - 1;
    let hash = hashes[slot];
    let mut at = hash as usize & mask;
    let mut probes = 0;
    loop {
        let held = usize::from(map[at]);
        if held == 0 || held - 1 == slot || hashes[held - 1] == hash {
            map[at] = slot as u16 + 1;
            return;
        }
        probes += 1;
        assert!(probes < map.len(), "a map has room for one and a half times its slots");
        at = (at + 1) & mask;
    }
}
