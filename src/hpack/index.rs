//! The indexes of an encoder (N221): a static table by the length and the last byte of each name,
//! and the dynamic table by the hash of the name, and of the name and the value, of each entry.
//!
//! An entry of the dynamic table goes in the slot after the slot of the entry before it, in a ring
//! of as many slots as the entries that the table can hold. The live entries are the newest ones,
//! so the slot of an entry gives its position, and an eviction changes no index. Each map keeps
//! the slot of the newest entry of each hash, and the maps are made again from the live entries
//! after half as many insertions as slots. So each map holds at most one and a half times as many
//! slots as the table can hold, in twice as much room, and each probe ends.

use rscrypto::RapidHash64;

use super::table::{Bytes, OVERHEAD, Table, same};

/// The longest name with an uppercase letter that an encoder puts into lowercase on the stack.
pub(crate) const FOLDED: usize = 256;

/// The longest name of a static table.
const NAME_MAX: usize = 32;

/// The lines of a block whose entries the index keeps for the next block, which a sender often
/// sends with the same lines in the same order.
const PREDICTED: usize = 32;

/// `name` in lowercase: `name` itself, or a copy in `buffer`. `None` for a name with an uppercase
/// letter that is longer than `buffer`.
pub(crate) fn lower<'a>(name: &'a [u8], buffer: &'a mut [u8; FOLDED]) -> Option<&'a [u8]> {
    if !has_upper(name) {
        return Some(name);
    }
    let lower = buffer.get_mut(..name.len())?;
    lower.copy_from_slice(name);
    lower.make_ascii_lowercase();
    Some(lower)
}

/// Whether `bytes` holds an ASCII uppercase letter. It tests 8 bytes at a time, and the last 8
/// bytes overlap the bytes before them.
fn has_upper(bytes: &[u8]) -> bool {
    const ONES: u64 = u64::MAX / 0xff;
    // For a byte below 0x80, the high bit of the byte plus 0x3f is set from 0x41, and of the byte
    // plus 0x25 from 0x5b. No sum carries into the next byte.
    let upper = |word: u64| {
        let low = word & (0x7f * ONES);
        (low + 0x3f * ONES) & !(low + 0x25 * ONES) & !word & (0x80 * ONES) != 0
    };
    if let Some(&last) = bytes.last_chunk::<8>() {
        let (words, _) = bytes.as_chunks::<8>();
        return upper(u64::from_le_bytes(last)) || words.iter().any(|&word| upper(u64::from_le_bytes(word)));
    }
    if let (Some(&first), Some(&last)) = (bytes.first_chunk::<4>(), bytes.last_chunk::<4>()) {
        return upper(u64::from(u32::from_le_bytes(first)) | u64::from(u32::from_le_bytes(last)) << 32);
    }
    bytes.iter().any(u8::is_ascii_uppercase)
}

/// The hashes of a field line for the index of a dynamic table.
#[derive(Clone, Copy)]
pub(crate) struct Keys {
    /// The hash of the name and the value, odd.
    field: u32,
    /// The hash of the name, odd, or 0 for a name of the static table: a lookup of such a name
    /// gives its static entry, so the name map never holds it.
    name: u32,
}

impl Keys {
    /// The keys of `name` and `value`. `first` is the first entry of the static table with
    /// `name`: it takes the place of the hash of the name.
    pub(crate) fn new(first: Option<usize>, name: &[u8], value: &[u8]) -> Self {
        let name_hash = first.map_or_else(|| RapidHash64::hash(name), |first| first as u64);
        Self {
            field: odd(RapidHash64::hash_with_seed(name_hash, value)),
            name: if first.is_some() { 0 } else { odd(name_hash) },
        }
    }
}

/// The low 32 bits of a hash, with the lowest bit set, so that no key is 0.
#[expect(clippy::cast_possible_truncation, reason = "an index keeps 32 bits of each hash")]
const fn odd(hash: u64) -> u32 {
    hash as u32 | 1
}

const fn equal(a: &[u8], b: &[u8]) -> bool {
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

/// The index of a static table, made at compile time: the first entry of each name by the length
/// of the name, and for each entry the next entry with its name.
pub(crate) struct Static<const N: usize> {
    table: &'static [(&'static [u8], &'static [u8]); N],
    /// The end in `names` of the names of each length: the names of length `len` are
    /// `names[ends[len - 1]..ends[len]]`.
    ends: [u8; NAME_MAX + 1],
    /// The first entry of each name, in the order of the lengths of the names.
    names: [u8; N],
    /// The index of the next entry with the same name, `N` after the last.
    next: [u8; N],
}

impl<const N: usize> Static<N> {
    /// Indexes `table`, whose names are in lowercase.
    #[expect(clippy::cast_possible_truncation, reason = "the assertion keeps each index in a u8")]
    pub(crate) const fn new(table: &'static [(&'static [u8], &'static [u8]); N]) -> Self {
        assert!(N < u8::MAX as usize);
        let mut next = [N as u8; N];
        let mut names = [0; N];
        let mut ends = [0; NAME_MAX + 1];
        let mut entry = 0;
        while entry < N {
            let name = table[entry].0;
            assert!(!name.is_empty() && name.len() <= NAME_MAX);
            let mut later = entry + 1;
            while later < N && !equal(table[later].0, name) {
                later += 1;
            }
            next[entry] = later as u8;
            entry += 1;
        }
        let mut count = 0;
        let mut len = 1;
        while len <= NAME_MAX {
            let mut entry = 0;
            while entry < N {
                let name = table[entry].0;
                let mut earlier = 0;
                while earlier < entry && !equal(table[earlier].0, name) {
                    earlier += 1;
                }
                if name.len() == len && earlier == entry {
                    names[count] = entry as u8;
                    count += 1;
                }
                entry += 1;
            }
            ends[len] = count as u8;
            len += 1;
        }
        Self {
            table,
            ends,
            names,
            next,
        }
    }

    /// The first entry with `name`.
    pub(crate) fn name(&self, name: &[u8]) -> Option<usize> {
        let end = *self.ends.get(name.len())?;
        let start = self.ends[name.len().checked_sub(1)?];
        for &entry in &self.names[usize::from(start)..usize::from(end)] {
            if same(self.table[usize::from(entry)].0, name) {
                return Some(usize::from(entry));
            }
        }
        None
    }

    /// The entry with `value` and the name of the entry `first`.
    pub(crate) fn value(&self, first: usize, value: &[u8]) -> Option<usize> {
        let mut entry = first;
        while let Some(&(_, entry_value)) = self.table.get(entry) {
            if entry_value.len() == value.len() && same(entry_value, value) {
                return Some(entry);
            }
            entry = usize::from(self.next[entry]);
        }
        None
    }
}

/// The index of the dynamic table of an encoder.
pub(crate) struct Entries {
    /// The field key of the entry in each slot, or 0 for an entry with no keys.
    fields: Vec<u32>,
    /// The name key of the entry in each slot, or 0.
    names: Vec<u32>,
    /// Open addressing over a power of two of at least twice the slots: the slot + 1 of the newest
    /// entry of a key, 0 for an empty place.
    field_map: Vec<u16>,
    name_map: Vec<u16>,
    /// The slot + 1 of the entry that each line of the last block indexed or inserted, or 0.
    predicted: Vec<u16>,
    /// The slot of the next entry.
    next: usize,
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
            .checked_add(room.checked_mul(2 * size_of::<u16>())?)?
            .checked_add(if slots == 0 { 0 } else { PREDICTED * size_of::<u16>() })
    }

    /// Makes the index of an empty table, with its memory, or `None` if the memory is not
    /// available. Charge [`memory`](Self::memory) first.
    pub(crate) fn new(limit: usize) -> Option<Self> {
        let (slots, room) = Self::sizes(limit)?;
        Some(Self {
            fields: zeros(slots)?,
            names: zeros(slots)?,
            field_map: zeros(room)?,
            name_map: zeros(room)?,
            predicted: zeros(if slots == 0 { 0 } else { PREDICTED })?,
            next: 0,
            puts: 0,
        })
    }

    /// The position in `table` of the entry in `slot`, 0 for the newest, if the entry is live.
    fn live(&self, table: &Table, slot: usize) -> Option<usize> {
        let slots = self.fields.len();
        assert!(table.len() <= slots, "the index has a slot for each entry of the table");
        let back = if slot < self.next {
            self.next - 1 - slot
        } else {
            self.next + slots - 1 - slot
        };
        (back < table.len()).then_some(back)
    }

    /// The position of the live entry that line `line` of the last block indexed or inserted.
    pub(crate) fn predicted(&self, table: &Table, line: usize) -> Option<usize> {
        let slot = usize::from(*self.predicted.get(line)?).checked_sub(1)?;
        self.live(table, slot)
    }

    /// Keeps the entry at `position`, or none, as the entry of line `line` of this block.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "`Entries::sizes` keeps each slot below u16::MAX"
    )]
    pub(crate) fn predict(&mut self, line: usize, position: Option<usize>) {
        let slots = self.fields.len();
        let next = self.next;
        if let Some(predicted) = self.predicted.get_mut(line) {
            *predicted = position.map_or(0, |position| {
                let slot = if position < next {
                    next - 1 - position
                } else {
                    next + slots - 1 - position
                };
                slot as u16 + 1
            });
        }
    }

    /// The position of the newest entry whose key in `keys` is `key`, and that `matches`.
    fn find(
        &self,
        table: &Table,
        map: &[u16],
        keys: &[u32],
        key: u32,
        matches: impl Fn(usize) -> bool,
    ) -> Option<usize> {
        let mask = map.len() - 1;
        let mut at = key as usize & mask;
        for _ in 0..map.len() {
            let slot = usize::from(map[at]).checked_sub(1)?;
            if keys[slot] == key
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
        self.find(table, &self.field_map, &self.fields, keys.field, get)
    }

    /// The position of the newest entry of `table` with the name of `keys` that `matches`. A name
    /// of the static table finds none.
    pub(crate) fn name(&self, table: &Table, keys: Keys, matches: impl Fn(Bytes<'_>) -> bool) -> Option<usize> {
        if keys.name == 0 {
            return None;
        }
        let get = |position| table.get(position).is_some_and(|(name, _)| matches(name));
        self.find(table, &self.name_map, &self.names, keys.name, get)
    }

    /// Indexes the entry that `table` took last, with `keys`. An entry with no keys is in no map.
    pub(crate) fn insert(&mut self, table: &Table, keys: Option<Keys>) {
        let slots = self.fields.len();
        if slots == 0 {
            return;
        }
        let slot = self.next;
        self.next = if slot + 1 == slots { 0 } else { slot + 1 };
        let keys = keys.unwrap_or(Keys { field: 0, name: 0 });
        (self.fields[slot], self.names[slot]) = (keys.field, keys.name);
        self.puts += 1;
        if self.puts >= (slots / 2).max(1) {
            self.rebuild(table);
        } else {
            self.put(slot);
        }
    }

    /// Puts `slot` in the map of each of its keys.
    fn put(&mut self, slot: usize) {
        if self.fields[slot] != 0 {
            put(&mut self.field_map, &self.fields, slot);
        }
        if self.names[slot] != 0 {
            put(&mut self.name_map, &self.names, slot);
        }
    }

    /// Makes the maps again from the live entries, oldest first, so that the newest of a key
    /// stays.
    fn rebuild(&mut self, table: &Table) {
        self.field_map.fill(0);
        self.name_map.fill(0);
        let slots = self.fields.len();
        for back in (0..table.len()).rev() {
            let slot = (self.next + slots - 1 - back) % slots;
            self.put(slot);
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

/// Puts `slot` in `map` at the place of its key: an empty place, or one of an entry with the same
/// key or in the same slot, which the newer entry replaces.
#[expect(
    clippy::cast_possible_truncation,
    reason = "`Entries::sizes` keeps each slot below u16::MAX"
)]
fn put(map: &mut [u16], keys: &[u32], slot: usize) {
    let mask = map.len() - 1;
    let key = keys[slot];
    let mut at = key as usize & mask;
    let mut probes = 0;
    loop {
        let held = usize::from(map[at]);
        if held == 0 || held - 1 == slot || keys[held - 1] == key {
            map[at] = slot as u16 + 1;
            return;
        }
        probes += 1;
        assert!(probes < map.len(), "a map has room for one and a half times its slots");
        at = (at + 1) & mask;
    }
}
