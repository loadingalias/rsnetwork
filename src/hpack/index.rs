//! The indexes of an encoder (N221): a static table by the length and the last byte of each name,
//! and the dynamic table by the hash of the name, and of the name and the value, of each entry.
//!
//! An entry of the dynamic table goes in the slot after the slot of the entry before it, in a ring
//! of as many slots as the entries that the table can hold. The live entries are the newest ones,
//! so the slot of an entry gives its position, and an eviction changes no index. Each map keeps
//! the slot of the newest entry of each hash, and the maps are made again from the live entries
//! after half as many insertions as slots. So each map holds at most one and a half times as many
//! slots as the table can hold, in twice as much room, and each probe ends.
//!
//! The index also keeps the rule that selects the lines that go into the table. A line goes in,
//! unless each of the last few lines of its name missed the table. Such a name has a new value in
//! each line, for example `:path` or a request ID, and its entries would only evict entries that
//! come again. Its line still goes in when its name and value came in one of the recent lines that
//! missed the table, and then the lines of the name go in again.

use rscrypto::RapidHash64;

use super::table::{Bytes, OVERHEAD, Table, same};

/// The longest name with an uppercase letter that an encoder puts into lowercase on the stack.
pub(crate) const FOLDED: usize = 256;

/// The longest name of a static table.
const NAME_MAX: usize = 32;

/// The lines of a block whose entries the index keeps for the next block, which a sender often
/// sends with the same lines in the same order.
pub(crate) const PREDICTED: usize = 32;

/// The field keys of the recent lines that missed the table: one for each place, a power of two.
const RECENT: usize = 32;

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
    /// The class of the name for the rule: its first static entry, or 128 and 7 bits of its hash.
    class: u8,
}

impl Keys {
    /// The keys of `name` and `value`. `first` is the first entry of the static table with
    /// `name`: it takes the place of the hash of the name.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a static table has at most 128 entries, and a class keeps 7 bits of a hash"
    )]
    pub(crate) fn new(first: Option<usize>, name: &[u8], value: &[u8]) -> Self {
        let name_hash = first.map_or_else(|| RapidHash64::hash(name), |first| first as u64);
        Self {
            field: odd(RapidHash64::hash_with_seed(name_hash, value)),
            name: if first.is_some() { 0 } else { odd(name_hash) },
            class: first.map_or((name_hash >> 32) as u8 | 0x80, |first| first as u8),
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
    /// The first entry with the name of each entry.
    first: [u8; N],
}

impl<const N: usize> Static<N> {
    /// Indexes `table`, whose names are in lowercase.
    #[expect(clippy::cast_possible_truncation, reason = "the assertion keeps each index in a u8")]
    pub(crate) const fn new(table: &'static [(&'static [u8], &'static [u8]); N]) -> Self {
        // `Keys::class` keeps the first entry of a name below 128, and `Predicted::fixed` keeps
        // each index + 1 in 7 bits.
        assert!(N < 128);
        let mut next = [N as u8; N];
        let mut first = [0; N];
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
            let mut earlier = 0;
            while !equal(table[earlier].0, name) {
                earlier += 1;
            }
            first[entry] = earlier as u8;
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
            first,
        }
    }

    /// The first entry with the name of `entry`, if `name` is that name.
    pub(crate) fn named(&self, entry: usize, name: &[u8]) -> Option<usize> {
        let first = usize::from(self.first[entry]);
        let known = self.table[first].0;
        (known.len() == name.len() && same(known, name)).then_some(first)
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

/// The entry that a line of the last block indexed or inserted, or the entry of its name.
#[derive(Clone, Copy, Default)]
struct Predicted {
    /// The slot + 1 of an entry of the dynamic table, or 0 for none.
    slot: u16,
    /// The class of the name of the entry of the dynamic table.
    class: u8,
    /// In the low 7 bits, the index + 1 of an entry of the static table, or 0 for none. Bit 7 is
    /// [`NAME`].
    fixed: u8,
}

/// The bit of [`Predicted::fixed`] for an entry that is only an entry with the name of the line,
/// which was a literal: the first static entry, or the newest entry of the dynamic table.
const NAME: u8 = 0x80;

/// What a line of the last block found: the entry of its name and value, or only an entry with its
/// name.
#[derive(Clone, Copy)]
pub(crate) enum Prediction {
    /// The entry of the name and the value of the line.
    Line(Entry),
    /// The first static entry with the name of the line, or the newest entry of the dynamic table
    /// with it. An insertion of an entry of the same class ends a prediction of the dynamic table,
    /// so the entry stays the newest with its name.
    Name(Entry),
}

/// An entry of a table that a line indexed or inserted.
#[derive(Clone, Copy)]
pub(crate) enum Entry {
    /// The index of an entry of the static table.
    Static(usize),
    /// The position of an entry of the dynamic table, 0 for the newest.
    Dynamic(usize),
}

/// The state of the rule for a table that can hold an entry.
struct Rule {
    /// The field key of a recent line that missed the table, at the place of its bits after the
    /// lowest.
    recent: [u32; RECENT],
    /// The lines in a row of each class that missed the table, at most the allowed lines: one
    /// place for each `u8`, so that a class needs no bounds check.
    misses: [u8; 256],
}

/// Whether the static entry `(name, value)` has the name and the value of a line.
#[inline(always)]
pub(crate) fn is((name, value): (&[u8], &[u8]), line_name: &[u8], line_value: &[u8]) -> bool {
    name.len() == line_name.len() && value.len() == line_value.len() && same(value, line_value) && same(name, line_name)
}

/// The index of the dynamic table of an encoder.
pub(crate) struct Entries {
    /// The field key of the entry in each slot, or 0 for an entry with no keys.
    fields: Vec<u32>,
    /// The name key of the entry in each slot, or 0.
    names: Vec<u32>,
    /// The class of the name of the entry in each slot.
    classes: Vec<u8>,
    /// Open addressing over a power of two of at least twice the slots: the slot + 1 of the newest
    /// entry of a key, 0 for an empty place.
    field_map: Vec<u16>,
    name_map: Vec<u16>,
    /// The entry of each of the first lines of the last block.
    predicted: Vec<Predicted>,
    /// The slot of the next entry.
    next: usize,
    /// The insertions since the maps were made.
    puts: usize,
    /// The rule, only for a table that can hold an entry.
    rule: Vec<Rule>,
    /// The lines in a row of a class that can miss the table and still go in.
    allowed: u8,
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
            .checked_mul(2 * size_of::<u32>() + size_of::<u8>())?
            .checked_add(room.checked_mul(2 * size_of::<u16>())?)?
            .checked_add(PREDICTED * size_of::<Predicted>())?
            .checked_add(if slots == 0 { 0 } else { size_of::<Rule>() })
    }

    /// Makes the index of an empty table, with no slot, or `None` if the memory is not available.
    /// Charge [`memory`](Self::memory) first: [`fit`](Self::fit) grows the index with its table.
    /// The rule lets in `allowed` lines of a name in a row that miss the table, and then only the
    /// lines that came again.
    pub(crate) fn new(limit: usize, allowed: u8) -> Option<Self> {
        let (slots, _) = Self::sizes(limit)?;
        let mut rule = Vec::new();
        if slots > 0 {
            rule.try_reserve_exact(1).ok()?;
            rule.push(Rule {
                recent: [0; RECENT],
                misses: [0; 256],
            });
        }
        Some(Self {
            fields: Vec::new(),
            names: Vec::new(),
            classes: Vec::new(),
            field_map: zeros(1)?,
            name_map: zeros(1)?,
            predicted: zeros(PREDICTED)?,
            next: 0,
            puts: 0,
            rule,
            allowed,
        })
    }

    /// Grows the index to the least power of two of slots that has a slot for each entry position
    /// of `table`, after the table grew them. The table grows its positions in quarter steps, so
    /// the index grows one time for up to four growths of the table. The live entries keep their
    /// keys, oldest first, and the maps are made again. A prediction of a dynamic entry ends,
    /// because its slot moves. Gives `false` when the memory is not available: then the index did
    /// not change.
    pub(crate) fn fit(&mut self, table: &Table) -> bool {
        if table.positions() <= self.fields.len() {
            return true;
        }
        let Some(slots) = table.positions().checked_next_power_of_two() else {
            return false;
        };
        let Some((fields, names, classes, field_map, name_map)) = (|| {
            let room = slots.checked_mul(2)?.checked_next_power_of_two()?;
            Some((zeros(slots)?, zeros(slots)?, zeros(slots)?, zeros(room)?, zeros(room)?))
        })() else {
            return false;
        };
        let (mut fields, mut names, mut classes): (Vec<u32>, Vec<u32>, Vec<u8>) = (fields, names, classes);
        let live = table.len();
        for position in 0..live {
            let (old, new) = (self.turn(position), live - 1 - position);
            (fields[new], names[new], classes[new]) = (self.fields[old], self.names[old], self.classes[old]);
        }
        (self.fields, self.names, self.classes) = (fields, names, classes);
        (self.field_map, self.name_map) = (field_map, name_map);
        self.next = live;
        for predicted in &mut self.predicted {
            if predicted.slot != 0 {
                *predicted = Predicted::default();
            }
        }
        self.rebuild(table);
        true
    }

    /// The slot of the entry at position `at`, 0 for the newest, and also the position of the
    /// entry in slot `at`: the map is its own inverse.
    fn turn(&self, at: usize) -> usize {
        if at < self.next {
            self.next - 1 - at
        } else {
            self.next + self.fields.len() - 1 - at
        }
    }

    /// The position in `table` of the entry in `slot`, 0 for the newest, if the entry is live.
    #[inline(always)]
    fn live(&self, table: &Table, slot: usize) -> Option<usize> {
        assert!(
            table.len() <= self.fields.len(),
            "the index has a slot for each entry of the table"
        );
        let position = self.turn(slot);
        (position < table.len()).then_some(position)
    }

    /// What line `line` of the last block found, if its entry is live.
    #[inline(always)]
    pub(crate) fn predicted(&self, table: &Table, line: usize) -> Option<Prediction> {
        let predicted = self.predicted.get(line)?;
        let entry = match usize::from(predicted.fixed & !NAME).checked_sub(1) {
            Some(entry) => Entry::Static(entry),
            None => Entry::Dynamic(self.live(table, usize::from(predicted.slot).checked_sub(1)?)?),
        };
        Some(if predicted.fixed & NAME != 0 {
            Prediction::Name(entry)
        } else {
            Prediction::Line(entry)
        })
    }

    /// Keeps what line `line` of this block found, or nothing. It runs for each line that the
    /// prediction misses, and is inlined there.
    #[inline(always)]
    #[expect(
        clippy::cast_possible_truncation,
        reason = "`Entries::sizes` keeps each slot below u16::MAX, and a static table has at most 128 entries"
    )]
    pub(crate) fn predict(&mut self, line: usize, found: Option<Prediction>) {
        if line >= self.predicted.len() {
            return;
        }
        let (entry, name) = match found {
            None => {
                self.predicted[line] = Predicted::default();
                return;
            }
            Some(Prediction::Line(entry)) => (entry, 0),
            Some(Prediction::Name(entry)) => (entry, NAME),
        };
        self.predicted[line] = match entry {
            Entry::Static(entry) => Predicted {
                fixed: (entry as u8 + 1) | name,
                ..Predicted::default()
            },
            Entry::Dynamic(position) => {
                let slot = self.turn(position);
                Predicted {
                    slot: slot as u16 + 1,
                    class: self.classes[slot],
                    fixed: name,
                }
            }
        };
    }

    /// Ends the count of the misses of `class`: the values of its name come again.
    fn hit_class(&mut self, class: u8) {
        if let Some(rule) = self.rule.first_mut() {
            rule.misses[usize::from(class)] = 0;
        }
    }

    /// Line `line` found the entry of [`predicted`](Self::predicted).
    pub(crate) fn hit_predicted(&mut self, line: usize) {
        if let Some(predicted) = self.predicted.get(line) {
            self.hit_class(predicted.class);
        }
    }

    /// The line of `keys` found its entry.
    pub(crate) fn hit(&mut self, keys: Keys) {
        self.hit_class(keys.class);
    }

    /// Lets in a line of the name of the static entry `first` only when it came again, until a
    /// line of the name finds its entry.
    pub(crate) fn expect_new_values(&mut self, first: usize) {
        if let Some(rule) = self.rule.first_mut() {
            rule.misses[first] = self.allowed;
        }
    }

    /// Whether the line of `keys`, which found no entry and fits in the table, goes into it.
    pub(crate) fn admit(&mut self, keys: Keys) -> bool {
        // A table with no rule holds no entry, so no line fits in it.
        let Some(rule) = self.rule.first_mut() else {
            return false;
        };
        let place = &mut rule.recent[(keys.field >> 1) as usize % RECENT];
        let again = *place == keys.field;
        *place = keys.field;
        let misses = &mut rule.misses[usize::from(keys.class)];
        let admit = again || *misses < self.allowed;
        *misses = if again { 0 } else { (*misses + 1).min(self.allowed) };
        admit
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
        let mut at = start(key, mask);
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
        // The new entry is the newest with its name: a prediction of a name of its class ends, and
        // an entry with no keys ends each.
        for predicted in &mut self.predicted {
            if predicted.fixed & NAME != 0
                && predicted.slot != 0
                && keys.is_none_or(|keys| keys.class == predicted.class)
            {
                *predicted = Predicted::default();
            }
        }
        let keys = keys.unwrap_or(Keys {
            field: 0,
            name: 0,
            class: 0,
        });
        (self.fields[slot], self.names[slot], self.classes[slot]) = (keys.field, keys.name, keys.class);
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

/// The first place in a map of `mask + 1` places for `key`. Each key is odd, so the place takes the
/// bits after the lowest.
fn start(key: u32, mask: usize) -> usize {
    (key >> 1) as usize & mask
}

/// `len` zeros, or `None` if the memory is not available.
pub(crate) fn zeros<T: Clone + Default>(len: usize) -> Option<Vec<T>> {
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
    let mut at = start(key, mask);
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
