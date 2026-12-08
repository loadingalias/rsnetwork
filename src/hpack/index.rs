//! The indexes of an encoder (N221, N229): a static table by the length and the last byte of each
//! name, and the dynamic table by a key of the name and the value, and of the name, of each entry.
//!
//! The index keeps 4 bytes for each entry of the dynamic table, newest first, in a ring that grows
//! with the entry positions of the table: 16 bits of the key of the name and the value, and 16 bits
//! of the key of the name. A lookup compares its key with the keys of the live entries, newest
//! first, in groups of 8, and then compares the bytes of each entry with its key. So the index has
//! no map to keep in step with the insertions and the evictions, and a lookup reads 4 bytes for
//! each live entry: at most 512 bytes for a table of 4,096 bytes. A prediction names an entry of
//! the dynamic table by the number of its insertion, which a growth of the ring does not change.
//!
//! The index also keeps the rule that selects the lines that go into the table. A line goes in,
//! unless each of the last few lines of its name missed the table. Such a name has a new value in
//! each line, for example `:path` or a request ID, and its entries would only evict entries that
//! come again. Its line still goes in when its name and value came in one of the recent lines that
//! missed the table, and then the lines of the name go in again.

use std::collections::VecDeque;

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

/// The keys of a field line for the index of a dynamic table.
#[derive(Clone, Copy)]
pub(crate) struct Keys {
    /// The hash of the name and the value, odd. The rule keeps it, and the index its low 16 bits.
    field: u32,
    /// The key of the name: [`HASHED`] and bits 32 to 46 of the hash of a name that is not in the
    /// static table, or the first static entry with the name. A lookup of a static name gives its
    /// static entry, so a lookup of the dynamic table never takes such a key.
    name: u16,
}

/// The bit of [`Keys::name`] for the hash of a name that is not in the static table.
const HASHED: u16 = 0x8000;

impl Keys {
    /// The keys of `name` and `value`. `first` is the first entry of the static table with
    /// `name`: it takes the place of the hash of the name.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a static table has at most 127 entries, and a name key keeps 16 bits of a hash"
    )]
    pub(crate) fn new(first: Option<usize>, name: &[u8], value: &[u8]) -> Self {
        let name_hash = first.map_or_else(|| RapidHash64::hash(name), |first| first as u64);
        Self {
            field: odd(RapidHash64::hash_with_seed(name_hash, value)),
            name: first.map_or(HASHED | (name_hash >> 32) as u16, |first| first as u16),
        }
    }

    /// The key of the entry of the line in the index: the low 16 bits of the field key, and the
    /// name key in the high 16 bits.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the index keeps 16 bits of the field key"
    )]
    fn entry(self) -> u32 {
        u32::from(self.field as u16) | u32::from(self.name) << 16
    }

    /// The class of the name for the rule.
    fn class(self) -> u8 {
        class(self.name)
    }
}

/// The class for the rule of the name whose name key is `name`: its first static entry, or 128 and
/// 7 bits of its hash.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a class keeps the low 8 bits of the name key"
)]
const fn class(name: u16) -> u8 {
    if name & HASHED == 0 {
        name as u8
    } else {
        name as u8 | 0x80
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
        // each index + 1 below `DYNAMIC`.
        assert!(N < DYNAMIC as usize);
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
    /// The number of the insertion of an entry of the dynamic table, modulo 2^16.
    insertion: u16,
    /// The class of the name of the entry of the dynamic table.
    class: u8,
    /// In the low 7 bits, the index + 1 of an entry of the static table, [`DYNAMIC`] for an entry
    /// of the dynamic table, or 0 for none. Bit 7 is [`NAME`].
    fixed: u8,
}

/// The low 7 bits of [`Predicted::fixed`] for an entry of the dynamic table.
const DYNAMIC: u8 = 0x7f;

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
    /// The lines in a row of each class that missed the table, at most the allowed lines, in 2
    /// bits for each class: 4 classes in each byte.
    misses: [u8; 64],
}

impl Rule {
    fn misses(&self, class: u8) -> u8 {
        self.misses[usize::from(class / 4)] >> (class % 4 * 2) & 3
    }

    #[inline(always)]
    fn set_misses(&mut self, class: u8, misses: u8) {
        let shift = class % 4 * 2;
        let byte = &mut self.misses[usize::from(class / 4)];
        *byte = *byte & !(3 << shift) | misses << shift;
    }
}

/// Whether the static entry `(name, value)` has the name and the value of a line.
#[inline(always)]
pub(crate) fn is((name, value): (&[u8], &[u8]), line_name: &[u8], line_value: &[u8]) -> bool {
    name.len() == line_name.len() && value.len() == line_value.len() && same(value, line_value) && same(name, line_name)
}

/// The index of the dynamic table of an encoder.
pub(crate) struct Entries {
    /// The key of each entry of the table, newest first ([`Keys::entry`]), or 0 for an entry with
    /// no keys. The keys of the entries that the table evicted with no insertion stay after the
    /// live keys until the next insertion.
    keys: VecDeque<u32>,
    /// The entry of each of the first lines of the last blocks, for as many lines as a block had.
    predicted: Vec<Predicted>,
    /// The number of the next insertion, modulo 2^16.
    inserted: u16,
    /// The rule, only for a table that can hold an entry.
    rule: Option<Box<[Rule; 1]>>,
    /// The lines in a row of a class that can miss the table and still go in.
    allowed: u8,
}

impl Entries {
    /// The memory of the index of a table whose maximum size can reach `limit`, or `None` if the
    /// table can hold 65,535 entries or more: an insertion number of 16 bits then does not give
    /// the position of each entry.
    pub(crate) fn memory(limit: usize) -> Option<usize> {
        let slots = limit / OVERHEAD;
        if slots >= usize::from(u16::MAX) {
            return None;
        }
        slots
            .checked_mul(size_of::<u32>())?
            .checked_add(PREDICTED * size_of::<Predicted>())?
            .checked_add(if slots == 0 { 0 } else { size_of::<Rule>() })
    }

    /// Makes the index of an empty table, with no key, or `None` if the memory is not available.
    /// Charge [`memory`](Self::memory) first: [`fit`](Self::fit) grows the index with its table.
    /// The rule lets in `allowed` lines of a name in a row that miss the table, and then only the
    /// lines that came again.
    pub(crate) fn new(limit: usize, allowed: u8) -> Option<Self> {
        assert!(allowed <= 3, "the rule counts the misses of a class in 2 bits");
        let rule = if limit >= OVERHEAD {
            Some(boxed(Rule {
                recent: [0; RECENT],
                misses: [0; 64],
            })?)
        } else {
            None
        };
        Some(Self {
            keys: VecDeque::new(),
            predicted: Vec::new(),
            inserted: 0,
            rule,
            allowed,
        })
    }

    /// Grows the ring of the keys to the entry positions of `table`, after the table grew them.
    /// Gives `false` when the memory is not available: then the index did not change.
    pub(crate) fn fit(&mut self, table: &Table) -> bool {
        let positions = table.positions();
        positions <= self.keys.capacity() || self.keys.try_reserve_exact(positions - self.keys.len()).is_ok()
    }

    /// The position of the entry of insertion `insertion`, 0 for the newest, if the entry is live.
    #[inline(always)]
    fn position(&self, table: &Table, insertion: u16) -> Option<usize> {
        let position = usize::from(self.inserted.wrapping_sub(insertion).wrapping_sub(1));
        (position < table.len()).then_some(position)
    }

    /// What line `line` of the last block found, if its entry is live.
    #[inline(always)]
    pub(crate) fn predicted(&self, table: &Table, line: usize) -> Option<Prediction> {
        let predicted = self.predicted.get(line)?;
        let entry = match predicted.fixed & !NAME {
            0 => return None,
            DYNAMIC => Entry::Dynamic(self.position(table, predicted.insertion)?),
            fixed => Entry::Static(usize::from(fixed - 1)),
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
        reason = "`memory` keeps each position below u16::MAX, a static table has at most 127 entries, \
                  and a key of the index has the name key in its high 16 bits"
    )]
    pub(crate) fn predict(&mut self, line: usize, found: Option<Prediction>) {
        let (entry, name) = match found {
            None => {
                if let Some(predicted) = self.predicted.get_mut(line) {
                    *predicted = Predicted::default();
                }
                return;
            }
            Some(Prediction::Line(entry)) => (entry, 0),
            Some(Prediction::Name(entry)) => (entry, NAME),
        };
        let predicted = match entry {
            Entry::Static(entry) => Predicted {
                fixed: (entry as u8 + 1) | name,
                ..Predicted::default()
            },
            Entry::Dynamic(position) => Predicted {
                insertion: self.inserted.wrapping_sub(1).wrapping_sub(position as u16),
                class: class((self.keys[position] >> 16) as u16),
                fixed: DYNAMIC | name,
            },
        };
        if line < self.predicted.len() || self.room(line) {
            self.predicted[line] = predicted;
        }
    }

    /// Makes the place of the prediction of line `line`, which is not in the list, and gives
    /// whether the memory was available. The list grows to the least power of two that holds the
    /// line, at least 4 and at most [`PREDICTED`], so a block grows it a few times at most.
    #[cold]
    #[inline(never)]
    fn room(&mut self, line: usize) -> bool {
        if line >= PREDICTED {
            return false;
        }
        let len = (line + 1).next_power_of_two().clamp(4, PREDICTED);
        if self.predicted.try_reserve_exact(len - self.predicted.len()).is_err() {
            return false;
        }
        self.predicted.resize(len, Predicted::default());
        true
    }

    /// Frees the keys of the entries that `table` evicted, and the key places past its entry
    /// positions, after the table trimmed them. A smaller copy that finds no memory keeps its
    /// places.
    pub(crate) fn trim(&mut self, table: &Table) {
        self.keys.truncate(table.len());
        if self.keys.capacity() > table.positions() {
            let mut keys = VecDeque::new();
            if keys.try_reserve_exact(table.positions()).is_ok() {
                keys.append(&mut self.keys);
                self.keys = keys;
            }
        }
    }

    /// Whether the index holds the entries that the lines of the last block found.
    pub(crate) fn predicts(&self) -> bool {
        self.predicted.capacity() > 0
    }

    /// Frees the entries that the lines of the last block found. The next block finds them again,
    /// with the same bytes.
    pub(crate) fn rest(&mut self) {
        self.predicted = Vec::new();
    }

    /// Ends the count of the misses of `class`: the values of its name come again.
    #[inline(always)]
    fn hit_class(&mut self, class: u8) {
        if let Some([rule]) = self.rule.as_deref_mut() {
            rule.set_misses(class, 0);
        }
    }

    /// Line `line` found the entry of [`predicted`](Self::predicted). It runs for each line that
    /// the prediction finds in the dynamic table, and is inlined there.
    #[inline(always)]
    pub(crate) fn hit_predicted(&mut self, line: usize) {
        if let Some(predicted) = self.predicted.get(line) {
            self.hit_class(predicted.class);
        }
    }

    /// The line of `keys` found its entry.
    pub(crate) fn hit(&mut self, keys: Keys) {
        self.hit_class(keys.class());
    }

    /// Lets in a line of the name of the static entry `first` only when it came again, until a
    /// line of the name finds its entry.
    #[expect(clippy::cast_possible_truncation, reason = "a static table has at most 127 entries")]
    pub(crate) fn expect_new_values(&mut self, first: usize) {
        if let Some([rule]) = self.rule.as_deref_mut() {
            rule.set_misses(first as u8, self.allowed);
        }
    }

    /// Whether the line of `keys`, which found no entry and fits in the table, goes into it.
    pub(crate) fn admit(&mut self, keys: Keys) -> bool {
        // A table with no rule holds no entry, so no line fits in it.
        let Some([rule]) = self.rule.as_deref_mut() else {
            return false;
        };
        let place = &mut rule.recent[(keys.field >> 1) as usize % RECENT];
        let again = *place == keys.field;
        *place = keys.field;
        let class = keys.class();
        let misses = rule.misses(class);
        let admit = again || misses < self.allowed;
        rule.set_misses(class, if again { 0 } else { (misses + 1).min(self.allowed) });
        admit
    }

    /// The position of the newest live entry of `table` whose key, `SHIFT` bits down, has `key` in
    /// its low 16 bits, and that `matches`.
    #[inline(always)]
    fn find<const SHIFT: u32>(&self, table: &Table, key: u16, matches: impl Fn(usize) -> bool) -> Option<usize> {
        let (front, back) = self.keys.as_slices();
        let front = &front[..front.len().min(table.len())];
        let back = &back[..back.len().min(table.len() - front.len())];
        scan::<SHIFT>(front, key, 0, &matches).or_else(|| scan::<SHIFT>(back, key, front.len(), &matches))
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
        #[expect(
            clippy::cast_possible_truncation,
            reason = "the index keeps 16 bits of the field key"
        )]
        self.find::<0>(table, keys.field as u16, get)
    }

    /// The position of the newest entry of `table` with the name of `keys` that `matches`. A name
    /// of the static table finds none.
    pub(crate) fn name(&self, table: &Table, keys: Keys, matches: impl Fn(Bytes<'_>) -> bool) -> Option<usize> {
        if keys.name & HASHED == 0 {
            return None;
        }
        let get = |position| table.get(position).is_some_and(|(name, _)| matches(name));
        self.find::<16>(table, keys.name, get)
    }

    /// Indexes the entry that `table` took last, with `keys`. An entry with no keys is found by no
    /// lookup. Call [`fit`](Self::fit) before the table takes the entry.
    pub(crate) fn insert(&mut self, table: &Table, keys: Option<Keys>) {
        // The table evicted the oldest entries for the new entry: the keys of the entries before it
        // stay, newest first.
        self.keys.truncate(table.len().saturating_sub(1));
        assert!(
            self.keys.len() < self.keys.capacity(),
            "`fit` grew the ring of the keys with the entry positions"
        );
        self.keys.push_front(keys.map_or(0, Keys::entry));
        self.inserted = self.inserted.wrapping_add(1);
        // The new entry is the newest with its name: a prediction of a name of its class ends, and
        // an entry with no keys ends each.
        for predicted in &mut self.predicted {
            if predicted.fixed == DYNAMIC | NAME && keys.is_none_or(|keys| keys.class() == predicted.class) {
                *predicted = Predicted::default();
            }
        }
    }
}

/// The first position of `keys`, which start at position `base`, whose key, `SHIFT` bits down, has
/// `key` in its low 16 bits, and that `matches`. It compares 8 keys at a time, with no branch for
/// each key, and looks at each key of a group only when one of them is `key`.
#[inline(always)]
fn scan<const SHIFT: u32>(keys: &[u32], key: u16, base: usize, matches: &impl Fn(usize) -> bool) -> Option<usize> {
    #[expect(clippy::cast_possible_truncation, reason = "a key of the index has 16 bits")]
    let is = |entry: u32| (entry >> SHIFT) as u16 == key;
    let (groups, rest) = keys.as_chunks::<8>();
    for (group, at) in groups.iter().zip((base..).step_by(8)) {
        if group.iter().fold(false, |any, &entry| any | is(entry))
            && let Some(i) = (0..8).find(|&i| is(group[i]) && matches(at + i))
        {
            return Some(at + i);
        }
    }
    let at = base + keys.len() - rest.len();
    (0..rest.len())
        .find(|&i| is(rest[i]) && matches(at + i))
        .map(|i| at + i)
}

/// `len` zeros, or `None` if the memory is not available.
pub(crate) fn zeros<T: Clone + Default>(len: usize) -> Option<Vec<T>> {
    let mut values = Vec::new();
    values.try_reserve_exact(len).ok()?;
    values.resize(len, T::default());
    Some(values)
}

/// `value` in a box of its own, or `None` if the memory is not available.
pub(crate) fn boxed<T>(value: T) -> Option<Box<[T; 1]>> {
    let mut one = Vec::new();
    one.try_reserve_exact(1).ok()?;
    one.push(value);
    one.into_boxed_slice().try_into().ok()
}
