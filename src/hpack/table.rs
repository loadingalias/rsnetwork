//! The static table of RFC 7541, Appendix A, and the dynamic table of one encoder or decoder.

use std::collections::VecDeque;

use super::decoder::{Line, Part};
use super::huffman::{Case, put};
use super::index::Static;
use super::{Class, FieldLine, Sink};

/// The entries of the static table: index 1 is the first row. The rows are the rows of RFC 7541,
/// Appendix A, which a script took from the text of the RFC.
pub(crate) const STATIC: [(&[u8], &[u8]); 61] = [
    (b":authority", b""),
    (b":method", b"GET"),
    (b":method", b"POST"),
    (b":path", b"/"),
    (b":path", b"/index.html"),
    (b":scheme", b"http"),
    (b":scheme", b"https"),
    (b":status", b"200"),
    (b":status", b"204"),
    (b":status", b"206"),
    (b":status", b"304"),
    (b":status", b"400"),
    (b":status", b"404"),
    (b":status", b"500"),
    (b"accept-charset", b""),
    (b"accept-encoding", b"gzip, deflate"),
    (b"accept-language", b""),
    (b"accept-ranges", b""),
    (b"accept", b""),
    (b"access-control-allow-origin", b""),
    (b"age", b""),
    (b"allow", b""),
    (b"authorization", b""),
    (b"cache-control", b""),
    (b"content-disposition", b""),
    (b"content-encoding", b""),
    (b"content-language", b""),
    (b"content-length", b""),
    (b"content-location", b""),
    (b"content-range", b""),
    (b"content-type", b""),
    (b"cookie", b""),
    (b"date", b""),
    (b"etag", b""),
    (b"expect", b""),
    (b"expires", b""),
    (b"from", b""),
    (b"host", b""),
    (b"if-match", b""),
    (b"if-modified-since", b""),
    (b"if-none-match", b""),
    (b"if-range", b""),
    (b"if-unmodified-since", b""),
    (b"last-modified", b""),
    (b"link", b""),
    (b"location", b""),
    (b"max-forwards", b""),
    (b"proxy-authenticate", b""),
    (b"proxy-authorization", b""),
    (b"range", b""),
    (b"referer", b""),
    (b"refresh", b""),
    (b"retry-after", b""),
    (b"server", b""),
    (b"set-cookie", b""),
    (b"strict-transport-security", b""),
    (b"transfer-encoding", b""),
    (b"user-agent", b""),
    (b"vary", b""),
    (b"via", b""),
    (b"www-authenticate", b""),
];

/// The index of [`STATIC`] for an encoder.
pub(crate) static STATIC_INDEX: Static<61> = Static::new(&STATIC);

/// The size that an entry adds to its name and value (RFC 7541, section 4.1).
pub(crate) const OVERHEAD: usize = 32;

/// The least room of the ring of a table.
const FIRST_BYTES: usize = 32;

/// The least number of entry positions.
const FIRST_ENTRIES: usize = 2;

/// The least size of 1, 1.25, 1.5, or 1.75 times a power of two that is `need` or more. A growth
/// to it leaves at most a quarter of the new capacity free, where doubling left up to half.
pub(crate) fn quarter(need: usize) -> usize {
    let Some(power) = need.checked_ilog2() else {
        return 0;
    };
    // A quarter of the largest power of two that is at most `need`. Below 4 it is one unit.
    let step = ((1_usize << power) / 4).max(1);
    need.checked_next_multiple_of(step).unwrap_or(usize::MAX)
}

/// The bytes of a name or a value in the dynamic table: a first part, and a second part when the
/// bytes wrap at the end of the ring.
#[derive(Clone, Copy)]
pub(crate) struct Bytes<'a>(pub(crate) &'a [u8], pub(crate) &'a [u8]);

impl Bytes<'_> {
    pub(crate) fn len(&self) -> usize {
        self.0.len() + self.1.len()
    }

    /// Whether the bytes are `other`.
    #[inline(always)]
    pub(crate) fn is(&self, other: &[u8]) -> bool {
        other
            .split_at_checked(self.0.len())
            .is_some_and(|(front, back)| back.len() == self.1.len() && same(front, self.0) && same(back, self.1))
    }

    /// Whether the bytes are `other`, with no regard to the case of ASCII letters.
    pub(crate) fn is_folded(&self, other: &[u8]) -> bool {
        other.len() == self.len()
            && other[..self.0.len()].eq_ignore_ascii_case(self.0)
            && other[self.0.len()..].eq_ignore_ascii_case(self.1)
    }
}

/// Whether `a` and `b`, of the same length, hold the same bytes, with no call to `memcmp`. A
/// string of at most 32 bytes compares in two loads from each. A longer string compares in
/// steps of 32 bytes, and then its last 32 bytes.
#[inline(always)]
pub(crate) fn same(a: &[u8], b: &[u8]) -> bool {
    assert_eq!(a.len(), b.len(), "the caller compares the lengths");
    let len = a.len();
    if let (Some(last), Some(other)) = (a.last_chunk::<32>(), b.last_chunk::<32>()) {
        if last != other {
            return false;
        }
        let (steps, _) = a.as_chunks::<32>();
        let (others, _) = b.as_chunks::<32>();
        for (step, other) in steps.iter().zip(others) {
            if step != other {
                return false;
            }
        }
        return true;
    }
    // Two loads that overlap when the string is shorter than twice their width.
    if let (Some(front), Some(back)) = (a.first_chunk::<16>(), a.last_chunk::<16>()) {
        return b.first_chunk::<16>() == Some(front) && b.last_chunk::<16>() == Some(back);
    }
    if let (Some(front), Some(back)) = (a.first_chunk::<8>(), a.last_chunk::<8>()) {
        return b.first_chunk::<8>() == Some(front) && b.last_chunk::<8>() == Some(back);
    }
    if let (Some(front), Some(back)) = (a.first_chunk::<4>(), a.last_chunk::<4>()) {
        return b.first_chunk::<4>() == Some(front) && b.last_chunk::<4>() == Some(back);
    }
    len == 0 || (a[0] == b[0] && a[len / 2] == b[len / 2] && a[len - 1] == b[len - 1])
}

/// `at`, a position or a length in a ring of at most the limit of its table, in 32 bits:
/// [`Table::new`] refuses a limit that 32 bits cannot address.
fn position(at: usize) -> u32 {
    u32::try_from(at).expect("a table addresses each position of its ring in 32 bits")
}

/// The bits of the length of a name. The bits above them hold the class of the line.
const NAME: u32 = 28;

/// One entry: where its name starts in the ring, the lengths of its name and value, and the class of its line, in
/// 12 bytes. The value comes after the name.
#[derive(Clone, Copy)]
struct Entry {
    start: u32,
    /// The length of the name, and the class in the bits from [`NAME`].
    named: u32,
    value: u32,
}

impl Entry {
    /// An entry whose line had no check.
    fn new(start: usize, name: usize, value: usize) -> Self {
        Self {
            start: position(start),
            named: position(name),
            value: position(value),
        }
    }

    #[inline(always)]
    const fn name(&self) -> usize {
        (self.named & ((1 << NAME) - 1)) as usize
    }

    #[inline(always)]
    const fn class(&self) -> Class {
        Class::ALL[(self.named >> NAME) as usize]
    }

    /// The bytes of the name and the value.
    #[inline(always)]
    const fn bytes(&self) -> usize {
        self.name() + self.value as usize
    }

    /// Checks the line of the entry, `name` and `value`, and keeps its class. Out of line: an entry has one check.
    #[cold]
    #[inline(never)]
    fn check(&mut self, name: &[u8], value: &[u8]) {
        self.named |= (Class::of_name(name).with(value) as u32) << NAME;
    }
}

/// A dynamic table (RFC 7541, section 2.3.2): its entries, newest first, in a ring of bytes.
///
/// The codec charges the memory of the largest table to its budget when it is made, and the table
/// allocates only as it fills. The ring and the entry positions grow in quarter steps from a
/// small first size: each growth takes the least size of 1, 1.25, 1.5, or 1.75 times a power of
/// two that holds the need, at most the room that the maximum size needs. So the length of the
/// ring is not a power of two, and a position wraps with a compare, never with a mask. A ring
/// whose entries start at 0 grows in place. Else a growth copies the ring from its oldest entry,
/// so each entry keeps its bytes in the same order. Call [`reserve`](Self::reserve) before each
/// insertion: an insertion never allocates.
pub(crate) struct Table {
    ring: Vec<u8>,
    /// The position of the first byte of the oldest entry.
    head: usize,
    /// The bytes of the entries in the ring.
    used: usize,
    /// The entries, newest first.
    entries: VecDeque<Entry>,
    /// The size of the table: the sum of the sizes of its entries.
    size: usize,
    /// The maximum size that the encoder set.
    max: usize,
    /// The largest maximum size, which the charge of the codec pays for.
    limit: usize,
}

/// The size of an entry of `name` and `value` (RFC 7541, section 4.1).
pub(crate) fn entry_size(name: &[u8], value: &[u8]) -> usize {
    name.len().saturating_add(value.len()).saturating_add(OVERHEAD)
}

impl Table {
    /// The memory of a table whose maximum size can reach `limit`: its ring, and the positions of
    /// its entries. `None` for a limit of 256 MiB or more, whose positions and lengths an entry cannot hold.
    pub(crate) fn memory(limit: usize) -> Option<usize> {
        (limit >> NAME == 0).then_some(limit / OVERHEAD * size_of::<Entry>() + limit)
    }

    /// Makes an empty table whose maximum size is `limit`, with no memory. Charge
    /// [`memory`](Self::memory) first: it refuses a limit whose positions 32 bits cannot address.
    pub(crate) fn new(limit: usize) -> Self {
        assert!(limit >> NAME == 0, "`memory` refused the limit");
        Self {
            ring: Vec::new(),
            head: 0,
            used: 0,
            entries: VecDeque::new(),
            size: 0,
            max: limit,
            limit,
        }
    }

    /// The largest maximum size.
    pub(crate) fn limit(&self) -> usize {
        self.limit
    }

    /// The maximum size that the encoder set.
    pub(crate) fn max(&self) -> usize {
        self.max
    }

    /// The size of the table: the sum of the sizes of its entries.
    pub(crate) fn size(&self) -> usize {
        self.size
    }

    /// The number of entries.
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    /// The entries that the positions hold now, before a growth.
    pub(crate) fn positions(&self) -> usize {
        self.entries.capacity()
    }

    /// The name and the value of entry `index`, where 0 is the newest.
    #[inline(always)]
    pub(crate) fn get(&self, index: usize) -> Option<(Bytes<'_>, Bytes<'_>)> {
        Some(self.views(*self.entries.get(index)?))
    }

    #[inline(always)]
    fn views(&self, entry: Entry) -> (Bytes<'_>, Bytes<'_>) {
        let (start, name) = (entry.start as usize, entry.name());
        let value = self.wrap(start + name);
        (self.span(start, name), self.span(value, entry.value as usize))
    }

    /// The line of entry `index`, where 0 is the newest, for the sink `S`. When `S` reads the class of a line, the
    /// first call checks the line, and the entry keeps the class.
    #[inline(always)]
    pub(crate) fn line<S: Sink>(&mut self, index: usize) -> Option<Line<'_>> {
        let entry = self.entries.get_mut(index)?;
        let start = entry.start as usize;
        let Some(line) = self.ring.get(start..start + entry.bytes()) else {
            // The entry wraps at the end of the ring, and keeps no class.
            let (name, value) = self.get(index)?;
            return Some(Line::new::<S>(
                Class::Unknown,
                Part::Plain(name),
                Part::Plain(value),
                false,
            ));
        };
        let (name, value) = line.split_at(entry.name());
        if S::CLASSES && entry.class() == Class::Unknown {
            entry.check(name, value);
        }
        Some(Line::View(entry.class(), FieldLine::new(name, value)))
    }

    /// Whether entry `index`, where 0 is the newest, has the name `name` and the value `value`. One
    /// call with each compare inlined: a line that a prediction finds makes no other call.
    #[inline(never)]
    pub(crate) fn holds(&self, index: usize, name: &[u8], value: &[u8]) -> bool {
        self.get(index)
            .is_some_and(|(entry_name, entry_value)| entry_value.is(value) && entry_name.is(name))
    }

    /// The position in the ring of `at`, a position that is less than twice the length of the ring.
    #[inline(always)]
    fn wrap(&self, at: usize) -> usize {
        at.checked_sub(self.ring.len()).unwrap_or(at)
    }

    #[inline(always)]
    fn span(&self, start: usize, len: usize) -> Bytes<'_> {
        let first = len.min(self.ring.len() - start);
        Bytes(&self.ring[start..start + first], &self.ring[..len - first])
    }

    /// Sets the maximum size, and evicts the oldest entries until the table fits in it. The
    /// caller checks that `max` is at most the limit.
    pub(crate) fn set_max(&mut self, max: usize) {
        self.max = max;
        while self.size > self.max {
            self.evict();
        }
        if max == 0 {
            // A table with no room holds no ring, and it grows from its first size when it gets
            // room again. The charge of the ring pays for the kept lines of an encoder then.
            self.ring = Vec::new();
        }
    }

    /// Makes room for the insertion of an entry whose name and value hold `bytes`: after the
    /// evictions that the insertion makes, the ring holds its bytes, and the positions its entry.
    /// A growth takes the least quarter step that holds the need of the ring or of the positions,
    /// at most the room that the maximum size needs. Gives `false` when the memory is not
    /// available: then the table did not change.
    pub(crate) fn reserve(&mut self, bytes: usize) -> bool {
        // The fast path of a table that grew enough: evictions only free room.
        (self.used + bytes <= self.ring.len() && self.entries.len() < self.entries.capacity()) || self.grow(bytes)
    }

    /// The growth of [`reserve`](Self::reserve), out of line: a table grows a few times in its
    /// life, and its callers keep the code of their loops.
    #[cold]
    #[inline(never)]
    fn grow(&mut self, bytes: usize) -> bool {
        let size = bytes.saturating_add(OVERHEAD);
        if size > self.max {
            // The insertion empties the table and adds nothing.
            return true;
        }
        let (mut used, mut held, mut count) = (self.used, self.size, self.entries.len());
        for entry in self.entries.iter().rev() {
            if held + size <= self.max {
                break;
            }
            let entry_bytes = entry.bytes();
            (used, held, count) = (used - entry_bytes, held - entry_bytes - OVERHEAD, count - 1);
        }
        let room = |need: usize, first: usize, most: usize| quarter(need.max(first)).min(most);
        if used + bytes > self.ring.len() && !self.grow_ring(room(used + bytes, FIRST_BYTES, self.max), self.used) {
            return false;
        }
        if count == self.entries.capacity() {
            let positions = room(count + 1, FIRST_ENTRIES, self.max / OVERHEAD);
            if self.entries.try_reserve_exact(positions - self.entries.len()).is_err() {
                return false;
            }
        }
        true
    }

    /// Writes `bytes` into the free room of the ring, `at` bytes after the entries: a part of an
    /// entry in progress, which [`adopt`](Self::adopt) completes. It evicts nothing, so no byte of
    /// an entry changes before the new entry is complete. A ring with too little free room grows
    /// in quarter steps, at most to twice the limit: the codec charges the limit a second time
    /// for the entry in progress. Gives `false` when the memory is not available.
    pub(crate) fn stage(&mut self, at: usize, bytes: &[u8]) -> bool {
        if !self.stage_room(at, bytes.len()) {
            return false;
        }
        let start = self.wrap(self.head + self.used + at);
        let (front, back) = bytes.split_at(bytes.len().min(self.ring.len() - start));
        self.ring[start..start + front.len()].copy_from_slice(front);
        self.ring[..back.len()].copy_from_slice(back);
        true
    }

    /// Copies the first `len` bytes of entry `index`, its name and then its value, to the free
    /// room after the entries, as [`stage`](Self::stage) does at 0.
    pub(crate) fn stage_entry(&mut self, index: usize, len: usize) -> bool {
        if !self.stage_room(0, len) {
            return false;
        }
        // A growth moves the entries, so the start of the entry is read after it.
        let Some(entry) = self.entries.get(index) else {
            return false;
        };
        let (mut from, mut to, mut left) = (entry.start as usize, self.wrap(self.head + self.used), len);
        while left > 0 {
            let part = left.min(self.ring.len() - from).min(self.ring.len() - to);
            self.ring.copy_within(from..from + part, to);
            (from, to, left) = (self.wrap(from + part), self.wrap(to + part), left - part);
        }
        true
    }

    /// The free room of the ring `at` bytes after the entries, up to its end or to the oldest
    /// entry, when it holds `len` bytes with no growth and no wrap.
    pub(crate) fn space(&mut self, at: usize, len: usize) -> Option<&mut [u8]> {
        let free = self.ring.len().checked_sub(self.used + at)?;
        let start = self.wrap(self.head + self.used + at);
        let end = self.ring.len().min(start + free);
        self.ring.get_mut(start..end).filter(|space| space.len() >= len)
    }

    /// Whether the ring holds `len` more bytes `at` bytes after the entries, with no eviction,
    /// after a growth when it needs one.
    fn stage_room(&mut self, at: usize, len: usize) -> bool {
        let need = self.used + at + len;
        need <= self.ring.len() || self.grow_staged(need, self.used + at)
    }

    /// The growth of [`stage_room`](Self::stage_room), out of line, as [`grow`](Self::grow) is.
    #[cold]
    #[inline(never)]
    fn grow_staged(&mut self, need: usize, keep: usize) -> bool {
        let len = quarter(need.max(FIRST_BYTES)).min(self.limit.saturating_mul(2));
        len >= need && self.grow_ring(len, keep)
    }

    /// Makes the newest entry of the bytes that [`stage`](Self::stage) wrote after the entries: a
    /// name of `name` bytes, and then a value of `value` bytes. It first evicts the oldest
    /// entries until the entry fits, as an insertion does, and it moves no byte. The caller
    /// checks that the entry is at most the maximum size. Gives `false` when the memory of its
    /// position is not available: then the table did not change.
    pub(crate) fn adopt(&mut self, name: usize, value: usize) -> bool {
        let bytes = name + value;
        // The ring holds the entry already, so this grows only the positions.
        if !self.reserve(bytes) {
            return false;
        }
        let (start, size) = (self.wrap(self.head + self.used), bytes + OVERHEAD);
        assert!(size <= self.max, "the caller checked the size of the entry");
        while self.size + size > self.max {
            self.evict();
        }
        if self.entries.is_empty() {
            // The eviction of each entry put the head at 0, and the new entry did not move.
            self.head = start;
        }
        self.entries.push_front(Entry::new(start, name, value));
        self.used += bytes;
        self.size += size;
        true
    }

    /// Grows the ring to `len` bytes, and keeps the first `keep` bytes from its head: the
    /// entries, and the bytes of an entry in progress after them. Entries that start at 0 do not
    /// wrap, so the ring grows in place, and no entry moves. Else the kept bytes move into a new
    /// ring, oldest first, so that the oldest entry starts at 0. Gives `false` when the memory is
    /// not available.
    fn grow_ring(&mut self, len: usize, keep: usize) -> bool {
        if self.head == 0 {
            if self.ring.try_reserve_exact(len - self.ring.len()).is_err() {
                return false;
            }
            self.ring.resize(len, 0);
            return true;
        }
        self.relocate(len, keep)
    }

    /// Whether the ring or the entry positions hold room that the entries do not use.
    pub(crate) fn slack(&self) -> bool {
        self.used < self.ring.len() || self.entries.len() < self.entries.capacity()
    }

    /// Frees the room of the ring and of the entry positions that the entries do not use, for an
    /// encoder at rest. The next insertion grows them again. A part whose smaller copy finds no
    /// memory keeps its room.
    pub(crate) fn trim(&mut self) {
        if self.used < self.ring.len() {
            self.relocate(self.used, self.used);
        }
        if self.entries.len() < self.entries.capacity() {
            let mut entries = VecDeque::new();
            if entries.try_reserve_exact(self.entries.len()).is_ok() {
                entries.append(&mut self.entries);
                self.entries = entries;
            }
        }
    }

    /// Moves the first `keep` bytes from the head into a new ring of `len` bytes, oldest first, so
    /// that the oldest entry starts at 0. Gives `false` when the memory is not available: then the
    /// table did not change.
    fn relocate(&mut self, len: usize, keep: usize) -> bool {
        let mut ring = Vec::new();
        if ring.try_reserve_exact(len).is_err() {
            return false;
        }
        let first = keep.min(self.ring.len() - self.head);
        ring.extend_from_slice(&self.ring[self.head..self.head + first]);
        ring.extend_from_slice(&self.ring[..keep - first]);
        ring.resize(len, 0);
        let (old, head) = (self.ring.len(), self.head);
        for entry in &mut self.entries {
            // Each start is a position of the old ring, and the table addresses each position in
            // 32 bits.
            let start = entry.start as usize;
            let moved = if start >= head {
                start - head
            } else {
                start + old - head
            };
            entry.start = position(moved);
        }
        (self.ring, self.head) = (ring, 0);
        true
    }

    /// Adds an entry (RFC 7541, section 4.4). It first evicts the oldest entries until the new
    /// entry fits. An entry larger than the maximum size empties the table and is not added. Call
    /// [`reserve`](Self::reserve) first. The name goes in `case`.
    pub(crate) fn insert(&mut self, name: &[u8], value: &[u8], case: Case) {
        let size = entry_size(name, value);
        while !self.entries.is_empty() && self.size + size > self.max {
            self.evict();
        }
        if size > self.max {
            return;
        }
        assert!(
            self.used + name.len() + value.len() <= self.ring.len() && self.entries.len() < self.entries.capacity(),
            "the caller reserved the room of the entry"
        );
        let start = self.wrap(self.head + self.used);
        self.write(name, case);
        self.write(value, Case::Same);
        self.entries.push_front(Entry::new(start, name.len(), value.len()));
        self.size += size;
    }

    /// Writes `bytes` in `case` after the entries.
    fn write(&mut self, bytes: &[u8], case: Case) {
        let len = self.ring.len();
        let at = self.wrap(self.head + self.used);
        let first = bytes.len().min(len - at);
        let (front, back) = bytes.split_at(first);
        put(&mut self.ring[at..at + first], front);
        put(&mut self.ring[..back.len()], back);
        if case == Case::Lower {
            self.ring[at..at + first].make_ascii_lowercase();
            self.ring[..back.len()].make_ascii_lowercase();
        }
        self.used += bytes.len();
    }

    /// Evicts each entry.
    pub(crate) fn clear(&mut self) {
        while !self.entries.is_empty() {
            self.evict();
        }
    }

    fn evict(&mut self) {
        let Some(entry) = self.entries.pop_back() else { return };
        let bytes = entry.bytes();
        self.size -= bytes + OVERHEAD;
        self.used -= bytes;
        self.head = if self.entries.is_empty() {
            0
        } else {
            self.wrap(self.head + bytes)
        };
    }

    /// The smallest index of an entry with `name` and `value`, and of an entry with `name`, in
    /// the static table and then in this table (RFC 7541, section 2.3.3). The names compare with
    /// no regard to case: the encoder sends and inserts each name in lowercase.
    pub(crate) fn find(&self, name: &[u8], value: &[u8]) -> (Option<usize>, Option<usize>) {
        let (mut exact, mut named) = (None, None);
        let dynamic =
            (0..self.len()).filter_map(|index| self.get(index).map(|entry| (STATIC.len() + 1 + index, entry)));
        for (index, (entry_name, entry_value)) in STATIC
            .iter()
            .enumerate()
            .map(|(index, &(entry_name, entry_value))| (index + 1, (Bytes(entry_name, &[]), Bytes(entry_value, &[]))))
            .chain(dynamic)
        {
            if entry_name.is_folded(name) {
                named.get_or_insert(index);
                if entry_value.is(value) {
                    exact = Some(index);
                    break;
                }
            }
        }
        (exact, named)
    }
}
