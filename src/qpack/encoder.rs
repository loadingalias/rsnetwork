//! The encoder: one field section at a time into the free capacity of a region of the caller,
//! and its insertions into a region of the encoder stream.

use core::fmt;
use std::collections::VecDeque;

use rstypes::buffer::{BufferMut, WriteLoan};
use rstypes::capacity::{Budget, Permit};

use super::table::{Dynamic, STATIC, STATIC_INDEX};
use super::{EncodeError, EncoderLimits, FieldLine, Full, Prefix, Settings, Stash, StreamError, free, put};
use crate::drive::{Error, Kind};
use crate::hpack::index::{self, Entries, Entry, FOLDED, Keys, PREDICTED, Prediction};
use crate::hpack::kept::Kept;
use crate::hpack::table::{OVERHEAD, Table};

/// The bit of an entry of [`Encoder::fixed`] for the first static entry with the name of a line
/// that was a literal.
const NAME: u8 = 0x80;
use crate::hpack::{Case, integer, sensitive, string};

/// The lines of a name in a row with no entry that still go into the dynamic table. An insertion
/// costs its bytes on the encoder stream, and also in the section when the section cannot name
/// the new entry, so QPACK lets fewer lines in than HPACK.
const ALLOWED: u8 = 1;

/// The names whose values seldom come again, the list of nghttp2. A line of such a name goes into
/// the table only when it came again, until a line of the name finds its entry.
const NEW_VALUES: [&[u8]; 8] = [
    b":path",
    b"age",
    b"content-length",
    b"etag",
    b"if-modified-since",
    b"if-none-match",
    b"location",
    b"set-cookie",
];

/// The first room of the list of the sections that wait: each growth then doubles it.
const FIRST_SECTIONS: usize = 4;

/// The QPACK encoder of one connection: the one owner of its dynamic table.
///
/// [`new`](Self::new) charges all of its memory: the largest dynamic table and its index, and the
/// list of field sections that wait for their acknowledgement. While the table has no room, the
/// encoder holds none of that state. It makes the table, its index, and the list in one
/// allocation when the capacity instruction goes out, and they allocate only as they fill, from
/// that charge: an insertion, and a section that can wait.
pub struct Encoder {
    limits: EncoderLimits,
    peer: Option<Settings>,
    /// The capacity that the next Set Dynamic Table Capacity sets, until it goes out.
    capacity: Option<usize>,
    /// The lines of the last section, while the table has no room.
    kept: Kept,
    /// What each of the first lines of the last section found in the static table, while the
    /// table has no room: the index + 1 of its entry, or of the first entry of its name with
    /// [`NAME`], or 0.
    fixed: [u8; PREDICTED],
    stash: Stash,
    /// An instruction on the decoder stream failed.
    failed: bool,
    /// The state of a table with room, from the capacity instruction on: none or one, so that the
    /// allocator can refuse it.
    dynamic: Vec<Indexed>,
    _charge: Permit,
}

/// The dynamic table of an encoder with its index and the sections that wait for their
/// acknowledgement: the state that only a table with room needs.
struct Indexed {
    table: Dynamic,
    /// The index of `table`.
    entries: Entries,
    /// The settings of the decoder of the peer.
    peer: Settings,
    /// The most sections that wait at one time: `EncoderLimits::sections`.
    sections_max: usize,
    /// The Known Received Count: the insertions that the decoder acknowledged (RFC 9204, section
    /// 2.1.4).
    known: u64,
    /// Each field section with references to the dynamic table that waits for its
    /// acknowledgement, oldest first. It holds at most `sections_max`.
    sections: VecDeque<Section>,
    scan: Option<FeedbackScan>,
}

/// A field section that waits for its acknowledgement.
#[derive(Clone, Copy)]
struct Section {
    stream: u64,
    /// Its Required Insert Count.
    required: u64,
    /// The smallest absolute index that it references. The entries from it on cannot be evicted.
    oldest: u64,
}

/// The unvisited prefix of the section FIFO. Visited survivors rotate to the back.
struct FeedbackScan {
    action: Feedback,
    left: usize,
    rotated: bool,
}
#[derive(Clone, Copy)]
enum Feedback {
    Acknowledge(u64),
    Cancel(u64),
    Restore,
}

/// The state of one encode.
struct Encode {
    /// The end of the encoder-stream bytes that the caller can send.
    instruction_end: usize,
    /// The Base of the section: the Insert Count before its insertions.
    base: u64,
    /// The references can name only entries with an absolute index below it.
    below: u64,
    /// The entries from this absolute index on cannot be evicted.
    pinned: u64,
    /// One more than the largest absolute index that the section references.
    required: u64,
    /// The smallest absolute index that the section references.
    oldest: u64,
}

impl Encoder {
    /// Makes an encoder for `limits`, and allocates nothing. It charges to `budget` its dynamic
    /// table of `table_bytes`, the index of the table, the state of a table with room, the store
    /// of the lines of the last section, and a list of `sections` sections. It refuses with
    /// [`Kind::Overload`] when the budget cannot pay, or when `table_bytes` is 2,097,120 or more.
    ///
    /// Until [`set_peer`](Self::set_peer), the capacity of the peer is zero, so the encoder uses
    /// only the static table and literals (RFC 9204, section 3.2.3).
    pub fn new(limits: EncoderLimits, budget: &Budget) -> Result<Self, Error> {
        let memory = Table::memory(limits.table_bytes)
            .zip(Entries::memory(limits.table_bytes))
            .and_then(|(table, index)| {
                limits
                    .sections
                    .checked_mul(size_of::<Section>())?
                    .checked_add(table)?
                    .checked_add(index)?
                    .checked_add(size_of::<Indexed>())?
                    .checked_add(Kept::memory(limits.table_bytes))
            })
            .ok_or(Error::new(Kind::Overload, "the encoder is too large"))?;
        let charge = budget
            .reserve(memory as u64)
            .map_err(|_| Error::new(Kind::Overload, "the budget refused the encoder"))?;
        // The capacity starts at zero, so the table has no room, and the encoder allocates nothing.
        Ok(Self {
            limits,
            peer: None,
            capacity: None,
            kept: Kept::new(),
            fixed: [0; PREDICTED],
            stash: Stash::default(),
            failed: false,
            dynamic: Vec::new(),
            _charge: charge,
        })
    }

    /// Makes the dynamic table with the capacity `capacity`, its index, and its list of sections,
    /// in one allocation, and frees the kept lines: a table with room keeps none. The ring of the
    /// table starts with the room of `first`, the bytes of the lines of the section that comes
    /// now: its insertions then grow the ring in no small steps. Gives `false` when the memory is
    /// not available: then the capacity instruction waits for the next section.
    fn index(&mut self, capacity: usize, first: usize) -> bool {
        let Some(mut table) = Dynamic::new(self.limits.table_bytes) else {
            return false;
        };
        let Some(mut entries) = Entries::new(self.limits.table_bytes, ALLOWED) else {
            return false;
        };
        if self.dynamic.try_reserve_exact(1).is_err() {
            return false;
        }
        table.ring.set_max(capacity);
        // A ring that does not grow now grows with its first insertion.
        let _grown = table.ring.reserve(first.min(capacity - OVERHEAD));
        for first in NEW_VALUES.iter().filter_map(|name| STATIC_INDEX.name(name)) {
            entries.expect_new_values(first);
        }
        self.dynamic.push(Indexed {
            table,
            entries,
            peer: self.peer.unwrap_or_default(),
            sections_max: self.limits.sections,
            known: 0,
            sections: VecDeque::new(),
            scan: None,
        });
        self.kept.rest();
        true
    }

    /// Whether the encoder holds memory that [`rest`](Self::rest) frees.
    pub fn rests(&self) -> bool {
        self.kept.holds()
    }

    /// Frees the memory that the encoder holds only to encode faster: the lines that it keeps
    /// while its table has no room. The compression state stays, so each later section has the
    /// same bytes. The next section keeps lines again. Call it when the connection had no open
    /// stream for some time, as the HTTP/3 engine does after
    /// [`REST_DELAY`](crate::hpack::REST_DELAY).
    pub fn rest(&mut self) {
        self.kept.rest();
    }

    /// Sets the settings that the peer's decoder sent. The capacity of the table becomes the
    /// smaller of the two limits, and the next encode sets it on the encoder stream.
    ///
    /// It refuses with [`EncodeError::Settings`], and changes nothing, after earlier settings.
    pub fn set_peer(&mut self, peer: Settings) -> Result<(), EncodeError> {
        if self.peer.is_some() {
            return Err(EncodeError::Settings);
        }
        self.peer = Some(peer);
        let capacity =
            usize::try_from(peer.table_bytes).map_or(self.limits.table_bytes, |peer| peer.min(self.limits.table_bytes));
        // A capacity below the size of the smallest entry holds no entry.
        self.capacity = (capacity >= OVERHEAD).then_some(capacity);
        Ok(())
    }

    /// The longest lines of a section that [`encode`](Self::encode) can give for `lines`: the
    /// free bytes that it needs in its region.
    pub(crate) fn needed<'a>(&self, lines: impl Iterator<Item = FieldLine<'a>>) -> usize {
        // The largest index: the static table, or the entries of the largest table.
        let index = (STATIC.len() + self.limits.table_bytes / OVERHEAD) as u64;
        lines.fold(0, |needed: usize, line| {
            needed
                .saturating_add(integer::len(index.max(line.name.len() as u64), 3))
                .saturating_add(line.name.len())
                .saturating_add(integer::len(line.value.len() as u64, 7))
                .saturating_add(line.value.len())
        })
    }

    /// Encodes `lines` as the field section of `stream`, in their order. It writes the lines
    /// after the filled bytes of `section`, and its insertions into `instructions`, the next
    /// bytes of the encoder stream. It gives the prefix of the section, which comes before the
    /// lines.
    ///
    /// A line is an index when a table entry has its name and value. Otherwise, it goes into the
    /// dynamic table when the table and `instructions` have room for it, and then it is an index
    /// when the section can name the new entry. Else it is a literal, with the index of its name
    /// when an entry has the name. A string is a Huffman string when that is shorter. A line that
    /// the caller marks [`never_indexed`](FieldLine::never_indexed), or that the sensitive-field
    /// rule selects, is a literal that is never indexed: it never goes into the table.
    ///
    /// A line also stays out of the table when the last line of its name found no entry. The
    /// same holds for a line of `:path`, `age`, `content-length`, `etag`, `if-modified-since`,
    /// `if-none-match`, `location`, or `set-cookie` until a line of the name finds its entry.
    /// Such a line still goes in when its name and value came in one of the recent lines with no
    /// entry.
    ///
    /// A section names entries that the decoder did not acknowledge only while the peer permits
    /// one more blocked stream (RFC 9204, section 2.1.2). An insertion evicts only entries that
    /// the decoder acknowledged and that no section that waits references (section 2.1.1). An
    /// instruction goes into `instructions` only whole, so a section always encodes, also with
    /// no room on the encoder stream (section 2.1.3).
    ///
    /// Refuses with [`EncodeError::Full`], and writes and changes nothing, if `section` has fewer
    /// free bytes than the longest lines that `lines` can give.
    pub fn encode<'a, B: BufferMut, C: BufferMut>(
        &mut self,
        stream: u64,
        lines: impl Iterator<Item = FieldLine<'a>> + Clone,
        section: &mut WriteLoan<B>,
        instructions: &mut WriteLoan<C>,
    ) -> Result<Prefix, EncodeError> {
        let needed = self.needed(lines.clone());
        self.encode_with_credit(stream, lines, section, instructions, usize::MAX, needed)
    }

    pub(crate) fn encode_with_credit<'a, B: BufferMut, C: BufferMut>(
        &mut self,
        stream: u64,
        lines: impl Iterator<Item = FieldLine<'a>>,
        section: &mut WriteLoan<B>,
        instructions: &mut WriteLoan<C>,
        credit: usize,
        needed: usize,
    ) -> Result<Prefix, EncodeError> {
        let available = free(section);
        if needed > available {
            return Err(EncodeError::Full(Full { needed, available }));
        }
        let room = free(instructions).min(credit);
        let instruction_end = instructions.filled().len() + room;
        if let Some(capacity) = self.capacity
            && integer::len(capacity as u64, 5) <= room
            && self.index(capacity, needed)
        {
            put(instructions, capacity as u64, 5, 0x20);
            self.capacity = None;
        }
        if let Some(dynamic) = self.dynamic.first_mut() {
            return Ok(dynamic.encode(stream, lines, section, instructions, instruction_end, needed));
        }
        // The table has no room: each line is an index of the static table or a literal, and the
        // section names no entry of the dynamic table.
        let mut len = 0;
        let filled = section.fill_with(|free| {
            let lines_bytes = free[..needed].write_filled(0);
            let mut lower = [0; FOLDED];
            for (index, line) in lines.enumerate() {
                len += self.fixed_line(index, line, &mut lower, &mut lines_bytes[len..]);
            }
            &mut lines_bytes[..len]
        });
        assert_eq!(filled, len, "the lines start at the first free byte");
        Ok(Prefix { bytes: [0; 22], len: 2 })
    }

    /// Writes line `index` of a section while the table has no room, at the start of `out`, which
    /// holds its longest form: an index of the static table, the bytes that the last section
    /// kept, or a literal (RFC 9204, section 4.5). `lower` is the room for its name in lowercase.
    /// Gives its length.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the static table has 99 entries, so each index + 1 is below the name bit"
    )]
    fn fixed_line(&mut self, index: usize, line: FieldLine<'_>, lower: &mut [u8; FOLDED], out: &mut [u8]) -> usize {
        // A sender often sends the lines of the last section again in the same order.
        let predicted = self.fixed.get(index).copied().unwrap_or(0);
        let entry = usize::from(predicted & !NAME).checked_sub(1);
        if !line.never_indexed
            && predicted & NAME == 0
            && let Some(entry) = entry
            && index::is(STATIC[entry], line.name, line.value)
        {
            return integer::write(entry as u64, 6, 0xc0, out);
        }
        if !line.never_indexed
            && let Some(kept) = self.kept.recall(index, line.name, line.value)
        {
            out[..kept.len()].copy_from_slice(kept);
            return kept.len();
        }
        // A line with the static name of its prediction needs no search of its name. Each
        // sensitive name is shorter than a name that does not fold on the stack, and a static
        // name is in lowercase.
        let known = entry.and_then(|entry| STATIC_INDEX.named(entry, line.name));
        let sensitive = match known {
            Some(_) => sensitive(line.name, line.value),
            None => index::lower(line.name, lower).is_some_and(|name| sensitive(name, line.value)),
        };
        let never_indexed = line.never_indexed || sensitive;
        let named = known.or_else(|| STATIC_INDEX.name(line.name));
        let found = named.and_then(|first| STATIC_INDEX.value(first, line.value));
        let (len, found) = match found.filter(|_| !never_indexed) {
            Some(entry) => (integer::write(entry as u64, 6, 0xc0, out), entry as u8 + 1),
            None => {
                let flag = |set: u8| if never_indexed { set } else { 0 };
                let room = "the section has the room of the longest line";
                let at = match named {
                    Some(first) => integer::write(first as u64, 4, 0x50 | flag(0x20), out),
                    None => string(line.name, Case::Same, 3, 0x20 | flag(0x10), out).expect(room),
                };
                let len = at + string(line.value, Case::Same, 7, 0x00, &mut out[at..]).expect(room);
                if !never_indexed {
                    self.kept.keep(index, line.name, line.value, &out[..len]);
                }
                (len, named.map_or(0, |first| (first as u8 + 1) | NAME))
            }
        };
        if let Some(place) = self.fixed.get_mut(index) {
            *place = found;
        }
        len
    }
}

impl Indexed {
    /// Encodes `lines` as the field section of `stream`, as [`Encoder::encode`] says, with the
    /// dynamic table. `instruction_end` is the end of the bytes of the encoder stream that the
    /// caller can send, and `needed` the room of the longest lines.
    // Inline in its one caller: as a call, a short section took 4% more cycles (N228).
    #[inline(always)]
    fn encode<'a, B: BufferMut, C: BufferMut>(
        &mut self,
        stream: u64,
        lines: impl Iterator<Item = FieldLine<'a>>,
        section: &mut WriteLoan<B>,
        instructions: &mut WriteLoan<C>,
        instruction_end: usize,
        needed: usize,
    ) -> Prefix {
        let peer = self.peer;
        let entries = peer.table_bytes / OVERHEAD as u64;
        let known = self.known;
        let waits = |section: &&Section| section.required > known;
        // A stream that waits already blocks no more streams.
        let blocking = self
            .sections
            .iter()
            .filter(waits)
            .any(|section| section.stream == stream)
            || (self.sections.iter().filter(waits).count() as u64) < peer.blocked_streams;
        let below = if entries == 0 || self.scan.is_some() || !self.section_room() {
            0
        } else if blocking {
            u64::MAX
        } else {
            known
        };
        let mut encode = Encode {
            instruction_end,
            base: self.table.inserted,
            below,
            pinned: self.sections.iter().map(|section| section.oldest).fold(known, u64::min),
            required: 0,
            oldest: u64::MAX,
        };
        let mut len = 0;
        let filled = section.fill_with(|free| {
            let lines_bytes = free[..needed].write_filled(0);
            let mut lower = [0; FOLDED];
            for (index, line) in lines.enumerate() {
                len += self.line(
                    index,
                    line,
                    &mut encode,
                    &mut lower,
                    &mut lines_bytes[len..],
                    instructions,
                );
            }
            &mut lines_bytes[..len]
        });
        assert_eq!(filled, len, "the lines start at the first free byte");
        let mut prefix = Prefix { bytes: [0; 22], len: 0 };
        let Encode { base, required, .. } = encode;
        if required == 0 {
            prefix.len = 2;
        } else {
            // A reference needs a capacity of at least one entry, so `entries` is not zero.
            prefix.len = integer::write(required % (2 * entries) + 1, 8, 0x00, &mut prefix.bytes);
            let delta = &mut prefix.bytes[prefix.len..];
            prefix.len += if base >= required {
                integer::write(base - required, 7, 0x00, delta)
            } else {
                integer::write(required - base - 1, 7, 0x80, delta)
            };
            // The list has room for the section: `below` was zero when it had none.
            self.sections.push_back(Section {
                stream,
                required,
                oldest: encode.oldest,
            });
        }
        prefix
    }

    /// Writes line `index` of a section (RFC 9204, section 4.5) at the start of `out`, which
    /// holds its longest form, and gives its length. `lower` is the room for its name in
    /// lowercase.
    #[inline(always)]
    fn line<C: BufferMut>(
        &mut self,
        index: usize,
        line: FieldLine<'_>,
        encode: &mut Encode,
        lower: &mut [u8; FOLDED],
        out: &mut [u8],
        instructions: &mut WriteLoan<C>,
    ) -> usize {
        // A sender often sends the lines of the last section again in the same order. Each entry of
        // the prediction was for a line neither marked nor sensitive, and the rule depends only on
        // its name and value.
        let ring = &self.table.ring;
        let predicted = self.entries.predicted(ring, index);
        if !line.never_indexed {
            match predicted {
                Some(Prediction::Line(Entry::Static(entry))) if index::is(STATIC[entry], line.name, line.value) => {
                    return integer::write(entry as u64, 6, 0xc0, out);
                }
                Some(Prediction::Line(Entry::Dynamic(position)))
                    if let absolute = self.table.inserted - 1 - position as u64
                        && absolute < encode.below
                        && ring.holds(position, line.name, line.value) =>
                {
                    self.entries.hit_predicted(index);
                    return reference(encode, absolute, out);
                }
                _ => {}
            }
        }
        // A line with the static name of its prediction, but another value, needs no search of
        // its name.
        let known = match predicted {
            Some(Prediction::Name(Entry::Static(entry)) | Prediction::Line(Entry::Static(entry))) => {
                STATIC_INDEX.named(entry, line.name)
            }
            _ => None,
        };
        self.miss(index, line, known, encode, lower, out, instructions)
    }

    /// Writes line `index`, which the prediction missed, as [`line`](Self::line) does. Out of line,
    /// so that the lines that the prediction finds stay in the loop of the lines.
    #[inline(never)]
    #[expect(
        clippy::too_many_arguments,
        reason = "`line` calls it with its own state, out of line"
    )]
    fn miss<C: BufferMut>(
        &mut self,
        index: usize,
        line: FieldLine<'_>,
        known: Option<usize>,
        encode: &mut Encode,
        lower: &mut [u8; FOLDED],
        out: &mut [u8],
        instructions: &mut WriteLoan<C>,
    ) -> usize {
        let (len, found) = self.search(line, known, encode, lower, out, instructions);
        self.entries.predict(index, found);
        len
    }

    /// Writes `line` as [`line`](Self::line) does. `known` is the
    /// first static entry with its name, when the prediction gave it. Gives its length, and the
    /// entry of the dynamic table that it names or inserted, or the static entry that it indexed
    /// or of its name.
    fn search<C: BufferMut>(
        &mut self,
        line: FieldLine<'_>,
        known: Option<usize>,
        encode: &mut Encode,
        lower: &mut [u8; FOLDED],
        out: &mut [u8],
        instructions: &mut WriteLoan<C>,
    ) -> (usize, Option<Prediction>) {
        // Each sensitive name is shorter than a name that does not fold on the stack. A static name
        // is in lowercase.
        let sensitive = match known {
            Some(_) => sensitive(line.name, line.value),
            None => index::lower(line.name, lower).is_some_and(|name| sensitive(name, line.value)),
        };
        let never_indexed = line.never_indexed || sensitive;
        let named_static = known.or_else(|| STATIC_INDEX.name(line.name));
        if !never_indexed && let Some(index) = named_static.and_then(|first| STATIC_INDEX.value(first, line.value)) {
            return (
                integer::write(index as u64, 6, 0xc0, out),
                Some(Prediction::Line(Entry::Static(index))),
            );
        }
        // The dynamic table holds no entry larger than its capacity.
        let size = line
            .name
            .len()
            .saturating_add(line.value.len())
            .saturating_add(OVERHEAD);
        let indexed = !never_indexed && size <= self.table.ring.max();
        // An empty table has no entry of the name.
        let keys = (indexed || (named_static.is_none() && self.table.ring.len() > 0))
            .then(|| Keys::new(named_static, line.name, line.value));
        let exact = keys.filter(|_| indexed).and_then(|keys| self.exact(keys, line));
        let mut named_entry = exact;
        if exact.is_none()
            && let Some(keys) = keys.filter(|_| indexed)
            && self.entries.admit(keys)
            && self.insert(line, keys, named_static, encode, instructions)
        {
            named_entry = Some(self.table.inserted - 1);
        }
        let entry = named_entry
            .and_then(|index| usize::try_from(self.table.inserted - 1 - index).ok())
            .map(|position| Prediction::Line(Entry::Dynamic(position)));
        if let Some(index) = named_entry.filter(|&index| index < encode.below) {
            return (reference(encode, index, out), entry);
        }
        let flag = |set: u8| if never_indexed { set } else { 0 };
        let room = "the section has the room of the longest line";
        // The insertion can evict the entry of the name, so the name is found after it.
        let named = named_static
            .is_none()
            .then(|| self.named(keys?, line, encode.below))
            .flatten();
        let at = match (named_static, named) {
            (Some(index), _) => integer::write(index as u64, 4, 0x50 | flag(0x20), out),
            (None, Some(index)) => {
                encode.refer(index);
                if index < encode.base {
                    integer::write(encode.base - 1 - index, 4, 0x40 | flag(0x20), out)
                } else {
                    integer::write(index - encode.base, 3, flag(0x08), out)
                }
            }
            (None, None) => string(line.name, Case::Same, 3, 0x20 | flag(0x10), out).expect(room),
        };
        let len = at + string(line.value, Case::Same, 7, 0x00, &mut out[at..]).expect(room);
        (
            len,
            entry.or_else(|| named_static.map(|first| Prediction::Name(Entry::Static(first)))),
        )
    }

    /// Inserts `line` into the dynamic table (RFC 9204, section 4.3) when the table has room
    /// for it after the eviction of only entries below `pinned`, and `out` has room for the whole
    /// instruction. Gives whether it inserted.
    fn insert<C: BufferMut>(
        &mut self,
        line: FieldLine<'_>,
        keys: Keys,
        named_static: Option<usize>,
        encode: &Encode,
        out: &mut WriteLoan<C>,
    ) -> bool {
        let size = line
            .name
            .len()
            .saturating_add(line.value.len())
            .saturating_add(OVERHEAD);
        let capacity = self.table.ring.max();
        if size > capacity {
            return false;
        }
        // The oldest entries go first, and each of them must be evictable.
        let mut room = capacity - self.table.ring.size();
        let mut position = self.table.ring.len();
        while room < size {
            let Some(next) = position.checked_sub(1) else {
                return false;
            };
            position = next;
            let Some((name, value)) = self.table.ring.get(position) else {
                return false;
            };
            if self.table.inserted - 1 - position as u64 >= encode.pinned {
                return false;
            }
            room += name.len() + value.len() + OVERHEAD;
        }
        // The decoder reads a name reference before the insertion evicts its entry.
        let named = named_static
            .is_none()
            .then(|| self.named(keys, line, u64::MAX))
            .flatten()
            .map(|index| self.table.inserted - 1 - index);
        let reference = |index: u64, flags: u8, region: &mut [u8]| {
            (integer::len(index, 6) <= region.len()).then(|| integer::write(index, 6, flags, region))
        };
        let raw = match (named_static, named) {
            (Some(index), _) => integer::len(index as u64, 6),
            (None, Some(relative)) => integer::len(relative, 6),
            (None, None) => integer::len(line.name.len() as u64, 5) + line.name.len(),
        } + integer::len(line.value.len() as u64, 7)
            + line.value.len();
        let left = encode.instruction_end - out.filled().len();
        let mut written = None;
        let (table, entries) = (&mut self.table.ring, &mut self.entries);
        let filled = out.fill_with(|free| {
            let region = free[..raw.min(left)].write_filled(0);
            let len = match (named_static, named) {
                (Some(index), _) => reference(index as u64, 0xc0, region),
                (None, Some(relative)) => reference(relative, 0x80, region),
                (None, None) => string(line.name, Case::Same, 5, 0x40, region),
            }
            .and_then(|at| Some(at + string(line.value, Case::Same, 7, 0x00, &mut region[at..])?))
            // The table and its index grow only for an instruction that fits: when the memory is
            // not available, no instruction goes.
            .filter(|_| table.reserve(line.name.len() + line.value.len()) && entries.fit(table));
            written = len;
            &mut region[..len.unwrap_or(0)]
        });
        assert_eq!(
            filled,
            written.unwrap_or(0),
            "the instruction starts at the first free byte"
        );
        if written.is_some() {
            self.table.insert(line.name, line.value);
            self.entries.insert(&self.table.ring, Some(keys));
        }
        written.is_some()
    }

    /// Whether the list of the sections that wait has room for one more, after a growth that
    /// doubles it, at most to `sections`. The list grows only when each place holds a section that
    /// waits, and the next section can reference the dynamic table.
    fn section_room(&mut self) -> bool {
        let (len, room) = (self.sections.len(), self.sections.capacity());
        if len < room {
            return true;
        }
        if len >= self.sections_max {
            return false;
        }
        let grown = (room * 2).max(FIRST_SECTIONS).min(self.sections_max);
        self.sections.try_reserve_exact(grown - len).is_ok()
    }

    /// The absolute index of the newest entry with the name and the value of `line`, which the
    /// index then counts as a hit.
    fn exact(&mut self, keys: Keys, line: FieldLine<'_>) -> Option<u64> {
        let ring = &self.table.ring;
        let position = self
            .entries
            .field(ring, keys, |name, value| name.is(line.name) && value.is(line.value))?;
        self.entries.hit(keys);
        Some(self.table.inserted - 1 - position as u64)
    }

    /// The absolute index of the newest entry with the name of `line` whose absolute index is less
    /// than `below`. When the newest entry of the name is not below, an older one can be, and the
    /// table scans for it.
    fn named(&self, keys: Keys, line: FieldLine<'_>, below: u64) -> Option<u64> {
        let ring = &self.table.ring;
        match self
            .entries
            .name(ring, keys, |name| name.is(line.name))
            .map(|position| self.table.inserted - 1 - position as u64)
        {
            Some(index) if index >= below => self.table.find(line.name, line.value, below).1,
            named => named,
        }
    }

    /// Visits the sections of the scan in progress, at most `visits` of them, and takes the visits
    /// from `visits`. Gives `false` when the scan needs more visits.
    fn scan(&mut self, visits: &mut usize) -> Result<bool, ()> {
        let Some(scan) = &mut self.scan else {
            return Ok(true);
        };
        while scan.left > 0 && *visits > 0 {
            let section = self.sections.pop_front().expect("the scan owns its unvisited prefix");
            *visits -= 1;
            scan.left -= 1;
            match scan.action {
                Feedback::Acknowledge(id) if section.stream == id => {
                    self.known = self.known.max(section.required);
                    // An acknowledgement of the front entry leaves the FIFO in order.
                    if !scan.rotated {
                        scan.left = 0;
                    }
                    scan.action = Feedback::Restore;
                }
                Feedback::Cancel(id) if section.stream == id => {}
                _ => {
                    self.sections.push_back(section);
                    scan.rotated = true;
                }
            }
        }
        if scan.left != 0 {
            return Ok(false);
        }
        if matches!(scan.action, Feedback::Acknowledge(_)) {
            return Err(());
        }
        self.scan = None;
        Ok(true)
    }

    /// Takes the instruction of the decoder stream with the first byte `first` and the integer
    /// `value`: an Insert Count Increment, or the start of the scan of the sections for a Section
    /// Acknowledgement or a Stream Cancellation.
    fn feedback(&mut self, first: u8, value: u64) -> Result<(), ()> {
        let action = match first {
            0x80.. => Feedback::Acknowledge(value),
            0x40.. => Feedback::Cancel(value),
            _ => {
                self.known = self
                    .known
                    .checked_add(value)
                    .filter(|&known| value > 0 && known <= self.table.inserted)
                    .ok_or(())?;
                return Ok(());
            }
        };
        self.scan = Some(FeedbackScan {
            action,
            left: self.sections.len(),
            rotated: false,
        });
        Ok(())
    }
}

impl Encoder {
    /// Reads the next bytes of the decoder stream (RFC 9204, section 4.4). An instruction can end
    /// in a later call. Each instruction costs at most one pass over the sections that wait.
    ///
    /// An instruction that breaks RFC 9204 gives [`StreamError::Decoder`], and the encoder
    /// refuses each later call.
    pub fn receive(&mut self, bytes: &[u8]) -> Result<(), StreamError> {
        let mut rest = bytes;
        loop {
            let used = self.receive_part(rest, usize::MAX, usize::MAX)?;
            rest = &rest[used..];
            if rest.is_empty() && !self.feedback_pending() {
                return Ok(());
            }
        }
    }

    pub(crate) fn feedback_pending(&self) -> bool {
        self.dynamic.first().is_some_and(|dynamic| dynamic.scan.is_some())
    }

    /// Advances a bounded number of instructions and section visits. An unfinished scan also accepts empty input.
    pub(crate) fn receive_part(
        &mut self,
        bytes: &[u8],
        mut instructions: usize,
        mut visits: usize,
    ) -> Result<usize, StreamError> {
        if self.failed {
            return Err(StreamError::Decoder);
        }
        let mut rest = bytes;
        let mut dynamic = self.dynamic.first_mut();
        let stash = &mut self.stash;
        let result = (|| {
            loop {
                if let Some(dynamic) = &mut dynamic
                    && !dynamic.scan(&mut visits)?
                {
                    break;
                }
                if instructions == 0 || rest.is_empty() {
                    break;
                }
                let first = stash.first(rest).expect("the input has at least one byte");
                let prefix = if first >= 0x80 { 7 } else { 6 };
                let Some((value, first)) = stash.integer(&mut rest, prefix)? else {
                    break;
                };
                instructions -= 1;
                match (&mut dynamic, first) {
                    (Some(dynamic), _) => dynamic.feedback(first, value)?,
                    // With no dynamic table, no section waits and no insertion went. So only a
                    // Stream Cancellation is valid (RFC 9204, section 4.4.2).
                    (None, 0x40..=0x7f) => {}
                    (None, _) => return Err(()),
                }
            }
            Ok(bytes.len() - rest.len())
        })();
        result.map_err(|()| {
            self.failed = true;
            StreamError::Decoder
        })
    }
}

/// Writes an indexed field line (RFC 9204, section 4.5.2 or 4.5.3) for the entry with absolute
/// index `index`, which the section can name, at the start of `out`. Gives its length.
fn reference(encode: &mut Encode, index: u64, out: &mut [u8]) -> usize {
    encode.refer(index);
    if index < encode.base {
        integer::write(encode.base - 1 - index, 6, 0x80, out)
    } else {
        integer::write(index - encode.base, 4, 0x10, out)
    }
}

impl Encode {
    /// Records a reference of the section to the entry with absolute index `index`.
    fn refer(&mut self, index: u64) {
        self.required = self.required.max(index + 1);
        self.oldest = self.oldest.min(index);
        self.pinned = self.pinned.min(index);
    }
}

impl fmt::Debug for Encoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Encoder")
            .field("limits", &self.limits)
            .field("peer", &self.peer)
            .field("inserted", &self.dynamic.first().map(|dynamic| dynamic.table.inserted))
            .field("known", &self.dynamic.first().map(|dynamic| dynamic.known))
            .field("entries", &self.dynamic.first().map(|dynamic| dynamic.table.ring.len()))
            .field("sections", &self.dynamic.first().map(|dynamic| dynamic.sections.len()))
            .finish_non_exhaustive()
    }
}
