//! The encoder: one header block at a time, into the free capacity of a region of the caller.

use core::fmt;

use rstypes::buffer::{BufferMut, WriteLoan};
use rstypes::capacity::{Budget, Permit};

use super::index::{self, Entries, Entry, FOLDED, Keys, Prediction};
use super::kept::Kept;
use super::table::{OVERHEAD, STATIC, STATIC_INDEX, Table, entry_size};
use super::{Case, EncodeError, FieldLine, integer, sensitive, string};
use crate::drive::{Error, Kind};
use crate::h1;
use crate::value::Status;

/// The maximum size of a dynamic table when an HTTP/2 connection starts: the initial value of
/// `SETTINGS_HEADER_TABLE_SIZE` (RFC 9113, section 6.5.2).
const INITIAL: usize = 4096;

/// The lines of a name in a row with no entry that still go into the dynamic table. A literal
/// with incremental indexing costs as many bytes as one without, so a line that does not come
/// again costs only the entries that it evicts.
const ALLOWED: u8 = 3;

/// The first lines of a response: `:status`, and `content-length` when the response has it. They are
/// an entry of the static table or literals without indexing, as in h2o and nghttp2, because a length
/// often has a new value: so they need no search, and change no table. Then `alt-svc` when the response
/// has it, as each other line.
pub(crate) struct Response<'a> {
    pub(crate) status: Status,
    pub(crate) length: Option<u64>,
    pub(crate) alt_svc: Option<&'a [u8]>,
}

impl Response<'_> {
    /// The most bytes of the status and the length: 5, and 3 and 20 digits.
    const LEN_MAX: usize = 28;

    /// The line of `alt-svc`.
    fn line(&self) -> Option<FieldLine<'_>> {
        self.alt_svc.map(|value| FieldLine::new(b"alt-svc", value))
    }

    /// Writes the status and the length at the start of `out`, and gives their length.
    fn write(&self, out: &mut [u8]) -> usize {
        let code = self.status.code();
        let mut at = match code {
            200 => 1,
            204 => 2,
            206 => 3,
            304 => 4,
            400 => 5,
            404 => 6,
            500 => 7,
            _ => 0,
        };
        if at > 0 {
            out[0] = 0x87 + at;
            at = 1;
        } else {
            out[..2].copy_from_slice(&[0x08, 3]);
            for (place, unit) in out[2..5].iter_mut().zip([100, 10, 1]) {
                *place = b'0' + (code / unit % 10) as u8;
            }
            at = 5;
        }
        let mut at = usize::from(at);
        if let Some(length) = self.length {
            // The digits go to their place at once: a copy waits for the store of each one.
            let len = length.checked_ilog10().map_or(1, |log| log as usize + 1);
            out[at..at + 3].copy_from_slice(&[0x0f, 0x0d, len.to_le_bytes()[0]]);
            h1::digits(length, 10, &mut out[at + 3..at + 3 + len]);
            at += 3 + len;
        }
        at
    }
}

/// The HPACK encoder of one connection: the one owner of its dynamic table.
///
/// [`new`](Self::new) charges the memory of its largest dynamic table, and the table and its
/// index allocate only as they fill, from that charge. [`encode`](Self::encode) writes into the
/// free capacity of the caller's region. It allocates only when an entry needs more room, and
/// when a table with no room keeps its first line after a [`rest`](Self::rest).
pub struct Encoder {
    table: Table,
    /// The index of `table`.
    entries: Entries,
    /// The lines of the last block, while `table` has no room.
    kept: Kept,
    /// The smallest maximum size since the last block, when the maximum size changed. The next
    /// block signals it, and then the maximum size (RFC 7541, section 4.2).
    low: Option<usize>,
    _charge: Permit,
}

impl Encoder {
    /// Makes an encoder whose dynamic table holds at most `table_bytes`. It charges the table, its
    /// index, and the store of the lines of the last block to `budget` before it allocates, and
    /// refuses with [`Kind::Overload`], with no allocation, when the budget cannot pay, or when
    /// `table_bytes` is 2,097,120 or more.
    ///
    /// The peer's limit starts at 4096, the initial `SETTINGS_HEADER_TABLE_SIZE` of HTTP/2. The
    /// maximum size of the table is the smaller of the two limits. When it is not 4096, the
    /// first block signals it.
    pub fn new(table_bytes: usize, budget: &Budget) -> Result<Self, Error> {
        let memory = Table::memory(table_bytes)
            .zip(Entries::memory(table_bytes))
            .and_then(|(table, index)| table.checked_add(index)?.checked_add(Kept::memory(table_bytes)))
            .ok_or(Error::new(Kind::Overload, "the encoder is too large"))?;
        let charge = budget
            .reserve(memory as u64)
            .map_err(|_| Error::new(Kind::Overload, "the budget refused the encoder"))?;
        let unavailable = || Error::new(Kind::Overload, "the memory for the encoder is not available");
        let mut table = Table::new(table_bytes);
        let entries = Entries::new(table_bytes, ALLOWED).ok_or_else(unavailable)?;
        let max = table_bytes.min(INITIAL);
        table.set_max(max);
        Ok(Self {
            table,
            entries,
            kept: Kept::new(),
            low: (max != INITIAL).then_some(max),
            _charge: charge,
        })
    }

    /// Sets the limit of the peer's decoder: the `SETTINGS_HEADER_TABLE_SIZE` that the peer
    /// sent. The maximum size of the table becomes the smaller of `limit` and the limit of the
    /// encoder, and the next block signals a change.
    pub fn set_peer_limit(&mut self, limit: usize) {
        let max = limit.min(self.table.limit());
        if max != self.table.max() {
            self.table.set_max(max);
            // The lines that a table with no room kept end here: a table with room keeps none.
            self.kept.rest();
            self.low = Some(self.low.map_or(max, |low| low.min(max)));
        }
    }

    /// Whether the encoder holds memory that [`rest`](Self::rest) frees.
    pub fn rests(&self) -> bool {
        self.kept.holds() || self.table.max() == 0 && self.entries.predicts() || self.table.slack()
    }

    /// Frees the memory that the encoder holds only to encode faster: while its table has no room,
    /// the lines that it keeps and the entries that the lines of the last block found, and the
    /// room of its table that its entries do not use. The compression state stays, so each later
    /// block has the same bytes. The next block keeps lines again, and grows the table again. Call it when the connection had no open stream for some time, as the HTTP/2
    /// engine does after [`REST_DELAY`](super::REST_DELAY).
    pub fn rest(&mut self) {
        self.kept.rest();
        if self.table.max() == 0 {
            self.entries.rest();
        }
        self.table.trim();
        self.entries.trim(&self.table);
    }

    /// The longest block that [`block`](Self::block) can give for `head` and `lines` now: the free bytes
    /// that it needs in its output region.
    pub(crate) fn needed<'a>(
        &self,
        head: Option<&'a Response<'_>>,
        lines: impl Iterator<Item = FieldLine<'a>>,
    ) -> usize {
        let max = self.table.max();
        let updates = self
            .low
            .map_or(0, |low| integer::len(low as u64, 5) + integer::len(max as u64, 5));
        let fixed = updates + head.map_or(0, |_| Response::LEN_MAX);
        // The largest index in the block: the dynamic table holds at most `max / 32` entries.
        let index = (STATIC.len() + max / OVERHEAD) as u64;
        let lines = head.and_then(Response::line).into_iter().chain(lines);
        lines.fold(fixed, |needed, line| {
            needed
                .saturating_add(integer::len(index, 4))
                .saturating_add(string_len(line.name))
                .saturating_add(string_len(line.value))
        })
    }

    /// Encodes `lines` as one header block, in their order, after the filled bytes of `out`.
    /// Each name goes in lowercase, as HTTP/2 requires (RFC 9113, section 8.2.1).
    ///
    /// A line is indexed when an entry has its name and value. Otherwise, it is a literal with
    /// the index of its name when an entry has the name, and it goes into the dynamic table when
    /// it fits. A string is a Huffman string when that is shorter. A line that the caller marks
    /// [`never_indexed`](FieldLine::never_indexed), or that the sensitive-field rule selects, is
    /// a literal that is never indexed: it never goes into the table and is never sent as an
    /// index.
    ///
    /// A line also stays out of the table when each of the last 3 lines of its name found no
    /// entry: such a name has a new value in each line. Such a line still goes in when its name
    /// and value came in one of the recent lines with no entry.
    ///
    /// Refuses, and writes and changes nothing, if `out` has fewer free bytes than the longest
    /// block that `lines` can give.
    pub fn encode<'a, B: BufferMut>(
        &mut self,
        lines: impl Iterator<Item = FieldLine<'a>> + Clone,
        out: &mut WriteLoan<B>,
    ) -> Result<(), EncodeError> {
        let needed = self.needed(None, lines.clone());
        let available = out.capacity() - out.filled().len();
        if needed > available {
            return Err(EncodeError::Full { needed, available });
        }
        let mut len = 0;
        let filled = out.fill_with(|free| {
            let block = free[..needed].write_filled(0);
            len = self.block(None, lines, block);
            &mut block[..len]
        });
        assert_eq!(filled, len, "the block starts at the first free byte");
        Ok(())
    }

    /// Writes the block of `head` and `lines` at the start of `out`, which holds the longest block
    /// ([`needed`](Self::needed)). Gives its length.
    pub(crate) fn block<'a>(
        &mut self,
        head: Option<&'a Response<'_>>,
        lines: impl Iterator<Item = FieldLine<'a>>,
        out: &mut [u8],
    ) -> usize {
        let mut at = 0;
        if let Some(low) = self.low.take() {
            let max = self.table.max();
            at += integer::write(low as u64, 5, 0x20, out);
            if low != max {
                at += integer::write(max as u64, 5, 0x20, &mut out[at..]);
            }
        }
        if let Some(head) = head {
            at += head.write(&mut out[at..]);
        }
        let mut lower = [0; FOLDED];
        let lines = head.and_then(Response::line).into_iter().chain(lines);
        for (index, line) in lines.enumerate() {
            at += self.line(index, line, &mut lower, &mut out[at..]);
        }
        at
    }

    /// Writes line `index` of the block at the start of `out`, and gives its length. `lower` is
    /// the room for its name in lowercase.
    #[inline(always)]
    fn line(&mut self, index: usize, line: FieldLine<'_>, lower: &mut [u8; FOLDED], out: &mut [u8]) -> usize {
        // A sender often sends the lines of the last block again in the same order. Each entry of
        // the prediction was for a line neither marked nor sensitive, and the rule depends only on
        // its name and value. A name with an uppercase letter misses the prediction.
        let predicted = self.entries.predicted(&self.table, index);
        if !line.never_indexed {
            match predicted {
                Some(Prediction::Line(Entry::Static(entry))) if index::is(STATIC[entry], line.name, line.value) => {
                    return integer::write(entry as u64 + 1, 7, 0x80, out);
                }
                Some(Prediction::Line(Entry::Dynamic(position)))
                    if self.table.holds(position, line.name, line.value) =>
                {
                    self.entries.hit_predicted(index);
                    return integer::write((STATIC.len() + 1 + position) as u64, 7, 0x80, out);
                }
                _ => {}
            }
        }
        // A line with the name of its prediction, but another value, needs no search of its name.
        let known = match predicted {
            Some(Prediction::Name(Entry::Static(entry)) | Prediction::Line(Entry::Static(entry))) => {
                STATIC_INDEX.named(entry, line.name).map(Entry::Static)
            }
            Some(Prediction::Name(Entry::Dynamic(position))) => self
                .table
                .get(position)
                .is_some_and(|(name, _)| name.is(line.name))
                .then_some(Entry::Dynamic(position)),
            _ => None,
        };
        self.miss(index, line, known, lower, out)
    }

    /// Writes line `index`, which the prediction missed, as [`line`](Self::line) does. Out of line,
    /// so that the lines that the prediction finds stay in the loop of the lines.
    #[inline(never)]
    fn miss(
        &mut self,
        index: usize,
        line: FieldLine<'_>,
        known: Option<Entry>,
        lower: &mut [u8; FOLDED],
        out: &mut [u8],
    ) -> usize {
        // While the table has no room, a line of the last block gives the same bytes again.
        if !line.never_indexed
            && self.table.max() == 0
            && let Some(kept) = self.kept.recall(index, line.name, line.value)
        {
            out[..kept.len()].copy_from_slice(kept);
            return kept.len();
        }
        let (len, found) = self.search(index, line, known, lower, out);
        self.entries.predict(index, found);
        len
    }

    /// Writes `line`, line `index` of the block, at the start of `out`. `known` is the first static
    /// entry with its name, or the newest entry of the dynamic table with it, when the prediction
    /// gave it. Gives its length, and the entry that it indexed or inserted, or the entry of its
    /// name.
    fn search(
        &mut self,
        index: usize,
        line: FieldLine<'_>,
        known: Option<Entry>,
        lower: &mut [u8; FOLDED],
        out: &mut [u8],
    ) -> (usize, Option<Prediction>) {
        // The name of an entry is in lowercase. The name of an entry of the dynamic table that a
        // literal named is not a static name.
        let (name, first) = match known {
            Some(Entry::Static(first)) => (line.name, Some(first)),
            Some(Entry::Dynamic(_)) => (line.name, None),
            None => {
                let Some(name) = index::lower(line.name, lower) else {
                    return (self.scan(line, out), None);
                };
                (name, STATIC_INDEX.name(name))
            }
        };
        let value = line.value;
        let never_indexed = line.never_indexed || sensitive(name, value);
        if !never_indexed && let Some(entry) = first.and_then(|first| STATIC_INDEX.value(first, value)) {
            return (
                integer::write(entry as u64 + 1, 7, 0x80, out),
                Some(Prediction::Line(Entry::Static(entry))),
            );
        }
        // The dynamic table holds no entry larger than its maximum size.
        let insert = !never_indexed && entry_size(name, value) <= self.table.max();
        // An empty table has no entry of the name.
        let keys = (insert || (first.is_none() && self.table.len() > 0)).then(|| Keys::new(first, name, value));
        let dynamic = |position: usize| STATIC.len() + 1 + position;
        if insert
            && let Some(keys) = keys
            && let Some(position) = self.entries.field(&self.table, keys, |n, v| n.is(name) && v.is(value))
        {
            self.entries.hit(keys);
            return (
                integer::write(dynamic(position) as u64, 7, 0x80, out),
                Some(Prediction::Line(Entry::Dynamic(position))),
            );
        }
        let insert = insert && keys.is_some_and(|keys| self.entries.admit(keys)) && self.room(name.len() + value.len());
        // The newest entry of the dynamic table with a name that is not static.
        let entry = match (first, known) {
            (Some(_), _) => None,
            (None, Some(Entry::Dynamic(position))) => Some(position),
            (None, _) => keys.and_then(|keys| self.entries.name(&self.table, keys, |n| n.is(name))),
        };
        let named = first.map(|first| first + 1).or_else(|| entry.map(dynamic));
        let len = literal(named, name, Case::Same, value, insert, never_indexed, out);
        if !never_indexed && self.table.max() == 0 {
            self.kept.keep(index, line.name, value, &out[..len]);
        }
        let found = if insert {
            self.table.insert(name, value, Case::Same);
            self.entries.insert(&self.table, keys);
            Some(Prediction::Line(Entry::Dynamic(0)))
        } else {
            first
                .map(Entry::Static)
                .or_else(|| entry.map(Entry::Dynamic))
                .map(Prediction::Name)
        };
        (len, found)
    }

    /// Makes room in the table and in its index for an entry whose name and value hold `bytes`, as
    /// [`Table::reserve`] says. Gives `false` when the memory is not available: then the line is
    /// a literal that does not go into the table, and the state of the decoder does not change.
    fn room(&mut self, bytes: usize) -> bool {
        self.table.reserve(bytes) && self.entries.fit(&self.table)
    }

    /// Writes `line`, whose name has an uppercase letter and is too long to fold on the stack, at
    /// the start of `out`, as [`line`](Self::line) does, with a scan of the tables. Gives its
    /// length.
    fn scan(&mut self, line: FieldLine<'_>, out: &mut [u8]) -> usize {
        // Each sensitive name is shorter than such a name.
        let never_indexed = line.never_indexed;
        let (exact, named) = self.table.find(line.name, line.value);
        if let Some(index) = exact.filter(|_| !never_indexed) {
            return integer::write(index as u64, 7, 0x80, out);
        }
        let insert = !never_indexed
            && entry_size(line.name, line.value) <= self.table.max()
            && self.room(line.name.len() + line.value.len());
        let len = literal(named, line.name, Case::Lower, line.value, insert, never_indexed, out);
        if insert {
            self.table.insert(line.name, line.value, Case::Lower);
            self.entries.insert(&self.table, None);
        }
        len
    }
}

/// Writes a literal at the start of `out` (RFC 7541, section 6.2): the index `named` of its name,
/// or its name in `case`, and its value. It is a literal with incremental indexing for `insert`,
/// else a literal that is `never_indexed`, or else one without indexing. Gives its length.
fn literal(
    named: Option<usize>,
    name: &[u8],
    case: Case,
    value: &[u8],
    insert: bool,
    never_indexed: bool,
    out: &mut [u8],
) -> usize {
    let (prefix, flags) = match (insert, never_indexed) {
        (true, _) => (6, 0x40),
        (false, true) => (4, 0x10),
        (false, false) => (4, 0x00),
    };
    let room = "the block has the room of the longest literal";
    let at = match named {
        Some(index) => integer::write(index as u64, prefix, flags, out),
        None => {
            out[0] = flags;
            1 + string(name, case, 7, 0x00, &mut out[1..]).expect(room)
        }
    };
    at + string(value, Case::Same, 7, 0x00, &mut out[at..]).expect(room)
}

/// The longest string literal of `bytes`: its length and its bytes, with no Huffman coding.
#[inline]
fn string_len(bytes: &[u8]) -> usize {
    integer::len(bytes.len() as u64, 7).saturating_add(bytes.len())
}

impl fmt::Debug for Encoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Encoder")
            .field("limit", &self.table.limit())
            .field("max", &self.table.max())
            .field("entries", &self.table.len())
            .finish_non_exhaustive()
    }
}
