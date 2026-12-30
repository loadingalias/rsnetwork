//! The decoder: one header block at a time, into a sink of the caller.

use core::fmt;

use rstypes::capacity::{Budget, Permit};

use super::huffman::{self, Output, Partial};
use super::table::{Bytes, OVERHEAD, STATIC, Table};
use super::{Class, DecodeError, Limits, integer};
use crate::drive::{Error, Kind};
use crate::qpack::table::STATIC as QPACK_STATIC;

/// The HPACK decoder of one connection: the one owner of its dynamic table.
///
/// [`new`](Self::new) charges the memory of its largest dynamic table, which is all of its memory,
/// and the table allocates only as a valid insertion fills it. [`decode`](Self::decode) gives
/// each line of a block to the [`Sink`] of the caller, and keeps no decoded line.
pub struct Decoder {
    table: Table,
    limits: Limits,
    /// The largest maximum size that a size update can set: at most the memory of the table.
    limit: usize,
    /// The next block must start with a size update, because the limit fell below the maximum
    /// size of the table.
    update: bool,
    /// The error that ended the decoder.
    failed: Option<DecodeError>,
    _charge: Permit,
}

/// Where [`Decoder::decode`] puts the field lines of a block, in their order.
///
/// The decoder keeps no decoded line: the sink takes each name and each value before the next one
/// decodes. A view of the dynamic table is valid only for its call, because a later line of the
/// same block can change the table. A Huffman string decodes into the room of the sink, so its
/// bytes are already in their place when the sink takes them.
pub trait Sink {
    /// The free room after the bytes of the sink, of at least `len` bytes: the decoder writes the
    /// next Huffman string to its start. `None` when the memory for it is not available: the
    /// decoder then gives the sink no more lines, and keeps its table in step. The block still gives
    /// `Ok`, so the sink must keep that its lines are not complete.
    fn room(&mut self, len: usize) -> Option<&mut [u8]>;

    /// Takes the name of the next line.
    fn name(&mut self, name: Text<'_>) -> Flow;

    /// Takes the value of the line of the last name, with its mark (RFC 7541, section 6.2.3),
    /// and ends the line.
    fn value(&mut self, value: Text<'_>, never_indexed: bool) -> Flow;

    /// Whether [`line`](Self::line) reads the class of its line. Then the decoder checks each line of its dynamic
    /// table one time, when a block names it, and keeps the class.
    const CLASSES: bool = false;

    /// Takes the whole line of a table entry. `class` is [`Class::Unknown`] when the decoder did not check it. The
    /// default takes the name and the value.
    #[inline(always)]
    fn line(&mut self, _class: Class, name: Text<'_>, value: Text<'_>) -> Flow {
        match self.name(name) {
            Flow::Next => self.value(value, false),
            Flow::Stop => Flow::Stop,
        }
    }
}

/// The bytes of a name or a value that a decode gives to a [`Sink`].
#[derive(Clone, Copy)]
pub enum Text<'a> {
    /// A view of a static table, of the block, or of the dynamic table, in two parts. The second
    /// part is empty, except for an entry that wraps around the end of the table.
    Bytes(&'a [u8], &'a [u8]),
    /// The first bytes of the last room of the sink, where the decoder wrote a Huffman string:
    /// their number.
    Room(usize),
}

impl Text<'_> {
    /// The number of bytes.
    pub fn len(&self) -> usize {
        match self {
            Self::Bytes(first, second) => first.len() + second.len(),
            Self::Room(len) => *len,
        }
    }

    /// Whether the text has no byte.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl fmt::Debug for Text<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let place = match self {
            Self::Bytes(..) => "Bytes",
            Self::Room(_) => "Room",
        };
        f.debug_struct(place).field("len", &self.len()).finish()
    }
}

/// What a [`Sink`] takes next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flow {
    /// The next name or value.
    Next,
    /// No more lines. The decoder keeps the dynamic table in step to the end of the block.
    Stop,
}

/// The lines of a static table with their classes, as a static: a view of a line needs no copy of the table.
type Classed<const N: usize> = [(&'static [u8], &'static [u8], Class); N];

const fn classed<const N: usize>(lines: [(&'static [u8], &'static [u8]); N]) -> Classed<N> {
    let mut classed: Classed<N> = [(&[], &[], Class::Unknown); N];
    let mut at = 0;
    while at < N {
        let (name, value) = lines[at];
        classed[at] = (name, value, Class::of_static(name, value));
        at += 1;
    }
    classed
}

static HPACK: Classed<{ STATIC.len() }> = classed(STATIC);
pub(crate) static QPACK: Classed<{ QPACK_STATIC.len() }> = classed(QPACK_STATIC);

/// The source of the bytes of a name or a value: a view, or a Huffman string of the block.
#[derive(Clone, Copy)]
pub(crate) enum Part<'a> {
    /// A view of a static table, of the block, or of the dynamic table.
    Plain(Bytes<'a>),
    /// A Huffman string in the block.
    Huffman(&'a [u8]),
}

/// The name of a literal line of HPACK: of a static entry, of a dynamic entry, or a string.
#[derive(Clone, Copy)]
enum Name<'b> {
    Static(&'static [u8]),
    /// The position of a dynamic entry, where 0 is the newest.
    Entry(usize),
    String(Part<'b>),
}

impl<'b> Name<'b> {
    /// The source of the name, with the entries of `table`.
    #[inline(always)]
    fn part<'t>(self, table: &'t Table) -> Result<Part<'t>, DecodeError>
    where
        'b: 't,
    {
        Ok(match self {
            Self::Static(name) => Part::Plain(Bytes(name, &[])),
            Self::Entry(position) => Part::Plain(table.get(position).ok_or(DecodeError::Malformed)?.0),
            Self::String(part) => part,
        })
    }
}

/// One literal line of a block (RFC 7541, section 6.2).
struct Literal<'b> {
    name: Name<'b>,
    value: Part<'b>,
    /// The line goes into the dynamic table.
    insert: bool,
    never_indexed: bool,
}

/// The bytes that a Huffman string of an insertion writes into the free room of a table.
pub(crate) struct Staged<'a> {
    pub(crate) table: &'a mut Table,
    pub(crate) len: usize,
}

impl Output for Staged<'_> {
    fn filled(&self) -> usize {
        self.len
    }

    fn add(&mut self, bytes: &[u8]) -> bool {
        let at = self.len;
        self.len += bytes.len();
        // The end of a string past its room appends no byte, and needs no room.
        bytes.is_empty() || self.table.stage(at, bytes)
    }

    fn space(&mut self, len: usize) -> Option<&mut [u8]> {
        self.table.space(self.len, len)
    }

    fn advance(&mut self, len: usize) {
        self.len += len;
    }
}

impl Decoder {
    /// Makes a decoder for `limits`. It charges its dynamic table of `table_bytes`, the positions
    /// of at most `table_bytes / 32` entries, and the room of one entry in progress, to `budget`
    /// before it allocates. It refuses with [`Kind::Overload`], with no allocation, when the
    /// budget cannot pay, or when `table_bytes` is 256 MiB or more. The maximum size of the table
    /// starts at `table_bytes`.
    pub fn new(limits: Limits, budget: &Budget) -> Result<Self, Error> {
        let memory = Table::memory(limits.table_bytes)
            .and_then(|table| table.checked_add(limits.table_bytes))
            .ok_or(Error::new(Kind::Overload, "the decoder is too large"))?;
        let charge = budget
            .reserve(memory as u64)
            .map_err(|_| Error::new(Kind::Overload, "the budget refused the decoder"))?;
        Ok(Self {
            table: Table::new(limits.table_bytes),
            limits,
            limit: limits.table_bytes,
            update: false,
            failed: None,
            _charge: charge,
        })
    }

    /// Sets the largest maximum size that a size update can set, at most the `table_bytes` of
    /// [`new`](Self::new). HTTP/2 calls it when the peer acknowledges a new
    /// `SETTINGS_HEADER_TABLE_SIZE` (RFC 9113, section 4.3.1).
    ///
    /// When the maximum size of the table is above the new limit, the next block must start with
    /// a size update to at most the limit. A block that does not is [`DecodeError::Malformed`].
    pub fn set_limit(&mut self, limit: usize) {
        self.limit = limit.min(self.table.limit());
        self.update = self.table.max() > self.limit;
    }

    /// Decodes one complete header block, the bytes of a HEADERS frame and its CONTINUATION
    /// frames, and gives each line to `sink`, in order.
    ///
    /// A block whose lines are larger than `list_bytes` still changes the table as the encoder
    /// expects, gives the sink no more lines, and then gives [`DecodeError::TooLarge`], so the
    /// next block decodes. A sink that stops does the same, and the block gives `Ok`. After
    /// [`DecodeError::Malformed`] or [`DecodeError::Overload`], the state of the table is not
    /// known, and the decoder gives the same error for each later block.
    pub fn decode(&mut self, block: &[u8], sink: &mut impl Sink) -> Result<(), DecodeError> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        let mut out = Out::new(sink, self.limits.list_bytes, self.limits.work);
        let result = if self.update && block.first().is_none_or(|&byte| byte & 0xe0 != 0x20) {
            Err(DecodeError::Malformed)
        } else {
            run(&mut self.table, &mut out, self.limit, block)
        };
        // A block that decodes started with its size update. After any other result, the decoder
        // failed.
        self.update = false;
        match result {
            Ok(()) | Err(DecodeError::TooLarge) => result,
            Err(error) => {
                self.failed = Some(error);
                Err(error)
            }
        }
    }
}

/// Decodes `block` with `table` into `out`, with size updates to at most `limit`.
fn run<S: Sink>(table: &mut Table, out: &mut Out<'_, S>, limit: usize, block: &[u8]) -> Result<(), DecodeError> {
    out.charge(block.len())?;
    let mut rest = block;
    let mut first = true;
    while let Some(&byte) = rest.first() {
        if byte & 0xe0 == 0x20 {
            // A dynamic table size update (RFC 7541, section 6.3) comes only at the start of a
            // block. The check of the limit comes before the table changes.
            let (max, used) = integer::decode(rest, 5).ok_or(DecodeError::Malformed)?;
            let max = usize::try_from(max)
                .ok()
                .filter(|&max| first && max <= limit)
                .ok_or(DecodeError::Malformed)?;
            table.set_max(max);
            rest = &rest[used..];
            continue;
        }
        first = false;
        if byte >= 0x80 {
            // An indexed line (RFC 7541, section 6.1): a view of its entry.
            let (index, used) = integer::decode(rest, 7).ok_or(DecodeError::Malformed)?;
            rest = &rest[used..];
            let index = usize::try_from(index).map_err(|_| DecodeError::Malformed)?;
            match index.checked_sub(1) {
                Some(position) if position < HPACK.len() => {
                    let (name, value, class) = HPACK[position];
                    out.views(class, Bytes(name, &[]), Bytes(value, &[]))?;
                }
                Some(position) => {
                    let line = table.line::<S>(position - HPACK.len()).ok_or(DecodeError::Malformed)?;
                    let (class, name, value) = line;
                    out.views(class, name, value)?;
                }
                None => return Err(DecodeError::Malformed),
            }
            continue;
        }
        let line = literal(table, &mut rest)?;
        if line.insert {
            insert(table, out, line)?;
        } else {
            out.literal(line.name.part(table)?, line.value, line.never_indexed)?;
        }
    }
    out.end()
}

/// Reads one literal line from the start of `rest`. An indexed line takes the path of [`run`].
#[inline(always)]
fn literal<'b>(table: &Table, rest: &mut &'b [u8]) -> Result<Literal<'b>, DecodeError> {
    let byte = rest.first().copied().ok_or(DecodeError::Malformed)?;
    let (prefix, insert, never_indexed) = match byte {
        0x40.. => (6, true, false),
        0x10.. => (4, false, true),
        _ => (4, false, false),
    };
    let (index, used) = integer::decode(rest, prefix).ok_or(DecodeError::Malformed)?;
    *rest = &rest[used..];
    // The name of index 0 is a string, and an index past the tables is malformed (RFC 7541,
    // section 2.3.3).
    let name = match usize::try_from(index)
        .map_err(|_| DecodeError::Malformed)?
        .checked_sub(1)
    {
        None => Name::String(string(rest, 7).ok_or(DecodeError::Malformed)?),
        Some(position) if position < HPACK.len() => Name::Static(HPACK[position].0),
        Some(position) if position - HPACK.len() < table.len() => Name::Entry(position - HPACK.len()),
        Some(_) => return Err(DecodeError::Malformed),
    };
    Ok(Literal {
        name,
        value: string(rest, 7).ok_or(DecodeError::Malformed)?,
        insert,
        never_indexed,
    })
}

/// Takes a literal line with incremental indexing (RFC 7541, section 6.2.1). Its name and its
/// value go into the free room of the table, which makes them its newest entry with no copy, and
/// the sink takes a view of the entry. An entry larger than the maximum size empties the table
/// after the sink took the line (section 4.4).
fn insert<S: Sink>(table: &mut Table, out: &mut Out<'_, S>, line: Literal<'_>) -> Result<(), DecodeError> {
    let room = table.max().saturating_sub(OVERHEAD);
    let name = match line.name {
        Name::Static(name) => stage(table, Part::Plain(Bytes(name, &[])), 0, room)?,
        Name::Entry(position) => {
            let len = table.get(position).ok_or(DecodeError::Malformed)?.0.len();
            if len <= room && !table.stage_entry(position, len) {
                return Err(DecodeError::Memory);
            }
            len
        }
        Name::String(part) => stage(table, part, 0, room)?,
    };
    let value = stage(table, line.value, name, room)?;
    // The size of the entry, not its bytes against `room`: below a maximum of 32, `room` is 0, and
    // an entry with no bytes still has the size 32.
    if name.saturating_add(value).saturating_add(OVERHEAD) > table.max() {
        // The entry is larger than the table: the line goes to the sink as a line that does not
        // go into the table, and then its insertion empties the table.
        out.literal(line.name.part(table)?, line.value, line.never_indexed)?;
        table.clear();
        return Ok(());
    }
    out.charge(name + value)?;
    // The charge of the decoder pays for this room: only the allocator can refuse.
    if !table.adopt(name, value) {
        return Err(DecodeError::Memory);
    }
    let (name, value) = table.get(0).ok_or(DecodeError::Memory)?;
    out.views(Class::Unknown, name, value)
}

/// Writes `part` into the free room of `table`, `at` bytes after the entries, while the entry
/// holds at most `room` bytes, and gives its length. A Huffman string gives its whole length,
/// also past `room`, after the check of each of its codes.
fn stage(table: &mut Table, part: Part<'_>, at: usize, room: usize) -> Result<usize, DecodeError> {
    match part {
        Part::Plain(bytes) => {
            let len = bytes.len();
            if at + len <= room
                && !(table.stage(at, bytes.0) && (bytes.1.is_empty() || table.stage(at + bytes.0.len(), bytes.1)))
            {
                return Err(DecodeError::Memory);
            }
            Ok(len)
        }
        Part::Huffman(code) => {
            let mut staged = Staged { table, len: at };
            let len = Partial::default()
                .decode(code, &mut staged, room, true)
                .map_err(|refused| match refused {
                    huffman::Refused::Invalid => DecodeError::Malformed,
                    huffman::Refused::Memory => DecodeError::Memory,
                })?;
            Ok(len)
        }
    }
}

/// Reads one string literal (RFC 7541, section 5.2) from the start of `rest`: the Huffman bit,
/// a length with a prefix of `prefix` bits, and the bytes. QPACK also starts strings in the
/// middle of a byte (RFC 9204, section 4.1.2). Gives `None` for a length past the end of `rest`,
/// before any work.
// A decode is generic over its sink, so it compiles in the crate of the sink: its helpers inline
// there, also in another crate.
#[inline(always)]
pub(crate) fn string<'a>(rest: &mut &'a [u8], prefix: u32) -> Option<Part<'a>> {
    let huffman = rest.first().is_some_and(|&byte| byte & (1 << prefix) != 0);
    let (len, used) = integer::decode(rest, prefix)?;
    let len = usize::try_from(len).ok()?;
    let bytes = rest.get(used..).and_then(|after| after.get(..len))?;
    *rest = &rest[used + len..];
    Some(if huffman {
        Part::Huffman(bytes)
    } else {
        Part::Plain(Bytes(bytes, &[]))
    })
}

/// The lines of one block on their way to a sink, with the list and the work of the block.
pub(crate) struct Out<'s, S> {
    sink: &'s mut S,
    /// The sink takes lines: the list fits, and the sink did not stop.
    give: bool,
    /// The list passed `list_bytes`.
    too_large: bool,
    /// The size of the decoded list so far (RFC 7541, section 4.1), and its limit.
    list: usize,
    list_bytes: usize,
    /// The work of the block so far, and its limit.
    work: usize,
    limit: usize,
}

impl<'s, S: Sink> Out<'s, S> {
    /// The lines of a block for `sink`, whose list is at most `list_bytes`, with a work limit of
    /// `limit`.
    pub(crate) fn new(sink: &'s mut S, list_bytes: usize, limit: usize) -> Self {
        Self {
            sink,
            give: true,
            too_large: false,
            list: 0,
            list_bytes,
            work: 0,
            limit,
        }
    }

    /// The end of the block: [`DecodeError::TooLarge`] after a list that passed its limit.
    pub(crate) fn end(&self) -> Result<(), DecodeError> {
        if self.too_large {
            Err(DecodeError::TooLarge)
        } else {
            Ok(())
        }
    }

    /// Charges `bytes` of work, or refuses before the work.
    #[inline(always)]
    pub(crate) fn charge(&mut self, bytes: usize) -> Result<(), DecodeError> {
        self.work = self
            .work
            .checked_add(bytes)
            .filter(|&work| work <= self.limit)
            .ok_or(DecodeError::Overload)?;
        Ok(())
    }

    /// The bytes that the rest of a line can have after `before` bytes, while the sink takes
    /// lines. A line past the list ends them: the list is too large.
    #[inline(always)]
    fn left(&mut self, before: usize) -> Option<usize> {
        if !self.give {
            return None;
        }
        let left = self
            .list_bytes
            .checked_sub(self.list)
            .and_then(|left| left.checked_sub(OVERHEAD + before));
        if left.is_none() {
            (self.too_large, self.give) = (true, false);
        }
        left
    }

    /// Gives the line of the views `name` and `value` of a table to the sink.
    #[inline(always)]
    pub(crate) fn views(&mut self, class: Class, name: Bytes<'_>, value: Bytes<'_>) -> Result<(), DecodeError> {
        let len = name.len() + value.len();
        match self.left(0) {
            Some(left) if len <= left => {}
            Some(_) => (self.too_large, self.give) = (true, false),
            None => {}
        }
        if !self.give {
            return Ok(());
        }
        self.charge(len)?;
        self.list += len + OVERHEAD;
        let (name, value) = (Text::Bytes(name.0, name.1), Text::Bytes(value.0, value.1));
        self.give = self.sink.line(class, name, value) == Flow::Next;
        Ok(())
    }

    /// Gives a literal line to the sink: each Huffman string decodes into the room of the sink.
    /// After the sink stopped or the list passed its limit, it still checks each Huffman string.
    #[inline(always)]
    pub(crate) fn literal(&mut self, name: Part<'_>, value: Part<'_>, never_indexed: bool) -> Result<(), DecodeError> {
        let Some(name) = self.text(name, 0)? else {
            return check(value);
        };
        let before = name.len();
        if self.sink.name(name) == Flow::Stop {
            self.give = false;
            return check(value);
        }
        let Some(value) = self.text(value, before)? else {
            return Ok(());
        };
        self.list += before + value.len() + OVERHEAD;
        self.give = self.sink.value(value, never_indexed) == Flow::Next;
        Ok(())
    }

    /// The text of `part` for the sink, after `before` bytes of its line: a view, or a Huffman
    /// string that decodes into the room of the sink. Gives `None`, after the check of a Huffman
    /// string, when the sink takes no more lines.
    #[inline(always)]
    fn text<'p>(&mut self, part: Part<'p>, before: usize) -> Result<Option<Text<'p>>, DecodeError> {
        let Some(left) = self.left(before) else {
            return check(part).map(|()| None);
        };
        match part {
            Part::Plain(bytes) if bytes.len() > left => {
                (self.too_large, self.give) = (true, false);
                Ok(None)
            }
            Part::Plain(bytes) => {
                self.charge(bytes.len())?;
                Ok(Some(Text::Bytes(bytes.0, bytes.1)))
            }
            Part::Huffman(code) => {
                // The room holds the decoded bytes up to the list and the work limit: a code of 5
                // bits is the shortest. The decode can use the room after them.
                let work = self.limit - self.work;
                let room = left.min(work).min(code.len().saturating_mul(8) / 5);
                let Some(out) = self.sink.room(room) else {
                    self.give = false;
                    return check(part).map(|()| None);
                };
                let len = huffman::decode(code, out).map_err(|_| DecodeError::Malformed)?;
                if len > left {
                    (self.too_large, self.give) = (true, false);
                    return Ok(None);
                }
                if len > work {
                    return Err(DecodeError::Overload);
                }
                self.work += len;
                Ok(Some(Text::Room(len)))
            }
        }
    }
}

/// Checks the codes of `part` when it is a Huffman string that no sink takes.
fn check(part: Part<'_>) -> Result<(), DecodeError> {
    match part {
        Part::Plain(_) => Ok(()),
        Part::Huffman(code) => huffman::decode(code, &mut [])
            .map(drop)
            .map_err(|_| DecodeError::Malformed),
    }
}

impl fmt::Debug for Decoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Decoder")
            .field("limits", &self.limits)
            .field("limit", &self.limit)
            .field("entries", &self.table.len())
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}
