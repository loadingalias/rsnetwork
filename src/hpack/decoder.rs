//! The decoder: one header block at a time, into a sink of the caller.

use core::fmt;

use rstypes::capacity::{Budget, Permit};

use super::huffman::{self, Output, Partial};
use super::table::{Bytes, OVERHEAD, STATIC, Table};
use super::{Class, DecodeError, FieldLine, Limits, integer};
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
    /// Whether the sink reads the [`Class`] of its lines. Then the decoder checks each name and each value, and a
    /// line of its dynamic table only one time. Else a class can be [`Class::Unknown`].
    const CLASSES: bool = false;

    /// The free room after the bytes of the sink, of at least `len` bytes: the decoder writes the
    /// next [`Text::Room`] to its start. `None` when the memory for it is not available: the
    /// decoder then gives the sink no more lines, and keeps its table in step. The block still gives
    /// `Ok`, so the sink must keep that its lines are not complete.
    fn room(&mut self, len: usize) -> Option<&mut [u8]>;

    /// Takes the name of the next line, and the class of the name.
    fn name(&mut self, class: Class, name: Text<'_>) -> Flow;

    /// Takes the value of the line of the last name, with the class and the mark of the line (RFC
    /// 7541, section 6.2.3), and ends the line.
    fn value(&mut self, class: Class, value: Text<'_>, never_indexed: bool) -> Flow;

    /// Takes a line whose name and value are views, with the class of the line. The default takes the name and then
    /// the value, both with that class.
    #[inline(always)]
    fn line(&mut self, class: Class, line: FieldLine<'_>) -> Flow {
        match self.name(class, Text::Bytes(line.name)) {
            Flow::Next => self.value(class, Text::Bytes(line.value), line.never_indexed),
            Flow::Stop => Flow::Stop,
        }
    }
}

/// The bytes of a name or a value that a decode gives to a [`Sink`].
#[derive(Clone, Copy)]
pub enum Text<'a> {
    /// A view of a static table, of the block, or of the dynamic table.
    Bytes(&'a [u8]),
    /// The first bytes of the last room of the sink: their number. The decoder writes each Huffman string there, and
    /// a string of an entry that wraps around the end of the dynamic table.
    Room(usize),
}

impl Text<'_> {
    /// The number of bytes.
    pub fn len(&self) -> usize {
        match self {
            Self::Bytes(bytes) => bytes.len(),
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
            Self::Bytes(_) => "Bytes",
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

/// An entry of a static table, with the class of its name and the class of its line.
#[derive(Clone, Copy)]
pub(crate) struct Row {
    pub(crate) name: &'static [u8],
    value: &'static [u8],
    pub(crate) named: Class,
    class: Class,
}

impl Row {
    /// The line of the entry.
    #[inline(always)]
    pub(crate) const fn line(&self) -> Line<'static> {
        Line::View(self.class, FieldLine::new(self.name, self.value))
    }
}

/// The rows of a static table, for a static: a view of a line needs no copy of the table.
const fn rows<const N: usize>(entries: [(&'static [u8], &'static [u8]); N]) -> [Row; N] {
    let (name, value): (&[u8], &[u8]) = (&[], &[]);
    let (named, class) = (Class::Unknown, Class::Unknown);
    let mut rows = [Row {
        name,
        value,
        named,
        class,
    }; N];
    let mut at = 0;
    while at < N {
        let (name, value) = entries[at];
        let (named, class) = Class::of_static(name, value);
        rows[at] = Row {
            name,
            value,
            named,
            class,
        };
        at += 1;
    }
    rows
}

static HPACK: [Row; STATIC.len()] = rows(STATIC);
pub(crate) static QPACK: [Row; QPACK_STATIC.len()] = rows(QPACK_STATIC);

/// The source of the bytes of a name or a value: a view, or a Huffman string of the block.
#[derive(Clone, Copy)]
pub(crate) enum Part<'a> {
    /// A view of a static table, of the block, or of the dynamic table.
    Plain(Bytes<'a>),
    /// A Huffman string in the block.
    Huffman(&'a [u8]),
}

/// One line of a block on its way to the sink.
pub(crate) enum Line<'a> {
    /// A line whose name and value are views, with its class.
    View(Class, FieldLine<'a>),
    /// A line with a string that is not one view, with the class of its name when a check gave one.
    Strings {
        named: Class,
        name: Part<'a>,
        value: Part<'a>,
        never_indexed: bool,
    },
}

impl<'a> Line<'a> {
    /// The line of `name`, whose class is `named` when a check gave one, and `value`, for the sink `S`.
    #[inline(always)]
    pub(crate) fn new<S: Sink>(named: Class, name: Part<'a>, value: Part<'a>, never_indexed: bool) -> Self {
        let (Part::Plain(Bytes(name, [])), Part::Plain(Bytes(value, []))) = (name, value) else {
            return Self::Strings {
                named,
                name,
                value,
                never_indexed,
            };
        };
        let class = if S::CLASSES {
            named.or_of_name(name).with(value)
        } else {
            Class::Unknown
        };
        Self::View(
            class,
            FieldLine {
                name,
                value,
                never_indexed,
            },
        )
    }
}

/// The name of a literal line of HPACK: of a static entry, of a dynamic entry, or a string.
#[derive(Clone, Copy)]
enum Name<'b> {
    Static(&'static Row),
    /// The position of a dynamic entry, where 0 is the newest.
    Entry(usize),
    String(Part<'b>),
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
    // Dynamic table size updates (RFC 7541, section 6.3) come only at the start of a block.
    while rest.first().is_some_and(|byte| byte & 0xe0 == 0x20) {
        // The check of the limit comes before the table changes.
        let max = integer::decode(&mut rest, 5)
            .and_then(|max| usize::try_from(max).ok())
            .filter(|&max| max <= limit)
            .ok_or(DecodeError::Malformed)?;
        table.set_max(max);
    }
    while let Some(&byte) = rest.first() {
        let (line, too_large) = if byte >= 0x80 {
            // An indexed line (RFC 7541, section 6.1). An index past the tables is malformed (section 2.3.3).
            let index = integer::decode(&mut rest, 7)
                .and_then(|index| usize::try_from(index).ok()?.checked_sub(1))
                .ok_or(DecodeError::Malformed)?;
            let line = match HPACK.get(index) {
                Some(row) => row.line(),
                None => table.line::<S>(index - HPACK.len()).ok_or(DecodeError::Malformed)?,
            };
            (line, false)
        } else {
            literal(byte, &mut rest, table, out)?
        };
        out.line(line)?;
        if too_large {
            // The insertion of a line that is larger than the table empties the table (RFC 7541, section 4.4).
            table.clear();
        }
    }
    out.end()
}

/// Reads the literal line (RFC 7541, section 6.2) whose first byte is `byte` from the start of `rest`. A line with
/// incremental indexing goes into `table`, and charges its bytes to `out`. Also gives whether the line is an insertion
/// that is larger than the table.
#[inline(always)]
fn literal<'a, 'b: 'a, S: Sink>(
    byte: u8,
    rest: &mut &'b [u8],
    table: &'a mut Table,
    out: &mut Out<'_, S>,
) -> Result<(Line<'a>, bool), DecodeError> {
    let (prefix, insertion, never_indexed) = match byte {
        0x40.. => (6, true, false),
        // A size update after a line.
        0x20.. => return Err(DecodeError::Malformed),
        0x10.. => (4, false, true),
        _ => (4, false, false),
    };
    let index = integer::decode(rest, prefix)
        .and_then(|index| usize::try_from(index).ok())
        .ok_or(DecodeError::Malformed)?;
    // The name of index 0 is a string.
    let name = match index.checked_sub(1) {
        None => Name::String(string(rest, 7).ok_or(DecodeError::Malformed)?),
        Some(index) => match HPACK.get(index) {
            Some(row) => Name::Static(row),
            None => Name::Entry(index - HPACK.len()),
        },
    };
    let value = string(rest, 7).ok_or(DecodeError::Malformed)?;
    if insertion && let Some(bytes) = insert(table, name, value)? {
        out.charge(bytes)?;
        let line = table.line::<S>(0).expect("the insertion is the newest entry");
        return Ok((line, false));
    }
    let (named, name) = match name {
        Name::Static(row) => (row.named, Part::Plain(Bytes(row.name, &[]))),
        Name::Entry(position) => {
            let (name, _) = table.get(position).ok_or(DecodeError::Malformed)?;
            (Class::Unknown, Part::Plain(name))
        }
        Name::String(name) => (Class::Unknown, name),
    };
    Ok((Line::new::<S>(named, name, value, never_indexed), insertion))
}

/// Makes the line `name` and `value` the newest entry of `table` (RFC 7541, section 6.2.1), and gives its bytes. They
/// go into the free room of the table, so the insertion copies nothing after that. Gives `None`, with no change of an
/// entry, for a line that is larger than the maximum size of the table.
#[inline(never)]
fn insert(table: &mut Table, name: Name<'_>, value: Part<'_>) -> Result<Option<usize>, DecodeError> {
    let room = table.max().saturating_sub(OVERHEAD);
    let name = match name {
        Name::Static(row) => stage(table, Part::Plain(Bytes(row.name, &[])), 0, room)?,
        Name::Entry(position) => {
            let len = table.get(position).ok_or(DecodeError::Malformed)?.0.len();
            if len <= room && !table.stage_entry(position, len) {
                return Err(DecodeError::Memory);
            }
            len
        }
        Name::String(part) => stage(table, part, 0, room)?,
    };
    let value = stage(table, value, name, room)?;
    // The size of the entry, not its bytes against `room`: below a maximum of 32, `room` is 0, and
    // an entry with no bytes still has the size 32.
    let bytes = name.saturating_add(value);
    if bytes.saturating_add(OVERHEAD) > table.max() {
        return Ok(None);
    }
    // The charge of the decoder pays for this room: only the allocator can refuse.
    if table.adopt(name, value) {
        Ok(Some(bytes))
    } else {
        Err(DecodeError::Memory)
    }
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
    let len = usize::try_from(integer::decode(rest, prefix)?).ok()?;
    let bytes = rest.split_off(..len)?;
    Some(if huffman {
        Part::Huffman(bytes)
    } else {
        Part::Plain(Bytes(bytes, &[]))
    })
}

/// The lines of one block on their way to a sink, with the list and the work of the block.
pub(crate) struct Out<'s, S> {
    sink: &'s mut S,
    /// The bytes that the list can still take (RFC 7541, section 4.1). Zero after its end: no line fits then.
    list: usize,
    /// The result of the block after the end of its list: the sink stopped, or the list is too large.
    ended: Option<Result<(), DecodeError>>,
    /// The work that the block can still do.
    work: usize,
}

impl<'s, S: Sink> Out<'s, S> {
    /// The lines of a block for `sink`, whose list is at most `list`, with a work limit of `work`.
    pub(crate) fn new(sink: &'s mut S, list: usize, work: usize) -> Self {
        Self {
            sink,
            list,
            ended: None,
            work,
        }
    }

    /// The end of the block: [`DecodeError::TooLarge`] after a list that passed its limit.
    pub(crate) fn end(&self) -> Result<(), DecodeError> {
        self.ended.unwrap_or(Ok(()))
    }

    /// Ends the list with `result`: the sink takes no more lines.
    #[inline(always)]
    fn stop(&mut self, result: Result<(), DecodeError>) {
        self.ended.get_or_insert(result);
        self.list = 0;
    }

    /// Ends the list when the sink stopped.
    #[inline(always)]
    fn took(&mut self, flow: Flow) {
        if flow == Flow::Stop {
            self.stop(Ok(()));
        }
    }

    /// Charges `bytes` of work, or refuses before the work.
    #[inline(always)]
    pub(crate) fn charge(&mut self, bytes: usize) -> Result<(), DecodeError> {
        self.work = self.work.checked_sub(bytes).ok_or(DecodeError::Overload)?;
        Ok(())
    }

    /// Gives `line` to the sink. After the end of the list, it still checks each Huffman string.
    #[inline(always)]
    pub(crate) fn line(&mut self, line: Line<'_>) -> Result<(), DecodeError> {
        let (class, line) = match line {
            Line::View(class, line) => (class, line),
            Line::Strings {
                named,
                name,
                value,
                never_indexed,
            } => return self.strings(named, name, value, never_indexed),
        };
        let len = line.name.len() + line.value.len();
        let Some(list) = self.list.checked_sub(len + OVERHEAD) else {
            self.stop(Err(DecodeError::TooLarge));
            return Ok(());
        };
        self.list = list;
        self.charge(len)?;
        let flow = self.sink.line(class, line);
        self.took(flow);
        Ok(())
    }

    /// Gives a [`Line::Strings`] to the sink, the name and then the value: a string that is not one view goes into the
    /// room of the sink.
    fn strings(
        &mut self,
        named: Class,
        name: Part<'_>,
        value: Part<'_>,
        never_indexed: bool,
    ) -> Result<(), DecodeError> {
        let name = self.text(name, 0, |name| named.or_of_name(name))?;
        let (named, before) = name.map_or((Class::Unknown, 0), |(class, name)| {
            let flow = self.sink.name(class, name);
            self.took(flow);
            (class, name.len())
        });
        if let Some((class, value)) = self.text(value, before, |value| named.with(value))? {
            self.list -= OVERHEAD + before + value.len();
            let flow = self.sink.value(class, value, never_indexed);
            self.took(flow);
        }
        Ok(())
    }

    /// The text of `part` for the sink, after `before` bytes of its line, with the class that `class` gives for its
    /// bytes. Gives `None`, after the check of a Huffman string, when the sink takes no more lines.
    #[inline(always)]
    fn text<'p>(
        &mut self,
        part: Part<'p>,
        before: usize,
        class: impl FnOnce(&[u8]) -> Class,
    ) -> Result<Option<(Class, Text<'p>)>, DecodeError> {
        let class = |bytes: &[u8]| if S::CLASSES { class(bytes) } else { Class::Unknown };
        let Some(left) = self.list.checked_sub(OVERHEAD + before) else {
            self.stop(Err(DecodeError::TooLarge));
            return check(part).map(|()| None);
        };
        // The room for the string. A Huffman string gives at most the bytes of its shortest code, of 5 bits. The room
        // holds them up to the list and the work limit, and the decode can use the room after them.
        let most = match part {
            Part::Plain(bytes) if bytes.len() > left => {
                self.stop(Err(DecodeError::TooLarge));
                return Ok(None);
            }
            Part::Plain(bytes) => {
                self.charge(bytes.len())?;
                if let Bytes(bytes, []) = bytes {
                    return Ok(Some((class(bytes), Text::Bytes(bytes))));
                }
                bytes.len()
            }
            Part::Huffman(code) => left.min(self.work).min(code.len().saturating_mul(8) / 5),
        };
        let Some(room) = self.sink.room(most) else {
            self.stop(Ok(()));
            return check(part).map(|()| None);
        };
        match part {
            Part::Plain(Bytes(first, second)) => {
                room[..first.len()].copy_from_slice(first);
                room[first.len()..most].copy_from_slice(second);
                Ok(Some((class(&room[..most]), Text::Room(most))))
            }
            Part::Huffman(code) => {
                let len = huffman::decode(code, room).map_err(|_| DecodeError::Malformed)?;
                // A string longer than the room passes the list or the work limit.
                let class = room.get(..len).map(class);
                if len > left {
                    self.stop(Err(DecodeError::TooLarge));
                    return Ok(None);
                }
                self.charge(len)?;
                Ok(class.map(|class| (class, Text::Room(len))))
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
