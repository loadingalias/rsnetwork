//! The decoder: one header block at a time, into the lines that the caller lends for the call.

use core::fmt;

use rstypes::capacity::{Budget, Permit};

use super::huffman::put;
use super::table::{Bytes, OVERHEAD, STATIC, Table};
use super::{DecodeError, FieldLine, Limits, huffman, integer};
use crate::drive::{Error, Kind};
use crate::qpack::table::STATIC as QPACK_STATIC;

/// The HPACK decoder of one connection: the one owner of its dynamic table.
///
/// [`new`](Self::new) charges the memory of its largest dynamic table, which is all of its memory,
/// and the table allocates only as a valid insertion fills it. [`decode`](Self::decode) writes the
/// lines into the [`Lines`] that the caller lends for the call.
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

/// The space for the decoded lines of one header block, which the caller lends to
/// [`Decoder::decode`].
///
/// [`new`](Self::new) charges and allocates it for the limits of a decoder. Between two blocks, a
/// connection needs only its decoder. Thus a host can take lines from a pool for each block, and
/// give them back while the connection is idle.
pub struct Lines {
    /// The room for the bytes of the lines, or for the bytes of one line on its way to the table.
    pub(crate) out: Vec<u8>,
    pub(crate) spans: Vec<Span>,
    /// The capacity of `spans` that the charge pays for.
    pub(crate) count: usize,
    _charge: Permit,
}

/// The lines of the block that a decode writes, and the work of the block.
pub(crate) struct Buffer<'l> {
    /// The room of the lines. Its first `len` bytes hold the lines of the block so far.
    pub(crate) out: &'l mut [u8],
    pub(crate) len: usize,
    pub(crate) lines: &'l mut Vec<Span>,
    /// The work of the block so far, and its limit.
    pub(crate) work: usize,
    pub(crate) limit: usize,
}

/// Where one decoded line is: its name and its value, in 20 bytes.
#[derive(Clone, Copy)]
pub(crate) struct Span {
    pub(crate) name: Text,
    pub(crate) value: Text,
    pub(crate) never_indexed: bool,
}

/// The bytes of a name or a value of a decoded line: `len` bytes at `at` in the bytes of the
/// lines, or in [`TEXT`] when `at` has the bit [`IN_TEXT`]. So a static entry needs no copy.
#[derive(Clone, Copy)]
pub(crate) struct Text {
    at: u32,
    len: u32,
}

/// The bit of [`Text::at`] for a position in [`TEXT`]. The bytes of [`Lines`] are fewer.
const IN_TEXT: u32 = 1 << 31;

/// The names and the values of the static tables of HPACK and then of QPACK, one after another.
static TEXT: [u8; TEXT_LEN] = text();

const TEXT_LEN: usize = len(&STATIC) + len(&QPACK_STATIC);

/// The name and the value of each entry of the static table of HPACK, in [`TEXT`].
static HPACK_TEXTS: [(Text, Text); STATIC.len()] = texts(&STATIC, 0);

/// The name and the value of each entry of the static table of QPACK, in [`TEXT`].
pub(crate) static QPACK_TEXTS: [(Text, Text); QPACK_STATIC.len()] = texts(&QPACK_STATIC, len(&STATIC));

/// The bytes of the names and the values of `table`.
const fn len(table: &[(&[u8], &[u8])]) -> usize {
    let (mut entry, mut len) = (0, 0);
    while entry < table.len() {
        len += table[entry].0.len() + table[entry].1.len();
        entry += 1;
    }
    len
}

/// The texts of the entries of `table`, whose bytes start at `at` in [`TEXT`].
const fn texts<const N: usize>(table: &[(&[u8], &[u8]); N], mut at: usize) -> [(Text, Text); N] {
    let mut texts = [(Text { at: 0, len: 0 }, Text { at: 0, len: 0 }); N];
    let mut entry = 0;
    while entry < N {
        let (name, value) = table[entry];
        texts[entry] = (Text::fixed(at, name.len()), Text::fixed(at + name.len(), value.len()));
        at += name.len() + value.len();
        entry += 1;
    }
    texts
}

const fn text() -> [u8; TEXT_LEN] {
    let mut text = [0; TEXT_LEN];
    let mut at = 0;
    let tables: [&[(&[u8], &[u8])]; 2] = [&STATIC, &QPACK_STATIC];
    let mut table = 0;
    while table < tables.len() {
        let mut entry = 0;
        while entry < tables[table].len() {
            let (name, value) = tables[table][entry];
            let (place, rest) = text.split_at_mut(at).1.split_at_mut(name.len());
            place.copy_from_slice(name);
            rest.split_at_mut(value.len()).0.copy_from_slice(value);
            at += name.len() + value.len();
            entry += 1;
        }
        table += 1;
    }
    text
}

impl Text {
    /// `len` bytes at `at` in [`TEXT`].
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the assertion keeps each position in 31 bits"
    )]
    const fn fixed(at: usize, len: usize) -> Self {
        assert!(at + len <= TEXT_LEN && TEXT_LEN < IN_TEXT as usize);
        Self {
            at: at as u32 | IN_TEXT,
            len: len as u32,
        }
    }

    /// `len` bytes at `at` in the bytes of the lines: [`Lines::with_room`] keeps them below
    /// [`IN_TEXT`].
    fn lines(at: usize, len: usize) -> Self {
        let position = |at: usize| {
            u32::try_from(at)
                .ok()
                .filter(|&at| at < IN_TEXT)
                .expect("the lines have fewer bytes than IN_TEXT")
        };
        Self {
            at: position(at),
            len: position(len),
        }
    }

    pub(crate) fn len(self) -> usize {
        self.len as usize
    }

    /// The first `at` bytes, and the bytes after them.
    fn split(self, at: usize) -> (Self, Self) {
        let at = u32::try_from(at)
            .ok()
            .filter(|&at| at <= self.len)
            .expect("the split is in the text");
        (
            Self { at: self.at, len: at },
            Self {
                at: self.at + at,
                len: self.len - at,
            },
        )
    }

    /// The bytes, in `bytes`, the bytes of the lines, or in [`TEXT`].
    fn of(self, bytes: &[u8]) -> &[u8] {
        let (bytes, at) = if self.at < IN_TEXT {
            (bytes, self.at)
        } else {
            (&TEXT[..], self.at ^ IN_TEXT)
        };
        &bytes[at as usize..][..self.len as usize]
    }
}

/// The source of the bytes of a name or a value.
#[derive(Clone, Copy)]
pub(crate) enum Part<'a> {
    /// A name or a value of a static table.
    Static(Text),
    /// Bytes in the block or the dynamic table.
    Plain(Bytes<'a>),
    /// A Huffman string in the block.
    Huffman(&'a [u8]),
}

/// One line of a block, as its representation gives it (RFC 7541, section 6).
pub(crate) struct Representation<'a> {
    pub(crate) name: Part<'a>,
    pub(crate) value: Part<'a>,
    /// The line goes into the dynamic table.
    pub(crate) insert: bool,
    pub(crate) never_indexed: bool,
}

impl Decoder {
    /// Makes a decoder for `limits`. It charges its dynamic table of `table_bytes`, and the
    /// positions of at most `table_bytes / 32` entries, to `budget` before it allocates. It
    /// refuses with [`Kind::Overload`], with no allocation, when the budget cannot pay, or when
    /// `table_bytes` is above `u32::MAX`. The maximum size of the table starts at `table_bytes`.
    pub fn new(limits: Limits, budget: &Budget) -> Result<Self, Error> {
        let memory = Table::memory(limits.table_bytes).ok_or(Error::new(Kind::Overload, "the decoder is too large"))?;
        let charge = budget
            .reserve(memory as u64)
            .map_err(|_| Error::new(Kind::Overload, "the budget refused the decoder"))?;
        let table = Table::new(limits.table_bytes).ok_or(Error::new(
            Kind::Overload,
            "the memory for the decoder is not available",
        ))?;
        Ok(Self {
            table,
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
    /// frames, into `lines`.
    ///
    /// Gives the lines of the block, or an error. The block borrows `lines`. A block whose lines
    /// are larger than `list_bytes` still changes the table as the encoder expects, and then gives
    /// [`DecodeError::TooLarge`], so the next block decodes. After [`DecodeError::Malformed`] or
    /// [`DecodeError::Overload`], the state of the table is not known, and the decoder gives the
    /// same error for each later block. Lines that are smaller than the limits of the decoder
    /// need give [`DecodeError::Misuse`], and the decoder does not change.
    pub fn decode<'l>(&mut self, block: &[u8], lines: &'l mut Lines) -> Result<Block<'l>, DecodeError> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        if lines.out.len() < self.limits.list_bytes.max(self.limits.table_bytes)
            || lines.count < self.limits.list_bytes / OVERHEAD
        {
            return Err(DecodeError::Misuse);
        }
        let mut buffer = Buffer {
            out: &mut lines.out,
            len: 0,
            lines: &mut lines.spans,
            work: 0,
            limit: self.limits.work,
        };
        let result = if self.update && block.first().is_none_or(|&byte| byte & 0xe0 != 0x20) {
            Err(DecodeError::Malformed)
        } else {
            run(&mut self.table, &mut buffer, self.limits.list_bytes, self.limit, block)
        };
        // A block that decodes started with its size update. After any other result, the decoder
        // failed.
        self.update = false;
        match result {
            Ok(()) => Ok(lines.block()),
            Err(DecodeError::TooLarge) => Err(DecodeError::TooLarge),
            Err(error) => {
                self.failed = Some(error);
                Err(error)
            }
        }
    }
}

/// Decodes `block` with `table` into `buffer`, within a list of `list_bytes` and size updates to at
/// most `limit`.
fn run(
    table: &mut Table,
    buffer: &mut Buffer,
    list_bytes: usize,
    limit: usize,
    block: &[u8],
) -> Result<(), DecodeError> {
    buffer.lines.clear();
    buffer.charge(block.len())?;
    // The size of the decoded list (RFC 7541, section 4.1), while it is at most `list_bytes`.
    let mut list = 0_usize;
    let mut too_large = false;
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
            // An indexed line (RFC 7541, section 6.1): a static entry needs no copy, and the name
            // and the value of a dynamic entry copy as one string.
            let (index, used) = integer::decode(rest, 7).ok_or(DecodeError::Malformed)?;
            rest = &rest[used..];
            let index = usize::try_from(index).map_err(|_| DecodeError::Malformed)?;
            let texts = match index.checked_sub(1) {
                Some(position) if position < STATIC.len() => Some(HPACK_TEXTS[position]),
                Some(position) => {
                    let (bytes, name) = table.line(position - STATIC.len()).ok_or(DecodeError::Malformed)?;
                    if too_large {
                        continue;
                    }
                    let text = buffer.copy(Part::Plain(bytes), buffer.out.len())?;
                    text.map(|text| text.split(name))
                }
                None => return Err(DecodeError::Malformed),
            };
            if too_large {
                continue;
            }
            let sum = texts
                .and_then(|(name, value)| list.checked_add(name.len() + value.len() + OVERHEAD))
                .filter(|&sum| sum <= list_bytes);
            match (sum, texts) {
                (Some(sum), Some((name, value))) => {
                    list = sum;
                    buffer.lines.push(Span {
                        name,
                        value,
                        never_indexed: false,
                    });
                }
                _ => {
                    too_large = true;
                    buffer.len = 0;
                    buffer.lines.clear();
                }
            }
            continue;
        }
        let line = representation(table, &mut rest)?;
        // After the list is too large, a line that does not go into the table needs no bytes.
        // The decoder still checks its Huffman strings.
        let room = if too_large && !line.insert {
            0
        } else {
            buffer.out.len() - buffer.len
        };
        let mut texts = buffer.stage(&line, room)?;
        if !too_large {
            let sum = texts
                .and_then(|(name, value)| list.checked_add(name.len() + value.len() + OVERHEAD))
                .filter(|&sum| sum <= list_bytes);
            match (sum, texts) {
                (Some(sum), Some((name, value))) => {
                    list = sum;
                    buffer.lines.push(Span {
                        name,
                        value,
                        never_indexed: line.never_indexed,
                    });
                }
                _ => {
                    // No line goes out now. A line that does not fit in the free bytes is too
                    // large too, because `room` is at least `list_bytes`. The line for the table
                    // goes to the start of the buffer again.
                    too_large = true;
                    buffer.len = 0;
                    buffer.lines.clear();
                    if line.insert {
                        texts = buffer.stage(&line, buffer.out.len())?;
                    }
                }
            }
        }
        if line.insert {
            if let Some((name, value)) = texts {
                buffer.charge(name.len() + value.len())?;
                // The charge of the decoder pays for this room: only the allocator can refuse.
                if !table.reserve(name.len() + value.len()) {
                    return Err(DecodeError::Memory);
                }
                table.insert(name.of(buffer.out), value.of(buffer.out));
            } else {
                // The line is larger than the buffer, so it is larger than the table, and its
                // insertion empties the table (RFC 7541, section 4.4).
                table.clear();
            }
        }
        if too_large {
            buffer.len = 0;
        }
    }
    if too_large { Err(DecodeError::TooLarge) } else { Ok(()) }
}

/// Reads the representation of one line from the start of `rest`.
#[inline(always)]
fn representation<'r, 'b: 'r>(table: &'r Table, rest: &mut &'b [u8]) -> Result<Representation<'r>, DecodeError> {
    let byte = rest.first().copied().ok_or(DecodeError::Malformed)?;
    let (prefix, insert, never_indexed) = match byte {
        0x80.. => {
            let (index, used) = integer::decode(rest, 7).ok_or(DecodeError::Malformed)?;
            *rest = &rest[used..];
            let (name, value) = entry(table, index)?;
            return Ok(Representation {
                name,
                value,
                insert: false,
                never_indexed: false,
            });
        }
        0x40.. => (6, true, false),
        0x10.. => (4, false, true),
        _ => (4, false, false),
    };
    let (index, used) = integer::decode(rest, prefix).ok_or(DecodeError::Malformed)?;
    *rest = &rest[used..];
    let name = if index == 0 {
        string(rest, 7).ok_or(DecodeError::Malformed)?
    } else {
        entry(table, index)?.0
    };
    Ok(Representation {
        name,
        value: string(rest, 7).ok_or(DecodeError::Malformed)?,
        insert,
        never_indexed,
    })
}

/// The name and the value at `index` in the static table and then in the dynamic table (RFC
/// 7541, section 2.3.3). Index 0 and an index past the tables are malformed.
#[inline(always)]
fn entry(table: &Table, index: u64) -> Result<(Part<'_>, Part<'_>), DecodeError> {
    let index = usize::try_from(index).map_err(|_| DecodeError::Malformed)?;
    match index.checked_sub(1) {
        Some(position) if position < STATIC.len() => {
            let (name, value) = HPACK_TEXTS[position];
            Ok((Part::Static(name), Part::Static(value)))
        }
        Some(position) => table
            .get(position - STATIC.len())
            .map(|(name, value)| (Part::Plain(name), Part::Plain(value)))
            .ok_or(DecodeError::Malformed),
        None => Err(DecodeError::Malformed),
    }
}

/// Reads one string literal (RFC 7541, section 5.2) from the start of `rest`: the Huffman bit,
/// a length with a prefix of `prefix` bits, and the bytes. QPACK also starts strings in the
/// middle of a byte (RFC 9204, section 4.1.2). Gives `None` for a length past the end of `rest`,
/// before any copy.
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

impl Lines {
    /// Makes the lines for a decoder with `limits`: a buffer of `list_bytes` or `table_bytes`,
    /// whichever is larger, and the positions of at most `list_bytes / 32` lines. It charges them
    /// to `budget` before it allocates, and refuses with [`Kind::Overload`], with no allocation,
    /// when the budget cannot pay or the buffer is 2 GiB or more.
    pub fn new(limits: Limits, budget: &Budget) -> Result<Self, Error> {
        Self::with_room(
            limits.list_bytes.max(limits.table_bytes),
            limits.list_bytes / OVERHEAD,
            budget,
        )
    }

    /// Makes lines with a buffer of `room` bytes and the positions of `count` lines, charged to
    /// `budget`. QPACK sizes its lines with it. A buffer of 2 GiB or more is too large.
    pub(crate) fn with_room(room: usize, count: usize, budget: &Budget) -> Result<Self, Error> {
        let memory = count
            .checked_mul(size_of::<Span>())
            .and_then(|spans| spans.checked_add(room))
            .filter(|_| room < IN_TEXT as usize)
            .ok_or(Error::new(Kind::Overload, "the lines are too large"))?;
        let charge = budget
            .reserve(memory as u64)
            .map_err(|_| Error::new(Kind::Overload, "the budget refused the lines"))?;
        let unavailable = Error::new(Kind::Overload, "the memory for the lines is not available");
        let mut out = Vec::new();
        out.try_reserve_exact(room).map_err(|_| unavailable)?;
        out.resize(room, 0);
        let mut spans = Vec::new();
        spans.try_reserve_exact(count).map_err(|_| unavailable)?;
        Ok(Self {
            out,
            spans,
            count,
            _charge: charge,
        })
    }
}

impl Lines {
    /// The lines that the last decode wrote.
    pub(crate) fn block(&self) -> Block<'_> {
        Block {
            bytes: &self.out,
            lines: &self.spans,
        }
    }
}

impl fmt::Debug for Lines {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Lines")
            .field("room", &self.out.len())
            .field("count", &self.count)
            .finish_non_exhaustive()
    }
}

impl Buffer<'_> {
    /// Copies the name and then the value of `line` after the `len` bytes of the lines, in at
    /// most `room` bytes. Gives their texts when both fit. A part that does not fit leaves no
    /// byte. A line that does not fit in the free bytes of the lines is larger than the list
    /// limit, so its length is of no use.
    #[inline(always)]
    pub(crate) fn stage(
        &mut self,
        line: &Representation<'_>,
        room: usize,
    ) -> Result<Option<(Text, Text)>, DecodeError> {
        let end = self.len + room;
        let name = self.copy(line.name, end)?;
        let value = self.copy(line.value, end)?;
        Ok(name.zip(value))
    }

    /// Copies `part` after the `len` bytes of the lines while they hold at most `end` bytes.
    /// Gives its text when it fits.
    #[inline(always)]
    fn copy(&mut self, part: Part<'_>, end: usize) -> Result<Option<Text>, DecodeError> {
        let start = self.len;
        let room = end.saturating_sub(start);
        let len = match part {
            Part::Static(text) => return Ok(Some(text)),
            Part::Plain(bytes) => {
                if bytes.len() > room {
                    return Ok(None);
                }
                self.charge(bytes.len())?;
                let (front, back) = self.out[start..start + bytes.len()].split_at_mut(bytes.0.len());
                put(front, bytes.0);
                put(back, bytes.1);
                bytes.len()
            }
            Part::Huffman(code) => {
                // The decoded bytes stop at the work limit, so no copy passes it.
                let limit = room.min(self.limit - self.work);
                let len =
                    huffman::decode(code, &mut self.out[start..start + limit]).map_err(|refused| match refused {
                        huffman::Refused::Invalid => DecodeError::Malformed,
                        huffman::Refused::Memory => DecodeError::Memory,
                    })?;
                self.work += len.min(limit);
                if len > room {
                    return Ok(None);
                }
                if len > limit {
                    return Err(DecodeError::Overload);
                }
                len
            }
        };
        self.len += len;
        Ok(Some(Text::lines(start, len)))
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

/// The decoded field lines of one header block, in their order. They borrow the [`Lines`] that
/// the decode wrote.
#[derive(Clone, Copy)]
pub struct Block<'a> {
    bytes: &'a [u8],
    lines: &'a [Span],
}

impl<'a> Block<'a> {
    /// The number of lines.
    pub fn len(&self) -> usize {
        self.lines.len()
    }

    /// Whether the block has no line.
    pub fn is_empty(&self) -> bool {
        self.lines.is_empty()
    }

    /// The lines, in their order.
    pub fn lines(&self) -> impl ExactSizeIterator<Item = FieldLine<'a>> + Clone + 'a {
        let bytes = self.bytes;
        self.lines.iter().map(move |span| FieldLine {
            name: span.name.of(bytes),
            value: span.value.of(bytes),
            never_indexed: span.never_indexed,
        })
    }
}

impl fmt::Debug for Block<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Block")
            .field("lines", &self.lines.len())
            .finish_non_exhaustive()
    }
}
