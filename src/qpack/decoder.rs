//! The decoder: the encoder stream into the dynamic table, and one field section at a time into
//! the lines that the caller lends.

use core::fmt;

use rstypes::buffer::{BufferMut, WriteLoan};
use rstypes::capacity::{Budget, Permit};

use super::table::{Dynamic, STATIC};
use super::{Block, DecodeError, Full, Limits, Stash, StreamError, free, put};
use crate::drive::{Error, Kind};
use crate::hpack;
use crate::hpack::decoder::{Buffer, Part, QPACK_TEXTS, Representation, string};
use crate::hpack::huffman::{Output, Partial, Refused};
use crate::hpack::integer;
use crate::hpack::table::{OVERHEAD, Table};

/// The QPACK decoder of one connection: the one owner of its dynamic table.
///
/// [`new`](Self::new) charges all of its memory, and allocates the list of blocked streams. The
/// dynamic table allocates only as it fills, from that charge. An instruction decodes its entry
/// into the free room of the ring of the table, so an insertion has no buffer and no copy. A
/// field section allocates nothing.
pub struct Decoder {
    table: Dynamic,
    limits: Limits,
    /// The Known Received Count that the decoder stream gave the encoder so far.
    known: u64,
    /// Each blocked stream, with the Required Insert Count of its field section. It holds at
    /// most `blocked_streams`.
    blocked: Vec<(u64, u64)>,
    examined: usize,
    reader: Reader,
    /// The refusal of an instruction on the encoder stream, after which the table is not known.
    failed: Option<StreamError>,
    _charge: Permit,
}

/// The space for the decoded lines of one field section, which the caller lends to
/// [`Decoder::decode`].
///
/// [`new`](Self::new) charges and allocates it for the limits of a decoder. Between two
/// sections, a connection needs only its decoder, so a host can take lines from a pool for each
/// section.
#[derive(Debug)]
pub struct Lines(hpack::Lines);

/// The reader of the encoder stream: where it is in an instruction that the end of a read cut.
struct Reader {
    step: Step,
    stash: Stash,
    huffman: Partial,
    /// The bytes of the entry that the instruction inserts, its name and then its value, which
    /// the ring of the table holds after its entries until the instruction completes.
    staged: usize,
}

/// The entry that an instruction inserts, in the ring of `table` after its entries: the output of
/// a Huffman string.
struct Staged<'a> {
    table: &'a mut Table,
    len: usize,
}

impl Output for Staged<'_> {
    fn filled(&self) -> usize {
        self.len
    }

    fn add(&mut self, bytes: &[u8]) -> bool {
        let at = self.len;
        self.len += bytes.len();
        self.table.stage(at, bytes)
    }
}

/// The next part of an instruction on the encoder stream (RFC 9204, section 4.3).
#[derive(Clone, Copy)]
enum Step {
    /// The first byte and the integer of an instruction.
    Start,
    /// The length of the value of an insertion, after a name of `name` bytes.
    Length { name: usize },
    /// `left` more bytes of the name of an insertion, when `name` is `None`, or of its value
    /// after a name of `name` bytes.
    String {
        left: usize,
        huffman: bool,
        name: Option<usize>,
    },
}

impl Decoder {
    /// Makes a decoder for `limits`. It charges its dynamic table of `table_bytes`, the room of
    /// one entry in progress of `table_bytes` after the entries of the table, and a list of
    /// `blocked_streams` streams to `budget` before it allocates. It refuses with
    /// [`Kind::Overload`], with no allocation, when the budget cannot pay, or when `table_bytes`
    /// is above `u32::MAX`.
    pub fn new(limits: Limits, budget: &Budget) -> Result<Self, Error> {
        let memory = Table::memory(limits.table_bytes)
            .and_then(|table| table.checked_add(limits.table_bytes))
            .and_then(|memory| {
                limits
                    .blocked_streams
                    .checked_mul(size_of::<(u64, u64)>())?
                    .checked_add(memory)
            })
            .ok_or(Error::new(Kind::Overload, "the decoder is too large"))?;
        let charge = budget
            .reserve(memory as u64)
            .map_err(|_| Error::new(Kind::Overload, "the budget refused the decoder"))?;
        let unavailable = Error::new(Kind::Overload, "the memory for the decoder is not available");
        let table = Dynamic::new(limits.table_bytes).ok_or(unavailable)?;
        let mut blocked = Vec::new();
        blocked
            .try_reserve_exact(limits.blocked_streams)
            .map_err(|_| unavailable)?;
        Ok(Self {
            table,
            limits,
            known: 0,
            blocked,
            examined: 0,
            reader: Reader {
                step: Step::Start,
                stash: Stash::default(),
                huffman: Partial::default(),
                staged: 0,
            },
            failed: None,
            _charge: charge,
        })
    }

    /// Reads the next bytes of the encoder stream, and gives the number of bytes that it read.
    ///
    /// An instruction can end in a later call: the decoder keeps its state. A call stops at the
    /// first step after its work reaches `work`, and then it read fewer bytes than `bytes`: give
    /// the rest in the next call. One step copies at most one entry of the table. After the
    /// call, [`unblocked`](Self::unblocked) gives each stream whose field section can now decode.
    ///
    /// It writes an Insert Count Increment for the new entries into `out` when `out` has room for
    /// it. Otherwise, a later call that has room writes it.
    ///
    /// An instruction that breaks RFC 9204 gives [`StreamError::Encoder`]. The state of the
    /// table is then not known, and the decoder refuses each later call.
    pub fn receive<B: BufferMut>(&mut self, bytes: &[u8], out: &mut WriteLoan<B>) -> Result<usize, StreamError> {
        self.receive_part(bytes, out, usize::MAX).map(|(used, _)| used)
    }

    pub(crate) fn receive_part<B: BufferMut>(
        &mut self,
        bytes: &[u8],
        out: &mut WriteLoan<B>,
        mut instructions: usize,
    ) -> Result<(usize, bool), StreamError> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        let mut rest = bytes;
        let mut work = 0;
        let before = self.table.inserted;
        while !rest.is_empty() && instructions > 0 && (work == 0 || work < self.limits.work) {
            if let Err(error) = self.step(&mut rest, &mut work) {
                self.failed = Some(error);
                return Err(error);
            }
            if matches!(self.reader.step, Step::Start) && self.reader.stash.len == 0 {
                instructions -= 1;
            }
        }
        self.increment(out);
        let inserted = self.table.inserted != before;
        if inserted {
            self.examined = 0;
        }
        Ok((bytes.len() - rest.len(), inserted))
    }

    /// Reads one step of an instruction from `rest`, and adds its work to `work`.
    fn step(&mut self, rest: &mut &[u8], work: &mut usize) -> Result<(), StreamError> {
        let before = rest.len();
        let reader = &mut self.reader;
        match reader.step {
            Step::Start => {
                let Some(first) = reader.stash.first(rest) else {
                    return Ok(());
                };
                let prefix = match first {
                    0x80.. => 6,
                    _ => 5,
                };
                let Some((value, first)) = reader.stash.integer(rest, prefix).map_err(|()| StreamError::Encoder)?
                else {
                    return Ok(());
                };
                reader.staged = 0;
                let ring = &mut self.table.ring;
                // The room for the name and the value of an entry in the capacity.
                let room = ring.max().checked_sub(OVERHEAD);
                match first {
                    0x80.. => {
                        // Insert with Name Reference (RFC 9204, section 4.3.2).
                        let index = usize::try_from(value).map_err(|_| StreamError::Encoder)?;
                        // The name of a static entry, or `None` for the name of a dynamic entry.
                        let fixed = match first & 0x40 {
                            0 => None,
                            _ => Some(STATIC.get(index).ok_or(StreamError::Encoder)?.0),
                        };
                        let name = match fixed {
                            Some(name) => name.len(),
                            None => ring.get(index).ok_or(StreamError::Encoder)?.0.len(),
                        };
                        if room.is_none_or(|room| name > room) {
                            return Err(StreamError::Encoder);
                        }
                        let staged = match fixed {
                            Some(name) => ring.stage(0, name),
                            None => ring.stage_entry(index, name),
                        };
                        if !staged {
                            return Err(StreamError::Memory);
                        }
                        reader.staged = name;
                        *work += name;
                        reader.step = Step::Length { name };
                    }
                    0x40.. => {
                        // Insert with Literal Name (RFC 9204, section 4.3.3).
                        room.ok_or(StreamError::Encoder)?;
                        let left = usize::try_from(value).map_err(|_| StreamError::Encoder)?;
                        reader.start(left, first & 0x20 != 0, None);
                    }
                    0x20.. => {
                        // Set Dynamic Table Capacity (RFC 9204, section 4.3.1).
                        let capacity = usize::try_from(value)
                            .ok()
                            .filter(|&capacity| capacity <= self.limits.table_bytes)
                            .ok_or(StreamError::Encoder)?;
                        ring.set_max(capacity);
                    }
                    _ => {
                        // Duplicate (RFC 9204, section 4.3.4). The copy goes after the entries,
                        // so it keeps the entry when the insertion evicts it.
                        let index = usize::try_from(value).map_err(|_| StreamError::Encoder)?;
                        let (name, entry_value) = ring.get(index).ok_or(StreamError::Encoder)?;
                        let (name, len) = (name.len(), name.len() + entry_value.len());
                        *work += len;
                        if !ring.stage_entry(index, len) || !self.table.adopt(name, len - name) {
                            return Err(StreamError::Memory);
                        }
                    }
                }
            }
            Step::Length { name } => {
                let Some((value, first)) = reader.stash.integer(rest, 7).map_err(|()| StreamError::Encoder)? else {
                    return Ok(());
                };
                reader.start(
                    usize::try_from(value).map_err(|_| StreamError::Encoder)?,
                    first & 0x80 != 0,
                    Some(name),
                );
            }
            Step::String { left, huffman, name } => {
                // A piece costs its bytes and its decoded bytes: at most three times its bytes.
                let take = left
                    .min(rest.len())
                    .min((self.limits.work.saturating_sub(*work) / 3).max(1));
                let (piece, after) = rest.split_at(take);
                *rest = after;
                let room = self
                    .table
                    .ring
                    .max()
                    .checked_sub(OVERHEAD)
                    .ok_or(StreamError::Encoder)?;
                let start = reader.staged;
                if huffman {
                    // The decode gives the ring only checked bytes, at most to `room`, and it
                    // checks the end of the string with its last piece.
                    let mut out = Staged {
                        table: &mut self.table.ring,
                        len: start,
                    };
                    let decoded = reader
                        .huffman
                        .decode(piece, &mut out, room, take == left)
                        .map_err(|refused| match refused {
                            Refused::Invalid => StreamError::Encoder,
                            Refused::Memory => StreamError::Memory,
                        })?;
                    if start + decoded > room {
                        return Err(StreamError::Encoder);
                    }
                    reader.staged = out.len;
                } else if start + take > room {
                    return Err(StreamError::Encoder);
                } else if self.table.ring.stage(start, piece) {
                    reader.staged += take;
                } else {
                    return Err(StreamError::Memory);
                }
                *work += reader.staged - start;
                reader.step = Step::String {
                    left: left - take,
                    huffman,
                    name,
                };
            }
        }
        *work += before - rest.len();
        // A string that is complete ends its part of the instruction.
        // The decode of the last piece of a Huffman string checked its end.
        if let Step::String { left: 0, name, .. } = reader.step {
            match name {
                None => reader.step = Step::Length { name: reader.staged },
                Some(name) => {
                    // The checks of each piece keep the entry in the capacity.
                    if !self.table.adopt(name, reader.staged - name) {
                        return Err(StreamError::Memory);
                    }
                    reader.step = Step::Start;
                }
            }
        }
        Ok(())
    }

    /// Decodes one complete field section of `stream`, the payload of a HEADERS frame, into
    /// `lines`.
    ///
    /// Gives the lines of the section, or an error. The block borrows `lines`. A section whose
    /// lines are larger than `list_bytes` gives [`DecodeError::TooLarge`]. A section that names
    /// entries that did not arrive gives [`DecodeError::Blocked`], and the stream waits.
    ///
    /// After a section with references to the dynamic table, the decoder writes its Section
    /// Acknowledgment into `out` (RFC 9204, section 4.4.1). A section that needs one refuses
    /// with [`DecodeError::Full`] when `out` has no room for it.
    pub fn decode<'l, B: BufferMut>(
        &mut self,
        stream: u64,
        section: &[u8],
        lines: &'l mut Lines,
        out: &mut WriteLoan<B>,
    ) -> Result<Block<'l>, DecodeError> {
        let previous = self.blocked.iter().position(|&(id, _)| id == stream);
        self.decode_section(stream, section, lines, out, previous)
    }

    /// HTTP supplies a fresh section or one already removed by `unblocked`.
    pub(crate) fn decode_section<'l, B: BufferMut>(
        &mut self,
        stream: u64,
        section: &[u8],
        lines: &'l mut Lines,
        out: &mut WriteLoan<B>,
        previous: Option<usize>,
    ) -> Result<Block<'l>, DecodeError> {
        if self.failed.is_some() {
            return Err(DecodeError::Malformed);
        }
        let lines = &mut lines.0;
        if lines.out.len() < self.limits.list_bytes || lines.count < self.limits.list_bytes / OVERHEAD {
            return Err(DecodeError::Misuse);
        }
        let mut rest = section;
        let (required, base) = self.prefix(&mut rest).ok_or(DecodeError::Malformed)?;
        if required > self.table.inserted {
            if previous.is_some() {
                return Err(DecodeError::Blocked);
            }
            if self.blocked.len() >= self.limits.blocked_streams {
                return Err(DecodeError::TooManyBlocked);
            }
            // The list has the capacity of the limit, so this push does not allocate.
            self.blocked.push((stream, required));
            return Err(DecodeError::Blocked);
        }
        let needed = if required > 0 { integer::len(stream, 7) } else { 0 };
        let available = free(out);
        if needed > available {
            return Err(DecodeError::Full(Full { needed, available }));
        }
        if let Some(i) = previous {
            self.remove_blocked(i);
        }
        let result = self.lines(rest, required, base, lines);
        if result == Err(DecodeError::Malformed) {
            return Err(DecodeError::Malformed);
        }
        if required > 0 {
            put(out, stream, 7, 0x80);
            self.known = self.known.max(required);
        }
        self.increment(out);
        result.map(|()| lines.block())
    }

    /// Reads the prefix of a field section (RFC 9204, section 4.5.1), and gives its Required
    /// Insert Count and its Base. Gives `None` for a prefix that a conformant encoder cannot
    /// make.
    fn prefix(&self, rest: &mut &[u8]) -> Option<(u64, u64)> {
        let (encoded, used) = integer::decode(rest, 8)?;
        *rest = &rest[used..];
        let negative = rest.first()? & 0x80 != 0;
        let (delta, used) = integer::decode(rest, 7)?;
        *rest = &rest[used..];
        // The algorithm of RFC 9204, section 4.5.1.1.
        let required = if encoded == 0 {
            0
        } else {
            let entries = (self.limits.table_bytes / OVERHEAD) as u64;
            let range = 2 * entries;
            if encoded > range {
                return None;
            }
            let most = self.table.inserted.checked_add(entries)?;
            let mut required = (most / range * range).checked_add(encoded - 1)?;
            if required > most {
                if required <= range {
                    return None;
                }
                required -= range;
            }
            if required == 0 {
                return None;
            }
            required
        };
        // A Base below zero is invalid (RFC 9204, section 4.5.1.2).
        let base = if negative {
            required.checked_sub(delta)?.checked_sub(1)?
        } else {
            required.checked_add(delta)?
        };
        Some((required, base))
    }

    /// Decodes the lines of a section after its prefix into `lines`.
    fn lines(&self, mut rest: &[u8], required: u64, base: u64, lines: &mut hpack::Lines) -> Result<(), DecodeError> {
        let mut buffer = Buffer {
            out: &mut lines.out,
            len: 0,
            lines: &mut lines.spans,
            list: 0,
            list_bytes: self.limits.list_bytes,
            work: 0,
            // A section copies at most `room` bytes, so its work needs no other limit.
            limit: usize::MAX,
        };
        buffer.lines.clear();
        let mut too_large = false;
        // One more than the largest absolute index of a reference.
        let mut needed = 0;
        while let Some(&byte) = rest.first() {
            if byte >= 0x80 {
                // An indexed field line (RFC 9204, section 4.5.2): a static entry needs no copy,
                // and the name and the value of a dynamic entry copy as one string.
                let (index, used) = integer::decode(rest, 6).ok_or(DecodeError::Malformed)?;
                rest = &rest[used..];
                let texts = if byte & 0x40 != 0 {
                    let texts = usize::try_from(index).ok().and_then(|index| QPACK_TEXTS.get(index));
                    Some(*texts.ok_or(DecodeError::Malformed)?)
                } else {
                    let absolute = base
                        .checked_sub(index)
                        .and_then(|index| index.checked_sub(1))
                        .filter(|&absolute| absolute < required)
                        .ok_or(DecodeError::Malformed)?;
                    needed = needed.max(absolute + 1);
                    let entry = self.table.line(absolute).ok_or(DecodeError::Malformed)?;
                    if too_large {
                        continue;
                    }
                    buffer.entry(entry).map_err(|_| DecodeError::Malformed)?
                };
                too_large = too_large || !buffer.emit(texts, false);
                continue;
            }
            let (line, index) = self.representation(&mut rest, required, base)?;
            if let Some(index) = index {
                needed = needed.max(index + 1);
            }
            // After the list is too large, a line needs no bytes. The decoder still checks its
            // Huffman strings.
            let room = if too_large { 0 } else { buffer.out.len() - buffer.len };
            let texts = buffer.stage(&line, room).map_err(|_| DecodeError::Malformed)?;
            too_large = too_large || !buffer.emit(texts, line.never_indexed);
        }
        // The Required Insert Count is one more than the largest reference (RFC 9204, section
        // 2.1.2). A larger count is an error too, selected on 2026-11-18 (section 2.2.1 permits
        // it): a conformant encoder never sends one.
        if needed != required {
            return Err(DecodeError::Malformed);
        }
        if too_large { Err(DecodeError::TooLarge) } else { Ok(()) }
    }

    /// Reads one field line representation (RFC 9204, section 4.5) from the start of `rest`, and
    /// gives the absolute index of its reference to the dynamic table. An indexed field line
    /// takes the path of [`lines`](Self::lines).
    #[inline(always)]
    fn representation<'r, 'b: 'r>(
        &'r self,
        rest: &mut &'b [u8],
        required: u64,
        base: u64,
    ) -> Result<(Representation<'r>, Option<u64>), DecodeError> {
        let byte = rest.first().copied().ok_or(DecodeError::Malformed)?;
        // The prefix of the index, the flag of the static table, and the never-indexed flag.
        let (prefix, table, never_indexed) = match byte {
            0x40.. => (4, byte & 0x10, byte & 0x20 != 0),
            0x20.. => (3, 0, byte & 0x10 != 0),
            0x10.. => (4, 0, false),
            _ => (3, 0, byte & 0x08 != 0),
        };
        if (0x20..0x40).contains(&byte) {
            // Literal Field Line with Literal Name (RFC 9204, section 4.5.6).
            let name = string(rest, 3).ok_or(DecodeError::Malformed)?;
            let value = string(rest, 7).ok_or(DecodeError::Malformed)?;
            return Ok((
                Representation {
                    name,
                    value,
                    insert: false,
                    never_indexed,
                },
                None,
            ));
        }
        let (index, used) = integer::decode(rest, prefix).ok_or(DecodeError::Malformed)?;
        *rest = &rest[used..];
        let (name, value, reference) = if table != 0 {
            let &(name, value) = usize::try_from(index)
                .ok()
                .and_then(|index| QPACK_TEXTS.get(index))
                .ok_or(DecodeError::Malformed)?;
            (Part::Static(name), Part::Static(value), None)
        } else {
            // A relative index counts down from the Base, and a post-Base index counts up from it.
            let absolute = if byte >= 0x40 {
                base.checked_sub(index).and_then(|index| index.checked_sub(1))
            } else {
                base.checked_add(index)
            }
            .filter(|&absolute| absolute < required)
            .ok_or(DecodeError::Malformed)?;
            let (name, value) = self.table.get(absolute).ok_or(DecodeError::Malformed)?;
            (Part::Plain(name), Part::Plain(value), Some(absolute))
        };
        let value = if !(0x10..0x40).contains(&byte) {
            string(rest, 7).ok_or(DecodeError::Malformed)?
        } else {
            value
        };
        Ok((
            Representation {
                name,
                value,
                insert: false,
                never_indexed,
            },
            reference,
        ))
    }

    /// Gives one stream whose field section can now decode, and forgets that it waits. Call it
    /// after [`receive`](Self::receive) until it gives `None`, and decode the section of each
    /// stream.
    pub fn unblocked(&mut self) -> Option<u64> {
        while let Some(&(_, required)) = self.blocked.get(self.examined) {
            if required <= self.table.inserted {
                return Some(self.blocked.swap_remove(self.examined).0);
            }
            self.examined += 1;
        }
        None
    }

    /// Ends the field sections of `stream`: the stream was reset, or the caller stopped reading
    /// it before each of its sections decoded (RFC 9204, section 2.2.2.2).
    ///
    /// It writes the Stream Cancellation into `out`, so the encoder stops waiting for the
    /// acknowledgements of the stream. A decoder whose `table_bytes` is zero writes none: the
    /// encoder has no references to keep. It refuses with [`Full`], and changes nothing, when
    /// `out` has no room for the instruction.
    pub fn cancel<B: BufferMut>(&mut self, stream: u64, out: &mut WriteLoan<B>) -> Result<(), Full> {
        if self.limits.table_bytes == 0 {
            return Ok(());
        }
        let needed = integer::len(stream, 6);
        let available = free(out);
        if needed > available {
            return Err(Full { needed, available });
        }
        if let Some(i) = self.blocked.iter().position(|&(id, _)| id == stream) {
            self.remove_blocked(i);
        }
        put(out, stream, 6, 0x40);
        self.increment(out);
        Ok(())
    }

    fn remove_blocked(&mut self, at: usize) {
        self.blocked.swap_remove(at);
        self.examined = self.examined.min(at);
    }

    /// Writes an Insert Count Increment for the entries that the encoder does not know of yet
    /// (RFC 9204, section 4.4.3), when `out` has room for it.
    fn increment<B: BufferMut>(&mut self, out: &mut WriteLoan<B>) {
        let increment = self.table.inserted - self.known;
        if increment > 0 && integer::len(increment, 6) <= free(out) {
            put(out, increment, 6, 0x00);
            self.known = self.table.inserted;
        }
    }
}

impl Reader {
    /// Starts a string of `left` bytes, the name when `name` is `None`.
    fn start(&mut self, left: usize, huffman: bool, name: Option<usize>) {
        self.huffman = Partial::default();
        self.step = Step::String { left, huffman, name };
    }
}

impl Lines {
    /// Makes the lines for a decoder with `limits`: a buffer of `list_bytes`, and the positions of
    /// at most `list_bytes / 32` lines. It charges them to `budget` before it allocates, and
    /// refuses with [`Kind::Overload`], with no allocation, when the budget cannot pay or
    /// `list_bytes` is 2 GiB or more.
    pub fn new(limits: Limits, budget: &Budget) -> Result<Self, Error> {
        hpack::Lines::with_room(limits.list_bytes, limits.list_bytes / OVERHEAD, budget).map(Self)
    }
}

impl fmt::Debug for Decoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Decoder")
            .field("limits", &self.limits)
            .field("inserted", &self.table.inserted)
            .field("entries", &self.table.ring.len())
            .field("blocked", &self.blocked.len())
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}
