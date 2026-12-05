//! The Huffman code of RFC 7541, Appendix B, for string literals. QPACK uses the same code
//! (RFC 9204, section 4.1.2).
//!
//! The decoder reads 14 bits at a time through a table, which gives one or two bytes. A longer
//! code and the end of a piece use a search of the code lengths. The code is canonical: in the
//! order of length and then symbol, each code is the next value. Thus the search needs only the
//! limit of the codes of each length. The compiler makes both tables from [`CODES`].

/// The code of each symbol, aligned to its least significant bit, and its length in bits: the
/// bytes 0 to 255, and then EOS (256). The rows are the rows of RFC 7541, Appendix B, which a
/// script took from the text of the RFC.
pub(crate) const CODES: [(u32, u8); 257] = [
    (0x1ff8, 13),
    (0x7fffd8, 23),
    (0xfffffe2, 28),
    (0xfffffe3, 28),
    (0xfffffe4, 28),
    (0xfffffe5, 28),
    (0xfffffe6, 28),
    (0xfffffe7, 28),
    (0xfffffe8, 28),
    (0xffffea, 24),
    (0x3ffffffc, 30),
    (0xfffffe9, 28),
    (0xfffffea, 28),
    (0x3ffffffd, 30),
    (0xfffffeb, 28),
    (0xfffffec, 28),
    (0xfffffed, 28),
    (0xfffffee, 28),
    (0xfffffef, 28),
    (0xffffff0, 28),
    (0xffffff1, 28),
    (0xffffff2, 28),
    (0x3ffffffe, 30),
    (0xffffff3, 28),
    (0xffffff4, 28),
    (0xffffff5, 28),
    (0xffffff6, 28),
    (0xffffff7, 28),
    (0xffffff8, 28),
    (0xffffff9, 28),
    (0xffffffa, 28),
    (0xffffffb, 28),
    (0x14, 6),
    (0x3f8, 10),
    (0x3f9, 10),
    (0xffa, 12),
    (0x1ff9, 13),
    (0x15, 6),
    (0xf8, 8),
    (0x7fa, 11),
    (0x3fa, 10),
    (0x3fb, 10),
    (0xf9, 8),
    (0x7fb, 11),
    (0xfa, 8),
    (0x16, 6),
    (0x17, 6),
    (0x18, 6),
    (0x0, 5),
    (0x1, 5),
    (0x2, 5),
    (0x19, 6),
    (0x1a, 6),
    (0x1b, 6),
    (0x1c, 6),
    (0x1d, 6),
    (0x1e, 6),
    (0x1f, 6),
    (0x5c, 7),
    (0xfb, 8),
    (0x7ffc, 15),
    (0x20, 6),
    (0xffb, 12),
    (0x3fc, 10),
    (0x1ffa, 13),
    (0x21, 6),
    (0x5d, 7),
    (0x5e, 7),
    (0x5f, 7),
    (0x60, 7),
    (0x61, 7),
    (0x62, 7),
    (0x63, 7),
    (0x64, 7),
    (0x65, 7),
    (0x66, 7),
    (0x67, 7),
    (0x68, 7),
    (0x69, 7),
    (0x6a, 7),
    (0x6b, 7),
    (0x6c, 7),
    (0x6d, 7),
    (0x6e, 7),
    (0x6f, 7),
    (0x70, 7),
    (0x71, 7),
    (0x72, 7),
    (0xfc, 8),
    (0x73, 7),
    (0xfd, 8),
    (0x1ffb, 13),
    (0x7fff0, 19),
    (0x1ffc, 13),
    (0x3ffc, 14),
    (0x22, 6),
    (0x7ffd, 15),
    (0x3, 5),
    (0x23, 6),
    (0x4, 5),
    (0x24, 6),
    (0x5, 5),
    (0x25, 6),
    (0x26, 6),
    (0x27, 6),
    (0x6, 5),
    (0x74, 7),
    (0x75, 7),
    (0x28, 6),
    (0x29, 6),
    (0x2a, 6),
    (0x7, 5),
    (0x2b, 6),
    (0x76, 7),
    (0x2c, 6),
    (0x8, 5),
    (0x9, 5),
    (0x2d, 6),
    (0x77, 7),
    (0x78, 7),
    (0x79, 7),
    (0x7a, 7),
    (0x7b, 7),
    (0x7ffe, 15),
    (0x7fc, 11),
    (0x3ffd, 14),
    (0x1ffd, 13),
    (0xffffffc, 28),
    (0xfffe6, 20),
    (0x3fffd2, 22),
    (0xfffe7, 20),
    (0xfffe8, 20),
    (0x3fffd3, 22),
    (0x3fffd4, 22),
    (0x3fffd5, 22),
    (0x7fffd9, 23),
    (0x3fffd6, 22),
    (0x7fffda, 23),
    (0x7fffdb, 23),
    (0x7fffdc, 23),
    (0x7fffdd, 23),
    (0x7fffde, 23),
    (0xffffeb, 24),
    (0x7fffdf, 23),
    (0xffffec, 24),
    (0xffffed, 24),
    (0x3fffd7, 22),
    (0x7fffe0, 23),
    (0xffffee, 24),
    (0x7fffe1, 23),
    (0x7fffe2, 23),
    (0x7fffe3, 23),
    (0x7fffe4, 23),
    (0x1fffdc, 21),
    (0x3fffd8, 22),
    (0x7fffe5, 23),
    (0x3fffd9, 22),
    (0x7fffe6, 23),
    (0x7fffe7, 23),
    (0xffffef, 24),
    (0x3fffda, 22),
    (0x1fffdd, 21),
    (0xfffe9, 20),
    (0x3fffdb, 22),
    (0x3fffdc, 22),
    (0x7fffe8, 23),
    (0x7fffe9, 23),
    (0x1fffde, 21),
    (0x7fffea, 23),
    (0x3fffdd, 22),
    (0x3fffde, 22),
    (0xfffff0, 24),
    (0x1fffdf, 21),
    (0x3fffdf, 22),
    (0x7fffeb, 23),
    (0x7fffec, 23),
    (0x1fffe0, 21),
    (0x1fffe1, 21),
    (0x3fffe0, 22),
    (0x1fffe2, 21),
    (0x7fffed, 23),
    (0x3fffe1, 22),
    (0x7fffee, 23),
    (0x7fffef, 23),
    (0xfffea, 20),
    (0x3fffe2, 22),
    (0x3fffe3, 22),
    (0x3fffe4, 22),
    (0x7ffff0, 23),
    (0x3fffe5, 22),
    (0x3fffe6, 22),
    (0x7ffff1, 23),
    (0x3ffffe0, 26),
    (0x3ffffe1, 26),
    (0xfffeb, 20),
    (0x7fff1, 19),
    (0x3fffe7, 22),
    (0x7ffff2, 23),
    (0x3fffe8, 22),
    (0x1ffffec, 25),
    (0x3ffffe2, 26),
    (0x3ffffe3, 26),
    (0x3ffffe4, 26),
    (0x7ffffde, 27),
    (0x7ffffdf, 27),
    (0x3ffffe5, 26),
    (0xfffff1, 24),
    (0x1ffffed, 25),
    (0x7fff2, 19),
    (0x1fffe3, 21),
    (0x3ffffe6, 26),
    (0x7ffffe0, 27),
    (0x7ffffe1, 27),
    (0x3ffffe7, 26),
    (0x7ffffe2, 27),
    (0xfffff2, 24),
    (0x1fffe4, 21),
    (0x1fffe5, 21),
    (0x3ffffe8, 26),
    (0x3ffffe9, 26),
    (0xffffffd, 28),
    (0x7ffffe3, 27),
    (0x7ffffe4, 27),
    (0x7ffffe5, 27),
    (0xfffec, 20),
    (0xfffff3, 24),
    (0xfffed, 20),
    (0x1fffe6, 21),
    (0x3fffe9, 22),
    (0x1fffe7, 21),
    (0x1fffe8, 21),
    (0x7ffff3, 23),
    (0x3fffea, 22),
    (0x3fffeb, 22),
    (0x1ffffee, 25),
    (0x1ffffef, 25),
    (0xfffff4, 24),
    (0xfffff5, 24),
    (0x3ffffea, 26),
    (0x7ffff4, 23),
    (0x3ffffeb, 26),
    (0x7ffffe6, 27),
    (0x3ffffec, 26),
    (0x3ffffed, 26),
    (0x7ffffe7, 27),
    (0x7ffffe8, 27),
    (0x7ffffe9, 27),
    (0x7ffffea, 27),
    (0x7ffffeb, 27),
    (0xffffffe, 28),
    (0x7ffffec, 27),
    (0x7ffffed, 27),
    (0x7ffffee, 27),
    (0x7ffffef, 27),
    (0x7fffff0, 27),
    (0x3ffffee, 26),
    (0x3fffffff, 30),
];

/// The longest code, in bits.
const LONGEST: usize = 30;

/// The symbol of EOS, which no string holds.
const EOS: u16 = 256;

/// The bits of each lookup in [`Tables::used`]. Most strings use codes of 5 to 8 bits, so one
/// lookup gives two bytes for most windows. 14 bits, not 12, also take the codes of 13 and 14
/// bits with no search: Huffman `long` took about 0.8 of the time on Graviton4, Granite Rapids, and
/// the M1 Pro, and no case took more (N230).
const FAST_BITS: usize = 14;

// A round of four lookups follows a refill of at least 56 bits.
const _: () = assert!(4 * FAST_BITS <= 56);

/// Each code longer than [`FAST_BITS`] starts with 13 one bits, and no shorter code does. The
/// count of its leading one bits and the [`AFTER`] bits after its first zero name it, so one
/// lookup in [`LONG_LEN`] decodes it. EOS alone has [`LONGEST`] one bits.
const LONG_ONES: usize = 13;

/// The bits of a long code after its first zero that [`LONG_LEN`] reads.
const AFTER: usize = 5;

/// The bits that start each code longer than [`FAST_BITS`], and no other code.
const LONG: u64 = !(u64::MAX >> LONG_ONES);

/// The entries of [`LONG_LEN`]: 32 for each count of leading one bits below [`LONGEST`].
/// The counts below [`LONG_ONES`] have no code, but their entries keep the index a sum with no
/// subtraction, which the chain of each long code would wait for.
const LONG_ENTRIES: usize = LONGEST << AFTER;

/// The most long codes that one [`Chain::long`] decodes: its room holds 8 bytes.
const LONG_RUN: usize = 8;

/// The decode tables, which the compiler makes from [`CODES`]. On a 64-bit target, `used` is
/// 16,384 bytes and `bytes` 32,768. `used` is first: each lookup waits for its load, and at the
/// address of the tables the load needs no addition.
#[repr(C)]
struct Tables {
    /// For each window of [`FAST_BITS`] bits: the bits of its first one or two codes, or `u8::MAX`
    /// when the first code is longer than the window.
    used: [u8; 1 << FAST_BITS],
    /// The bytes of these codes, the first in the low byte. The high byte is zero for no second
    /// code: the code of zero is longer than the window.
    bytes: [u16; 1 << FAST_BITS],
}

static TABLES: Tables = tables();

/// For each count of leading one bits of a long code other than EOS, from [`LONG_ONES`], and each
/// value of the [`AFTER`] bits after its first zero: the length of the code, and its byte. Each
/// is a static of its own, so the next code waits for one byte load with no addition or mask.
const LONG_TABLES: [[u8; LONG_ENTRIES]; 2] = long_tables();
static LONG_LEN: [u8; LONG_ENTRIES] = LONG_TABLES[0];
static LONG_BYTE: [u8; LONG_ENTRIES] = LONG_TABLES[1];

/// The canonical code of [`CODES`] (RFC 7541, section 5.2), from which [`tables`] makes the
/// decode tables.
struct Canonical {
    /// The symbols in the order of their codes.
    symbols: [u16; 257],
    /// The first code of each length.
    first: [u32; LONGEST + 1],
    /// The position in `symbols` of the first symbol of each length.
    start: [usize; LONGEST + 1],
    /// The end of the codes of each length, aligned to bit 31: a window of 32 bits that is less
    /// than it starts with a code of this length or a shorter one.
    end: [u64; LONGEST + 1],
}

impl Canonical {
    #[expect(clippy::cast_possible_truncation, reason = "a symbol is at most 256")]
    const fn new() -> Self {
        let mut count = [0_u32; LONGEST + 1];
        let mut symbol = 0;
        while symbol < CODES.len() {
            count[CODES[symbol].1 as usize] += 1;
            symbol += 1;
        }
        let mut canonical = Self {
            symbols: [0; 257],
            first: [0; LONGEST + 1],
            start: [0; LONGEST + 1],
            end: [0; LONGEST + 1],
        };
        let (mut code, mut position, mut len) = (0_u32, 0, 1);
        while len <= LONGEST {
            canonical.first[len] = code;
            canonical.start[len] = position;
            canonical.end[len] = ((code + count[len]) as u64) << (32 - len);
            position += count[len] as usize;
            code = (code + count[len]) << 1;
            len += 1;
        }
        let mut next = canonical.start;
        symbol = 0;
        while symbol < CODES.len() {
            let len = CODES[symbol].1 as usize;
            canonical.symbols[next[len]] = symbol as u16;
            next[len] += 1;
            symbol += 1;
        }
        canonical
    }

    /// The symbol and the length of the code at the start of `window`.
    const fn code(&self, window: u32) -> (u16, usize) {
        let mut len = 1;
        while window as u64 >= self.end[len] {
            len += 1;
        }
        let index = self.start[len] + ((window >> (32 - len)) - self.first[len]) as usize;
        (self.symbols[index], len)
    }
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "a symbol is at most 256, and a length at most 14"
)]
const fn tables() -> Tables {
    let canonical = Canonical::new();
    let mut tables = Tables {
        used: [0; 1 << FAST_BITS],
        bytes: [0; 1 << FAST_BITS],
    };
    let mut index = 0;
    while index < tables.used.len() {
        let window = (index as u32) << (32 - FAST_BITS);
        let (symbol, len) = canonical.code(window);
        let (second, more) = canonical.code(window << len);
        (tables.used[index], tables.bytes[index]) = if len > FAST_BITS {
            (u8::MAX, 0)
        } else if len + more > FAST_BITS {
            (len as u8, symbol)
        } else {
            ((len + more) as u8, symbol | second << 8)
        };
        index += 1;
    }
    tables
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "a length is at most 30, and a long symbol a byte"
)]
const fn long_tables() -> [[u8; LONG_ENTRIES]; 2] {
    let canonical = Canonical::new();
    let mut tables = [[0; LONG_ENTRIES]; 2];
    let mut index = LONG_ONES << AFTER;
    while index < LONG_ENTRIES {
        // The leading one bits, a zero, and the AFTER bits of the index. They are past bit 31 for
        // 29 one bits, which only codes of 30 bits have.
        let ones = index >> AFTER;
        let after = (index & ((1 << AFTER) - 1)) as u64;
        let bits = !(u64::MAX >> ones) | after << (58 - ones);
        let (symbol, len) = canonical.code((bits >> 32) as u32);
        // A long byte, and the bits of the index hold all of its code, so the entry names it.
        assert!(len > FAST_BITS && len <= ones + 1 + AFTER && symbol < 256);
        (tables[0][index], tables[1][index]) = (len as u8, symbol as u8);
        index += 1;
    }
    tables
}

/// The index in [`LONG_LEN`] and [`LONG_BYTE`] of the long code at the start of
/// `acc`, which starts with [`LONG_ONES`] one bits, or `None` for EOS. Each long code waits for
/// the one before it: it starts after the length of that code.
#[inline(always)]
fn long_code(acc: u64) -> Option<usize> {
    // The count of leading one bits, at most LONGEST: the padding after EOS can add more. The one
    // bit under them ends the count with no compare.
    let ones = (!acc | 1 << (63 - LONGEST)).leading_zeros() as usize;
    if ones == LONGEST {
        return None;
    }
    // The zero after them and the AFTER bits after it.
    let after = (acc << (ones & 63)) >> (63 - AFTER);
    // The caller gives at least LONG_ONES one bits, so the entry holds a code.
    Some((ones << AFTER) + after as usize)
}

/// A Huffman string that RFC 7541, section 5.2, forbids: it holds EOS, or its padding is longer
/// than 7 bits or has a zero bit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Invalid;

/// Why a Huffman decode stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    /// The string breaks RFC 7541, section 5.2.
    Invalid,
    /// The output did not take the decoded bytes: the memory for them is not available.
    Memory,
}

/// Where a decode puts its bytes: a slice, or the ring of a table.
pub(crate) trait Output {
    /// The bytes that the output holds.
    fn filled(&self) -> usize;

    /// Appends `bytes`. Gives `false` when the memory for them is not available.
    fn add(&mut self, bytes: &[u8]) -> bool;

    /// The free room after the bytes, when it holds `len` bytes with no allocation: a decode can
    /// write there, and then [`advance`](Self::advance).
    fn space(&mut self, len: usize) -> Option<&mut [u8]>;

    /// Takes the first `len` bytes of the last [`space`](Self::space) as bytes of the output.
    fn advance(&mut self, len: usize);
}

/// Copies `from` into `to`, of the same length, with no call to `memcpy`. A string of at most 32
/// bytes copies in two loads and two stores that overlap. A longer string copies in steps of 32
/// bytes, and then its last 32 bytes.
// Here, not in `table` next to `same`, because the rival harness compiles this file alone.
#[inline(always)]
pub(crate) fn put(to: &mut [u8], from: &[u8]) {
    assert_eq!(to.len(), from.len(), "the caller gives equal lengths");
    let len = from.len();
    if let Some(last) = from.last_chunk::<32>() {
        let (steps, _) = from.as_chunks::<32>();
        let (places, _) = to.as_chunks_mut::<32>();
        for (place, step) in places.iter_mut().zip(steps) {
            *place = *step;
        }
        to[len - 32..].copy_from_slice(last);
    } else if let (Some(front), Some(back)) = (from.first_chunk::<16>(), from.last_chunk::<16>()) {
        to[..16].copy_from_slice(front);
        to[len - 16..].copy_from_slice(back);
    } else if let (Some(front), Some(back)) = (from.first_chunk::<8>(), from.last_chunk::<8>()) {
        to[..8].copy_from_slice(front);
        to[len - 8..].copy_from_slice(back);
    } else if let (Some(front), Some(back)) = (from.first_chunk::<4>(), from.last_chunk::<4>()) {
        to[..4].copy_from_slice(front);
        to[len - 4..].copy_from_slice(back);
    } else if len > 0 {
        (to[0], to[len / 2], to[len - 1]) = (from[0], from[len / 2], from[len - 1]);
    }
}

/// A slice and the bytes that fill its start.
struct Fill<'a> {
    out: &'a mut [u8],
    len: usize,
}

/// A slice takes the bytes of a decode whose `limit` is its length.
impl Output for Fill<'_> {
    fn filled(&self) -> usize {
        self.len
    }

    #[inline(always)]
    fn add(&mut self, bytes: &[u8]) -> bool {
        put(&mut self.out[self.len..self.len + bytes.len()], bytes);
        self.len += bytes.len();
        true
    }

    fn space(&mut self, len: usize) -> Option<&mut [u8]> {
        self.out.get_mut(self.len..).filter(|space| space.len() >= len)
    }

    fn advance(&mut self, len: usize) {
        self.len += len;
    }
}

impl From<Invalid> for Refused {
    fn from(Invalid: Invalid) -> Self {
        Self::Invalid
    }
}

/// Decodes the Huffman string `code` to its end, and gives the number of decoded bytes.
///
/// It writes the decoded bytes that fit in `out` to its start, so the caller can check a string
/// longer than its space.
// Out of line, as the loop was before it took a generic output: inline, the loop changed the
// decode loop of its caller, which cost up to 11% of the cycles of an HPACK decode (N227).
#[inline(never)]
pub(crate) fn decode(code: &[u8], out: &mut [u8]) -> Result<usize, Refused> {
    let limit = out.len();
    Partial::default().decode(code, &mut Fill { out, len: 0 }, limit, true)
}

/// A Huffman string that arrives in pieces: the bits of the last piece after its last complete
/// code. QPACK reads the strings of the encoder stream in the pieces that the transport gives.
#[derive(Clone, Copy, Default)]
pub(crate) struct Partial {
    /// The top `bits` bits are the bits to decode, and the bits under them are zero.
    acc: u64,
    bits: usize,
}

impl Partial {
    /// Decodes each code that `code` completes after the bits of the earlier pieces, and gives
    /// the number of decoded bytes. It keeps the bits after the last complete code for the next
    /// piece.
    ///
    /// It appends the decoded bytes to `out` only while `out` holds fewer than `limit` bytes. When
    /// the free room of `out` holds each byte that the piece can give, and 8 more, the codes go
    /// there. Else it holds up to 128 decoded bytes before it appends them, and it checks each
    /// code, and the end of the string when the piece `ends` it, before it appends the bytes
    /// before them. So a string that breaks RFC 7541 writes only free room, and allocates nothing.
    pub(crate) fn decode(
        &mut self,
        code: &[u8],
        out: &mut impl Output,
        limit: usize,
        ends: bool,
    ) -> Result<usize, Refused> {
        let mut chain = Chain::new(code, self.acc, self.bits);
        // Each code has at least 5 bits, and a round stores 8 bytes.
        let most = (self.bits + 8 * code.len()) / 5;
        if out.filled() + most <= limit
            && let Some(space) = out.space(most + 8)
        {
            let mut len = 0;
            while chain.round(space, &mut len) || chain.long(space, &mut len) || chain.step(space, &mut len)? {}
            (self.acc, self.bits) = (chain.acc, chain.bits);
            if ends {
                self.finish()?;
            }
            out.advance(len);
            return Ok(len);
        }
        let (mut held, mut len, mut decoded, mut end) = ([0; HELD], 0, 0, Ok(true));
        while let Ok(true) = end {
            while len <= HELD - 8 && chain.round(&mut held, &mut len) {}
            if len > HELD - 8 {
                decoded += append(out, &held[..len], limit)?;
                len = 0;
                continue;
            }
            if !chain.long(&mut held, &mut len) {
                end = chain.step(&mut held, &mut len);
            }
        }
        end?;
        (self.acc, self.bits) = (chain.acc, chain.bits);
        if ends {
            self.finish()?;
        }
        decoded += append(out, &held[..len], limit)?;
        Ok(decoded)
    }

    /// Checks the end of the string: the bits after the last code are the padding, at most 7
    /// bits, all of them one (RFC 7541, section 5.2).
    fn finish(self) -> Result<(), Invalid> {
        if self.bits < 8 && self.acc.leading_ones() as usize >= self.bits {
            Ok(())
        } else {
            Err(Invalid)
        }
    }
}

/// The decoded bytes that wait for one copy to `out`. A typical value fits in one copy.
const HELD: usize = 128;

/// A position in a piece: the next bits, and the bytes after them.
struct Chain<'a> {
    /// The top `bits` bits are the next bits. The bits under them are zero, or the next bits of
    /// `rest`.
    acc: u64,
    bits: usize,
    rest: &'a [u8],
    /// The last eight bytes of the piece, which end at the end of `rest`.
    last: u64,
}

// Each step is inline in each instance of the decode loop: an instance for another output can be
// in another codegen unit, where a step as a call cost up to 19% of the cycles of a decode (N227).
// `bits` is at most 63, and a shift removes at most `bits` bits, so each count is less than 64.
// The mask `& 63` changes no count: it only removes the check of overflow from each lookup, which
// a shift of AArch64 and x86_64 makes itself.
impl<'a> Chain<'a> {
    /// The position at the start of the piece `code`, after the bits `acc` and `bits` of the
    /// earlier pieces.
    #[inline(always)]
    fn new(code: &'a [u8], acc: u64, bits: usize) -> Self {
        // The last eight bytes of the piece, with zero bytes before a shorter piece.
        let last = code.last_chunk().copied().unwrap_or_else(|| {
            let mut last = [0; 8];
            last[8 - code.len()..].copy_from_slice(code);
            last
        });
        Self {
            acc,
            bits,
            rest: code,
            last: u64::from_be_bytes(last),
        }
    }

    /// Gives at least 56 bits, or all bits of the piece, with no branch on the number of bytes.
    #[inline(always)]
    fn refill(&mut self) {
        let next = match self.rest.first_chunk() {
            Some(next) => u64::from_be_bytes(*next),
            None if self.rest.is_empty() => return,
            None => self.last << (64 - 8 * self.rest.len()),
        };
        // The bits after the last whole byte enter `acc` again at the next refill.
        self.acc |= next >> (self.bits & 63);
        let whole = ((63 - self.bits) / 8).min(self.rest.len());
        self.rest = &self.rest[whole..];
        self.bits += 8 * whole;
    }

    /// Decodes four lookups after a refill, which gives 4 × 14 bits before the end of the piece.
    /// Gives false, maybe after some of the lookups, for a code longer than [`FAST_BITS`] or a
    /// code past the end of the bits.
    #[inline(always)]
    fn round(&mut self, held: &mut [u8], len: &mut usize) -> bool {
        self.refill();
        // Each lookup stores both bytes of its entry, and the next one starts after its bytes. Four
        // lookups give at most 8 bytes, so one check of the room covers each store.
        let room = &mut held[*len..*len + 8];
        let (mut count, mut fast) = (0, true);
        for _ in 0..4 {
            let index = (self.acc >> (64 - FAST_BITS)) as usize;
            let (used, pair) = (TABLES.used[index], TABLES.bytes[index]);
            if usize::from(used) > self.bits {
                fast = false;
                break;
            }
            room[count..count + 2].copy_from_slice(&pair.to_le_bytes());
            count += 1 + usize::from(pair > 0xff);
            self.acc <<= used & 63;
            self.bits -= usize::from(used);
        }
        *len += count;
        fast
    }

    /// Decodes up to [`LONG_RUN`] codes longer than [`FAST_BITS`] in a row, as a string of octets
    /// has them, each with one lookup in [`LONG_LEN`]. Gives false when it decodes no code:
    /// the next code is not long, it is EOS, or its bits can pass the end of the piece. Then
    /// [`step`](Self::step) decodes it.
    #[inline(always)]
    fn long(&mut self, held: &mut [u8], len: &mut usize) -> bool {
        // The bits under `bits` are zero or the next bits, so a long code at the top is a real one.
        // The end of each string comes here, and it costs one compare.
        if self.acc < LONG {
            return false;
        }
        let room = &mut held[*len..*len + LONG_RUN];
        let mut count = 0;
        while count < LONG_RUN && self.acc >= LONG {
            if self.bits < LONGEST {
                self.refill();
                if self.bits < LONGEST {
                    break;
                }
            }
            let Some(code) = long_code(self.acc) else { break };
            let used = LONG_LEN[code];
            room[count] = LONG_BYTE[code];
            count += 1;
            // A length is at most 30, and the shift takes it with no mask.
            self.acc = self.acc.wrapping_shl(u32::from(used));
            self.bits -= usize::from(used);
        }
        *len += count;
        count > 0
    }

    /// Decodes one or two codes: a long code that [`long`](Self::long) leaves, or the codes at the
    /// end of the piece. Gives false at the end of the piece. `held` has room for two bytes after
    /// `len`.
    #[inline(always)]
    fn step(&mut self, held: &mut [u8], len: &mut usize) -> Result<bool, Invalid> {
        // A refill leaves at least 56 bits, or no byte of the piece. Four lookups take at most 56
        // bits, so a round stops before the end of the piece only at a long code, and `long`
        // stops with fewer than LONGEST bits only after its refill took the last byte.
        assert!(
            self.bits >= LONGEST || self.rest.is_empty(),
            "a step follows a refill that leaves a code of LONGEST bits or the last bits of the piece"
        );
        let index = (self.acc >> (64 - FAST_BITS)) as usize;
        let (used, pair) = (TABLES.used[index], TABLES.bytes[index]);
        if usize::from(used) <= self.bits {
            held[*len..*len + 2].copy_from_slice(&pair.to_le_bytes());
            *len += 1 + usize::from(pair > 0xff);
            self.acc <<= used & 63;
            self.bits -= usize::from(used);
            return Ok(true);
        }
        let (symbol, used) = if used < u8::MAX {
            let first = pair & 0xff;
            (first, usize::from(CODES[usize::from(first)].1))
        } else {
            long_code(self.acc).map_or((EOS, LONGEST), |code| {
                (u16::from(LONG_BYTE[code]), usize::from(LONG_LEN[code]))
            })
        };
        // The bits continue in the next piece, or they are the padding.
        if used > self.bits {
            return Ok(false);
        }
        // Each symbol is a byte, except EOS.
        held[*len] = u8::try_from(symbol).map_err(|_| Invalid)?;
        *len += 1;
        self.acc <<= used & 63;
        self.bits -= used;
        Ok(true)
    }
}

/// Appends `held` to `out` while `out` holds fewer than `limit` bytes, and gives its length.
#[inline(always)]
fn append(out: &mut impl Output, held: &[u8], limit: usize) -> Result<usize, Refused> {
    let take = held.len().min(limit.saturating_sub(out.filled()));
    if out.add(&held[..take]) {
        Ok(held.len())
    } else {
        Err(Refused::Memory)
    }
}

/// The table of the encoder, which the compiler makes from [`CODES`]: 2,048 bytes. The entry of
/// each byte has its code from the most significant bit, and the length of the code in bits in the
/// low 8 bits. No code reaches the low 8 bits.
static ENCODE: [u64; 256] = encode_table();

const fn encode_table() -> [u64; 256] {
    let mut table = [0; 256];
    let mut byte = 0;
    while byte < 256 {
        let (code, len) = CODES[byte];
        table[byte] = (code as u64) << (64 - len as u32) | len as u64;
        byte += 1;
    }
    table
}

/// The length in bytes of the Huffman string of `bytes`, with its padding.
pub(crate) fn encoded_len(bytes: impl IntoIterator<Item = u8>) -> usize {
    let bits: u64 = bytes
        .into_iter()
        .map(|byte| u64::from(len(ENCODE[usize::from(byte)])))
        .sum();
    usize::try_from(bits.div_ceil(8)).unwrap_or(usize::MAX)
}

/// The bytes that the encoder reads in one load and joins into one code before it adds them to its
/// accumulator. Eight codes of 7 bits fill [`JOINED`]: most letters of text have 5 to 7 bits.
const GROUP: usize = 8;

/// The fewest bytes after the last group that join in the tree of a group.
const TREE: usize = 4;

/// The most bits of a group that join into one code: with the 7 bits that wait, they fill one
/// store of 8 bytes.
const JOINED: u64 = 56;

/// Joins the code of the entry `second` after the code of `first`, the entry of one byte. The code
/// of the result is right only when the two lengths are at most 56 bits together. Its low 8 bits
/// keep the length of `first` and none of `second`: the length of `second` is less than 32, and a
/// shift of 5 bits or more removes it.
#[inline(always)]
const fn join(first: u64, second: u64) -> u64 {
    // The shift uses the low 6 bits of `first`, which are its length.
    first | second.wrapping_shr(len(first))
}

cfg_select! {
    target_arch = "x86_64" => {
        /// `value`, which the compiler cannot see through. For x86_64 with AVX-512, LLVM makes
        /// the 8 table loads of a group one gather (`vpgatherqq`) and then extracts each lane: on
        /// Zen 5, the encoder then took 1.7 times the time of 8 scalar loads. An empty assembly
        /// block keeps each load scalar, and adds no instruction.
        #[inline(always)]
        #[expect(
            unsafe_code,
            reason = "the assembly block is empty: it reads and writes no memory, changes no flag, and keeps the value"
        )]
        fn opaque(mut value: u64) -> u64 {
            // SAFETY: the block holds only a comment, so it keeps `value` and changes nothing else.
            unsafe {
                core::arch::asm!("/* {0} */", inout(reg) value, options(pure, nomem, nostack, preserves_flags));
            }
            value
        }
    }
    _ => {
        /// `value`: no other target makes the loads of a group one gather.
        #[inline(always)]
        const fn opaque(value: u64) -> u64 {
            value
        }
    }
}

/// The length of the code of an entry, or of a sum of entries: its low 8 bits.
const fn len(entry: u64) -> u32 {
    (entry & 0xff) as u32
}

/// The code of the 8 entries of `group`, one after the other, from the most significant bit, and
/// its length. The code is right only when the length is at most [`JOINED`].
#[inline(always)]
fn joined([a, b, c, d, e, f, g, h]: [u64; GROUP]) -> (u64, u32) {
    // The low 8 bits of a sum of entries are the sum of their lengths: at most 8 × 30.
    let (ab, cd, ef, gh) = (
        a.wrapping_add(b),
        c.wrapping_add(d),
        e.wrapping_add(f),
        g.wrapping_add(h),
    );
    let (abcd, efgh) = (ab.wrapping_add(cd), ef.wrapping_add(gh));
    let left = join(a, b) | join(c, d).wrapping_shr(len(ab));
    let right = join(e, f) | join(g, h).wrapping_shr(len(ef));
    (
        (left | right.wrapping_shr(len(abcd))) & !0xff,
        len(abcd.wrapping_add(efgh)),
    )
}

/// The case of the letters of a string literal on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Case {
    /// The bytes as the caller gives them.
    Same,
    /// Each uppercase letter in lowercase.
    Lower,
}

impl Case {
    /// `byte` in this case.
    const fn fold(self, byte: u8) -> u8 {
        match self {
            Self::Same => byte,
            Self::Lower => byte.to_ascii_lowercase(),
        }
    }
}

/// Writes the Huffman string of `bytes` in `case`, padded with one bits to a byte (RFC 7541,
/// section 5.2), at the start of `out`, if it has at most `limit` bytes. Gives its length, or
/// `None` for a longer string. The bytes of `out` after the string can change. `limit` is at most
/// the length of `out`.
///
/// On x86_64 with AVX-512 (VBMI and VBMI2), the vector encoder writes the string. Each other CPU uses
/// [`scalar`].
pub(crate) fn encode(bytes: &[u8], case: Case, out: &mut [u8], limit: usize) -> Option<usize> {
    assert!(limit <= out.len(), "the string can fill its limit");
    // Each code has at least 5 bits: a string of 1 or 2 bytes never fits in a limit of 1 less.
    if bytes.len().saturating_mul(5).div_ceil(8) > limit {
        return None;
    }
    #[cfg(target_arch = "x86_64")]
    if bytes.len() >= VECTOR
        && let Some(features) = avx512::Features::detect()
    {
        return features.encode(bytes, case, out, limit);
    }
    // One loop for each case, with its fold inlined.
    match case {
        Case::Same => scalar(bytes, |byte| Case::Same.fold(byte), out, limit),
        Case::Lower => scalar(bytes, |byte| Case::Lower.fold(byte), out, limit),
    }
}

/// The shortest string that the AVX-512 encoder writes. On Zen 5, the scalar encoder was faster up
/// to 24 bytes, and the vector encoder from 32 bytes.
#[cfg(target_arch = "x86_64")]
const VECTOR: usize = 28;

/// [`encode`] with no vector instruction, for the bytes after `fold`.
///
/// The codes of each group of 8 bytes join into one code, which does not wait for the bytes before
/// it. The joined code goes into a 64-bit accumulator after the bits that wait, and the
/// accumulator goes out in one store of 8 bytes. Its whole bytes stay in `out`, and the bits of
/// the last byte wait. The bytes after the last group join into one code in the same way.
fn scalar(bytes: &[u8], fold: impl Fn(u8) -> u8, out: &mut [u8], limit: usize) -> Option<usize> {
    let entry = |byte: u8| ENCODE[usize::from(fold(byte))];
    let mut bits = Bits { acc: 0, held: 0, at: 0 };
    // A group goes in one store while 8 bytes of `out` stay after the string, and while the string
    // has at most `limit` bytes: then `at + 8` is at most `end`.
    let end = out.len().min(limit + 8);
    let mut rest = bytes;
    while bits.at + 8 <= end
        && let Some((group, after)) = rest.split_first_chunk::<GROUP>()
    {
        rest = after;
        // One load for each byte: on Graviton4, the extracts of one load of 8 bytes made the integer
        // pipes the limit of the loop.
        let group: [u64; GROUP] = core::array::from_fn(|at| opaque(entry(group[at])));
        let [a, b, c, d, e, f, g, h] = group;
        let (code, code_len) = joined(group);
        if u64::from(code_len) <= JOINED {
            bits.add(code, code_len, out);
        } else if bits.at + 4 * GROUP + 8 <= out.len() {
            // A code of more than 8 bits: two codes go in one store when they fit. A code adds at
            // most 4 whole bytes, so each store of the group fits in `out`.
            for (first, second) in [(a, b), (c, d), (e, f), (g, h)] {
                let pair = len(first.wrapping_add(second));
                if u64::from(pair) <= JOINED {
                    bits.add(join(first, second) & !0xff, pair, out);
                } else {
                    bits.add(first & !0xff, len(first), out);
                    bits.add(second & !0xff, len(second), out);
                }
            }
        } else {
            for code in [a, b, c, d, e, f, g, h] {
                bits.push(code, out, limit)?;
            }
        }
    }
    // The bytes after the last group join into one code when it has at most 56 bits. From 4 bytes,
    // they join in the tree of a group over the last 8 bytes of the string, one load for each
    // byte, where the bytes of the last group have no code. The tree was slower than one byte
    // after the other for 1 to 3 bytes, and for a string of fewer than 8 bytes.
    let count = rest.len();
    if (TREE..GROUP).contains(&count)
        && bits.at + 8 <= end
        && let Some(last) = bytes.last_chunk::<GROUP>()
    {
        let (code, code_len) = joined(core::array::from_fn(|at| {
            let entry = opaque(entry(last[at]));
            if at >= GROUP - count { entry } else { 0 }
        }));
        if u64::from(code_len) <= JOINED {
            bits.add(code, code_len, out);
            rest = &[];
        }
    }
    if (1..GROUP).contains(&rest.len()) && bits.at + 8 <= end {
        // The sum has at most 7 × 30 bits in its low 8 bits.
        let (mut code, mut sum) = (0_u64, 0_u64);
        for &byte in rest {
            let entry = entry(byte);
            code |= (entry & !0xff).wrapping_shr(len(sum));
            sum += entry & 0xff;
        }
        if sum <= JOINED {
            bits.add(code, len(sum), out);
            rest = &[];
        }
    }
    if bits.at > limit {
        return None;
    }
    for &byte in rest {
        bits.push(entry(byte), out, limit)?;
    }
    // The padding is the most significant bits of EOS: ones, up to the next byte.
    if bits.held > 0 {
        *out.get_mut(bits.at).filter(|_| bits.at < limit)? = (bits.acc | u64::MAX >> bits.held).to_be_bytes()[0];
        bits.at += 1;
    }
    Some(bits.at)
}

/// The bits of a Huffman string that wait for their byte.
struct Bits {
    /// The bits from the most significant bit.
    acc: u64,
    /// The number of bits that wait: at most 7 between two codes.
    held: u32,
    /// The bytes that are in `out`.
    at: usize,
}

impl Bits {
    /// Adds `code` of `len` bits, at most 56, and writes its whole bytes to `out` in one store of
    /// 8 bytes. `out` holds at least 8 bytes after the bytes of the string.
    #[inline(always)]
    fn add(&mut self, code: u64, len: u32, out: &mut [u8]) {
        // `held` is at most 7, and then at most 63: each shift is less than 64, and the wrapping
        // shifts need no check.
        self.acc |= code.wrapping_shr(self.held);
        self.held += len;
        out[self.at..self.at + 8].copy_from_slice(&self.acc.to_be_bytes());
        self.at += (self.held / 8) as usize;
        self.acc = self.acc.wrapping_shl(self.held & 0x38);
        self.held &= 7;
    }

    /// Adds the code of `entry`, and writes its whole bytes to `out`: in one store of 8 bytes,
    /// or one byte at a time near the end of `out`. `None` when the string has more than `limit`
    /// bytes. It is inlined, so that the bits stay in registers.
    #[inline(always)]
    fn push(&mut self, entry: u64, out: &mut [u8], limit: usize) -> Option<()> {
        let code = entry & !0xff;
        if self.at + 8 <= out.len() {
            self.add(code, len(entry), out);
            return (self.at <= limit).then_some(());
        }
        self.acc |= code >> self.held;
        self.held += len(entry);
        while self.held >= 8 {
            *out.get_mut(self.at).filter(|_| self.at < limit)? = self.acc.to_be_bytes()[0];
            self.at += 1;
            self.acc <<= 8;
            self.held -= 8;
        }
        Some(())
    }
}

/// The encoder for x86_64 with AVX-512: 64 bytes in each step, with short chains of dependent
/// instructions, so the steps of one string and of the next string overlap.
///
/// 1. Lookups of 64 bytes each (`vpermi2b`) give the length of the code of each byte, and the
///    low 16 bits of its code, as one 16-bit word for each byte. Each byte of text except `\` has
///    a code of at most 16 bits. A step with a longer code also looks up its high 16 bits.
/// 2. Prefix sums of the lengths in each group of 8 bytes give the end of each code in its group.
///    One word permute (`vpermi2w`) moves the code of byte `j` of each group to the lane of its
///    group, and one shift moves it to its place in the lane. The 8 lanes of each group then join
///    in one OR, so no code waits for the code before it. A group of 8 bytes of text has at most
///    64 bits. A step with a longer group uses groups of 2 bytes, which have at most 60 bits.
/// 3. A prefix sum of the lengths of the 8 groups of a register gives the bit of each. Each group
///    then makes a window of 8 bytes from the byte of its first bit: the last bits of the group
///    before it, and then its own bits. The whole bytes of each window before the byte of the next
///    group are its bytes of the string, so one compress (`vpcompressb`) and one store write them
///    all.
#[cfg(target_arch = "x86_64")]
#[expect(
    clippy::missing_safety_doc,
    reason = "each function enables the features of `Features`, and only `Features::encode` calls one from code without them"
)]
mod avx512 {
    use core::arch::x86_64::{
        __m512i, _mm_cvtsi128_si64, _mm512_add_epi8, _mm512_add_epi64, _mm512_alignr_epi64, _mm512_and_si512,
        _mm512_castsi512_si128, _mm512_cmplt_epu8_mask, _mm512_mask_add_epi8, _mm512_mask_blend_epi8,
        _mm512_mask_cmpgt_epu8_mask, _mm512_mask_sub_epi8, _mm512_maskz_compress_epi8, _mm512_maskz_mov_epi8,
        _mm512_maskz_permutex2var_epi16, _mm512_maskz_permutexvar_epi8, _mm512_movepi8_mask, _mm512_or_si512,
        _mm512_permutex2var_epi8, _mm512_permutexvar_epi64, _mm512_set1_epi8, _mm512_set1_epi64, _mm512_setzero_si512,
        _mm512_shuffle_epi8, _mm512_slli_epi16, _mm512_slli_epi64, _mm512_sllv_epi64, _mm512_srli_epi64,
        _mm512_srlv_epi64, _mm512_sub_epi8, _mm512_sub_epi64, _mm512_ternarylogic_epi64,
    };
    use core::mem;
    use core::simd::{Mask, Simd};

    use super::{CODES, Case};

    /// The code of each byte, from bit 0, in four planes of its bytes, and then its length: plane
    /// `p` holds byte `p` of each code, in four registers of 64 bytes.
    static PLANES: [[[u8; 64]; 4]; 5] = planes();

    #[expect(
        clippy::cast_possible_truncation,
        reason = "each value is one byte of a code of at most 30 bits, or a length of at most 30"
    )]
    const fn planes() -> [[[u8; 64]; 4]; 5] {
        let mut planes = [[[0; 64]; 4]; 5];
        let mut byte = 0;
        while byte < 256 {
            let (code, len) = CODES[byte];
            let mut plane = 0;
            while plane < 4 {
                planes[plane][byte / 64][byte % 64] = (code >> (8 * plane)) as u8;
                plane += 1;
            }
            planes[4][byte / 64][byte % 64] = len;
            byte += 1;
        }
        planes
    }

    /// For each byte `j` of a group of 8 bytes, the indexes of [`gather`] that move byte `j` of each
    /// group `g` to lane `g`.
    static EIGHTS: [[u8; 64]; 8] = {
        let mut tables = [[0; 64]; 8];
        let mut j = 0;
        while j < 8 {
            tables[j] = indexes(j, 8);
            j += 1;
        }
        tables
    };
    /// For each quarter `q` of a step and each group of 2 bytes, the indexes that move byte `j` of
    /// group `g` of the quarter to lane `g`.
    static PAIRS: [[[u8; 64]; 2]; 4] = {
        let mut tables = [[[0; 64]; 2]; 4];
        let mut q = 0;
        while q < 4 {
            tables[q] = [indexes(16 * q, 2), indexes(16 * q + 1, 2)];
            q += 1;
        }
        tables
    };

    /// The indexes of the bytes `first + step × g`, for each lane `g`: in its words 0 and 1, for
    /// the low and the high 16 bits of the code of the byte, and so also in its byte 0, for the
    /// end of the code.
    #[expect(clippy::cast_possible_truncation, reason = "each index is less than 64")]
    const fn indexes(first: usize, step: usize) -> [u8; 64] {
        let mut bytes = [0; 64];
        let mut lane = 0;
        while lane < 8 {
            let byte = (first + step * lane) as u8;
            bytes[8 * lane] = byte;
            bytes[8 * lane + 2] = byte;
            lane += 1;
        }
        bytes
    }

    /// The indexes that join two planes of 64 bytes into 64 words, the first plane in the low
    /// byte: the words of the bytes 0 to 31, and of the bytes 32 to 63.
    static WORDS: [[u8; 64]; 2] = [words(0), words(32)];

    #[expect(clippy::cast_possible_truncation, reason = "each index is less than 128")]
    const fn words(first: usize) -> [u8; 64] {
        let mut bytes = [0; 64];
        let mut word = 0;
        while word < 32 {
            bytes[2 * word] = (first + word) as u8;
            bytes[2 * word + 1] = (64 + first + word) as u8;
            word += 1;
        }
        bytes
    }

    /// The masks of word 0 and of word 1 of each lane of 8 bytes, and of its byte 0 and byte 7.
    const LOW_WORD: u32 = 0x1111_1111;
    const HIGH_WORD: u32 = 0x2222_2222;
    const FIRST_BYTE: u64 = 0x0101_0101_0101_0101;
    const LAST_BYTE: u64 = 0x8080_8080_8080_8080;

    /// For each lane of 8 bytes: its bytes in the reverse order, so the most significant byte of
    /// a window is first in memory.
    static REVERSE: [u8; 64] = lanes([7, 6, 5, 4, 3, 2, 1, 0], 8);
    /// For each lane of 8 bytes: its first byte in each of its bytes.
    static FIRST: [u8; 64] = lanes([0; 8], 8);
    /// The position of each byte in its lane of 8 bytes.
    static POSITION: [u8; 64] = lanes([0, 1, 2, 3, 4, 5, 6, 7], 0);

    /// `lane` in each lane of 8 bytes, plus `step` in each second lane: with a `step` of 8, the
    /// indexes of `vpshufb`, which reads only the 16 bytes of its own 128 bits.
    const fn lanes(lane: [u8; 8], step: u8) -> [u8; 64] {
        let mut bytes = [0; 64];
        let mut at = 0;
        while at < 64 {
            bytes[at] = lane[at % 8] + if at % 16 < 8 { 0 } else { step };
            at += 1;
        }
        bytes
    }

    /// The AVX-512 features of [`run`], which the CPU has. Only [`Features::detect`] makes one.
    #[derive(Clone, Copy)]
    pub(super) struct Features(());

    impl Features {
        /// The features, when the CPU has each of them. The standard library keeps the answer, so
        /// a second call costs one load.
        pub(super) fn detect() -> Option<Self> {
            (std::arch::is_x86_feature_detected!("avx512f")
                && std::arch::is_x86_feature_detected!("avx512bw")
                && std::arch::is_x86_feature_detected!("avx512vbmi")
                && std::arch::is_x86_feature_detected!("avx512vbmi2"))
            .then_some(Self(()))
        }

        /// [`super::encode`] with these features.
        #[expect(
            unsafe_code,
            reason = "a `Features` exists only after the CPU reports each feature that `run` enables"
        )]
        pub(super) fn encode(self, bytes: &[u8], case: Case, out: &mut [u8], limit: usize) -> Option<usize> {
            // SAFETY: `self` proves that the CPU has each feature that `run` enables.
            unsafe { run(bytes, case, out, limit) }
        }
    }

    /// The string so far: the bytes in `out`, and the last register of groups, whose last lane has
    /// the bits of the byte that waits.
    struct Stream {
        /// The bytes of the string in `out`: at most the limit.
        at: usize,
        /// The bits of the next byte that are written: 0 to 7.
        held: u64,
        /// The codes of the last groups, from the most significant bit, and their lengths. The last
        /// lane has at least `held` bits.
        code: __m512i,
        len: __m512i,
    }

    #[target_feature(enable = "avx512f,avx512bw,avx512vbmi,avx512vbmi2")]
    fn run(bytes: &[u8], case: Case, out: &mut [u8], limit: usize) -> Option<usize> {
        let mut stream = Stream {
            at: 0,
            held: 0,
            code: _mm512_setzero_si512(),
            len: _mm512_setzero_si512(),
        };
        // One call of `step`, so that it is inlined and the stream stays in registers.
        let mut rest = bytes;
        while !rest.is_empty() {
            let (chunk, valid) = match rest.split_first_chunk::<64>() {
                Some((chunk, after)) => {
                    rest = after;
                    (Simd::from_array(*chunk), u64::MAX)
                }
                None => (
                    Simd::load_or_default(rest),
                    u64::MAX >> (64 - mem::take(&mut rest).len()),
                ),
            };
            stream.step(chunk.into(), valid, case, out, limit)?;
        }
        if stream.held == 0 {
            return Some(stream.at);
        }
        // The bits of the last byte are the last bits of the codes of the last two bytes, which
        // have at least 10 bits, or of the only byte. The padding is the most significant bits of
        // EOS: ones.
        let code = bytes[bytes.len().saturating_sub(2)..]
            .iter()
            .fold(0_u64, |code, &byte| {
                let (bits, len) = CODES[usize::from(case.fold(byte))];
                code << len | u64::from(bits)
            });
        let last = (code << (8 - stream.held)).to_le_bytes()[0] | 0xff >> stream.held;
        *out.get_mut(stream.at).filter(|_| stream.at < limit)? = last;
        Some(stream.at + 1)
    }

    impl Stream {
        /// Writes the codes of `bytes`, the bytes of `valid`. The bytes of a step after the first
        /// byte that is not valid are not valid.
        #[target_feature(enable = "avx512f,avx512bw,avx512vbmi,avx512vbmi2")]
        fn step(&mut self, bytes: __m512i, valid: u64, case: Case, out: &mut [u8], limit: usize) -> Option<()> {
            let bytes = match case {
                Case::Same => bytes,
                Case::Lower => {
                    let upper =
                        _mm512_cmplt_epu8_mask(_mm512_sub_epi8(bytes, _mm512_set1_epi8(0x41)), _mm512_set1_epi8(26));
                    _mm512_mask_add_epi8(bytes, upper, bytes, _mm512_set1_epi8(0x20))
                }
            };
            let high = _mm512_movepi8_mask(bytes);
            // A byte that is not valid has no length, and its code moves out of its lane.
            let len = _mm512_maskz_mov_epi8(valid, lookup(4, bytes, high));
            let low = join(lookup(0, bytes, high), lookup(1, bytes, high));
            let long = _mm512_mask_cmpgt_epu8_mask(valid, len, _mm512_set1_epi8(16)) != 0;
            let codes = Codes {
                low,
                high: if long {
                    join(lookup(2, bytes, high), lookup(3, bytes, high))
                } else {
                    [_mm512_setzero_si512(); 2]
                },
            };
            let sixty_four = _mm512_set1_epi8(64);
            // The end of each code in its group of 8 bytes: at most 8 × 30.
            let mut end = _mm512_add_epi8(len, _mm512_slli_epi64::<8>(len));
            end = _mm512_add_epi8(end, _mm512_slli_epi64::<16>(end));
            end = _mm512_add_epi8(end, _mm512_slli_epi64::<32>(end));
            if _mm512_mask_cmpgt_epu8_mask(LAST_BYTE, end, sixty_four) == 0 {
                let shift = _mm512_mask_sub_epi8(sixty_four, valid, sixty_four, end);
                let code = if long {
                    codes.eights::<true>(shift)
                } else {
                    codes.eights::<false>(shift)
                };
                return self.write(code, _mm512_srli_epi64::<56>(end), out, limit);
            }
            // A group of more than 64 bits: groups of 2 bytes, each a quarter of the step in turn.
            let end = _mm512_add_epi8(len, _mm512_slli_epi16::<8>(len));
            let shift = _mm512_mask_sub_epi8(sixty_four, valid, sixty_four, end);
            for [first, second] in &PAIRS {
                let code = _mm512_or_si512(codes.gather::<true>(shift, first), codes.gather::<true>(shift, second));
                let len = _mm512_maskz_permutexvar_epi8(FIRST_BYTE, simd(second), end);
                self.write(code, len, out, limit)?;
            }
            Some(())
        }

        /// Writes the 8 groups of `code`, in the order of the string, each from the most significant
        /// bit, with their lengths in `len`: 7 to 64 bits. Only the last group of the string can be
        /// shorter than 7 bits, and an empty group can only follow it.
        #[target_feature(enable = "avx512f,avx512bw,avx512vbmi,avx512vbmi2")]
        fn write(&mut self, code: __m512i, len: __m512i, out: &mut [u8], limit: usize) -> Option<()> {
            // The end of each group, in bits from the byte at `self.at`.
            let none = _mm512_setzero_si512();
            let mut end = _mm512_add_epi64(len, _mm512_alignr_epi64::<7>(len, none));
            end = _mm512_add_epi64(end, _mm512_alignr_epi64::<6>(end, none));
            end = _mm512_add_epi64(end, _mm512_alignr_epi64::<4>(end, none));
            end = _mm512_add_epi64(end, _mm512_set1_epi64(self.held.cast_signed()));
            let start = _mm512_sub_epi64(end, len);
            let (byte, bit) = (
                _mm512_srli_epi64::<3>(start),
                _mm512_and_si512(start, _mm512_set1_epi64(7)),
            );
            // The window of each group: the last `bit` bits of the group before it, which has at
            // least `bit` bits, and then its own bits. The bits of a group past its window are in
            // the window of the next group.
            let before = _mm512_alignr_epi64::<7>(code, self.code);
            let before_len = _mm512_alignr_epi64::<7>(len, self.len);
            let window = _mm512_or_si512(
                _mm512_sllv_epi64(before, _mm512_sub_epi64(before_len, bit)),
                _mm512_srlv_epi64(code, bit),
            );
            let window = _mm512_shuffle_epi8(window, simd(&REVERSE));
            // Each window keeps its bytes before the byte of the next group: at most 8. The last
            // keeps the whole bytes of the register.
            let last = _mm512_permutexvar_epi64(_mm512_set1_epi64(7), end);
            let next = _mm512_alignr_epi64::<1>(_mm512_srli_epi64::<3>(last), byte);
            let kept = _mm512_shuffle_epi8(_mm512_sub_epi64(next, byte), simd(&FIRST));
            let packed = _mm512_maskz_compress_epi8(_mm512_cmplt_epu8_mask(simd(&POSITION), kept), window);
            // At most 7 + 8 × 64 bits, so at most 64 whole bytes.
            let bits = _mm_cvtsi128_si64(_mm512_castsi512_si128(last)).cast_unsigned();
            let whole = usize::try_from(bits / 8).ok()?;
            let at = self.at + whole;
            if at > limit {
                return None;
            }
            let keep = u64::MAX.checked_shr(u32::try_from(64 - whole).ok()?).unwrap_or(0);
            Simd::<u8, 64>::from(packed).store_select(&mut out[self.at..], Mask::from_bitmask(keep));
            *self = Self {
                at,
                held: bits % 8,
                code,
                len,
            };
            Some(())
        }
    }

    /// The register of `bytes`.
    #[target_feature(enable = "avx512f")]
    fn simd(bytes: &[u8; 64]) -> __m512i {
        Simd::from_array(*bytes).into()
    }

    /// Byte `plane` of the [`PLANES`] of each byte of `bytes`; `high` has the bytes of 128 or more.
    #[target_feature(enable = "avx512f,avx512bw,avx512vbmi")]
    fn lookup(plane: usize, bytes: __m512i, high: u64) -> __m512i {
        let [a, b, c, d] = PLANES[plane].each_ref().map(|quarter| simd(quarter));
        _mm512_mask_blend_epi8(
            high,
            _mm512_permutex2var_epi8(a, bytes, b),
            _mm512_permutex2var_epi8(c, bytes, d),
        )
    }

    /// The two planes `low` and `high` of 64 bytes as 64 words, `low` in the low byte of each.
    #[target_feature(enable = "avx512f,avx512bw,avx512vbmi")]
    fn join(low: __m512i, high: __m512i) -> [__m512i; 2] {
        WORDS
            .each_ref()
            .map(|index| _mm512_permutex2var_epi8(low, simd(index), high))
    }

    /// The codes of the bytes of a step as words: their low 16 bits, and their high 16 bits.
    struct Codes {
        low: [__m512i; 2],
        high: [__m512i; 2],
    }

    impl Codes {
        /// The 8 groups of 8 bytes, each from the most significant bit. `shift` has, for each byte,
        /// 64 minus the end of its code in its group. `LONG` reads the high 16 bits of the codes.
        #[target_feature(enable = "avx512f,avx512bw,avx512vbmi")]
        fn eights<const LONG: bool>(&self, shift: __m512i) -> __m512i {
            let [a, b, c, d, e, f, g, h] = EIGHTS.each_ref().map(|index| self.gather::<LONG>(shift, index));
            let abc = _mm512_ternarylogic_epi64::<0xfe>(a, b, c);
            let def = _mm512_ternarylogic_epi64::<0xfe>(d, e, f);
            _mm512_ternarylogic_epi64::<0xfe>(abc, def, _mm512_or_si512(g, h))
        }

        /// The code of the byte that `index` moves to each lane, shifted left by the byte of
        /// `shift` of the same byte.
        #[target_feature(enable = "avx512f,avx512bw,avx512vbmi")]
        fn gather<const LONG: bool>(&self, shift: __m512i, index: &[u8; 64]) -> __m512i {
            let index = simd(index);
            let mut code = _mm512_maskz_permutex2var_epi16(LOW_WORD, self.low[0], index, self.low[1]);
            if LONG {
                let high = _mm512_maskz_permutex2var_epi16(HIGH_WORD, self.high[0], index, self.high[1]);
                code = _mm512_or_si512(code, high);
            }
            let shift = _mm512_maskz_permutexvar_epi8(FIRST_BYTE, index, shift);
            _mm512_sllv_epi64(code, shift)
        }
    }
}

#[cfg(test)]
mod tests;
