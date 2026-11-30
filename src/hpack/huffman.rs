//! The Huffman code of RFC 7541, Appendix B, for string literals. QPACK uses the same code
//! (RFC 9204, section 4.1.2).
//!
//! The decoder reads 12 bits at a time through a table, which gives one or two bytes. A longer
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

/// The bits of each lookup in [`Tables::used`]. Most strings use codes of 5 to 8 bits, so one
/// lookup gives two bytes for most windows.
const FAST_BITS: usize = 12;

/// The decode tables, which the compiler makes from [`CODES`]. On a 64-bit target, `used` is
/// 4,096 bytes, `bytes` 8,192, and the tables of the canonical search 1,167. `used` is first:
/// each lookup waits for its load, and at the address of the tables the load needs no addition.
#[repr(C)]
struct Tables {
    /// For each window of [`FAST_BITS`] bits: the bits of its first one or two codes, or `u8::MAX`
    /// when the first code is longer than the window.
    used: [u8; 1 << FAST_BITS],
    /// The bytes of these codes, the first in the low byte. The high byte is zero for no second
    /// code: the code of zero is longer than the window.
    bytes: [u16; 1 << FAST_BITS],
    /// The symbols in the order of their codes.
    symbols: [u16; 257],
    /// The first code of each length.
    first: [u32; LONGEST + 1],
    /// The position in `symbols` of the first symbol of each length.
    start: [usize; LONGEST + 1],
    /// The end of the codes of each length, aligned to bit 31: a window of 32 bits that is less
    /// than it starts with a code of this length or a shorter one.
    end: [u64; LONGEST + 1],
    /// For each number of leading one bits of a window: the shortest length of its code.
    from: [u8; 33],
}

static TABLES: Tables = tables();

impl Tables {
    /// The symbol and the length of the code at the start of `window`, by a search of the lengths
    /// from `len`.
    const fn code(&self, window: u32, mut len: usize) -> (u16, usize) {
        while window as u64 >= self.end[len] {
            len += 1;
        }
        let index = self.start[len] + ((window >> (32 - len)) - self.first[len]) as usize;
        (self.symbols[index], len)
    }
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "a symbol is at most 256, a length at most 30, and a table entry holds bytes and lengths of at most 12"
)]
const fn tables() -> Tables {
    let mut count = [0_u32; LONGEST + 1];
    let mut symbol = 0;
    while symbol < CODES.len() {
        count[CODES[symbol].1 as usize] += 1;
        symbol += 1;
    }
    let mut tables = Tables {
        used: [0; 1 << FAST_BITS],
        bytes: [0; 1 << FAST_BITS],
        symbols: [0; 257],
        first: [0; LONGEST + 1],
        start: [0; LONGEST + 1],
        end: [0; LONGEST + 1],
        from: [0; 33],
    };
    let (mut code, mut position, mut len) = (0_u32, 0, 1);
    while len <= LONGEST {
        tables.first[len] = code;
        tables.start[len] = position;
        tables.end[len] = ((code + count[len]) as u64) << (32 - len);
        position += count[len] as usize;
        code = (code + count[len]) << 1;
        len += 1;
    }
    let mut next = tables.start;
    symbol = 0;
    while symbol < CODES.len() {
        let len = CODES[symbol].1 as usize;
        tables.symbols[next[len]] = symbol as u16;
        next[len] += 1;
        symbol += 1;
    }
    // A window with more leading one bits holds a larger code, and a larger code is not shorter.
    let mut ones = 0;
    while ones < tables.from.len() {
        tables.from[ones] = tables.code(!u32::MAX.unbounded_shr(ones as u32), 1).1 as u8;
        ones += 1;
    }
    let mut index = 0;
    while index < tables.used.len() {
        let window = (index as u32) << (32 - FAST_BITS);
        let (symbol, len) = tables.code(window, 1);
        let (second, more) = tables.code(window << len, 1);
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

/// A Huffman string that RFC 7541, section 5.2, forbids: it holds EOS, or its padding is longer
/// than 7 bits or has a zero bit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Invalid;

/// Decodes the Huffman string `code` to its end, and gives the number of decoded bytes.
///
/// It appends the decoded bytes to `out` only while `out` holds fewer than `limit` bytes, so the
/// caller can check a string longer than its space and keep the bytes in a fixed capacity.
pub(crate) fn decode(code: &[u8], out: &mut Vec<u8>, limit: usize) -> Result<usize, Invalid> {
    let mut partial = Partial::default();
    let decoded = partial.decode(code, out, limit)?;
    partial.finish()?;
    Ok(decoded)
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
    /// It appends the decoded bytes to `out` only while `out` holds fewer than `limit` bytes.
    pub(crate) fn decode(&mut self, code: &[u8], out: &mut Vec<u8>, limit: usize) -> Result<usize, Invalid> {
        // The last eight bytes of the piece, with zero bytes before a shorter piece.
        let last = code.last_chunk().copied().unwrap_or_else(|| {
            let mut last = [0; 8];
            last[8 - code.len()..].copy_from_slice(code);
            last
        });
        let mut chain = Chain {
            acc: self.acc,
            bits: self.bits,
            rest: code,
            last: u64::from_be_bytes(last),
        };
        let (mut held, mut len, mut decoded, mut end) = ([0; HELD], 0, 0, Ok(true));
        while let Ok(true) = end {
            while len <= HELD - 8 && chain.round(&mut held, &mut len) {}
            if len > HELD - 8 {
                decoded += append(out, &held[..len], limit);
                len = 0;
                continue;
            }
            end = chain.step(&mut held, &mut len);
        }
        decoded += append(out, &held[..len], limit);
        end?;
        (self.acc, self.bits) = (chain.acc, chain.bits);
        Ok(decoded)
    }

    /// Checks the end of the string: the bits after the last code are the padding, at most 7
    /// bits, all of them one (RFC 7541, section 5.2).
    pub(crate) fn finish(self) -> Result<(), Invalid> {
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

impl Chain<'_> {
    /// Gives at least 56 bits, or all bits of the piece, with no branch on the number of bytes.
    fn refill(&mut self) {
        let next = match self.rest.first_chunk() {
            Some(next) => u64::from_be_bytes(*next),
            None if self.rest.is_empty() => 0,
            None => self.last << (64 - 8 * self.rest.len()),
        };
        // The bits after the last whole byte enter `acc` again at the next refill.
        self.acc |= next >> self.bits;
        let whole = ((63 - self.bits) / 8).min(self.rest.len());
        self.rest = &self.rest[whole..];
        self.bits += 8 * whole;
    }

    /// Decodes four lookups after a refill, which gives 4 × 12 bits before the end of the piece.
    /// Gives false, maybe after some of the lookups, for a code longer than [`FAST_BITS`] or a
    /// code past the end of the bits.
    fn round(&mut self, held: &mut [u8; HELD], len: &mut usize) -> bool {
        self.refill();
        // The bytes of the round go to `held` in one store, so no branch depends on their number.
        let (mut bytes, mut count, mut fast) = (0_u64, 0, true);
        for _ in 0..4 {
            let index = (self.acc >> (64 - FAST_BITS)) as usize;
            let (used, pair) = (TABLES.used[index], TABLES.bytes[index]);
            if usize::from(used) > self.bits {
                fast = false;
                break;
            }
            bytes |= u64::from(pair) << (8 * count);
            count += 1 + usize::from(pair > 0xff);
            self.acc <<= used;
            self.bits -= usize::from(used);
        }
        held[*len..*len + 8].copy_from_slice(&bytes.to_le_bytes());
        *len += count;
        fast
    }

    /// Decodes one or two codes: a code longer than [`FAST_BITS`], or the codes at the end of the
    /// piece. Gives false at the end of the piece. `held` has room for two bytes after `len`.
    fn step(&mut self, held: &mut [u8; HELD], len: &mut usize) -> Result<bool, Invalid> {
        if self.bits < LONGEST {
            self.refill();
        }
        // The bits now hold a code of LONGEST bits, or they are the last bits of the piece.
        let index = (self.acc >> (64 - FAST_BITS)) as usize;
        let (used, pair) = (TABLES.used[index], TABLES.bytes[index]);
        if usize::from(used) <= self.bits {
            held[*len..*len + 2].copy_from_slice(&pair.to_le_bytes());
            *len += 1 + usize::from(pair > 0xff);
            self.acc <<= used;
            self.bits -= usize::from(used);
            return Ok(true);
        }
        let (symbol, used) = if used < u8::MAX {
            let first = pair & 0xff;
            (first, usize::from(CODES[usize::from(first)].1))
        } else {
            let window = (self.acc >> 32) as u32;
            TABLES.code(window, usize::from(TABLES.from[window.leading_ones() as usize]))
        };
        // The bits continue in the next piece, or they are the padding.
        if used > self.bits {
            return Ok(false);
        }
        // Each symbol is a byte, except EOS.
        held[*len] = u8::try_from(symbol).map_err(|_| Invalid)?;
        *len += 1;
        self.acc <<= used;
        self.bits -= used;
        Ok(true)
    }
}

/// Appends `held` to `out` while `out` holds fewer than `limit` bytes, and gives its length.
fn append(out: &mut Vec<u8>, held: &[u8], limit: usize) -> usize {
    out.extend_from_slice(&held[..held.len().min(limit.saturating_sub(out.len()))]);
    held.len()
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

/// Writes the Huffman string of `bytes`, each byte after `fold`, padded with one bits to a byte
/// (RFC 7541, section 5.2), at the start of `out`, if it has at most `limit` bytes. Gives its
/// length, or `None` for a longer string. The bytes of `out` after the string can change. `limit`
/// is at most the length of `out`.
///
/// The codes of each group of 8 bytes join into one code, which does not wait for the bytes before
/// it. The joined code goes into a 64-bit accumulator after the bits that wait, and the
/// accumulator goes out in one store of 8 bytes. Its whole bytes stay in `out`, and the bits of
/// the last byte wait. The bytes after the last group join into one code in the same way.
pub(crate) fn encode(bytes: &[u8], fold: impl Fn(u8) -> u8, out: &mut [u8], limit: usize) -> Option<usize> {
    assert!(limit <= out.len(), "the string can fill its limit");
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
        let [a, b, c, d, e, f, g, h] = group.map(|byte| opaque(entry(byte)));
        // The low 8 bits of a sum of entries are the sum of their lengths: at most 8 × 30.
        let (ab, cd, ef, gh) = (
            a.wrapping_add(b),
            c.wrapping_add(d),
            e.wrapping_add(f),
            g.wrapping_add(h),
        );
        let (abcd, efgh) = (ab.wrapping_add(cd), ef.wrapping_add(gh));
        let joined = len(abcd.wrapping_add(efgh));
        if u64::from(joined) <= JOINED {
            let left = join(a, b) | join(c, d).wrapping_shr(len(ab));
            let right = join(e, f) | join(g, h).wrapping_shr(len(ef));
            let code = (left | right.wrapping_shr(len(abcd))) & !0xff;
            bits.add(code, joined, out);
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
    // The bytes after the last group join into one code when it has at most 56 bits, one code after
    // the other.
    if rest.len() < GROUP && bits.at + 8 <= end {
        // The sum has at most 7 × 30 bits in its low 8 bits.
        let (mut code, mut sum) = (0_u64, 0_u64);
        for &byte in rest {
            let entry = entry(byte);
            // A shift past 63 bits wraps, and then the code is too long to join, so it is not used.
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
        self.acc |= code >> self.held;
        self.held += len;
        out[self.at..self.at + 8].copy_from_slice(&self.acc.to_be_bytes());
        self.at += (self.held / 8) as usize;
        self.acc <<= self.held & !7;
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

#[cfg(test)]
mod tests;
