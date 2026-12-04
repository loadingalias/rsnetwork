//! The integers of RFC 7541, section 5.1: a value in the low bits of a first byte, the prefix,
//! and continuation bytes of 7 bits each. QPACK uses the same integers (RFC 9204, section 4.1.1).

/// Decodes the integer at the start of `bytes`, whose first byte has a prefix of `prefix` bits (1
/// to 8). Gives the value and the number of its bytes.
///
/// Gives `None` when the bytes end before the integer, or when the value does not fit in a
/// `u64`. Thus an integer has at most 10 continuation bytes, also when they add only zeros.
///
/// Most integers of a block fit in their prefix, so that byte is read at each caller.
#[inline(always)]
pub(crate) fn decode(bytes: &[u8], prefix: u32) -> Option<(u64, usize)> {
    let max = (1_u64 << prefix) - 1;
    let value = u64::from(*bytes.first()?) & max;
    if value < max {
        return Some((value, 1));
    }
    decode_long(bytes, max)
}

/// Decodes the integer at the start of `bytes`, whose first byte has a full prefix of value `max`.
#[inline(never)]
fn decode_long(bytes: &[u8], max: u64) -> Option<(u64, usize)> {
    let mut value = max;
    for (position, &byte) in bytes.iter().enumerate().skip(1) {
        let shift = 7 * u32::try_from(position - 1).ok()?;
        let bits = u64::from(byte & 0x7f)
            .checked_shl(shift)
            .filter(|bits| bits >> shift == u64::from(byte & 0x7f))?;
        value = value.checked_add(bits)?;
        if byte & 0x80 == 0 {
            return Some((value, position + 1));
        }
    }
    None
}

/// The number of bytes of `value` as an integer with a prefix of `prefix` bits.
#[inline]
pub(crate) fn len(value: u64, prefix: u32) -> usize {
    match value.checked_sub((1_u64 << prefix) - 1) {
        None => 1,
        // The first byte, and one continuation byte for each 7 bits of the rest, at least one.
        Some(rest) => 2 + (rest | 1).ilog2() as usize / 7,
    }
}

/// Writes `value` as an integer with a prefix of `prefix` bits, after the `flags` bits of the
/// first byte above the prefix, at the start of `out`. Gives the number of its bytes.
///
/// Most integers of a block fit in their prefix, so that byte is written at each caller.
#[inline(always)]
#[expect(
    clippy::cast_possible_truncation,
    reason = "each byte holds a value that is less than its prefix or less than 0x80"
)]
pub(crate) fn write(value: u64, prefix: u32, flags: u8, out: &mut [u8]) -> usize {
    let max = (1_u64 << prefix) - 1;
    match value.checked_sub(max) {
        None => {
            out[0] = flags | value as u8;
            1
        }
        Some(rest) => write_long(rest, flags | max as u8, out),
    }
}

/// Writes the integer whose first byte is `first`, with a full prefix, and whose value is `rest`
/// above the prefix. Gives the number of its bytes.
// Out of line: with the choice left to the compiler, new callers in the QPACK encoder put three
// copies of it into the miss path of the HPACK encoder, which then took 4% to 6% more cycles (N228).
#[inline(never)]
#[expect(
    clippy::cast_possible_truncation,
    reason = "each continuation byte holds a value that is less than 0x80"
)]
fn write_long(mut rest: u64, first: u8, out: &mut [u8]) -> usize {
    out[0] = first;
    let mut used = 1;
    while rest >= 0x80 {
        out[used] = (rest & 0x7f) as u8 | 0x80;
        rest >>= 7;
        used += 1;
    }
    out[used] = rest as u8;
    used + 1
}
