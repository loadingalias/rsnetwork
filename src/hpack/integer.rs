//! The integers of RFC 7541, section 5.1: a value in the low bits of a first byte, the prefix,
//! and continuation bytes of 7 bits each. QPACK uses the same integers (RFC 9204, section 4.1.1).

/// Takes the integer at the start of `rest`, whose first byte has a prefix of `prefix` bits (1 to 8).
///
/// Gives `None` when the bytes end before the integer, or when the value does not fit in a
/// `u64`. Thus an integer has at most 10 continuation bytes, also when they add only zeros.
///
/// Most integers of a block fit in their prefix, so that byte is read at each caller.
#[inline(always)]
pub(crate) fn decode(rest: &mut &[u8], prefix: u32) -> Option<u64> {
    let max = (1_u64 << prefix) - 1;
    let value = u64::from(*rest.split_off_first()?) & max;
    if value < max {
        return Some(value);
    }
    // The call takes and gives the rest by value, so each caller keeps it in registers.
    let (value, after) = decode_long(rest, max)?;
    *rest = after;
    Some(value)
}

/// The integer whose first byte has a full prefix of value `max`, and whose continuation bytes start `rest`, and the
/// bytes after it.
#[inline(never)]
fn decode_long(mut rest: &[u8], max: u64) -> Option<(u64, &[u8])> {
    let mut value = max;
    let mut shift = 0;
    loop {
        let byte = *rest.split_off_first()?;
        let bits = u64::from(byte & 0x7f);
        let shifted = bits.checked_shl(shift).filter(|shifted| shifted >> shift == bits)?;
        value = value.checked_add(shifted)?;
        if byte & 0x80 == 0 {
            return Some((value, rest));
        }
        shift += 7;
    }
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
// copies of it into the miss path of the HPACK encoder, which then took 4% to 6% more cycles.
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
