use core::convert::identity;

use super::{CODES, Invalid, decode, encode, encoded_len};

/// The Huffman string of `string`, also when it is longer: a code has at most 30 bits, so the
/// string has at most 4 bytes for each byte, and 1 for the padding.
fn encoded(string: &[u8]) -> Vec<u8> {
    let mut code = vec![0; 4 * string.len() + 1];
    let limit = code.len();
    let len = encode(string, identity, &mut code, limit).expect("the string fits");
    code.truncate(len);
    code
}

/// RFC 7541, section 5.2: the padding after the last code is at most 7 bits, all of them one,
/// and EOS in a string refuses. A decoder that reads the padding as a code, or that accepts a
/// zero bit or a byte of padding, takes a string that the RFC forbids.
#[test]
fn the_padding_is_at_most_seven_one_bits_and_eos_refuses() {
    // The code of `a` has 5 bits, so 1 to 8 of them leave each padding of 0 to 7 bits. The 16
    // `x` (7 bits each) are whole bytes, so the end follows a refill of eight bytes.
    for prefix in [&[][..], &[b'x'; 16]] {
        for count in 1..=8 {
            let string = [prefix, &vec![b'a'; count]].concat();
            let mut code = encoded(&string);
            let padding = code.len() * 8 - 7 * prefix.len() - 5 * count;
            let mut out = Vec::new();
            assert_eq!(
                decode(&code, &mut out, usize::MAX),
                Ok(string.len()),
                "padding {padding}"
            );
            assert_eq!(out, string, "padding {padding}");
            // A zero bit makes the padding a code or a refusal, never the end of the same string.
            for bit in 0..padding {
                let mut zero = code.clone();
                *zero.last_mut().unwrap() ^= 1 << bit;
                let decoded = decode(&zero, &mut Vec::new(), usize::MAX);
                assert_ne!(decoded, Ok(string.len()), "padding {padding}, bit {bit}");
            }
            code.push(0xff);
            let decoded = decode(&code, &mut Vec::new(), usize::MAX);
            assert_eq!(decoded, Err(Invalid), "padding {}", padding + 8);
        }
    }
    let x = encoded(&[b'x'; 16]);
    let eos = [&x[..], &[0xff; 4], &x].concat();
    assert_eq!(decode(&eos, &mut Vec::new(), usize::MAX), Err(Invalid), "EOS");
}

/// RFC 7541, Appendix B, gives a canonical code: in the order of length and then symbol, each
/// code is the code before it plus one, shifted left by the change of length. The code is
/// complete, and EOS is 30 one bits. A wrong row of `CODES` breaks one of these facts, and the
/// decoder, which uses only the lengths, then disagrees with the encoder.
#[test]
fn the_code_table_is_the_canonical_complete_code_of_appendix_b() {
    let mut order: Vec<usize> = (0..CODES.len()).collect();
    order.sort_by_key(|&symbol| (CODES[symbol].1, symbol));
    let mut expected = 0_u64;
    let mut previous = CODES[order[0]].1;
    for (position, &symbol) in order.iter().enumerate() {
        let (code, len) = CODES[symbol];
        if position > 0 {
            expected = (expected + 1) << (len - previous);
        }
        previous = len;
        assert_eq!(u64::from(code), expected, "the code of symbol {symbol}");
    }
    let kraft: u64 = CODES.iter().map(|&(_, len)| 1_u64 << (30 - len)).sum();
    assert_eq!(kraft, 1 << 30, "the code is not complete");
    assert_eq!(CODES[256], (0x3fff_ffff, 30), "EOS");
}

/// Each byte value has a code of a different length, up to 30 bits. A decode table that is wrong
/// for a rare length decodes the bytes of real peers wrongly.
#[test]
fn each_byte_value_survives_a_round_trip() {
    let all: Vec<u8> = (0..=255).collect();
    let mut strings: Vec<Vec<u8>> = all.iter().map(|&byte| vec![byte]).collect();
    strings.push(all.clone());
    strings.push(all.iter().rev().copied().collect());
    for string in strings {
        let code = encoded(&string);
        assert_eq!(code.len(), encoded_len(string.iter().copied()));
        let mut out = Vec::new();
        assert_eq!(decode(&code, &mut out, usize::MAX), Ok(string.len()));
        assert_eq!(out, string);
    }
}
