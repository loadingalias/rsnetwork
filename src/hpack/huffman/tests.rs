use std::collections::HashMap;

use super::{CODES, Case, Fill, Partial, Refused, decode, encode, encoded_len};

/// The Huffman string of `string`, also when it is longer: a code has at most 30 bits, so the
/// string has at most 4 bytes for each byte, and 1 for the padding.
fn encoded(string: &[u8]) -> Vec<u8> {
    let mut code = vec![0; 4 * string.len() + 1];
    let limit = code.len();
    let len = encode(string, Case::Same, &mut code, limit).expect("the string fits");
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
            let mut out = vec![0; string.len()];
            assert_eq!(decode(&code, &mut out), Ok(string.len()), "padding {padding}");
            assert_eq!(out, string, "padding {padding}");
            // A zero bit makes the padding a code or a refusal, never the end of the same string.
            for bit in 0..padding {
                let mut zero = code.clone();
                *zero.last_mut().unwrap() ^= 1 << bit;
                let decoded = decode(&zero, &mut [0; 64]);
                assert_ne!(decoded, Ok(string.len()), "padding {padding}, bit {bit}");
            }
            code.push(0xff);
            let decoded = decode(&code, &mut [0; 64]);
            assert_eq!(decoded, Err(Refused::Invalid), "padding {}", padding + 8);
        }
    }
    let x = encoded(&[b'x'; 16]);
    let eos = [&x[..], &[0xff; 4], &x].concat();
    assert_eq!(decode(&eos, &mut [0; 64]), Err(Refused::Invalid), "EOS");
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
        let mut out = vec![0; string.len()];
        assert_eq!(decode(&code, &mut out), Ok(string.len()));
        assert_eq!(out, string);
    }
}

/// The Huffman string of `string` in `case`, one bit at a time from [`CODES`], with no part of
/// the encoder.
fn reference(string: &[u8], case: Case) -> Vec<u8> {
    let mut bits: Vec<bool> = Vec::new();
    for &byte in string {
        let byte = if case == Case::Lower {
            byte.to_ascii_lowercase()
        } else {
            byte
        };
        let (code, len) = CODES[usize::from(byte)];
        bits.extend((0..len).rev().map(|bit| code >> bit & 1 == 1));
    }
    bits.resize(bits.len().next_multiple_of(8), true);
    bits.chunks(8)
        .map(|byte| byte.iter().fold(0, |acc, &bit| acc << 1 | u8::from(bit)))
        .collect()
}

/// Each encoder, the scalar one and on x86_64 with AVX-512 the vector one, gives the string of
/// the bit-by-bit code for each length, alphabet, case, limit, and room. Its strings cross the
/// steps of 64 bytes and the groups of 8, and long codes force the pairs. A vector encoder that
/// loses the bits of the code before a step, a window, or the last byte fails here.
#[test]
fn each_encoder_gives_the_bit_by_bit_string_or_refuses_a_longer_one() {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move |bound: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        usize::try_from(state % bound as u64).unwrap()
    };
    let text = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/.-_;:=, ";
    for _ in 0..20_000 {
        let len = if next(4) == 0 { next(300) } else { next(140) };
        let alphabet = next(3);
        let string: Vec<u8> = (0..len)
            .map(|_| match alphabet {
                0 => text[next(text.len())],
                1 => u8::try_from(next(128)).unwrap(),
                _ => u8::try_from(next(256)).unwrap(),
            })
            .collect();
        let case = if next(2) == 0 { Case::Same } else { Case::Lower };
        let expected = reference(&string, case);
        let room = next(expected.len() + 16);
        let limit = if next(2) == 0 { room } else { next(room + 1) };
        let want = (expected.len() <= limit).then_some(expected.len());
        let mut out = vec![0; room];
        let got = match case {
            Case::Same => super::scalar(&string, |byte| Case::Same.fold(byte), &mut out, limit),
            Case::Lower => super::scalar(&string, |byte| Case::Lower.fold(byte), &mut out, limit),
        };
        assert_eq!(got, want, "scalar: {string:?} {case:?} room {room} limit {limit}");
        if let Some(len) = got {
            assert_eq!(out[..len], expected, "scalar: {string:?} {case:?}");
        }
        #[cfg(target_arch = "x86_64")]
        if let Some(features) = super::avx512::Features::detect() {
            let mut out = vec![0; room];
            let got = features.encode(&string, case, &mut out, limit);
            assert_eq!(got, want, "AVX-512: {string:?} {case:?} room {room} limit {limit}");
            if let Some(len) = got {
                assert_eq!(out[..len], expected, "AVX-512: {string:?} {case:?}");
            }
        }
    }
}

/// The bytes of the Huffman string `code`, one bit at a time from [`CODES`], with no part of the
/// decoder, or `None` when RFC 7541, section 5.2, refuses it: EOS, or padding that is longer than 7
/// bits or has a zero bit.
fn reference_decode(code: &[u8]) -> Option<Vec<u8>> {
    let symbols: HashMap<(u32, u8), usize> = CODES.iter().enumerate().map(|(symbol, &code)| (code, symbol)).collect();
    let (mut out, mut value, mut len) = (Vec::new(), 0_u32, 0_u8);
    for bit in code
        .iter()
        .flat_map(|&byte| (0..8).rev().map(move |at| u32::from(byte >> at & 1)))
    {
        (value, len) = (value << 1 | bit, len + 1);
        if let Some(&symbol) = symbols.get(&(value, len)) {
            out.push(u8::try_from(symbol).ok()?);
            (value, len) = (0, 0);
        }
    }
    (len <= 7 && value == (1 << len) - 1).then_some(out)
}

/// Each decode gives the bytes or the refusal of the bit-by-bit decode: of a whole string into a
/// room that is shorter, equal, or longer, and of a string in pieces, as the QPACK encoder stream
/// gives them. The strings are codes of header text and of each byte value, the same codes with
/// one bit changed or cut, and random bytes, which hold EOS and bad padding. A decoder that writes
/// a code past the end of its bits, loses the bits of a piece, or accepts a refused string fails.
#[test]
fn each_decode_gives_the_bytes_or_the_refusal_of_the_bit_by_bit_decode() {
    let mut state = 0x2545_f491_4f6c_dd1d_u64;
    let mut next = move |bound: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        usize::try_from(state % bound as u64).unwrap()
    };
    let text = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/.-_;:=, ";
    for _ in 0..50_000 {
        let len = if next(4) == 0 { next(300) } else { next(40) };
        let string: Vec<u8> = (0..len)
            .map(|_| match next(3) {
                0 => u8::try_from(next(256)).unwrap(),
                _ => text[next(text.len())],
            })
            .collect();
        let mut code = match next(4) {
            0 => (0..next(48)).map(|_| u8::try_from(next(256)).unwrap()).collect(),
            _ => encoded(&string),
        };
        if !code.is_empty() && next(3) == 0 {
            let at = next(code.len());
            if next(2) == 0 {
                code[at] ^= 1 << next(8);
            } else {
                code.truncate(at);
            }
        }
        let want = reference_decode(&code);
        let full = want.as_ref().map_or(code.len() * 8 / 5, Vec::len);
        let room = match next(3) {
            0 => full,
            1 => next(full + 1),
            _ => full + next(64),
        };
        let mut out = vec![0; room];
        match (decode(&code, &mut out), &want) {
            (Ok(len), Some(bytes)) => {
                assert_eq!(len, bytes.len(), "{code:02x?}");
                assert_eq!(out[..len.min(room)], bytes[..len.min(room)], "{code:02x?}");
            }
            (Err(Refused::Invalid), None) => {}
            (got, _) => panic!("{code:02x?} in a room of {room}: {got:?}, and the bit-by-bit decode {want:?}"),
        }
        let mut space = vec![0; code.len() * 8 / 5];
        let limit = space.len();
        let mut fill = Fill {
            out: &mut space,
            len: 0,
        };
        let (mut partial, mut rest, mut got) = (Partial::default(), &code[..], Ok(0));
        while got.is_ok() {
            let (piece, after) = rest.split_at(if rest.is_empty() { 0 } else { 1 + next(rest.len()) });
            rest = after;
            got = partial
                .decode(piece, &mut fill, limit, rest.is_empty())
                .map(|n| got.unwrap() + n);
            if rest.is_empty() {
                break;
            }
        }
        match (got, &want) {
            (Ok(len), Some(bytes)) => assert_eq!(fill.out[..len], bytes[..], "pieces of {code:02x?}"),
            (Err(Refused::Invalid), None) => {}
            (got, _) => panic!("pieces of {code:02x?}: {got:?}, and the bit-by-bit decode {want:?}"),
        }
    }
}
