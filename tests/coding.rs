//! HTTP content coding (N611): the vectors of `tests/fixtures/coding`, which CPython's `gzip` and
//! `zlib` wrote, through a decoder with input in pieces and short outputs.
#![cfg(feature = "coding")]

use core::num::{NonZeroU32, NonZeroU64};

use rsnetwork::capacity::Budget;
use rsnetwork::coding::{Coding, Decoder, Error, Limits, Status};
use rsnetwork::value::Field;

const TEXT: &[u8] = include_bytes!("fixtures/coding/text.txt");
const GZIP: &[u8] = include_bytes!("fixtures/coding/text.gz");
const ZLIB: &[u8] = include_bytes!("fixtures/coding/text.zz");
const RAW: &[u8] = include_bytes!("fixtures/coding/text.deflate");
/// Two gzip members: the first half of the text, then the second half.
const TWO: &[u8] = include_bytes!("fixtures/coding/two.gz");
/// 8 MiB of zero bytes in 8,175 coded bytes.
const BOMB: &[u8] = include_bytes!("fixtures/coding/bomb.gz");

fn budget() -> Budget {
    Budget::new(NonZeroU64::new(8 << 20).unwrap())
}

/// Decodes `coded` in pieces of `piece` bytes into outputs of `out` bytes. Gives the decoded bytes,
/// and the refusal of a call or of the end.
fn decode(coding: Coding, limits: Limits, coded: &[u8], piece: usize, out: usize) -> (Vec<u8>, Result<(), Error>) {
    let mut decoder = Decoder::new(coding, limits, &budget()).unwrap();
    let mut decoded = Vec::new();
    let mut output = vec![0; out];
    for mut input in coded.chunks(piece) {
        loop {
            match decoder.decode(input, &mut output) {
                Ok(progress) => {
                    decoded.extend_from_slice(&output[..progress.written]);
                    input = &input[progress.read..];
                    if progress.status != Status::Output && input.is_empty() {
                        break;
                    }
                }
                Err(error) => return (decoded, Err(error)),
            }
        }
    }
    (decoded, decoder.finish())
}

#[test]
fn independent_gzip_and_zlib_bodies_decode_in_pieces_into_short_outputs() {
    for (coding, coded) in [(Coding::Gzip, GZIP), (Coding::Deflate, ZLIB), (Coding::Gzip, TWO)] {
        for (piece, out) in [(1, 1), (7, 3), (4096, 1 << 16)] {
            let (decoded, end) = decode(coding, Limits::DEFAULT, coded, piece, out);
            assert_eq!(end, Ok(()), "{coding:?} {piece} {out}");
            assert!(decoded == TEXT, "{coding:?} {piece} {out}");
        }
    }
}

#[test]
fn a_bomb_stops_at_its_bound_with_no_byte_past_it() {
    let limits = Limits {
        decoded_bytes_max: 1 << 20,
        ratio_max: u32::MAX,
        ..Limits::DEFAULT
    };
    let (decoded, end) = decode(Coding::Gzip, limits, BOMB, 4096, 4096);
    assert_eq!((decoded.len(), end), (1 << 20, Err(Error::Expansion)));
    // The ratio stops it before the absolute bound: at most 100 bytes for each coded byte.
    let (decoded, end) = decode(Coding::Gzip, Limits::DEFAULT, BOMB, 4096, 4096);
    assert!(decoded.len() <= BOMB.len() * 100, "{}", decoded.len());
    assert_eq!(end, Err(Error::Expansion));
}

#[test]
fn a_broken_check_a_trailing_byte_and_a_cut_never_give_a_complete_body() {
    let changed = |coded: &[u8], at: usize| {
        let mut coded = coded.to_vec();
        coded[at] ^= 1;
        coded
    };
    // The CRC-32 of gzip is the first 4 bytes of its trailer, and the Adler-32 ends zlib.
    let crc = changed(GZIP, GZIP.len() - 8);
    assert_eq!(
        decode(Coding::Gzip, Limits::DEFAULT, &crc, 64, 64).1,
        Err(Error::Integrity)
    );
    let adler = changed(ZLIB, ZLIB.len() - 1);
    assert_eq!(
        decode(Coding::Deflate, Limits::DEFAULT, &adler, 64, 64).1,
        Err(Error::Integrity)
    );
    for (coding, coded) in [(Coding::Gzip, GZIP), (Coding::Deflate, ZLIB)] {
        let padded = [coded, &[0]].concat();
        assert_eq!(
            decode(coding, Limits::DEFAULT, &padded, 64, 64).1,
            Err(Error::Malformed)
        );
        let cut = &coded[..coded.len() - 1];
        assert_eq!(decode(coding, Limits::DEFAULT, cut, 64, 64).1, Err(Error::Truncated));
    }
    // Raw DEFLATE is not HTTP `deflate`.
    assert_eq!(
        decode(Coding::Deflate, Limits::DEFAULT, RAW, 64, 64).1,
        Err(Error::Malformed)
    );
}

#[test]
fn a_preset_dictionary_refuses_before_its_deflate_stream() {
    // CMF 0x78 and FLG 0x20 (FDICT, with a valid check), the identifier, and no DEFLATE byte.
    let mut decoder = Decoder::new(Coding::Deflate, Limits::DEFAULT, &budget()).unwrap();
    let refused = decoder.decode(&[0x78, 0x20, 1, 2, 3, 4], &mut [0; 64]);
    assert_eq!(refused, Err(Error::Malformed));
}

#[test]
fn members_past_the_limit_refuse() {
    let limits = Limits {
        members_max: NonZeroU32::MIN,
        ..Limits::DEFAULT
    };
    // A refused call gives no count of what it wrote, so the input comes one byte at a time: the
    // first byte of the second member refuses, after each byte of the first.
    let (decoded, end) = decode(Coding::Gzip, limits, TWO, 1, 4096);
    assert_eq!(
        (decoded.as_slice(), end),
        (&TEXT[..TEXT.len() / 2], Err(Error::Members))
    );
}

#[test]
fn the_coding_of_a_message_and_the_selection_follow_their_fields() {
    let fields = |pairs: &[(&'static [u8], &'static [u8])]| -> Vec<Field<'static>> {
        pairs
            .iter()
            .map(|&(name, value)| Field::new(name, value).unwrap())
            .collect()
    };
    assert_eq!(
        Coding::of(fields(&[(b"Content-Encoding", b"GZIP")])),
        Ok(Some(Coding::Gzip))
    );
    assert_eq!(Coding::of(fields(&[(b"content-encoding", b"identity")])), Ok(None));
    assert_eq!(
        Coding::of(fields(&[(b"content-encoding", b"br")])),
        Err(Error::Unsupported)
    );
    assert_eq!(
        Coding::of(fields(&[(b"content-encoding", b"gzip, deflate")])),
        Err(Error::Unsupported)
    );
    let both = [Coding::Gzip, Coding::Deflate];
    let select = |value: &'static [u8]| {
        let field = [(b"accept-encoding".as_slice(), value)];
        Coding::select(fields(&field[..usize::from(!value.is_empty())]), &both)
    };
    assert_eq!(select(b""), None);
    assert_eq!(select(b"deflate, gzip"), Some(Coding::Gzip));
    assert_eq!(select(b"gzip;q=0.5, deflate;q=0.8"), Some(Coding::Deflate));
    assert_eq!(select(b"gzip;q=0, *;q=0.1"), Some(Coding::Deflate));
    assert_eq!(select(b"br, identity"), None);
    // A weight that breaks its syntax is 0.
    assert_eq!(select(b"gzip;q=0.a, deflate;q=2"), None);
}
