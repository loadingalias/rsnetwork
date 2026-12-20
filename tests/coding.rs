//! HTTP content coding (N611, N618, and N614): the vectors of `tests/fixtures/coding`, which
//! CPython's `gzip` and `zlib` and the `brotli` 1.2.1 encoder of Google wrote, through a decoder
//! with input in pieces and short outputs, and the encoder, whose bodies that decoder reads.
#![cfg(feature = "coding")]

use core::num::{NonZeroU32, NonZeroU64};

use rsnetwork::capacity::Budget;
use rsnetwork::coding::{Coding, Decoder, Encoder, Error, Flush, Level, Limits, Profile, Status};
#[cfg(feature = "brotli")]
use rsnetwork::coding::{Progress, Quality};
use rsnetwork::value::Field;

const TEXT: &[u8] = include_bytes!("fixtures/coding/text.txt");
const GZIP: &[u8] = include_bytes!("fixtures/coding/text.gz");
const ZLIB: &[u8] = include_bytes!("fixtures/coding/text.zz");
const RAW: &[u8] = include_bytes!("fixtures/coding/text.deflate");
/// Two gzip members: the first half of the text, then the second half.
const TWO: &[u8] = include_bytes!("fixtures/coding/two.gz");
/// 8 MiB of zero bytes in 8,175 coded bytes.
const BOMB: &[u8] = include_bytes!("fixtures/coding/bomb.gz");
/// The text as a Brotli stream that declares a window of 4 MiB (`brotli -q 11 -w 22`).
#[cfg(feature = "brotli")]
const BR: &[u8] = include_bytes!("fixtures/coding/text.br");
/// The text as a Brotli stream that declares a window of 16 MiB (`brotli -q 11 -w 24`).
#[cfg(feature = "brotli")]
const BR_WIDE: &[u8] = include_bytes!("fixtures/coding/wide.br");
/// 8 MiB of zero bytes in 14 coded bytes.
#[cfg(feature = "brotli")]
const BR_BOMB: &[u8] = include_bytes!("fixtures/coding/bomb.br");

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

/// Encodes `input` in pieces of `piece` bytes into outputs of `out` bytes. The last piece ends the
/// body.
fn encode(encoder: &mut Encoder, input: &[u8], piece: usize, out: usize) -> Vec<u8> {
    let mut coded = Vec::new();
    let mut output = vec![0; out];
    let mut pieces = input.chunks(piece).peekable();
    while let Some(mut piece) = pieces.next() {
        let flush = if pieces.peek().is_none() {
            Flush::Finish
        } else {
            Flush::None
        };
        loop {
            let progress = encoder.encode(piece, &mut output, flush);
            coded.extend_from_slice(&output[..progress.written]);
            piece = &piece[progress.read..];
            match progress.status {
                Status::Done => return coded,
                Status::Output => {}
                Status::Input => break,
            }
        }
    }
    panic!("the encoder did not end the body");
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

/// The rscodec decoder of Brotli, apart from this crate: the bytes of the whole stream `coded`.
#[cfg(feature = "brotli")]
fn brotli_decoded(coded: &[u8]) -> Vec<u8> {
    let mut decoder = rscodec::brotli::Decoder::new(vec![0; rscodec::brotli::TABLES_MAX], Vec::new());
    let mut output = vec![0; 2 * TEXT.len()];
    let progress = decoder.decode_at(coded, &mut output, 0, usize::MAX).unwrap();
    assert_eq!((progress.status, progress.read), (Status::Done, coded.len()));
    output.truncate(progress.written);
    output
}

/// The Brotli profile of the tests, and a budget for its 13.6 MiB.
#[cfg(feature = "brotli")]
const BROTLI: Profile = Profile::Brotli {
    quality: Quality::Q5,
    window_bits: 22,
};

#[cfg(feature = "brotli")]
fn brotli_budget() -> Budget {
    Budget::new(NonZeroU64::new(64 << 20).unwrap())
}

/// A gzip or `deflate` encoder holds about 650 KiB. A debug build copies a value that moves by
/// return, so an encoder that moves through the stack overflows a thread of 2 MiB: the default
/// stack of a test thread and of a Tokio worker.
#[test]
fn a_thread_of_2_mib_makes_an_encoder_and_encodes_in_a_debug_build() {
    std::thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(|| {
            for (profile, coding) in [
                (Profile::Gzip(Level::L6), Coding::Gzip),
                (Profile::Deflate(Level::L6), Coding::Deflate),
            ] {
                let mut encoder = Encoder::new(profile, &budget()).unwrap();
                let coded = encode(&mut encoder, TEXT, TEXT.len(), 1 << 16);
                let decoded = decode(coding, Limits::DEFAULT, &coded, coded.len(), TEXT.len());
                assert!(decoded == (TEXT.to_vec(), Ok(())), "{coding:?}");
            }
            #[cfg(feature = "brotli")]
            {
                let mut encoder = Encoder::new(BROTLI, &brotli_budget()).unwrap();
                assert!(brotli_decoded(&encode(&mut encoder, TEXT, TEXT.len(), 1 << 16)) == TEXT);
            }
        })
        .unwrap()
        .join()
        .unwrap();
}

/// Wrapper rules 2 and 4 of NET Content Coding: one gzip member with the fixed header of RFC 1952,
/// one zlib stream with no preset dictionary (RFC 1950), and equal bytes for equal input and level,
/// however the calls split the input and the output. The budget pays for the state.
#[test]
fn two_encodes_of_one_input_at_one_level_give_equal_bytes_that_decode_to_the_input() {
    // XFL of RFC 1952: 4 for the fastest method, 2 for the slowest, 0 for another.
    for (level, xfl) in [(Level::L1, 4), (Level::L6, 0), (Level::L9, 2)] {
        for (profile, coding) in [
            (Profile::Gzip(level), Coding::Gzip),
            (Profile::Deflate(level), Coding::Deflate),
        ] {
            let mut encoder = Encoder::new(profile, &budget()).unwrap();
            let whole = encode(&mut encoder, TEXT, TEXT.len(), 1 << 16);
            encoder.reset();
            let pieces = encode(&mut encoder, TEXT, 7, 3);
            assert!(whole == pieces, "{profile:?}");
            assert_eq!(decode(coding, Limits::DEFAULT, &whole, 64, 64), (TEXT.to_vec(), Ok(())));
            if coding == Coding::Gzip {
                // ID1, ID2, CM 8, no flag, MTIME 0, XFL, and OS 255.
                assert_eq!(whole[..10], [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, xfl, 0xff]);
            } else {
                // CM 8 with a window of 32 KiB, no FDICT, and the check of the two bytes.
                assert_eq!((whole[0], whole[1] & 0x20), (0x78, 0));
                assert_eq!(u16::from_be_bytes([whole[0], whole[1]]) % 31, 0);
            }
        }
    }
    let small = Budget::new(NonZeroU64::new(64 << 10).unwrap());
    assert_eq!(
        Encoder::new(Profile::Gzip(Level::L1), &small).unwrap_err(),
        Error::Budget
    );
}

/// RFC 7932 streams at each quality: equal bytes for equal input and quality, however the calls
/// split the input and the output, and the decoder of rscodec reads them back. The budget pays for
/// both buffers that the encoder lends rscodec.
#[cfg(feature = "brotli")]
#[test]
fn two_brotli_encodes_of_one_input_at_one_quality_give_equal_bytes_that_decode_to_the_input() {
    for quality in [Quality::Q4, Quality::Q5, Quality::Q6] {
        let profile = Profile::Brotli {
            quality,
            window_bits: 22,
        };
        let mut encoder = Encoder::new(profile, &brotli_budget()).unwrap();
        let whole = encode(&mut encoder, TEXT, TEXT.len(), 1 << 16);
        encoder.reset();
        let pieces = encode(&mut encoder, TEXT, 7, 3);
        assert!(whole == pieces, "{quality:?}");
        assert!(brotli_decoded(&whole) == TEXT, "{quality:?}");
    }
    // The word buffer at quality 5 takes 8 MiB, and the byte buffer takes 5.6 MiB more.
    let words = rscodec::brotli::Encoder::<Vec<u32>, Vec<u8>>::words(Quality::Q5);
    let small = Budget::new(NonZeroU64::new(4 * words as u64 + (1 << 20)).unwrap());
    assert_eq!(Encoder::new(BROTLI, &small).unwrap_err(), Error::Budget);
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
    // This crate knows Brotli. A build with no `brotli` feature has no decoder for it: keep the
    // bytes as they are.
    assert_eq!(
        Coding::of(fields(&[(b"content-encoding", b"br")])),
        Ok(Some(Coding::Brotli))
    );
    #[cfg(not(feature = "brotli"))]
    assert_eq!(
        Decoder::new(Coding::Brotli, Limits::DEFAULT, &budget()).unwrap_err(),
        Error::Unsupported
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
    let field = [Field::new(b"accept-encoding", b"gzip, br;q=1").unwrap()];
    assert_eq!(
        Coding::select(field, &[Coding::Brotli, Coding::Gzip]),
        Some(Coding::Brotli)
    );
    // A weight that breaks its syntax is 0.
    assert_eq!(select(b"gzip;q=0.a, deflate;q=2"), None);
}

/// [NET Content Coding]: a body that an independent Brotli encoder wrote decodes to its text,
/// however the calls split the input and the output. The budget of 8 MiB pays for the window of
/// 4 MiB that the body declares and for the arena, and has no place for a window of 16 MiB.
#[cfg(feature = "brotli")]
#[test]
fn an_independent_brotli_body_decodes_in_pieces_into_short_outputs() {
    for (piece, out) in [(BR.len(), 64 * 1024), (1000, 4096), (7, 3), (1, 1)] {
        let (decoded, end) = decode(Coding::Brotli, Limits::DEFAULT, BR, piece, out);
        assert_eq!(
            (decoded.as_slice(), end),
            (TEXT, Ok(())),
            "pieces of {piece} into {out}"
        );
    }
}

/// A Brotli bomb stops at the ratio, and at the absolute bound, with no byte past it.
#[cfg(feature = "brotli")]
#[test]
fn a_brotli_bomb_stops_at_its_bound_with_no_byte_past_it() {
    let (decoded, end) = decode(Coding::Brotli, Limits::DEFAULT, BR_BOMB, BR_BOMB.len(), 4096);
    assert!(decoded.len() <= BR_BOMB.len() * 100, "{}", decoded.len());
    assert_eq!(end, Err(Error::Expansion));
    let limits = Limits {
        decoded_bytes_max: 1 << 20,
        ratio_max: u32::MAX,
        ..Limits::DEFAULT
    };
    let (decoded, end) = decode(Coding::Brotli, limits, BR_BOMB, 1, 4096);
    assert_eq!((decoded.len(), end), (1 << 20, Err(Error::Expansion)));
}

/// A Brotli decoder takes no window before the first byte of its body. A declared window above
/// the limit of the caller refuses before the decoder charges or allocates it. An admitted body
/// charges the window that it declares and the arena, and a decoder that drops gives them back.
#[cfg(feature = "brotli")]
#[test]
fn a_brotli_window_above_its_limit_refuses_before_the_decoder_charges_it() {
    const ARENA: u64 = 4 * 667_136;
    let limits = Limits {
        brotli_window_bytes_max: 4 << 20,
        ..Limits::DEFAULT
    };
    let budget = budget();
    let idle = budget.available();
    let mut decoder = Decoder::new(Coding::Brotli, limits, &budget).unwrap();
    let held = budget.available();
    let waits = Progress {
        read: 0,
        written: 0,
        status: Status::Input,
    };
    assert_eq!(decoder.decode(&[], &mut [0; 16]), Ok(waits));
    // The body declares 16 MiB, twice the budget: a decoder that charges first refuses the budget.
    assert_eq!(decoder.decode(BR_WIDE, &mut [0; 16]), Err(Error::Window));
    assert_eq!(decoder.finish(), Err(Error::Window));
    assert_eq!(budget.available(), held);
    drop(decoder);

    let mut decoder = Decoder::new(Coding::Brotli, limits, &budget).unwrap();
    decoder.decode(&BR[..1], &mut []).unwrap();
    // The window, the arena, and the state of the decoder, far below a window of 16 MiB.
    let charged = held - budget.available();
    assert!(
        ((4 << 20) + ARENA..(4 << 20) + ARENA + (1 << 20)).contains(&charged),
        "{charged}"
    );
    // The application cancels the body.
    drop(decoder);
    assert_eq!(budget.available(), idle);
    // A budget below the declared window refuses at the first byte.
    let poor = Budget::new(NonZeroU64::new(1 << 20).unwrap());
    let mut decoder = Decoder::new(Coding::Brotli, Limits::DEFAULT, &poor).unwrap();
    assert_eq!(decoder.decode(BR, &mut [0; 16]), Err(Error::Budget));
}

/// A Brotli stream has no checksum, so its end is its only check: a cut body is never complete,
/// and a byte after the end refuses. The reserved large-window field and a body whose codes do
/// not fit the arena of the caller refuse with their causes.
#[cfg(feature = "brotli")]
#[test]
fn a_cut_a_trailing_byte_and_a_small_arena_never_give_a_complete_brotli_body() {
    let (decoded, end) = decode(Coding::Brotli, Limits::DEFAULT, &BR[..BR.len() - 1], 100, 64);
    assert_eq!(end, Err(Error::Truncated));
    assert!(TEXT.starts_with(&decoded) && decoded.len() < TEXT.len());
    let mut trailing = BR.to_vec();
    trailing.push(0);
    for piece in [trailing.len(), 1] {
        let (_, end) = decode(Coding::Brotli, Limits::DEFAULT, &trailing, piece, 4096);
        assert_eq!(end, Err(Error::Malformed), "pieces of {piece}");
    }
    // RFC 7932, section 9.1: the window bits 1000 with the next bits 001 are reserved.
    let (_, end) = decode(Coding::Brotli, Limits::DEFAULT, &[0x11], 1, 16);
    assert_eq!(end, Err(Error::Malformed));
    let small = Limits {
        brotli_tables_max: 16,
        ..Limits::DEFAULT
    };
    let (_, end) = decode(Coding::Brotli, small, BR, BR.len(), 4096);
    assert_eq!(end, Err(Error::Tables));
}
