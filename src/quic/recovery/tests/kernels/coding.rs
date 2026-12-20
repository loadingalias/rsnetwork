//! NET Content Coding: the decode of a gzip body and of a Brotli body, with a new decoder for each
//! body, and the encode of the text with gzip at each level and with Brotli at each quality, with
//! one encoder that a reset starts again for each body, against the copy of its identity bytes,
//! each into outputs of 16 KiB. One more encode makes a new encoder for each body. The throughput
//! counts decoded bytes.

use core::hint::black_box;
use criterion::{Criterion, Throughput};

use super::budget;
#[cfg(feature = "brotli")]
use crate::coding::Quality;
use crate::coding::{Coding, Decoder, Encoder, Flush, Level, Limits, Profile, Status};

const TEXT: &[u8] = include_bytes!("../../../../../tests/fixtures/coding/text.txt");
const GZIP: &[u8] = include_bytes!("../../../../../tests/fixtures/coding/text.gz");
#[cfg(feature = "brotli")]
const BROTLI: &[u8] = include_bytes!("../../../../../tests/fixtures/coding/text.br");

pub(super) fn bodies(c: &mut Criterion) {
    let mut group = c.benchmark_group("coding");
    group.throughput(Throughput::Elements(TEXT.len() as u64));
    let budget = budget();
    let mut output = vec![0; 16 * 1024];
    let mut bodies = vec![("gzip_20k", Coding::Gzip, GZIP)];
    #[cfg(feature = "brotli")]
    bodies.push(("br_20k", Coding::Brotli, BROTLI));
    for (name, coding, coded) in bodies {
        group.bench_function(name, |b| {
            b.iter(|| {
                let mut decoder = Decoder::new(coding, Limits::DEFAULT, &budget).unwrap();
                let mut input = black_box(coded);
                while !input.is_empty() || decoder.finish().is_err() {
                    let progress = decoder.decode(input, &mut output).unwrap();
                    input = &input[progress.read..];
                    black_box(&output[..progress.written]);
                    if progress.status == Status::Done {
                        break;
                    }
                }
            })
        });
    }
    let encode = |encoder: &mut Encoder, output: &mut [u8]| {
        let mut input = black_box(TEXT);
        loop {
            let progress = encoder.encode(input, output, Flush::Finish);
            input = &input[progress.read..];
            black_box(&output[..progress.written]);
            if progress.status == Status::Done {
                break;
            }
        }
    };
    let mut profiles = vec![
        ("gzip_encode_l1_20k", Profile::Gzip(Level::L1)),
        ("gzip_encode_l6_20k", Profile::Gzip(Level::L6)),
        ("gzip_encode_l9_20k", Profile::Gzip(Level::L9)),
    ];
    #[cfg(feature = "brotli")]
    for (name, quality) in [
        ("br_encode_q4_20k", Quality::Q4),
        ("br_encode_q5_20k", Quality::Q5),
        ("br_encode_q6_20k", Quality::Q6),
    ] {
        profiles.push((
            name,
            Profile::Brotli {
                quality,
                window_bits: 22,
            },
        ));
    }
    for (name, profile) in profiles {
        let mut encoder = Encoder::new(profile, &budget).unwrap();
        group.bench_function(name, |b| {
            b.iter(|| {
                encoder.reset();
                encode(&mut encoder, &mut output);
            })
        });
    }
    group.bench_function("gzip_encode_new_l6_20k", |b| {
        b.iter(|| {
            encode(
                &mut Encoder::new(Profile::Gzip(Level::L6), &budget).unwrap(),
                &mut output,
            )
        })
    });
    group.bench_function("identity_20k", |b| {
        b.iter(|| {
            for part in black_box(TEXT).chunks(output.len()) {
                output[..part.len()].copy_from_slice(part);
                black_box(&output[..part.len()]);
            }
        })
    });
}
