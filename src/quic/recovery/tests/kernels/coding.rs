//! NET Content Coding: the decode of a gzip body, with a new decoder for each body, and its encode
//! at each level, with one encoder that a reset starts again for each body, against the copy of
//! its identity bytes, each into outputs of 16 KiB. One more encode makes a new encoder for each
//! body. The throughput counts decoded bytes.

use core::hint::black_box;
use criterion::{Criterion, Throughput};

use super::budget;
use crate::coding::{Coding, Decoder, Encoder, Flush, Level, Limits, Status};

const TEXT: &[u8] = include_bytes!("../../../../../tests/fixtures/coding/text.txt");
const GZIP: &[u8] = include_bytes!("../../../../../tests/fixtures/coding/text.gz");

pub(super) fn bodies(c: &mut Criterion) {
    let mut group = c.benchmark_group("coding");
    group.throughput(Throughput::Elements(TEXT.len() as u64));
    let budget = budget();
    let mut output = vec![0; 16 * 1024];
    group.bench_function("gzip_20k", |b| {
        b.iter(|| {
            let mut decoder = Decoder::new(Coding::Gzip, Limits::DEFAULT, &budget).unwrap();
            let mut input = black_box(GZIP);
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
    for (name, level) in [
        ("gzip_encode_l1_20k", Level::L1),
        ("gzip_encode_l6_20k", Level::L6),
        ("gzip_encode_l9_20k", Level::L9),
    ] {
        let mut encoder = Encoder::new(Coding::Gzip, level, &budget).unwrap();
        group.bench_function(name, |b| {
            b.iter(|| {
                encoder.reset(level);
                encode(&mut encoder, &mut output);
            })
        });
    }
    group.bench_function("gzip_encode_new_l6_20k", |b| {
        b.iter(|| {
            encode(
                &mut Encoder::new(Coding::Gzip, Level::L6, &budget).unwrap(),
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
