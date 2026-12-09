//! NET Content Coding: the decode of a gzip body, with a new decoder for each body, against the copy
//! of its identity bytes, both into outputs of 16 KiB. The throughput counts decoded bytes.

use core::hint::black_box;
use criterion::{Criterion, Throughput};

use super::budget;
use crate::coding::{Coding, Decoder, Limits, Status};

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
    group.bench_function("identity_20k", |b| {
        b.iter(|| {
            for part in black_box(TEXT).chunks(output.len()) {
                output[..part.len()].copy_from_slice(part);
                black_box(&output[..part.len()]);
            }
        })
    });
}
