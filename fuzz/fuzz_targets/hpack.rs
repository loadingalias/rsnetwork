//! The HPACK decoder reads fuzzed header blocks on one connection. The first byte of the input
//! selects the limits of the decoder, and the second byte the table of an encoder and the limit of
//! its peer. The rest is a sequence of blocks, each after its length in two bytes, big-endian.
//!
//! The decoder holds at most its charge, and no decode changes the charge. The lines of a block
//! stay in the list limit. After `Malformed` or `Overload`, each later block gives the same error.
//! The encoder sends the lines of each decoded block to a second decoder, which must read the same
//! lines, each name in lowercase, with each never-indexed mark, so the tables of the encoder and
//! the second decoder stay in step.

#![no_main]

use core::num::NonZeroU64;

use rsnetwork::buffer::{Backing, WriteLoan};
use rsnetwork::capacity::Budget;
use rsnetwork::hpack::{DecodeError, Decoder, Encoder, FieldLine, Limits};
use rsnetwork_fuzz::{Collect, tracked, tracked_bytes};

/// Table sizes, list sizes, work limits, and peer limits that the control bytes select.
const TABLES: [usize; 4] = [0, 64, 256, 4096];
const LISTS: [usize; 4] = [0, 128, 1024, 16 * 1024];
const WORK: [usize; 4] = [64, 1024, 16 * 1024, 1 << 20];
const PEERS: [usize; 4] = [64, 256, 1024, 4096];

libfuzzer_sys::fuzz_target!(|input: &[u8]| {
    let [control, peer, blocks @ ..] = input else {
        return;
    };
    let mut rest = blocks;
    let pick = |byte: u8, shift: u8| usize::from((byte >> shift) & 3);
    let limits = Limits {
        table_bytes: TABLES[pick(*control, 0)],
        list_bytes: LISTS[pick(*control, 2)],
        work: WORK[pick(*control, 4)],
    };
    let budget = Budget::new(NonZeroU64::new(1 << 24).expect("not zero"));
    let available = budget.available();
    let mut decoder = tracked(|| Decoder::new(limits, &budget)).expect("the budget pays for the decoder");
    // The charge of the decoder pays for each growth of its table.
    let charge = usize::try_from(available - budget.available()).expect("a charge fits");
    let mut lines = Collect::new(limits.list_bytes);
    let mut encoder = Encoder::new(TABLES[pick(*peer, 0)], &budget).expect("the budget pays for the encoder");
    encoder.set_peer_limit(PEERS[pick(*peer, 2)]);
    let wide = Limits {
        table_bytes: 4096,
        list_bytes: 1 << 20,
        work: 1 << 24,
    };
    let mut second = Decoder::new(wide, &budget).expect("the budget pays for the second decoder");
    let mut second_lines = Collect::new(wide.list_bytes);
    let mut failed = None;
    while let &[high, low, ref after @ ..] = rest {
        let len = usize::from(u16::from_be_bytes([high, low])).min(after.len());
        let (block, next) = after.split_at(len);
        rest = next;
        let available = budget.available();
        let result = tracked(|| decoder.decode(block, lines.clear()));
        assert!(tracked_bytes() <= charge, "the decoder holds more than its charge");
        assert_eq!(budget.available(), available, "a decode changed the charge");
        match (result, failed) {
            (Ok(()), None) => {}
            (Err(error), Some(earlier)) => {
                assert_eq!(error, earlier, "a later block gave another error");
                continue;
            }
            (Err(DecodeError::TooLarge), None) => continue,
            (Err(error), None) => {
                failed = Some(error);
                continue;
            }
            (Ok(_), Some(earlier)) => panic!("a block decoded after {earlier}"),
        }
        let received: Vec<FieldLine<'_>> = lines.lines().collect();
        let size: usize = received
            .iter()
            .map(|line| line.name.len() + line.value.len() + 32)
            .sum();
        assert!(size <= limits.list_bytes, "the lines are larger than the list limit");
        let mut out = WriteLoan::new(Backing::from(Vec::with_capacity(1 << 20)));
        encoder
            .encode(received.iter().copied(), &mut out)
            .expect("the region holds the block");
        second
            .decode(out.filled(), second_lines.clear())
            .expect("the second decoder reads the encoder");
        let again: Vec<FieldLine<'_>> = second_lines.lines().collect();
        assert_eq!(
            again.len(),
            received.len(),
            "the second decoder read another number of lines"
        );
        for (line, again) in received.iter().zip(&again) {
            // The encoder writes each name in lowercase (`docs/content/hpack.md`).
            assert_eq!(again.name, line.name.to_ascii_lowercase(), "a name changed");
            assert_eq!(again.value, line.value, "a value changed");
            assert!(
                !line.never_indexed || again.never_indexed,
                "a never-indexed line lost its mark"
            );
        }
    }
});
