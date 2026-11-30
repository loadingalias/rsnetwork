//! The items of Bun's `bun_core` that `bun_hpack` names: the string map of Bun, which `run.py fetch`
//! copies, and `fast_random`.
#![allow(warnings, clippy::all)]

#[path = "../../../target/src/bun/src/bun_core/comptime_string_map.rs"]
pub mod comptime_string_map;

/// The one item of Bun's string type that the string map names.
pub struct String;

impl String {
    pub fn length(&self) -> usize {
        0
    }
}

/// A fixed seed for the hash of the encoder's index. The time of a hash does not depend on its seed.
pub fn fast_random() -> u64 {
    0x9e37_79b9_7f4a_7c15
}
