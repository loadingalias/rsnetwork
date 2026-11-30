//! The SIMD Huffman kernel of Bun's `bun_highway`, absent: Bun has it only on x86 with AVX-512 VBMI,
//! so this is Bun's own configuration on aarch64, and its scalar one on x86.
#![allow(warnings, clippy::all)]

/// Whether the kernel runs on this CPU.
pub fn has_hpack_huffman_kernel() -> bool {
    false
}

/// The value of Bun's `bun_highway`.
pub const HPACK_HUFFMAN_SPARE_OUT: usize = 16;

/// Never called: `bun_hpack` calls the kernel only when `has_hpack_huffman_kernel` is true.
pub fn hpack_huffman_decode_short(_src: &[u8], _bit_pos: usize, _out: &mut [u8]) -> (usize, usize) {
    unreachable!("no kernel")
}
