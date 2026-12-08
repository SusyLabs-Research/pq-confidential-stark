// Shared test fixtures.
#![allow(dead_code)]
pub const CHAIN: [u8; 32] = [0x51u8; 32];
pub const OTHER_CHAIN: [u8; 32] = [0x52u8; 32];
pub fn bl(x: u64) -> [u64; 4] { [x, x ^ 0x9E37_79B9_7F4A_7C15, x.wrapping_mul(3) | 1, 0x1234_5678 + x] }
