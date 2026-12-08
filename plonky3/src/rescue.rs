//! Native Rescue-Prime (Rp64_256) over Plonky3's Goldilocks, matching Winterfell's Rp64_256 permutation.
//!
//! Notes are committed as `C = Rescue(value, b0, b1, b2, b3)` with Winterfell's Rp64_256 permutation
//! (same MDS, ARK schedule, S-box exponents, sponge init) over `p3_goldilocks::Goldilocks`. The
//! blinding is 4 field elements (about 256 bits); hiding is computational. A cross-check test asserts
//! the digest equals Winterfell's `hash_elements` on the same 5 elements.

use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_goldilocks::Goldilocks;

use crate::constants::{ARK1, ARK2, INV_ALPHA, MDS, NUM_ROUNDS, STATE_WIDTH};

#[inline]
fn fe(x: u64) -> Goldilocks {
    Goldilocks::from_u64(x)
}

/// MDS matrix-vector product over Goldilocks.
fn mds_mul(state: &[Goldilocks; STATE_WIDTH]) -> [Goldilocks; STATE_WIDTH] {
    let mut out = [Goldilocks::ZERO; STATE_WIDTH];
    for (i, oi) in out.iter_mut().enumerate() {
        let mut acc = Goldilocks::ZERO;
        for (j, sj) in state.iter().enumerate() {
            acc += *sj * fe(MDS[i][j]);
        }
        *oi = acc;
    }
    out
}

/// One full Rescue round: forward S-box (x^7), MDS, +ARK1, inverse S-box (x^(1/7)), MDS, +ARK2.
pub fn apply_round(state: &mut [Goldilocks; STATE_WIDTH], r: usize) {
    for s in state.iter_mut() {
        *s = s.exp_u64(7);
    }
    *state = mds_mul(state);
    for (i, s) in state.iter_mut().enumerate() {
        *s += fe(ARK1[r][i]);
    }
    for s in state.iter_mut() {
        *s = s.exp_u64(INV_ALPHA);
    }
    *state = mds_mul(state);
    for (i, s) in state.iter_mut().enumerate() {
        *s += fe(ARK2[r][i]);
    }
}

/// Advance `state` by one Rescue round and ALSO return the inverse-S-box output `s`
/// (s = (MDS·cur^7 + ARK1)^(1/7)), the low-degree intermediate the AIR commits to so the round
/// constants are never nested inside a power: `s^7 = MDS·cur^7 + ARK1` and `next = MDS·s + ARK2`.
pub fn round_intermediate(state: &mut [Goldilocks; STATE_WIDTH], r: usize) -> [Goldilocks; STATE_WIDTH] {
    // first half: y = MDS·(cur^7) + ARK1
    let mut y = *state;
    for x in y.iter_mut() { *x = x.exp_u64(7); }
    y = mds_mul(&y);
    for (i, x) in y.iter_mut().enumerate() { *x += fe(ARK1[r][i]); }
    // inverse S-box: s = y^(1/7)
    let mut s = y;
    for x in s.iter_mut() { *x = x.exp_u64(INV_ALPHA); }
    // second half: next = MDS·s + ARK2
    let mut nxt = mds_mul(&s);
    for (i, x) in nxt.iter_mut().enumerate() { *x += fe(ARK2[r][i]); }
    *state = nxt;
    s
}

/// Number of blinding elements in a note commitment (4 x 64 bits, about 256 bits).
pub const BLINDING_ELEMS: usize = 4;
/// Sponge capacity cell 0 for a note: the element count (value + 4 blinding elements = 5), as in
/// Winterfell `hash_elements` for a 5-element input.
pub const NOTE_CAPACITY_INIT: u64 = 1 + BLINDING_ELEMS as u64;
/// State cells that are zero at sponge init for a note (capacity 1..4, unused rate cells 9..12).
pub const NOTE_ZERO_CELLS: [usize; 6] = [1, 2, 3, 9, 10, 11];

/// Sponge init matching Winterfell `hash_elements([value, b0, b1, b2, b3])`: capacity cell 0 =
/// element count (5), value at rate cell 4, blinding at rate cells 5..9, rest zero.
pub fn init_state(value: u64, blinding: &[u64; BLINDING_ELEMS]) -> [Goldilocks; STATE_WIDTH] {
    let mut s = [Goldilocks::ZERO; STATE_WIDTH];
    s[0] = fe(NOTE_CAPACITY_INIT);
    s[4] = fe(value);
    for (k, b) in blinding.iter().enumerate() {
        s[5 + k] = fe(*b);
    }
    s
}

/// The 4-element Rescue note digest (state cells 4..8 after the permutation).
pub fn hash_note(value: u64, blinding: &[u64; BLINDING_ELEMS]) -> [Goldilocks; 4] {
    let mut s = init_state(value, blinding);
    for r in 0..NUM_ROUNDS {
        apply_round(&mut s, r);
    }
    [s[4], s[5], s[6], s[7]]
}

/// The 32-byte note commitment (4 x u64 little-endian, canonical).
pub fn commit_bytes(value: u64, blinding: &[u64; BLINDING_ELEMS]) -> [u8; 32] {
    let d = hash_note(value, blinding);
    let mut b = [0u8; 32];
    for k in 0..4 {
        b[k * 8..k * 8 + 8].copy_from_slice(&d[k].as_canonical_u64().to_le_bytes());
    }
    b
}

/// Draw a fresh 4-element blinding (each element canonical, < p) from OS entropy.
#[cfg(feature = "prover")]
pub fn random_blinding() -> [u64; BLINDING_ELEMS] {
    let mut out = [0u64; BLINDING_ELEMS];
    for o in out.iter_mut() {
        loop {
            let mut b = [0u8; 8];
            getrandom::fill(&mut b).expect("os entropy");
            let x = u64::from_le_bytes(b);
            if x < crate::config::GOLDILOCKS_P {
                *o = x;
                break;
            }
        }
    }
    out
}
