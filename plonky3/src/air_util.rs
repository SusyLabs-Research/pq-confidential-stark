//! Shared pieces of the three AIRs: the gated Rescue round block, the periodic columns, and the
//! verifier-side input decoding (canonical limbs, 32-byte packing).
//!
//! Row layout of every Rescue block (`config::TRACE_ROWS` rows):
//!   rows 0..NUM_ROUNDS      Rescue rounds (state + inverse-S-box intermediate `s`)
//!   row  NUM_ROUNDS (7)     the permutation output; digest cells 4..8 equal the commitment
//!   rows 8..TRACE_ROWS      padding, unconstrained by the Rescue block
//! The round constraints are multiplied by the periodic selector RND (1 on rows 0..7, else 0) and
//! the digest check by the periodic selector DIG (1 on row 7 only), so the padding rows carry no
//! Rescue constraint and the trace height only grows the hiding randomness.

use p3_air::AirBuilder;
use p3_field::PrimeCharacteristicRing;
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;

use crate::config::{Val, GOLDILOCKS_P, TRACE_ROWS};
use crate::constants::{ARK1, ARK2, MDS, NUM_ROUNDS, STATE_WIDTH};
use crate::rescue::{NOTE_CAPACITY_INIT, NOTE_ZERO_CELLS};

pub const DIGEST: usize = 4;
/// ARK1 (12) + ARK2 (12) + RND selector + DIG selector.
pub const NUM_PERIODIC: usize = 2 * STATE_WIDTH + 2;
pub const PER_RND: usize = 2 * STATE_WIDTH;
pub const PER_DIG: usize = 2 * STATE_WIDTH + 1;
/// Row holding the permutation output (digest).
pub const DIGEST_ROW: usize = NUM_ROUNDS;
const _: () = assert!(DIGEST_ROW < TRACE_ROWS);

#[inline]
pub fn pow7<E: PrimeCharacteristicRing + Clone>(x: E) -> E {
    let x2 = x.clone() * x.clone();
    let x3 = x2 * x.clone();
    let x6 = x3.clone() * x3;
    x6 * x
}

/// The periodic columns (period TRACE_ROWS): ARK1, ARK2 on the round rows, then RND and DIG.
pub fn periodic_columns<F: PrimeCharacteristicRing>() -> Vec<Vec<F>> {
    let mut cols = Vec::with_capacity(NUM_PERIODIC);
    for ark in [&ARK1, &ARK2] {
        for k in 0..STATE_WIDTH {
            let mut c = vec![F::ZERO; TRACE_ROWS];
            for r in 0..NUM_ROUNDS {
                c[r] = F::from_u64(ark[r][k]);
            }
            cols.push(c);
        }
    }
    let mut rnd = vec![F::ZERO; TRACE_ROWS];
    for r in rnd.iter_mut().take(NUM_ROUNDS) {
        *r = F::ONE;
    }
    cols.push(rnd);
    let mut dig = vec![F::ZERO; TRACE_ROWS];
    dig[DIGEST_ROW] = F::ONE;
    cols.push(dig);
    cols
}

/// Constrain one Rescue note block whose state starts at column `st` and whose intermediate `s`
/// cells start at column `sb`: first-row sponge init for a 5-element note (value + 4 blinding
/// elements), the gated rounds, and digest == `digest_pis` on the digest row.
pub fn eval_note_block<AB: AirBuilder>(
    builder: &mut AB,
    cur: &[AB::Expr],
    next: &[AB::Expr],
    per: &[AB::Expr],
    st: usize,
    sb: usize,
    digest_pis: &[AB::Expr],
) {
    let cst = |c: u64| AB::Expr::from(AB::F::from_u64(c));
    {
        let mut fr = builder.when_first_row();
        fr.assert_eq(cur[st].clone(), cst(NOTE_CAPACITY_INIT));
        for c in NOTE_ZERO_CELLS {
            fr.assert_zero(cur[st + c].clone());
        }
    }
    let rnd = per[PER_RND].clone();
    let cp7: Vec<AB::Expr> = (0..STATE_WIDTH).map(|i| pow7(cur[st + i].clone())).collect();
    for i in 0..STATE_WIDTH {
        let mut mds_cur = AB::Expr::ZERO;
        let mut mds_s = AB::Expr::ZERO;
        for j in 0..STATE_WIDTH {
            mds_cur = mds_cur + cp7[j].clone() * cst(MDS[i][j]);
            mds_s = mds_s + cur[sb + j].clone() * cst(MDS[i][j]);
        }
        // C1: s^7 = MDS*cur^7 + ARK1 ; C2: next = MDS*s + ARK2 (rows 0..7 only)
        builder.assert_zero(rnd.clone() * (pow7(cur[sb + i].clone()) - (mds_cur + per[i].clone())));
        builder.assert_zero(rnd.clone() * (next[st + i].clone() - (mds_s + per[STATE_WIDTH + i].clone())));
    }
    let dig = per[PER_DIG].clone();
    for k in 0..DIGEST {
        builder.assert_zero(dig.clone() * (cur[st + 4 + k].clone() - digest_pis[k].clone()));
    }
}

/// Decode a 32-byte commitment into 4 field limbs, rejecting any non-canonical limb (>= p).
pub fn decode_commitment(c: &[u8; 32]) -> Option<[Val; DIGEST]> {
    let mut out = [Val::ZERO; DIGEST];
    for k in 0..DIGEST {
        let mut le = [0u8; 8];
        le.copy_from_slice(&c[k * 8..k * 8 + 8]);
        let x = u64::from_le_bytes(le);
        if x >= GOLDILOCKS_P {
            return None;
        }
        out[k] = Val::from_u64(x);
    }
    Some(out)
}

/// Pack 32 bytes injectively into 8 field elements (one u32 limb each).
pub fn pack32(b: &[u8; 32]) -> [Val; 8] {
    let mut out = [Val::ZERO; 8];
    for i in 0..8 {
        let mut le = [0u8; 4];
        le.copy_from_slice(&b[i * 4..i * 4 + 4]);
        out[i] = Val::from_u64(u32::from_le_bytes(le) as u64);
    }
    out
}

/// Fill one Rescue note block into a row-major trace of width `width` (prover side). Rows
/// 0..NUM_ROUNDS get the state and `s`, row NUM_ROUNDS the output state; padding rows stay zero.
/// Returns the 4-element digest.
#[cfg(feature = "prover")]
pub fn fill_note_block(cols: &mut [Val], width: usize, st: usize, sb: usize, value: u64, blinding: &[u64; 4]) -> [Val; DIGEST] {
    let mut state = crate::rescue::init_state(value, blinding);
    for r in 0..NUM_ROUNDS {
        for c in 0..STATE_WIDTH {
            cols[r * width + st + c] = state[c];
        }
        let s = crate::rescue::round_intermediate(&mut state, r);
        for c in 0..STATE_WIDTH {
            cols[r * width + sb + c] = s[c];
        }
    }
    for c in 0..STATE_WIDTH {
        cols[DIGEST_ROW * width + st + c] = state[c];
    }
    [state[4], state[5], state[6], state[7]]
}

/// Encode a digest as 32 bytes (4 x u64 little-endian, canonical).
pub fn digest_bytes(d: &[Val; DIGEST]) -> [u8; 32] {
    use p3_field::PrimeField64;
    let mut b = [0u8; 32];
    for k in 0..DIGEST {
        b[k * 8..k * 8 + 8].copy_from_slice(&d[k].as_canonical_u64().to_le_bytes());
    }
    b
}
