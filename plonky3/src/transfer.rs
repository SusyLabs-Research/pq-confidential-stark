//! Full 2-in / 2-out confidential transfer AIR on Plonky3 (LOW-DEGREE), native FRI zero-knowledge.
//!
//! Proves, with amounts hidden: each of the 4 note commitments opens; balance
//! v_in0 + v_in1 = v_out0 + v_out1 + fee; and each INPUT and OUTPUT value < 2^62. Bound to a 32-byte
//! chain identifier.
//!
//! Layout (config::TRACE_ROWS rows; Rescue on rows 0..8, padding after, see `air_util`):
//!   block b: state [b*24 .. b*24+12), s [b*24+12 .. b*24+24)   (b=0,1 inputs; 2,3 outputs)
//!   col 96+b : vheld[b] (constant over all rows; equals the block's value cell on row 0)
//!   col 100 + j*62 + i : bit i of output j's value (range gadget, row 0)
//!   col 224 + j*62 + i : bit i of input  j's value (range gadget, row 0)
//! Public inputs: in_commitments[2][4], out_commitments[2][4], fee, chain_id (8 u32 limbs) = 25.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
#[cfg(feature = "prover")]
use p3_matrix::dense::RowMajorMatrix;
use p3_uni_stark::verify;
#[cfg(feature = "prover")]
use p3_uni_stark::prove;

use crate::air_util::{self, DIGEST};
use crate::config::{zk_config_verify, Val, EXPECTED_DEGREE_BITS};
#[cfg(feature = "prover")]
use crate::config::TRACE_ROWS;
#[cfg(feature = "prover")]
use crate::config::zk_config;
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;
use crate::constants::STATE_WIDTH;

/// A note: (value, 4-element blinding).
pub type Note = (u64, [u64; 4]);

const N_BLOCKS: usize = 4;
const BLOCK: usize = 2 * STATE_WIDTH; // 24 (state + s)
pub const RANGE_BITS: usize = 62;
const VHELD_BASE: usize = N_BLOCKS * BLOCK; // 96
const OUT_BIT_BASE: usize = VHELD_BASE + N_BLOCKS; // 100
const IN_BIT_BASE: usize = OUT_BIT_BASE + 2 * RANGE_BITS; // 224
const WIDTH: usize = IN_BIT_BASE + 2 * RANGE_BITS; // 348
const CHAIN_ELEMS: usize = 8;
const FEE_PI: usize = 4 * DIGEST;
const N_PUBLIC: usize = 4 * DIGEST + 1 + CHAIN_ELEMS; // 25

#[inline]
fn st(b: usize) -> usize { b * BLOCK }
#[inline]
fn sb(b: usize) -> usize { b * BLOCK + STATE_WIDTH }
#[inline]
fn vheld(b: usize) -> usize { VHELD_BASE + b }
#[inline]
fn obit(j: usize, i: usize) -> usize { OUT_BIT_BASE + j * RANGE_BITS + i }
#[inline]
fn ibit(j: usize, i: usize) -> usize { IN_BIT_BASE + j * RANGE_BITS + i }

pub struct TransferAir;

impl<F: PrimeCharacteristicRing> BaseAir<F> for TransferAir {
    fn width(&self) -> usize {
        WIDTH
    }
    fn num_periodic_columns(&self) -> usize {
        air_util::NUM_PERIODIC
    }
    fn periodic_columns(&self) -> Vec<Vec<F>> {
        air_util::periodic_columns()
    }
    fn num_public_values(&self) -> usize {
        N_PUBLIC
    }
}

impl<AB: AirBuilder> Air<AB> for TransferAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let cur: Vec<AB::Expr> = main.current_slice().iter().map(|v| (*v).into()).collect();
        let next: Vec<AB::Expr> = main.next_slice().iter().map(|v| (*v).into()).collect();
        let per: Vec<AB::Expr> = builder.periodic_values().iter().map(|v| (*v).into()).collect();
        let pis: Vec<AB::Expr> = builder.public_values().iter().map(|v| (*v).into()).collect();
        let cst = |c: u64| AB::Expr::from(AB::F::from_u64(c));

        for b in 0..N_BLOCKS {
            air_util::eval_note_block(builder, &cur, &next, &per, st(b), sb(b), &pis[b * DIGEST..(b + 1) * DIGEST]);
            // vheld constant over the trace, and equal to the committed value cell on row 0
            builder.when_transition().assert_eq(next[vheld(b)].clone(), cur[vheld(b)].clone());
            builder.when_first_row().assert_eq(cur[st(b) + 4].clone(), cur[vheld(b)].clone());
        }

        // balance (first row): vin0 + vin1 - vout0 - vout1 - fee == 0
        {
            let bal = cur[vheld(0)].clone() + cur[vheld(1)].clone()
                - cur[vheld(2)].clone() - cur[vheld(3)].clone() - pis[FEE_PI].clone();
            builder.when_first_row().assert_zero(bal);
        }

        // range (first row): each output AND input value = Σ 2^i · bit_i with binary bits, < 2^62
        // (block, bit-set index, is_output)
        for (block, j, out) in [(2usize, 0usize, true), (3, 1, true), (0, 0, false), (1, 1, false)] {
            let mut fr = builder.when_first_row();
            let mut acc = AB::Expr::ZERO;
            for i in 0..RANGE_BITS {
                let c = if out { obit(j, i) } else { ibit(j, i) };
                let bcol = cur[c].clone();
                fr.assert_zero(bcol.clone() * (bcol.clone() - AB::Expr::ONE));
                acc = acc + bcol * cst(1u64 << i);
            }
            fr.assert_eq(cur[vheld(block)].clone(), acc);
        }
    }
}

fn public_inputs(d: &[[Val; DIGEST]; N_BLOCKS], fee: u64, chain_id: &[u8; 32]) -> Vec<Val> {
    let mut pis = Vec::with_capacity(N_PUBLIC);
    for dd in d {
        pis.extend_from_slice(dd);
    }
    pis.push(Val::from_u64(fee));
    pis.extend_from_slice(&air_util::pack32(chain_id));
    pis
}

/// Build the transfer trace + public inputs.
#[cfg(feature = "prover")]
pub fn build_trace(
    in_notes: &[Note; 2],
    out_notes: &[Note; 2],
    fee: u64,
    chain_id: &[u8; 32],
) -> Option<(RowMajorMatrix<Val>, Vec<Val>)> {
    let si: u128 = in_notes.iter().map(|n| n.0 as u128).sum();
    let so: u128 = out_notes.iter().map(|n| n.0 as u128).sum();
    if si != so + fee as u128 {
        return None;
    }
    let bound = 1u64 << RANGE_BITS;
    if fee >= bound || in_notes.iter().chain(out_notes.iter()).any(|n| n.0 >= bound) {
        return None;
    }

    let notes = [&in_notes[0], &in_notes[1], &out_notes[0], &out_notes[1]];
    let mut cols = vec![Val::ZERO; TRACE_ROWS * WIDTH];
    let mut digests = [[Val::ZERO; DIGEST]; N_BLOCKS];
    for (b, n) in notes.iter().enumerate() {
        digests[b] = air_util::fill_note_block(&mut cols, WIDTH, st(b), sb(b), n.0, &n.1);
        let vfe = Val::from_u64(n.0);
        for row in 0..TRACE_ROWS {
            cols[row * WIDTH + vheld(b)] = vfe;
        }
    }
    for j in 0..2 {
        for i in 0..RANGE_BITS {
            cols[obit(j, i)] = Val::from_u64((out_notes[j].0 >> i) & 1);
            cols[ibit(j, i)] = Val::from_u64((in_notes[j].0 >> i) & 1);
        }
    }
    Some((RowMajorMatrix::new(cols, WIDTH), public_inputs(&digests, fee, chain_id)))
}

/// Commitment bytes for a note.
pub fn commit_bytes(v: u64, b: &[u64; 4]) -> [u8; 32] {
    crate::rescue::commit_bytes(v, b)
}

/// Prove a transfer; returns (in_commitments[2], out_commitments[2], proof).
#[cfg(feature = "prover")]
pub fn prove_transfer(
    in_notes: &[Note; 2],
    out_notes: &[Note; 2],
    fee: u64,
    chain_id: &[u8; 32],
) -> Option<([[u8; 32]; 2], [[u8; 32]; 2], Vec<u8>)> {
    let config = zk_config();
    let (trace, pis) = build_trace(in_notes, out_notes, fee, chain_id)?;
    let proof = prove(&config, &TransferAir, trace, &pis);
    let to_b = |off: usize| air_util::digest_bytes(&[pis[off], pis[off + 1], pis[off + 2], pis[off + 3]]);
    Some((
        [to_b(0), to_b(DIGEST)],
        [to_b(2 * DIGEST), to_b(3 * DIGEST)],
        postcard::to_allocvec(&proof).ok()?,
    ))
}

/// Verify a transfer bundle: commitments (32 bytes each) + fee + chain id + proof.
pub fn verify_transfer(
    in_c: &[[u8; 32]; 2],
    out_c: &[[u8; 32]; 2],
    fee: u64,
    chain_id: &[u8; 32],
    proof_bytes: &[u8],
) -> bool {
    if fee >= (1u64 << RANGE_BITS) {
        return false; // bound fee so the field balance cannot wrap
    }
    if in_c[0] == in_c[1] {
        return false; // one note may not be spent twice in the same transfer
    }
    let mut d = [[Val::ZERO; DIGEST]; N_BLOCKS];
    for (k, c) in [&in_c[0], &in_c[1], &out_c[0], &out_c[1]].into_iter().enumerate() {
        match air_util::decode_commitment(c) {
            Some(x) => d[k] = x,
            None => return false, // non-canonical limb
        }
    }
    let proof: p3_uni_stark::Proof<crate::config::ZkConfig> = match postcard::from_bytes(proof_bytes) {
        Ok(p) => p,
        Err(_) => return false,
    };
    if proof.degree_bits != EXPECTED_DEGREE_BITS {
        return false;
    }
    verify(&zk_config_verify(), &TransferAir, &proof, &public_inputs(&d, fee, chain_id)).is_ok()
}
