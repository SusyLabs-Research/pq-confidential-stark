//! Opening AIR on Plonky3 (LOW-DEGREE): proves knowledge of (value, blinding[4]) with a PUBLIC
//! commitment C = Rescue(value, b0..b3), under the native zero-knowledge `HidingFriPcs`, bound to a
//! 32-byte chain identifier.
//!
//! Each row carries the 12 Rescue state cells plus 12 intermediate inverse-S-box cells `s`, so a
//! round is two degree-7 constraints with the round constants ADDED (never nested in a power):
//!   C1:  s^7   == MDS·cur^7 + ARK1
//!   C2:  next  == MDS·s     + ARK2
//! gated to the round rows by a periodic selector (see `air_util`). The trace is padded to
//! `config::TRACE_ROWS` rows so the hiding PCS adds enough random rows (see `config::hiding_margin`).
//!
//! Public inputs: commitment (4) ‖ chain_id (8 u32 limbs) = 12.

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

const WIDTH: usize = 2 * STATE_WIDTH; // 12 state + 12 intermediate s
const CHAIN_ELEMS: usize = 8;
const N_PUBLIC: usize = DIGEST + CHAIN_ELEMS;

pub struct OpeningAir;

impl<F: PrimeCharacteristicRing> BaseAir<F> for OpeningAir {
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

impl<AB: AirBuilder> Air<AB> for OpeningAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let cur: Vec<AB::Expr> = main.current_slice().iter().map(|v| (*v).into()).collect();
        let next: Vec<AB::Expr> = main.next_slice().iter().map(|v| (*v).into()).collect();
        let per: Vec<AB::Expr> = builder.periodic_values().iter().map(|v| (*v).into()).collect();
        let pis: Vec<AB::Expr> = builder.public_values().iter().map(|v| (*v).into()).collect();
        air_util::eval_note_block(builder, &cur, &next, &per, 0, STATE_WIDTH, &pis[..DIGEST]);
    }
}

#[cfg(feature = "prover")]
pub fn build_trace(value: u64, blinding: &[u64; 4], chain_id: &[u8; 32]) -> (RowMajorMatrix<Val>, Vec<Val>) {
    let mut cols = vec![Val::ZERO; TRACE_ROWS * WIDTH];
    let d = air_util::fill_note_block(&mut cols, WIDTH, 0, STATE_WIDTH, value, blinding);
    let mut pis = d.to_vec();
    pis.extend_from_slice(&air_util::pack32(chain_id));
    (RowMajorMatrix::new(cols, WIDTH), pis)
}

#[cfg(feature = "prover")]
pub fn prove_open(value: u64, blinding: &[u64; 4], chain_id: &[u8; 32]) -> ([u8; 32], Vec<u8>) {
    let config = zk_config();
    let (trace, pis) = build_trace(value, blinding, chain_id);
    let proof = prove(&config, &OpeningAir, trace, &pis);
    let d = [pis[0], pis[1], pis[2], pis[3]];
    (air_util::digest_bytes(&d), postcard::to_allocvec(&proof).expect("serialize proof"))
}

pub fn verify_open(commitment: &[u8; 32], chain_id: &[u8; 32], proof_bytes: &[u8]) -> bool {
    let digest = match air_util::decode_commitment(commitment) {
        Some(d) => d,
        None => return false, // non-canonical limb
    };
    let proof: ProofT = match postcard::from_bytes(proof_bytes) {
        Ok(p) => p,
        Err(_) => return false,
    };
    if proof.degree_bits != EXPECTED_DEGREE_BITS {
        return false;
    }
    let mut pis: Vec<Val> = digest.to_vec();
    pis.extend_from_slice(&air_util::pack32(chain_id));
    verify(&zk_config_verify(), &OpeningAir, &proof, &pis).is_ok()
}

type ProofT = p3_uni_stark::Proof<crate::config::ZkConfig>;
