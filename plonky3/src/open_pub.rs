//! Public-value opening AIR on Plonky3 (LOW-DEGREE), shield / unshield ramp, native FRI ZK.
//!
//! Proves C = Rescue(value, b0..b3) with `value` PUBLIC and the blinding hidden, bound to an
//! operation tag (shield or unshield), a 32-byte `context` (unshield: the destination; shield: the
//! all-zero sentinel) and a 32-byte chain identifier. Same gated Rescue block as `opening`, plus a
//! first-row boundary value == public.
//!
//! Public inputs: commitment (4) ‖ value (1) ‖ op (1) ‖ context (8) ‖ chain_id (8) = 22. The op,
//! context and chain id are bound through the Fiat-Shamir transcript (the p3 verifier observes all
//! public values), so a proof made for one op / context / chain fails under any other.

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

const WIDTH: usize = 2 * STATE_WIDTH;
const CTX_ELEMS: usize = 8;
const N_PUBLIC: usize = DIGEST + 1 + 1 + CTX_ELEMS + CTX_ELEMS; // 22
/// Public values are bounded below 2^62 (the pool's range invariant).
pub const VALUE_BOUND: u64 = 1u64 << 62;

/// All-zero shield-context sentinel.
pub const SHIELD_CONTEXT: [u8; 32] = [0u8; 32];

/// Operation tag carried in the public inputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenPubOp {
    Shield,
    Unshield,
}

impl OpenPubOp {
    pub fn tag(self) -> u64 {
        match self {
            OpenPubOp::Shield => 0x5348_4c44, // "SHLD"
            OpenPubOp::Unshield => 0x554e_5348, // "UNSH"
        }
    }
}

pub struct PubOpenAir;

impl<F: PrimeCharacteristicRing> BaseAir<F> for PubOpenAir {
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

impl<AB: AirBuilder> Air<AB> for PubOpenAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let cur: Vec<AB::Expr> = main.current_slice().iter().map(|v| (*v).into()).collect();
        let next: Vec<AB::Expr> = main.next_slice().iter().map(|v| (*v).into()).collect();
        let per: Vec<AB::Expr> = builder.periodic_values().iter().map(|v| (*v).into()).collect();
        let pis: Vec<AB::Expr> = builder.public_values().iter().map(|v| (*v).into()).collect();
        air_util::eval_note_block(builder, &cur, &next, &per, 0, STATE_WIDTH, &pis[..DIGEST]);
        builder.when_first_row().assert_eq(cur[4].clone(), pis[DIGEST].clone()); // value is public
    }
}

/// Context rule: a shield uses the sentinel, an unshield must name a real destination.
fn context_ok(op: OpenPubOp, ctx: &[u8; 32]) -> bool {
    match op {
        OpenPubOp::Shield => *ctx == SHIELD_CONTEXT,
        OpenPubOp::Unshield => *ctx != SHIELD_CONTEXT,
    }
}

fn public_inputs(digest: &[Val; DIGEST], value: u64, op: OpenPubOp, ctx: &[u8; 32], chain_id: &[u8; 32]) -> Vec<Val> {
    let mut pis = Vec::with_capacity(N_PUBLIC);
    pis.extend_from_slice(digest);
    pis.push(Val::from_u64(value));
    pis.push(Val::from_u64(op.tag()));
    pis.extend_from_slice(&air_util::pack32(ctx));
    pis.extend_from_slice(&air_util::pack32(chain_id));
    pis
}

#[cfg(feature = "prover")]
fn build_trace(value: u64, blinding: &[u64; 4], op: OpenPubOp, ctx: &[u8; 32], chain_id: &[u8; 32]) -> (RowMajorMatrix<Val>, Vec<Val>) {
    let mut cols = vec![Val::ZERO; TRACE_ROWS * WIDTH];
    let d = air_util::fill_note_block(&mut cols, WIDTH, 0, STATE_WIDTH, value, blinding);
    (RowMajorMatrix::new(cols, WIDTH), public_inputs(&d, value, op, ctx, chain_id))
}

/// Prove a public-value opening for `op`, bound to `context` and `chain_id`.
/// Returns None if `value >= 2^62` or the context does not fit the op.
#[cfg(feature = "prover")]
pub fn prove_open_pub(
    value: u64,
    blinding: &[u64; 4],
    op: OpenPubOp,
    ctx: &[u8; 32],
    chain_id: &[u8; 32],
) -> Option<([u8; 32], Vec<u8>)> {
    if value >= VALUE_BOUND || !context_ok(op, ctx) {
        return None;
    }
    let config = zk_config();
    let (trace, pis) = build_trace(value, blinding, op, ctx, chain_id);
    let proof = prove(&config, &PubOpenAir, trace, &pis);
    let d = [pis[0], pis[1], pis[2], pis[3]];
    Some((air_util::digest_bytes(&d), postcard::to_allocvec(&proof).ok()?))
}

/// Verify a public-value opening: commitment opens to the PUBLIC value, for operation `op`, bound
/// to `context` and `chain_id`.
pub fn verify_open_pub(
    commitment: &[u8; 32],
    value: u64,
    op: OpenPubOp,
    ctx: &[u8; 32],
    chain_id: &[u8; 32],
    proof_bytes: &[u8],
) -> bool {
    if value >= VALUE_BOUND || !context_ok(op, ctx) {
        return false;
    }
    let digest = match air_util::decode_commitment(commitment) {
        Some(d) => d,
        None => return false,
    };
    let proof: p3_uni_stark::Proof<crate::config::ZkConfig> = match postcard::from_bytes(proof_bytes) {
        Ok(p) => p,
        Err(_) => return false,
    };
    if proof.degree_bits != EXPECTED_DEGREE_BITS {
        return false;
    }
    let pis = public_inputs(&digest, value, op, ctx, chain_id);
    verify(&zk_config_verify(), &PubOpenAir, &proof, &pis).is_ok()
}
