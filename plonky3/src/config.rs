//! Goldilocks zero-knowledge StarkConfig on Plonky3's `HidingFriPcs` (native FRI ZK).
//!
//! The verify config is `no_std` (a fixed RNG seed, since the verifier never draws hiding
//! randomness). The prover config (behind the `prover` feature) seeds a CSPRNG (ChaCha20) from
//! full 256-bit OS entropy so each proof gets fresh salts and random codewords.
//!
//! Hiding randomness (changed in 0.2.0): the hiding RNG was `SmallRng` (a non-cryptographic xoshiro
//! generator) seeded from a single 64-bit value. That throttled the salt / random-codeword entropy
//! to 64 bits and voided the "hiding is inherited from the proving system" claim. We now use
//! `ChaCha20Rng` (a CSPRNG) and seed the two generators with two INDEPENDENT 256-bit draws from the
//! OS, so the masking entropy is full-strength and the two RNG streams are not correlated.

use p3_challenger::DuplexChallenger;
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_field::Field;
use p3_fri::{FriParameters, HidingFriPcs};
use p3_goldilocks::{default_goldilocks_poseidon2_8, Goldilocks, Poseidon2Goldilocks};
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{PaddingFreeSponge, TruncatedPermutation};
use p3_uni_stark::StarkConfig;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

pub type Val = Goldilocks;

/// Goldilocks modulus p = 2^64 - 2^32 + 1.
pub const GOLDILOCKS_P: u64 = 0xFFFF_FFFF_0000_0001;

/// FRI query count: the single named constant used by the FRI config and the hiding margin test.
/// 56 queries at rate 1/8 (log_blowup 3) with 16-bit query proof of work. The proven (list-decoding)
/// soundness level computed by the p3-uni-stark 0.6.1 security calculator for the three AIRs is
/// 96 bits, classical, with the 16-bit proof of work and about 83 bits without it, so grinding
/// accounts for about 13 bits; `tests/security_level.rs` recomputes it.
/// No post-quantum level is stated.
pub const NUM_QUERIES: usize = 56;
/// Bits of proof of work ground once before the FRI queries are sampled.
pub const QUERY_POW_BITS: usize = 16;
/// Bits of proof of work per FRI commit round.
pub const COMMIT_POW_BITS: usize = 0;
/// log2 of the largest FRI folding arity.
pub const MAX_LOG_ARITY: usize = 1;
/// log2 of the length of the final FRI polynomial.
pub const LOG_FINAL_POLY_LEN: usize = 0;
/// log2 of the FRI blowup factor.
pub const LOG_BLOWUP: usize = 3;
/// Random codewords appended by `HidingFriPcs` to every committed matrix.
pub const NUM_RANDOM_CODEWORDS: usize = 4;
/// Out-of-domain points each trace column is opened at (zeta and zeta * g).
pub const OOD_POINTS: usize = 2;
/// Degree of the challenge field over the base field. An out-of-domain evaluation is an element of the
/// challenge field, so each out-of-domain point fixes this many base-field coordinates of a column.
pub const CHALLENGE_DEGREE: usize = 2;

/// Rows per query counted against the hiding budget. p3 opens one LDE row per query for each
/// committed matrix, but the AIRs use next-row (transition) constraints, so we count the
/// conservative bound of two rows per query (x and g*x).
pub const ROWS_PER_QUERY: usize = 2;

/// Trace height of EVERY AIR in this crate (the Rescue rounds use rows 0..8, the rest is
/// unconstrained padding). `HidingFriPcs` interleaves one random row per trace row, so each
/// committed column is a polynomial with `TRACE_ROWS` random degrees of freedom. A proof reveals
/// that polynomial through at most `ROWS_PER_QUERY * NUM_QUERIES + OOD_POINTS * CHALLENGE_DEGREE` base-field values, so hiding
/// needs `TRACE_ROWS` above that with margin. See `hiding_margin`.
pub const TRACE_ROWS: usize = 128;
/// log2(TRACE_ROWS).
pub const LOG_TRACE_ROWS: usize = 7;
/// The only legal `degree_bits` for an honest proof: log2(TRACE_ROWS) + 1 (hiding mode doubles
/// the committed domain). Every verifier rejects any other value before calling the p3 verifier.
pub const EXPECTED_DEGREE_BITS: usize = LOG_TRACE_ROWS + 1;

/// Random degrees of freedom per committed column minus the number of base-field values a proof can
/// reveal about it (query openings, plus the out-of-domain openings counted in base-field coordinates).
/// Must be strictly positive; the test suite requires a margin.
pub const fn hiding_margin(trace_rows: usize, num_queries: usize, rows_per_query: usize) -> isize {
    trace_rows as isize - (rows_per_query * num_queries + OOD_POINTS * CHALLENGE_DEGREE) as isize
}
/// Minimum required margin (random rows minus opened points).
pub const MIN_HIDING_MARGIN: isize = 8;
const _: () = assert!(hiding_margin(TRACE_ROWS, NUM_QUERIES, ROWS_PER_QUERY) >= MIN_HIDING_MARGIN);
const _: () = assert!(1usize << LOG_TRACE_ROWS == TRACE_ROWS);
pub type Challenge = BinomialExtensionField<Goldilocks, CHALLENGE_DEGREE>;
pub type Perm = Poseidon2Goldilocks<8>;
pub type MyHash = PaddingFreeSponge<Perm, 8, 4, 4>;
pub type MyCompress = TruncatedPermutation<Perm, 2, 4, 8>;
pub type ValMmcs = MerkleTreeHidingMmcs<
    <Val as Field>::Packing,
    <Val as Field>::Packing,
    MyHash,
    MyCompress,
    ChaCha20Rng,
    2,
    4,
    4,
>;
pub type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
pub type Dft = Radix2DitParallel<Val>;
pub type MyPcs = HidingFriPcs<Val, Dft, ValMmcs, ChallengeMmcs, ChaCha20Rng>;
pub type Challenger = DuplexChallenger<Val, Perm, 8, 4>;
pub type ZkConfig = StarkConfig<MyPcs, Challenge, Challenger>;

/// FRI parameters. log_blowup sized for the (symbolically-derived) Rescue constraint degree.
fn fri_params(challenge_mmcs: ChallengeMmcs) -> FriParameters<ChallengeMmcs> {
    FriParameters {
        log_blowup: LOG_BLOWUP,
        log_final_poly_len: LOG_FINAL_POLY_LEN,
        max_log_arity: MAX_LOG_ARITY,
        num_queries: NUM_QUERIES,
        commit_proof_of_work_bits: COMMIT_POW_BITS,
        query_proof_of_work_bits: QUERY_POW_BITS,
        mmcs: challenge_mmcs,
    }
}

fn build(rng_mmcs: ChaCha20Rng, rng_pcs: ChaCha20Rng) -> ZkConfig {
    let perm = default_goldilocks_poseidon2_8();
    let hash = MyHash::new(perm.clone());
    let compress = MyCompress::new(perm.clone());
    let val_mmcs = ValMmcs::new(hash, compress, 0, rng_mmcs);
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let dft = Dft::default();
    let pcs = MyPcs::new(dft, val_mmcs, fri_params(challenge_mmcs), NUM_RANDOM_CODEWORDS, rng_pcs);
    let challenger = Challenger::new(perm);
    ZkConfig::new(pcs, challenger)
}

/// Verifier config (no_std): the RNG seed is irrelevant to verification (the verifier draws no
/// hiding randomness), so it is fixed.
pub fn zk_config_verify() -> ZkConfig {
    build(ChaCha20Rng::from_seed([0u8; 32]), ChaCha20Rng::from_seed([0u8; 32]))
}

/// Prover config (std): two INDEPENDENT 256-bit OS-entropy seeds drive the salts / random
/// codewords (hiding). ChaCha20 is a CSPRNG, so the masked rows and random codewords are
/// computationally indistinguishable from uniform, the hiding is full-strength, not throttled
/// through a 64-bit seed as before (changed in 0.2.0).
#[cfg(feature = "prover")]
pub fn zk_config() -> ZkConfig {
    let mut seed_mmcs = [0u8; 32];
    let mut seed_pcs = [0u8; 32];
    getrandom::fill(&mut seed_mmcs).expect("os entropy");
    getrandom::fill(&mut seed_pcs).expect("os entropy");
    build(
        ChaCha20Rng::from_seed(seed_mmcs),
        ChaCha20Rng::from_seed(seed_pcs),
    )
}
