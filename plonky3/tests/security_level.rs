// Soundness level of the release configuration, recomputed for each of the three AIRs with the
// security calculator shipped in p3-uni-stark 0.6.1 (`p3_uni_stark::security`). The calculator
// follows Theorems 2 and 3 of ePrint 2024/1553 with the list-decoding commit-phase bound of
// ePrint 2025/2055. The figures are classical. They are estimates produced by that calculator, not
// a proof about this crate, and the calculator does not include a term for the initial batching of
// the committed columns.
use p3_air::symbolic::AirLayout;
use p3_air::BaseAir;
use p3_fri::FriParameters;
use p3_uni_stark::{ConjecturedSecurity, ProvenSecurity, StarkSecurityParams};
use qbc_pq_confidential_p3::config::{self, Challenge, Val};
use qbc_pq_confidential_p3::{open_pub::PubOpenAir, opening::OpeningAir, transfer::TransferAir};

/// Goldilocks is a 64-bit field; FRI operates over its extension of degree CHALLENGE_DEGREE.
const FIELD_BITS: usize = 64 * config::CHALLENGE_DEGREE;
/// Merkle digests are four Goldilocks elements (about 256 bits), so collisions cost about 2^128.
const COLLISION_BITS: usize = 128;
/// The AIRs open each column at zeta and at zeta * g.
const MAX_COMBO: usize = config::OOD_POINTS;

fn fri_shape() -> FriParameters<()> {
    FriParameters {
        log_blowup: config::LOG_BLOWUP,
        log_final_poly_len: config::LOG_FINAL_POLY_LEN,
        max_log_arity: config::MAX_LOG_ARITY,
        num_queries: config::NUM_QUERIES,
        commit_proof_of_work_bits: config::COMMIT_POW_BITS,
        query_proof_of_work_bits: config::QUERY_POW_BITS,
        mmcs: (),
    }
}

fn level<A>(name: &str, air: &A) -> ProvenSecurity
where
    A: BaseAir<Val> + p3_air::Air<p3_air::symbolic::SymbolicAirBuilder<Val, Challenge>>,
{
    let layout = AirLayout::from_air::<Val>(air);
    let params = StarkSecurityParams::from_air::<Val, Challenge, A, ()>(
        &fri_shape(),
        air,
        layout,
        FIELD_BITS,
        COLLISION_BITS,
        MAX_COMBO,
    );
    let proven = ProvenSecurity::compute_from_proof(config::EXPECTED_DEGREE_BITS, &params);
    let conjectured = ConjecturedSecurity::compute_from_params(&params);
    println!(
        "SECURITY {name}: constraints={} max_degree={} proven_list_decoding={} proven_unique_decoding={} conjectured={}",
        params.num_constraints,
        params.air_max_constraint_degree,
        proven.list_decoding_bits,
        proven.unique_decoding_bits,
        conjectured.security_bits
    );
    assert!(params.air_max_constraint_degree <= (1 << config::LOG_BLOWUP) + 1);
    proven
}

#[test]
fn proven_soundness_level_of_the_release_configuration() {
    let levels = [
        level("opening", &OpeningAir),
        level("open_pub", &PubOpenAir),
        level("transfer", &TransferAir),
    ];
    for p in levels {
        // The figure stated in PAPER.md, README.md and config.rs. A change to the configuration
        // or to an AIR that moves it must change those statements too.
        assert_eq!(p.security_bits(), 96, "proven soundness level stated in the paper");
        assert_eq!(p.list_decoding_bits, 96);
    }
}
