use qbc_pq_confidential_p3::config::{zk_config, EXPECTED_DEGREE_BITS};
use qbc_pq_confidential_p3::opening::{build_trace, OpeningAir};
use p3_uni_stark::{prove, verify};

#[test]
fn single_shared_config_roundtrip() {
    let config = zk_config();
    let (trace, pis) = build_trace(1_527_000_000, &[1, 2, 3, 4], &[0u8; 32]);
    let proof = prove(&config, &OpeningAir, trace, &pis);
    assert_eq!(proof.degree_bits, EXPECTED_DEGREE_BITS, "honest proof carries the pinned degree_bits");
    verify(&config, &OpeningAir, &proof, &pis).expect("verify");
}
