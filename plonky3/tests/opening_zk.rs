mod common_ids;
use common_ids::*;
use qbc_pq_confidential_p3::{opening, rescue};

#[test]
fn p3_zk_opening_roundtrip_and_binding() {
    let (v, b) = (1_527_000_000u64, bl(0xDEAD_BEEF));
    let (commitment, proof) = opening::prove_open(v, &b, &CHAIN);
    assert_eq!(commitment, rescue::commit_bytes(v, &b));
    assert!(opening::verify_open(&commitment, &CHAIN, &proof), "valid ZK opening must verify");
    let mut bad = commitment; bad[0] ^= 0x01;
    assert!(!opening::verify_open(&bad, &CHAIN, &proof), "wrong commitment must be rejected");
    assert!(!opening::verify_open(&commitment, &OTHER_CHAIN, &proof), "other chain id must be rejected");
    println!("opening proof_bytes={}", proof.len());
}

#[test]
fn p3_zk_opening_proofs_are_randomized() {
    let (c1, p1) = opening::prove_open(42, &bl(7), &CHAIN);
    let (c2, p2) = opening::prove_open(42, &bl(7), &CHAIN);
    assert_eq!(c1, c2);
    assert_ne!(p1, p2, "two proofs of the same witness must differ");
    assert!(opening::verify_open(&c1, &CHAIN, &p1) && opening::verify_open(&c2, &CHAIN, &p2));
}
