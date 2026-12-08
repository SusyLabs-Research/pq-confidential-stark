mod common_ids;
use common_ids::*;
use qbc_pq_confidential_p3::transfer;

#[test]
fn p3_zk_transfer_roundtrip_binding_and_balance() {
    let ins = [(10u64, bl(111)), (7u64, bl(222))];
    let outs = [(12u64, bl(333)), (4u64, bl(444))];
    let (in_c, out_c, proof) = transfer::prove_transfer(&ins, &outs, 1, &CHAIN).expect("balanced+in range");
    assert_eq!(in_c[0], transfer::commit_bytes(10, &bl(111)));
    assert_eq!(out_c[1], transfer::commit_bytes(4, &bl(444)));
    assert!(transfer::verify_transfer(&in_c, &out_c, 1, &CHAIN, &proof));
    assert!(!transfer::verify_transfer(&in_c, &out_c, 2, &CHAIN, &proof), "forged fee");
    assert!(!transfer::verify_transfer(&in_c, &out_c, 1, &OTHER_CHAIN, &proof), "other chain");
    let mut bad = out_c; bad[0][0] ^= 1;
    assert!(!transfer::verify_transfer(&in_c, &bad, 1, &CHAIN, &proof), "forged commitment");
    println!("transfer proof_bytes={}", proof.len());
}

#[test]
fn p3_zk_transfer_unbalanced_and_out_of_range_unprovable() {
    assert!(transfer::prove_transfer(&[(10, bl(1)), (7, bl(2))], &[(12, bl(3)), (6, bl(4))], 1, &CHAIN).is_none());
    assert!(transfer::prove_transfer(&[(1u64 << 62, bl(1)), (0, bl(2))], &[(1u64 << 62, bl(3)), (0, bl(4))], 0, &CHAIN).is_none());
}

#[test]
fn p3_zk_transfer_proofs_are_randomized_and_tamper_rejected() {
    let ins = [(8u64, bl(5)), (2u64, bl(6))];
    let outs = [(6u64, bl(7)), (4u64, bl(8))];
    let (i, o, p1) = transfer::prove_transfer(&ins, &outs, 0, &CHAIN).unwrap();
    let (_, _, p2) = transfer::prove_transfer(&ins, &outs, 0, &CHAIN).unwrap();
    assert_ne!(p1, p2);
    let mut t = p1.clone(); let m = t.len() / 2; t[m] ^= 0xff;
    assert!(!transfer::verify_transfer(&i, &o, 0, &CHAIN, &t));
}

#[test]
fn duplicate_input_rejected() {
    // Two distinct notes with the same commitment cannot exist; any bundle naming one input twice
    // is rejected before proof verification.
    let ins = [(8u64, bl(5)), (2u64, bl(6))];
    let outs = [(6u64, bl(7)), (4u64, bl(8))];
    let (i, o, p) = transfer::prove_transfer(&ins, &outs, 0, &CHAIN).unwrap();
    assert!(!transfer::verify_transfer(&[i[0], i[0]], &o, 0, &CHAIN, &p));
}
