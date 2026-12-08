mod common_ids;
use common_ids::*;
use qbc_pq_confidential_p3::{open_pub, rescue};
use open_pub::{OpenPubOp::*, SHIELD_CONTEXT};

#[test]
fn p3_pubopen_value_public_op_context_and_chain_bound() {
    let (v, b) = (1_000_000u64, bl(0xABCD));
    let dest = [0x66u8; 32];
    let (c, p) = open_pub::prove_open_pub(v, &b, Unshield, &dest, &CHAIN).unwrap();
    assert_eq!(c, rescue::commit_bytes(v, &b));
    assert!(open_pub::verify_open_pub(&c, v, Unshield, &dest, &CHAIN, &p));
    assert!(!open_pub::verify_open_pub(&c, v + 1, Unshield, &dest, &CHAIN, &p), "wrong value");
    assert!(!open_pub::verify_open_pub(&c, v, Unshield, &[0xEE; 32], &CHAIN, &p), "re-pointed destination");
    assert!(!open_pub::verify_open_pub(&c, v, Unshield, &dest, &OTHER_CHAIN, &p), "other chain");
    let (cs, ps) = open_pub::prove_open_pub(v, &b, Shield, &SHIELD_CONTEXT, &CHAIN).unwrap();
    assert!(open_pub::verify_open_pub(&cs, v, Shield, &SHIELD_CONTEXT, &CHAIN, &ps));
    assert!(!open_pub::verify_open_pub(&cs, v, Unshield, &dest, &CHAIN, &ps), "shield proof is not an unshield");
    println!("open_pub proof_bytes={}", p.len());
}

#[test]
fn shield_proof_cannot_serve_as_unshield_and_vice_versa() {
    let (v, b) = (5u64, bl(9));
    let (cs, ps) = open_pub::prove_open_pub(v, &b, Shield, &SHIELD_CONTEXT, &CHAIN).unwrap();
    // the old cross-use: shield proof (context all-zero) presented as an unshield to 0x00..00
    assert!(!open_pub::verify_open_pub(&cs, v, Unshield, &SHIELD_CONTEXT, &CHAIN, &ps));
    let dest = [0x77u8; 32];
    let (cu, pu) = open_pub::prove_open_pub(v, &b, Unshield, &dest, &CHAIN).unwrap();
    assert!(!open_pub::verify_open_pub(&cu, v, Shield, &dest, &CHAIN, &pu));
    assert!(!open_pub::verify_open_pub(&cu, v, Shield, &SHIELD_CONTEXT, &CHAIN, &pu));
    // the prover refuses op/context mismatches
    assert!(open_pub::prove_open_pub(v, &b, Unshield, &SHIELD_CONTEXT, &CHAIN).is_none());
    assert!(open_pub::prove_open_pub(v, &b, Shield, &dest, &CHAIN).is_none());
}
