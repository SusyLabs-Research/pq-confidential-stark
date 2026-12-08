// Verifier input validation: proof shape (degree_bits), canonical commitment limbs, public value
// bound, and the per-statement public inputs. Every case must return false without panicking.
mod common_ids;
use common_ids::*;
use qbc_pq_confidential_p3::config::{ZkConfig, EXPECTED_DEGREE_BITS, GOLDILOCKS_P};
use qbc_pq_confidential_p3::{air_util, open_pub, opening, transfer};
use open_pub::OpenPubOp::*;
use std::panic::catch_unwind;

type ProofT = p3_uni_stark::Proof<ZkConfig>;

fn with_degree_bits(p: &[u8], db: usize) -> Vec<u8> {
    let mut proof: ProofT = postcard::from_bytes(p).unwrap();
    proof.degree_bits = db;
    postcard::to_allocvec(&proof).unwrap()
}

const BAD_DB: [usize; 12] = [0, 1, 3, 4, 5, 6, 9, 16, 29, 30, 31, 32];

#[test]
fn degree_bits_pinned_in_all_three_verifiers() {
    let (oc, op) = opening::prove_open(5, &bl(9), &CHAIN);
    let dest = [0x66u8; 32];
    let (pc, pp) = open_pub::prove_open_pub(5, &bl(9), Unshield, &dest, &CHAIN).unwrap();
    let (ic, occ, tp) = transfer::prove_transfer(&[(10, bl(1)), (7, bl(2))], &[(12, bl(3)), (4, bl(4))], 1, &CHAIN).unwrap();
    for p in [&op, &pp, &tp] {
        let d: ProofT = postcard::from_bytes(p).unwrap();
        assert_eq!(d.degree_bits, EXPECTED_DEGREE_BITS);
    }
    assert!(opening::verify_open(&oc, &CHAIN, &op));
    assert!(open_pub::verify_open_pub(&pc, 5, Unshield, &dest, &CHAIN, &pp));
    assert!(transfer::verify_transfer(&ic, &occ, 1, &CHAIN, &tp));
    for db in BAD_DB.into_iter().chain([EXPECTED_DEGREE_BITS - 1, EXPECTED_DEGREE_BITS + 1]) {
        if db == EXPECTED_DEGREE_BITS { continue; }
        let (a, b, c) = (with_degree_bits(&op, db), with_degree_bits(&pp, db), with_degree_bits(&tp, db));
        let r = catch_unwind(|| {
            (opening::verify_open(&oc, &CHAIN, &a),
             open_pub::verify_open_pub(&pc, 5, Unshield, &dest, &CHAIN, &b),
             transfer::verify_transfer(&ic, &occ, 1, &CHAIN, &c))
        });
        assert_eq!(r.expect("verifier panicked"), (false, false, false), "degree_bits={db} accepted");
    }
}

#[test]
fn non_canonical_limbs_rejected_in_all_three_verifiers() {
    // decode_commitment: limb x and its alias x + p must not both decode
    let mut c = [0u8; 32];
    c[0..8].copy_from_slice(&5u64.to_le_bytes());
    assert!(air_util::decode_commitment(&c).is_some());
    c[0..8].copy_from_slice(&(5u64 + GOLDILOCKS_P).to_le_bytes());
    assert!(air_util::decode_commitment(&c).is_none(), "alias x+p must be rejected");
    c[0..8].copy_from_slice(&GOLDILOCKS_P.to_le_bytes());
    assert!(air_util::decode_commitment(&c).is_none(), "p itself is non-canonical");

    let (oc, op) = opening::prove_open(5, &bl(9), &CHAIN);
    let dest = [0x66u8; 32];
    let (pc, pp) = open_pub::prove_open_pub(5, &bl(9), Unshield, &dest, &CHAIN).unwrap();
    let (ic, occ, tp) = transfer::prove_transfer(&[(10, bl(1)), (7, bl(2))], &[(12, bl(3)), (4, bl(4))], 1, &CHAIN).unwrap();
    for k in 0..4 {
        let set = |c: &[u8; 32]| { let mut x = *c; x[k * 8..k * 8 + 8].copy_from_slice(&u64::MAX.to_le_bytes()); x };
        assert!(!opening::verify_open(&set(&oc), &CHAIN, &op));
        assert!(!open_pub::verify_open_pub(&set(&pc), 5, Unshield, &dest, &CHAIN, &pp));
        assert!(!transfer::verify_transfer(&[set(&ic[0]), ic[1]], &occ, 1, &CHAIN, &tp));
        assert!(!transfer::verify_transfer(&ic, &[occ[0], set(&occ[1])], 1, &CHAIN, &tp));
    }
}

#[test]
fn open_pub_value_bound() {
    let dest = [0x66u8; 32];
    let (pc, pp) = open_pub::prove_open_pub(5, &bl(9), Unshield, &dest, &CHAIN).unwrap();
    assert!(open_pub::verify_open_pub(&pc, 5, Unshield, &dest, &CHAIN, &pp));
    for v in [5 + GOLDILOCKS_P, GOLDILOCKS_P, 1u64 << 62, u64::MAX] {
        assert!(!open_pub::verify_open_pub(&pc, v, Unshield, &dest, &CHAIN, &pp), "value {v} accepted");
    }
    assert!(open_pub::prove_open_pub(1u64 << 62, &bl(9), Unshield, &dest, &CHAIN).is_none());
    let top = (1u64 << 62) - 1;
    let (tc, tpp) = open_pub::prove_open_pub(top, &bl(9), Unshield, &dest, &CHAIN).unwrap();
    assert!(open_pub::verify_open_pub(&tc, top, Unshield, &dest, &CHAIN, &tpp), "2^62 - 1 is in range");
}

#[test]
fn chain_id_bound_in_all_three_statements() {
    let (oc, op) = opening::prove_open(5, &bl(9), &CHAIN);
    let dest = [0x66u8; 32];
    let (pc, pp) = open_pub::prove_open_pub(5, &bl(9), Unshield, &dest, &CHAIN).unwrap();
    let (ic, occ, tp) = transfer::prove_transfer(&[(10, bl(1)), (7, bl(2))], &[(12, bl(3)), (4, bl(4))], 1, &CHAIN).unwrap();
    for byte in [0usize, 13, 31] {
        let mut other = CHAIN; other[byte] ^= 1;
        assert!(!opening::verify_open(&oc, &other, &op));
        assert!(!open_pub::verify_open_pub(&pc, 5, Unshield, &dest, &other, &pp));
        assert!(!transfer::verify_transfer(&ic, &occ, 1, &other, &tp));
    }
}
