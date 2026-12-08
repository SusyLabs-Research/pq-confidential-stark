// Cross-check: the p3 Rescue note digest MUST equal Winterfell Rp64_256 `hash_elements` over the
// same 5 elements (value, b0, b1, b2, b3).
use p3_field::PrimeField64;
use qbc_pq_confidential_p3::rescue;
use winterfell::crypto::{hashers::Rp64_256, ElementHasher};
use winterfell::math::{fields::f64::BaseElement, StarkField as _};

fn winter(v: u64, b: &[u64; 4]) -> [u64; 4] {
    let els: Vec<BaseElement> = std::iter::once(v).chain(b.iter().copied()).map(BaseElement::new).collect();
    let d = Rp64_256::hash_elements(&els);
    let e = d.as_elements();
    [e[0].as_int(), e[1].as_int(), e[2].as_int(), e[3].as_int()]
}

#[test]
fn p3_rescue_note_matches_winterfell() {
    const P: u64 = 0xFFFF_FFFF_0000_0001;
    let cases: [(u64, [u64; 4]); 8] = [
        (0, [0; 4]), (1, [2, 3, 4, 5]), (1_527_000_000, [0xDEAD_BEEF, 1, 2, 3]),
        (u64::MAX, [u64::MAX; 4]), (P - 1, [P - 1, 0, P, P + 1]), ((1 << 62) - 1, [7, 8, 9, 10]),
        (42, [0xAAAA_AAAA_AAAA_AAAA, 0x5555_5555_5555_5555, 1 << 63, 12345]), (1 << 32, [1 << 16; 4]),
    ];
    for (v, b) in cases {
        let p3 = rescue::hash_note(v, &b).map(|x| x.as_canonical_u64());
        assert_eq!(p3, winter(v, &b), "MISMATCH for v={v} b={b:?}");
    }
}
