// MECHANISED hiding margin. For each AIR, read the shape of a real proof made with the release config
// and check that the random rows the hiding PCS adds exceed the number of distinct points at which
// the proof can reveal each committed trace column:
//   random rows        = committed domain / 2 = 2^(degree_bits - 1)   (HidingFriPcs interleaves h random rows)
//   opened values      = queries x rows-per-query + OOD points x challenge-field degree (base-field coordinates)
//   rows-per-query     = 2 when the AIR uses next-row openings (counted conservatively), else 1
//   OOD points         = 1 (zeta) + 1 if trace_next is opened (zeta * g)
// Fails if random rows <= opened points + MIN_HIDING_MARGIN.
mod common_ids;
use common_ids::*;
use qbc_pq_confidential_p3::config::{self, ZkConfig};
use qbc_pq_confidential_p3::{open_pub, opening, transfer};

type ProofT = p3_uni_stark::Proof<ZkConfig>;

fn check(name: &str, bytes: &[u8]) {
    let p: ProofT = postcard::from_bytes(bytes).unwrap();
    let queries = p.opening_proof.1.query_proofs.len();
    let uses_next = p.opened_values.trace_next.is_some();
    let rows_per_query = if uses_next { 2 } else { 1 };
    let ood = 1 + uses_next as usize;
    let random_rows = 1usize << (p.degree_bits - 1);
    let opened = queries * rows_per_query + ood * config::CHALLENGE_DEGREE;
    let margin = random_rows as isize - opened as isize;
    println!("HIDING MARGIN {name}: queries={queries} rows_per_query={rows_per_query} ood={ood} opened={opened} random_rows={random_rows} margin={margin}");
    assert_eq!(queries, config::NUM_QUERIES, "proof query count must equal the config constant");
    assert!(margin >= config::MIN_HIDING_MARGIN, "{name}: random rows {random_rows} do not exceed opened points {opened} with margin");
}

#[test]
fn hiding_margin_holds_for_every_air() {
    let (_, op) = opening::prove_open(5, &bl(9), &CHAIN);
    check("opening", &op);
    let (_, pp) = open_pub::prove_open_pub(5, &bl(9), open_pub::OpenPubOp::Unshield, &[0x66; 32], &CHAIN).unwrap();
    check("open_pub", &pp);
    let (_, _, tp) = transfer::prove_transfer(&[(10, bl(1)), (7, bl(2))], &[(12, bl(3)), (4, bl(4))], 1, &CHAIN).unwrap();
    check("transfer", &tp);
}

#[test]
fn hiding_margin_formula_holds_for_release_parameters() {
    // Config-level check of the same count: the release parameters must clear the minimum margin,
    // and the formula must reject a trace height that does not (negative control).
    let m = |rows, q| config::hiding_margin(rows, q, config::ROWS_PER_QUERY);
    let release = m(config::TRACE_ROWS, config::NUM_QUERIES);
    assert!(release >= config::MIN_HIDING_MARGIN);
    assert!(m(config::TRACE_ROWS / 2, config::NUM_QUERIES) < config::MIN_HIDING_MARGIN, "negative control: half the trace height must fail");
    println!("margin: release parameters {release} (minimum {})", config::MIN_HIDING_MARGIN);
}
