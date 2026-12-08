//! Emit a Plonky3 transfer proof + its commitments as hex. Args (optional): v_in0 v_in1 v_out0
//! v_out1 fee. Blindings are fresh from OS entropy. Chain id = all-zero test domain.
use qbc_pq_confidential_p3::{rescue, transfer};
fn hx(b: &[u8]) -> String { b.iter().map(|x| format!("{:02x}", x)).collect() }
fn main() {
    let a: Vec<u64> = std::env::args().skip(1).filter_map(|s| s.parse().ok()).collect();
    let g = |i: usize, d: u64| *a.get(i).unwrap_or(&d);
    let ins = [(g(0, 10), rescue::random_blinding()), (g(1, 7), rescue::random_blinding())];
    let outs = [(g(2, 12), rescue::random_blinding()), (g(3, 4), rescue::random_blinding())];
    let fee = g(4, 1);
    let (in_c, out_c, proof) = transfer::prove_transfer(&ins, &outs, fee, &[0u8; 32]).expect("balanced + in-range");
    println!("in0 {}", hx(&in_c[0]));
    println!("in1 {}", hx(&in_c[1]));
    println!("out0 {}", hx(&out_c[0]));
    println!("out1 {}", hx(&out_c[1]));
    println!("fee {}", fee);
    println!("proof {}", hx(&proof));
    eprintln!("proof_bytes={}", proof.len());
}
