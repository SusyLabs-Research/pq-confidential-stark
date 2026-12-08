//! Emit a Plonky3 public-value opening proof + commitment as hex.
//! Args: op(shield|unshield) value context_hex(64) chain_id_hex(64). A fresh 4-element blinding is
//! drawn from OS entropy and printed (keep it secret: it is the note opening).
use qbc_pq_confidential_p3::{open_pub, rescue};
fn hx(b: &[u8]) -> String { b.iter().map(|x| format!("{:02x}", x)).collect() }
fn h32(s: &str) -> [u8; 32] {
    let mut o = [0u8; 32];
    for i in 0..32 { o[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).expect("hex"); }
    o
}
fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let op = match a.get(0).map(|s| s.as_str()) { Some("unshield") => open_pub::OpenPubOp::Unshield, _ => open_pub::OpenPubOp::Shield };
    let value: u64 = a.get(1).and_then(|s| s.parse().ok()).unwrap_or(1000);
    let ctx = h32(&a.get(2).cloned().unwrap_or_else(|| "00".repeat(32)));
    let chain = h32(&a.get(3).cloned().unwrap_or_else(|| "00".repeat(32)));
    let blinding = rescue::random_blinding();
    let (commitment, proof) = open_pub::prove_open_pub(value, &blinding, op, &ctx, &chain).expect("value < 2^62 and context fits op");
    println!("commitment {}", hx(&commitment));
    println!("value {}", value);
    println!("blinding {:?}", blinding);
    println!("proof {}", hx(&proof));
    eprintln!("proof_bytes={}", proof.len());
}
