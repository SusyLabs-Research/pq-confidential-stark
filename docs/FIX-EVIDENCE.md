# Evidence for release 0.2.0 (8 December 2026)

Results for the `plonky3/` crate (`qbc-pq-confidential-p3` 0.2.0). Everything below was measured
on one development machine (WSL2, rustc 1.99.1, release profile). Nothing here was run against a
network. Status of this release: built.

## Test suite

`cd plonky3 && cargo test --release`

| Test | Result |
|---|---|
| hiding_margin (per AIR, read from the shape of real proofs) | queries 56, opened values 2 x 56 + 2 x 2 = 116 (two rows per query, and each of the two out-of-domain points counted as two base-field coordinates), random rows 128, margin 12, for all three AIRs |
| hiding_margin (formula) | release parameters give margin 12 against a required minimum of 8; half the trace height fails the check (negative control) |
| verifier_input_validation | `degree_bits` other than 8 rejected (0, 1, 3 to 7, 9, 16, 29 to 32) in all three verifiers, no panic; commitment limbs at or above p rejected; public value at or above 2^62, and value + p, rejected; chain identifier bound in all three statements |
| open_pub_zk | value, operation tag, context and chain identifier bound; a shield proof is rejected as an unshield (including to the all-zero context) and the reverse |
| opening_zk | round trip, binding to the commitment, two proofs of one statement differ |
| transfer_zk | balance, range, binding, chain identifier, randomisation, tamper rejection, duplicate input rejected |
| adversarial_public_inputs | 531 / 531 altered statements rejected |
| fuzz_verify | 22,835 adversarial verifications, 0 panics |
| rescue_compat | note digest equals Winterfell Rp64_256 `hash_elements` over (value, b0..b3) |
| zk_leakage_p3 | distinguisher accuracy 0.514 (chance 0.5), positive control 1.000, 120 proofs per class |
| single_config, verify_cost, gen_constants | pass |
| wasm_interop | skipped on a clean checkout (no browser-prover output staged); passes as a skip |

The hiding margin is the number of random rows the hiding commitment scheme adds to each committed
column (128, one per trace row) minus the number of points at which a proof can open that column.
The test counts two rows per query (x and g*x) as a conservative bound, plus two out-of-domain
points. The same check is a compile-time assertion in `plonky3/src/config.rs`.

The leakage distinguisher is a single run of a simple linear test over the proof bytes. It is
empirical evidence, not a proof of zero knowledge.

## Proof size and native verify time

Measured, single run:

| Statement | Proof bytes | Native verify |
|---|---|---|
| opening | about 322,000 | 6.2 ms |
| open_pub | about 322,000 | not timed |
| transfer | about 506,800 | 9.8 ms |

Proofs are large (128-row traces, 56 queries), and proving cost rises with them. A runtime's proof
size limit and block weight must be checked before this release is deployed anywhere.

## Further runs

The figures in the tables above are from the first run, except the hiding margin, which is from the
third run (the count was made stricter after the first two: out-of-domain openings are now counted in
base-field coordinates). Two further single runs of the suite as published (23 tests, 0 failures each):

| Run | Altered statements rejected | Adversarial verifications, panics | Distinguisher accuracy (chance 0.5), positive control | Native verify, transfer | Native verify, opening |
|---|---|---|---|---|---|
| second | 531 / 531 | 22,845, 0 | 0.500, 1.000 | 10.86 ms (507,039 B) | 6.64 ms (322,487 B) |
| third | 531 / 531 | 22,840, 0 | 0.542, 1.000 | 9.90 ms (506,511 B) | 6.15 ms (321,778 B) |

Proof sizes, the fuzz count and the distinguisher accuracy vary from run to run because every proof
uses fresh randomness and the distinguisher is trained on 120 proofs per class; timings depend on
machine load. Across the three runs the distinguisher accuracy was 0.514, 0.500 and 0.542.

## wasm32 `no_std` build

`cargo build --release --lib --target wasm32-unknown-unknown --no-default-features`: success,
0 warnings.

## Not covered here

- Spend authority: design only (docs/SPEND-AUTHORITY.md), not built.
- Any runtime or network integration: this repository holds the cryptography only.
- In-runtime (wasm) verify time, browser proving time and runtime size: not measured for this
  release.
- Native proving time and peak prover memory: not measured for this release.
- A post-quantum soundness level. The classical proven level (about 96 bits with the 16-bit proof of work, about 83 without it, so grinding accounts for about 13)
  is recomputed by `tests/security_level.rs` with the Plonky3 0.6.1 calculator.
- A formal zero-knowledge proof: none exists for this construction.
