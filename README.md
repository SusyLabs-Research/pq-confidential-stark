# pq-confidential-stark

Reference implementations, verifiers, test vectors and empirical batteries for the SusyLabs Research paper on post-quantum confidential transactions with in-runtime STARK verification.

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25493428.svg)](https://doi.org/10.5281/zenodo.25493428)
[![ci](https://github.com/SusyLabs-Research/pq-confidential-stark/actions/workflows/ci.yml/badge.svg)](https://github.com/SusyLabs-Research/pq-confidential-stark/actions/workflows/ci.yml)
[![Licence: MIT (code)](https://img.shields.io/badge/code-MIT-blue.svg)](LICENSE)
[![Licence: CC BY 4.0 (paper)](https://img.shields.io/badge/paper-CC%20BY%204.0-lightgrey.svg)](LICENSE-PAPER)
[![Status: preprint](https://img.shields.io/badge/status-preprint%2C%20open%20for%20peer%20review-orange.svg)](https://susylabs.com/papers/pq-confidential-stark)

**Status: Preprint, open for peer review; not yet peer reviewed.** Paper: <https://susylabs.com/papers/pq-confidential-stark>

Reference implementations and test artifacts for the paper **"Post-Quantum Confidential
Transactions with In-Runtime STARK Verification on a Sovereign Layer-1"** (`PAPER.md`, version
2.1.0). Repository: <https://github.com/SusyLabs-Research/pq-confidential-stark>.

## What this is

A confidential transaction hides the amount moved while still letting the network check that no value was created. This paper replaces the discrete-log-based soundness of that check with a hash-based STARK, so the no-inflation guarantee does not fall to a large quantum computer.

This repository exists so the paper's claims can be inspected and reproduced. It contains the
zero-knowledge constructions, their verifiers, the test vectors, and the empirical batteries
referenced in the paper. It deliberately contains **no chain, node, consensus, AI, or
integration code, and no keys or infrastructure**: only the cryptography under review.

## Status

Status words used here and in the paper: live, built, designed, planned.

- `plonky3/` release 0.2.0 (paper version 2): **built**. Implemented and tested in this
  repository. See `CHANGELOG.md` and `docs/FIX-EVIDENCE.md`.
- The confidential calls on the QBC network are being upgraded; the upgrade uses this revision
  together with the owner key of `docs/SPEND-AUTHORITY.md`. The network should not be relied on for
  the properties described here until that upgrade is live.
- Spend authority: spending a note is authorised by knowledge of its opening. Recipient-exclusive
  notes need an owner key proved in the circuit. A replacement statement is **built** but not
  independently reviewed, not released and not in this repository (paper Section 10); the design
  note is `docs/SPEND-AUTHORITY.md`.
- Hiding is supported by a counting argument on the parameters and by empirical evidence. It is
  not formally proven. No independent review or third-party audit exists.

## Quick start

Rust stable (tested with the GitHub-hosted stable toolchain, December 2026).

```
git clone https://github.com/SusyLabs-Research/pq-confidential-stark
cd pq-confidential-stark/plonky3 && cargo test --release --locked
cd ../masking && cargo test --release --locked masking_margin
```

Expected: every `test result:` line reads `ok` with `0 failed`. At `main` (22 Dec 2026, CI on
ubuntu-24.04) the plonky3 suite runs 24 tests in about 2 minutes including the build; the masking
command runs `masking_margin_is_positive_and_matches_paper` (1 passed) in about 40 seconds:

```
test tests::masking_margin_is_positive_and_matches_paper ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 48 filtered out
```

Known flake: `zk_leakage_p3` draws fresh randomness each run and fails when the held-out
accuracy (72 test proofs) lands more than 0.15 from 0.5. With no leak that happens about 1% of the time
(estimate: binomial standard deviation 0.059, bound 2.5 sigma). CI run 50827097774 saw 0.347, below
chance, so no signal; its re-run passed. A larger sample can be set with the `P3_PER` environment
variable (default 120 per class).

The paper's `file:line` citations are pinned to commit `21ab871`; to check the code exactly as cited,
run `git checkout 21ab871` first (its plonky3 suite has 16 tests).

## Repository map

| Path | Paper sections | What it is |
|---|---|---|
| `plonky3/` | 3.6, 5.2, A.7 (Track I), A.8 | The **current** construction, release 0.2.0, status built: the natively zero-knowledge path on Plonky3's hiding polynomial-commitment scheme. Opening, public-value opening, and 2-in/2-out transfer circuits, the `no_std` verifier, the prover, and the test, fuzz and empirical suite. |
| `masking/` | 3.2, 5.1, 5.2, A.1 to A.7 (Track II) | The **prior** construction: the Winterfell STARK with the trace-masking hiding layer. Retained because the paper analyses it (the soundness argument and the formal zero-knowledge proof plan), including the mechanised masking-margin count (milestone M1) and the empirical witness-indistinguishability battery. |
| `docs/` | 4, 5.2, 5.3, 5.5, 7 | `FIX-EVIDENCE.md`: measured results for release 0.2.0. `SPEND-AUTHORITY.md`: design note for the owner key. `analysis/`: the scripts of Sections 5.5 (`cico1_yardstick.py`), 5.6 (`rescue_constants_check.py`) and 8 (`batching_term_estimate.py`). |

## Reproduce the paper

| Paper claim (section) | Reproduce with | What it shows |
|---|---|---|
| Hiding margin 12 against a minimum of 8 (5.2, A.8) | `cd plonky3 && cargo test --release --test hiding_margin -- --nocapture` | Counting argument from real proof shapes; not a zero-knowledge proof |
| Binding, balance, 62-bit range, operation tag, tamper rejection (3.6, 5.1) | `cd plonky3 && cargo test --release --test transfer_zk --test opening_zk --test open_pub_zk` | Soundness checks on the circuits |
| Verifier input validation and chain binding (5.1) | `cd plonky3 && cargo test --release --test verifier_input_validation --test adversarial_public_inputs` | Malformed or altered public inputs are rejected |
| Verifiers never panic on adversarial input (A.8) | `cd plonky3 && cargo test --release --test fuzz_verify` | Panic-safety battery |
| Held-out distinguisher at chance (5.2, A.8) | `cd plonky3 && cargo test --release --test zk_leakage_p3 -- --nocapture` | Empirical evidence of hiding, not a proof |
| Masking margin B - (Q + ood) = 14, milestone M1 (A.3) | `cd masking && cargo test --release masking_margin` | Mechanised count; regression guard |
| Empirical distinguisher, masking path (A.6) | `cd masking && cargo run --release --bin zk_leakage` | Not bit-reproducible (fresh entropy) |
| Section 5.5 yardstick, Table 3 of ePrint 2025/259 | `python3 -I docs/analysis/cico1_yardstick.py` | Under 1 s, standard library |
| Section 8 batching-term estimate | `python3 -I docs/analysis/batching_term_estimate.py` | An estimate, labelled as such; about 2 s |
| Section 5.6 round constants | `python3 -I docs/analysis/rescue_constants_check.py <winter-crypto-0.9.0 path> --search` | Procedure check |
### All commands

Each directory is a self-contained Rust crate (stable toolchain).

```
# Plonky3 path: circuits prove + verify, binding/balance/range, verifier input validation,
# hiding margin, panic-safety fuzz, adversarial public inputs, empirical leakage distinguisher,
# verify cost.
cd plonky3 && cargo test --release

# Print the measured figures (hiding margin, distinguisher accuracy, proof bytes, verify time).
cd plonky3 && cargo test --release -- --nocapture

# no_std verifier builds for the runtime target class (wasm32). --lib builds only the verifier
# library; the CLI provers under src/bin are std-only tools and are not part of the no_std surface.
cd plonky3 && cargo build --lib --target wasm32-unknown-unknown --no-default-features --release

# Masking path: range/opening tests + the masking-margin regression test (M1).
# Use --release: the upstream Winterfell prover carries debug-assertions that are over-strict
# for the masked (exemption-padded) trace layout; they do not affect soundness or the release path.
cd masking && cargo test --release
cd masking && cargo run --release --bin zk_leakage   # empirical held-out distinguisher (Appendix A.6)
cd masking && cargo run --release --bin zk_evidence  # full empirical battery

# Section 5.5 yardstick figures and the self-check against Table 3 of ePrint 2025/259
# (Python 3, standard library only).
python3 -I docs/analysis/cico1_yardstick.py

# Section 8 batching-term ESTIMATE (not a calculator result), after reproducing the calculator's 96 and 83.
python3 -I docs/analysis/batching_term_estimate.py

# Section 5.6 round-constant procedure check. Needs the winter-crypto 0.9.0 crate source (MIT, not
# included), e.g. the copy Cargo places under ~/.cargo/registry/src/*/winter-crypto-0.9.0 after
# building plonky3/. --search adds the 1,267,200-seed search (a few seconds to minutes).
python3 -I docs/analysis/rescue_constants_check.py <path to winter-crypto-0.9.0> --search
```

### Tests in `plonky3/tests`

| File | What it checks |
|---|---|
| `hiding_margin.rs` | For each circuit, from the shape of a real proof: random rows added by the hiding scheme minus opened points is at least the required minimum (128 rows, 56 queries, 116 opened values, margin 12, minimum 8). The same check is a compile-time assertion in `src/config.rs`. |
| `zk_leakage_p3.rs` | Held-out linear distinguisher over transfer proofs that differ only in a hidden amount is at chance; a positive control separates; two proofs of one statement differ. |
| `verifier_input_validation.rs` | Fixed proof shape (`degree_bits` must be 8), canonical commitment limbs, public value below 2^62, chain identifier bound in all three statements. |
| `opening_zk.rs`, `open_pub_zk.rs`, `transfer_zk.rs` | Round trips, binding, balance and range, operation tag (a shield proof is rejected as an unshield and the reverse), randomisation, tamper rejection, duplicate input rejected. |
| `adversarial_public_inputs.rs` | A valid proof is rejected under any altered public input. |
| `fuzz_verify.rs` | The verifiers never panic on adversarial input. |
| `rescue_compat.rs` | The note digest equals the Winterfell Rp64_256 hash of the same five elements. |
| `single_config.rs`, `verify_cost.rs`, `gen_constants.rs` | Config round trip, native verify time and proof bytes, Rescue constant generation. |
| `wasm_interop.rs` | Optional. Skips (and passes) unless a browser-prover output is staged; no browser prover is in this repository. |

### Key things a reviewer can check directly

- **Hiding margin** (`plonky3/src/config.rs::hiding_margin`, `plonky3/tests/hiding_margin.rs`): the
  count is a counting argument, not a zero-knowledge proof. Section 5.2 of the paper states what it
  does and does not establish.
- **Masking margin, mechanised** (`masking/src/lib.rs::masking_margin`, milestone M1): the free
  masking rows (B), query count (Q), and out-of-domain base-field constraints are derived from the
  proof parameters; the test asserts `B - (Q + ood) = 14 > 0`. Section A.3 of the paper.
- **Soundness, no inflation**: forged fee / forged commitment / tampered proof are rejected; the
  field-wraparound case is bounded out by the 62-bit range. Section 5.1.
- **Spend authority** (`docs/SPEND-AUTHORITY.md`, paper Sections 4 and 5.3): the limitation above
  is a property of the statements in this release.

## Scope and what is intentionally excluded

Included: the AIR constraint systems, the verifiers, the provers, the test vectors, the fuzz and
empirical harnesses, and the paper.

Excluded (not required to review the cryptography, and out of scope): the Layer-1 node, runtime,
pallets, and consensus; the on/off-ramp and relay integration; the AI and virtual-machine layers;
all deployment, infrastructure, and key material.

## Contact and peer review

Reviews, questions and findings: research@susylabs.com (SusyLabs Research). For anything
security-sensitive, write to research@susylabs.com rather than opening a public issue (`SECURITY.md`).

## Related SusyLabs research

The other SusyLabs Research repositories are [masked-trace-stark-zk](https://github.com/SusyLabs-Research/masked-trace-stark-zk) (the zero-knowledge proof roadmap for this construction) and vqe-useful-work (paper: [susylabs.com/papers/vqe-useful-work-consensus](https://susylabs.com/papers/vqe-useful-work-consensus); artefacts to be published). The full list of papers, and of the work
in progress with its status (live, built, designed or planned), is on the
[organisation page](https://github.com/SusyLabs-Research) and at
[susylabs.com/research](https://susylabs.com/research).

## Cite

```bibtex
@misc{susylabs2026pqconfidential,
  title        = {Post-Quantum Confidential Transactions with In-Runtime {STARK} Verification on a Sovereign Layer-1},
  author       = {Ash Brown},
  year         = {2026},
  version      = {2.1.0},
  publisher    = {Zenodo},
  doi          = {10.5281/zenodo.25493428},
  howpublished = {\url{https://susylabs.com/papers/pq-confidential-stark}},
  note         = {Preprint, open for peer review}
}
```

Machine-readable metadata is in `CITATION.cff` (GitHub shows a "Cite this repository" button).
Security-sensitive findings: see `SECURITY.md` (research@susylabs.com).

## Licence

Code: MIT (`LICENSE`, and `masking/LICENSE`). Paper text (`PAPER.md`) and documentation prose
(`docs/*.md`): CC BY 4.0 (`LICENSE-PAPER`). Copyright SusyLabs Pty Ltd.
