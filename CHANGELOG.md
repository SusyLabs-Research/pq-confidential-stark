# Changelog

## Paper 2.0.1 (9 December 2026), text only

- Appendix A.8: version 1's statement about who can spend a note is withdrawn, alongside the hiding claim.
- Section 2: Winterfell is described without an audit claim.

No code change.

## 0.2.0 (8 December 2026), plonky3 crate `qbc-pq-confidential-p3`

BREAKING: the proof format, the public inputs and the note commitment all change. Proofs and
commitments made with 0.1.x do not verify under 0.2.0, and the reverse.

- Trace padding: every trace is padded to 128 rows (Rescue on rows 0 to 7, padding rows
  unconstrained, constraints gated by periodic selectors). `degree_bits` of an honest proof is 8.
- FRI queries: 56 (one named constant, `config::NUM_QUERIES`).
- Soundness: `tests/security_level.rs` recomputes the proven level (about 96 bits, classical,
  16 of them grinding) with the Plonky3 0.6.1 calculator; the earlier "about 100 bits" note is corrected.
- Verifier input validation: each verifier rejects any proof whose `degree_bits` differs from the
  pinned value, and any commitment limb that is not a canonical field element.
- `verify_open_pub` rejects a public value at or above 2^62.
- `open_pub` public inputs carry an operation tag (shield or unshield); a shield must use the
  all-zero context and an unshield must not.
- All three statements carry a 32-byte chain identifier supplied by the caller.
- Note commitment: `Rescue(value, b0, b1, b2, b3)`, a 4-element blinding (about 256 bits).
  Hiding is computational.
- Transfer: input range bits added (inputs below 2^62 in-circuit); a bundle naming the same input
  twice is rejected.
- Spend authority: design written in docs/SPEND-AUTHORITY.md; not implemented in this release.
- Paper and README: PAPER.md is now version 2.0.0 and README.md is updated; both describe this
  release. Evidence for the release is in docs/FIX-EVIDENCE.md.
