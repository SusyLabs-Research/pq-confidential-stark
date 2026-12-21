# Changelog

## 22 December 2026 (repository only; paper unchanged)

- vqe-useful-work is now public: link changed to https://github.com/SusyLabs-Research/vqe-useful-work.

- README: one-line summary, badges, "What this is", quick start with measured output, paper-section
  to command map, BibTeX with the concept DOI. The vqe-useful-work link now points at the paper page
  (artefacts to be published).
- Adds continuous integration: plonky3 tests, the masking-margin test (M1) and the analysis scripts,
  actions pinned by commit SHA.
- Release v2.1.0 (failed Zenodo archive) marked superseded by v2.1.1; v2.1.1 now carries the paper,
  a source archive and SHA-256 checksums as assets.

## Repository housekeeping (21 December 2026), no code or result changes

- `PAPER.md`: adds the dated note of 21 December 2026 from susylabs.com ("sovereign Layer-1" means the
  QBC network runs as its own chain; governed and permissioned today). Text otherwise unchanged.
- Adds `CITATION.cff`, `SECURITY.md` (research@susylabs.com) and `LICENSE-PAPER` (CC BY 4.0 for the
  paper text and prose; code stays MIT). `masking/LICENSE` copyright line aligned to SusyLabs Pty Ltd.
- README: status line, paper link and citation section.

## Paper 2.1.0 (13 December 2026), text and one analysis script

- Correction, Sections 2 and 8: versions 2.0.0 to 2.0.2 said 16 of the about 96 proven bits are
  grinding work. 16 bits is the configured query proof of work; the same Plonky3 0.6.1 calculator
  gives about 83 bits without it, so grinding accounts for about 13 of the 96 bits. The 0.2.0 entry
  below carries the earlier wording.
- New Section 5.5: recent algebraic cryptanalysis of the hash (IACR ePrint 2024/886, 2025/259,
  2025/2040, 2026/1281), what it covers and does not cover for this instance, and a CICO-1 proxy
  yardstick. Sections 8 and 9 and the references are updated to match.
- `docs/analysis/cico1_yardstick.py`: evaluates the yardstick formulas and reproduces Table 3 of
  ePrint 2025/259 as a self-check. Standard library only.
- Sections 2 and 8: beside the calculator's 96 bits, our estimate of the batching term the calculator
  omits (about 90 to 92 bits for the transfer, 92 to 94 for the opening statements, 81 to 82 without
  the proof of work; the proof of work is worth about 9 to 10 bits under the estimate). Not a calculator
  result; the script's formula has been compared with the calculator's source by a second reader; the form
  of the omitted term is assumed, not proven; not reviewed outside the project.
  `docs/analysis/batching_term_estimate.py` reproduces the calculator's 96 and 83 as its self-check.
- New Section 5.6 and Sections 2, 5.5 and 8: the Rp64_256 instance's seven rounds are one below the
  specification's round rule (8), as the Winterfell library documents; its MDS matrix is the library's,
  not the specification's; its round constants could not be reproduced from the specification's
  procedure (0 of 168; about 2.2 million variations), and their derivation is not known to us.
  `docs/analysis/rescue_constants_check.py` (needs the winter-crypto 0.9.0 source) reproduces three
  published instances as its self-check.
- New Section 10: status of the replacement spend statement (built; one internal cryptographic read;
  not independently reviewed, not released, not connected to any runtime) and two design decisions;
  the Conclusion is now Section 11. Statements that the owner key is "designed and not built" are
  updated throughout, and Appendix B.

No change to the circuits, provers or verifiers.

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
