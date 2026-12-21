---
title: "Post-Quantum Confidential Transactions with In-Runtime STARK Verification on a Sovereign Layer-1"
slug: "pq-confidential-stark"
authors: "Ash Brown, SusyLabs Research"
date: "2026-06-29"
revised: "2026-12-13"
noted: "2026-12-21"
version: "2.1.0 (preprint, for peer review)"
status: "preprint"
---

*Note, 21 Dec 2026: "sovereign Layer-1" in this paper means the QBC network runs as its own chain. It is governed and permissioned today (approved validators); the title is unchanged as published.*

*Version 2.1.0. Canonical text, code and tests for peer review: <https://github.com/SusyLabs-Research/pq-confidential-stark>.*

*Revision note, 10 November 2026: an earlier version of this paper said the runtime integration and the value-bearing promotion followed an independent review, that a third round of three independent expert reviews was commissioned, and that the prior construction's soundness was audited. No independent review has been performed yet. Reviews to date were internal: our own adversarial self-review, two internal reviewer passes, and a third internal round of three reviews. No third-party audit exists.*

*Revision note, 8 December 2026 (version 2.0.0): this version revises the construction on the natively zero-knowledge path and corrects statements in version 1 about its hiding and its authorisation properties. The reviews that led to this revision were internal.*

*Revision note, 13 December 2026 (version 2.1.0): versions 2.0.0 to 2.0.2 said that 16 of the about 96 proven soundness bits are grinding work. That is the configured proof of work, not its share of the level: the same calculator gives about 83 bits without the proof of work, so grinding accounts for about 13 bits. Sections 2 and 8 are corrected, and both now give, beside the calculator's 96 bits, our own estimate of the batching term the calculator omits (about 90 to 94 bits across the three statements, 81 to 82 without the proof of work), which is not a calculator result: the script's formula has been compared with the calculator's source by a second reader, the form of the omitted term is assumed, not proven, and the estimate has not been reviewed outside the project. This version also adds Section 5.5 on recent algebraic cryptanalysis of the hash; Section 5.6 on the round constants and matrix of the hash instance, whose round constants we could not reproduce from the specification's procedure; and Section 10 on the status of the replacement spend statement, which is built but not independently reviewed, not released and not connected to any runtime.*

## Abstract

We present a confidential transaction system for a sovereign, post-quantum Layer-1 blockchain, designed so
that the two properties that protect value in the pool, amount hiding and no-inflation soundness, rest on
hash-based assumptions rather than on the discrete logarithm. Existing confidential schemes based on
Pedersen commitments and Bulletproofs hide amounts with information-theoretic security but rest their
no-inflation guarantee on the discrete logarithm assumption, which Shor's algorithm breaks. We move
that guarantee onto a hash-based, transparent-setup STARK over the Goldilocks field, using the
Rescue-Prime permutation as the in-circuit commitment. The verifier is small and deterministic and builds
for the wasm32 target without the standard library, so it is designed to run inside the chain runtime
itself with no host function and no trusted node component, which removes a class of consensus-split risk.
We describe three algebraic intermediate representations (an opening circuit, a public-value opening for
the plaintext on and off ramps, and a two-input two-output transfer that proves balance and range in a
single proof), two zero-knowledge constructions (a prior one that layers trace masking on a STARK library
that is not natively zero-knowledge, and the current one on a hiding polynomial-commitment scheme, which
this version revises), and the on-chain protocol that binds the pieces into a shielded pool. We give a
soundness argument that the in-field balance equation cannot wrap the field modulus, and Section 6 records
two critical implementation findings from the first review rounds of the system and their remediation.

We are explicit about what is proven and what is evidenced. Soundness is argued and tested. The
zero-knowledge property of the current construction is supported by a counting argument on its parameters,
enforced at build time and by test, and by an empirical distinguisher at chance. That is not a formal
zero-knowledge proof, and obtaining one is the principal open problem for which we invite peer review.

We are equally explicit about spend authorisation. Spending a note is authorised by knowledge of its
opening (its value and blinding). Recipient-exclusive notes need an owner key proved in the circuit, which is built but not independently reviewed, not released and not connected to any runtime (Section 10).

**Status.** Version 2 of the construction is built: it is implemented and tested in the artifact repository.
The confidential calls on the QBC network are being upgraded; the upgrade uses this revision together with the owner key of
docs/SPEND-AUTHORITY.md, and the network should not be relied on for the properties described here
until that upgrade is live.

**Artifact availability.** The constructions, verifiers, provers, test vectors, and the empirical and
panic-safety batteries described here are published for review at
<https://github.com/SusyLabs-Research/pq-confidential-stark>. Each component is mapped to its
corresponding section, and every claim that can be reproduced from a clean checkout is reproducible there.

## 1. Introduction

A confidential payment must do two separate jobs. The first is to hide the amount. The second is to
guarantee that no value is created from nothing. These are different properties resting on different
assumptions, and conflating them is a common error.

In the dominant confidential designs, a value v is hidden inside a Pedersen commitment C = v G + r H,
where r is a secret blinding and G, H are independent generators on an elliptic curve. The hiding is
information-theoretic: for uniform r, C reveals nothing about v, and no computational assumption is
involved, so a quantum computer does not weaken it. Soundness is the weaker link. The reason a prover
cannot open a commitment to a value it does not hold, and the reason a Bulletproof range proof or a
Schnorr balance argument cannot be forged, is that the discrete logarithm problem on the curve is hard.
Shor's algorithm solves discrete logarithm. Therefore the no-inflation property of every Pedersen and
Bulletproof confidential scheme is classical: a sufficiently large quantum computer could forge a
balance proof and mint value, even though it could never read the hidden amounts.

For a chain whose entire thesis is post-quantum security this is the wrong place to leave a classical
assumption. The contribution of this work is a confidential transaction system in which
no-inflation soundness and amount hiding rest on hash-based assumptions, and in which the verifier is small
enough to be compiled into the chain runtime rather than run in a side service. Spend authorisation is
narrower than version 1 of this paper stated; Sections 4 and 5.3 give the property that holds.

Our design choices are: hash-based proofs (STARKs) for transparent setup and post-quantum soundness;
the Rescue-Prime permutation as the in-circuit hash so that commitments and proofs share one primitive;
an in-runtime verifier so that confidential validity is a property of the deterministic state-transition
function rather than of a node binary; and a shielded-pool protocol with explicit on and off ramps to
the plaintext UTXO layer.

## 2. Background

**STARKs.** A Scalable Transparent Argument of Knowledge proves that an execution trace satisfies a set
of algebraic constraints. The only cryptographic assumption is that the underlying hash is collision
resistant, so there is no trusted setup and no number-theoretic hardness to be broken by Shor. The prior
construction builds on Winterfell, a Rust STARK library, with the Blake3 hash for Fiat-Shamir and
the FRI low-degree test, and uses a conjectured-security target of at least 96 bits, reached over the
64-bit base field by a cubic field extension. The current construction builds on Plonky3 (the 0.6.1
releases of its crates) with its hiding FRI polynomial-commitment scheme, a quadratic extension of the
base field for the challenges, and the Poseidon2 permutation for the Merkle commitments and the
Fiat-Shamir challenger. Its FRI configuration is 56 queries at a blowup factor of eight with 16 bits of
query proof of work. The proven (list-decoding) soundness level computed for the three circuits by the
security calculator of Plonky3 0.6.1 is about 96 bits, classical (tests/security_level.rs); our own estimate of the initial batching term that the calculator omits, which is not a calculator
result (the script's formula has been compared with the calculator's source by a second reader; the form
of the omitted term is assumed, not proven; it has not been reviewed outside the project), puts it at about 90 to 92 bits for the transfer and 92 to 94
for the two opening statements (Section 8). The same
calculator gives about 83 bits without the proof of work (our estimate: 81 to 82), so grinding accounts for
about 13 of the 96 bits; a post-quantum level is not stated (Section 8).

**Field and hash.** The base field is the Goldilocks prime field with modulus p = 2^64 minus 2^32 plus 1.
The in-circuit hash is Rescue-Prime (the Rp64_256 instance), a sponge with a state of twelve field
elements, a rate of eight and a capacity of four, and seven rounds, as the Winterfell library ships it. It
does not follow the Rescue-Prime specification [5] in every parameter: its seven rounds are one below what
the specification's round rule gives for these parameters, its MDS matrix is not the specification's, and
we could not reproduce its round constants from the specification's procedure (Sections 5.5 and 5.6). Its
low algebraic degree makes it efficient to express as constraints, which is why algebraic hashes are
standard inside STARK circuits.

**Commitments.** A note commits to a value v and a blinding b as C = RescuePrime(v, b), a digest of four
field elements (thirty-two bytes). On the prior path the blinding is one field element. In version 2 of
the current path it is four field elements (about 256 bits), so C = RescuePrime(v, b0, b1, b2, b3). The
commitment is a hash, so its hiding is computational, not information-theoretic. The binding property of
the hash means a commitment determines its opening, which lets us link otherwise separate proofs by the
commitments they share.

## 3. Construction

### 3.1 The opening circuit

The foundational unit proves knowledge of (v, b) such that a public commitment C equals RescuePrime(v, b).
The trace runs the Rescue permutation: row zero loads the capacity initialiser, the value into the first
rate cell, and the blinding into the second, with the remaining rate cells zero. A single transition
constraint encodes one full Rescue round as the algebraic identity that relates consecutive rows, namely
that the inverse S-box of the next state, after removing the second round constant and applying the
inverse MDS matrix, raised to the S-box exponent, equals the MDS image of the seventh power of the current
state plus the first round constant. The digest is captured by a boundary assertion that the four digest
cells at the digest row equal the public commitment. Because v and b at row zero are unconstrained, the
prover is free to choose them, and the circuit proves exactly the opening relation and nothing more. This
is the layout of the prior path. The current path proves the same relation with a four-element blinding
and a lower-degree expression of the round, described in Section 3.6.

### 3.2 Zero-knowledge by trace masking (prior construction)

This subsection describes the prior construction on Winterfell (`masking/` in the repository). The current
construction obtains hiding from the proving system and is described in Section 3.6.

A STARK proves a statement, but it does not by itself promise to reveal nothing else. The proof opens a
small number of trace points at pseudo-random positions, and if the trace is short and of low degree, those
openings let an observer interpolate the trace polynomial and recover the witness. A naive STARK
confidential transfer would therefore be sound but would leak the amounts through its own proof.

We achieve statistical zero-knowledge inside the proving and verification logic, without modifying the
library, by three measures. First, Winterfell evaluates the low-degree extension on a coset disjoint from
the trace rows, so a query never reads a real row directly, and leakage can occur only through
interpolation, which requires at least as many openings as the trace length. Second, we run the Rescue
permutation continuously over a long trace with period-eight round constants, where the eighth constant is
zero, capturing the real digest at an early boundary, so that the round constraint is uniform and low
degree across the whole trace rather than a high-degree single-row selector. Third, we leave the trailing
rows unconstrained by setting the number of transition exemptions, and we fill those rows with fresh
cryptographic randomness drawn from the prover's secure generator. With the number of free random rows
strictly greater than the number of opened points, the trace polynomials are underdetermined, and the
witness is statistically hidden. A necessary signature of the randomisation is that two proofs of the same
witness differ.

### 3.3 Public-value opening for shield and unshield

The plaintext on and off ramps require a variant in which the value is public. The shield operation burns
a plaintext output of a known amount and mints a note, and the unshield operation does the reverse, so in
both cases the amount equals a public plaintext quantity and only the blinding is secret. The public-value
opening is the opening circuit with one added boundary that asserts the value cell at row zero equals a
public value, and with the value added to the public inputs. The blinding remains hidden by the hiding of
the proof.

To prevent a third party from re-pointing an unshield, the public-value opening also binds a thirty-two
byte context into the proof. The context is packed into eight field elements of four bytes each, which is
injective, and is included in the public inputs so that it seeds the Fiat-Shamir transcript. A proof is
therefore invalid under any context other than the one it was generated for. The unshield operation sets
the context to the destination address, and the shield operation sets a fixed sentinel. In version 2 the
public inputs also carry an operation tag and a chain identifier (Section 3.6).

### 3.4 The transfer circuit

This subsection describes the transfer circuit of version 1 (the masking path). The version 2 layout, which
replaces the difference columns and the doubling accumulator, is given at the end of the subsection and in
Section 3.6.

The two-input two-output transfer proves, in one proof and in zero knowledge, that each input and output
commitment opens, that the inputs balance the outputs plus a public fee, and that each output value lies in
range. Each of the four note blocks runs the Rescue opening described above. A constant column carries the
held value of each block, linked to the absorbed value by a difference column with a single boundary at row
zero, which forces the held value to equal the committed value while keeping all later constraints uniform.
Balance is a single low-degree constraint over the four held-value columns and the public fee. Range is a
bit decomposition: a binary constraint on a bit column, a doubling accumulator, and a difference column with
a boundary that forces the accumulator at the range bound to equal the output value, which proves the value
is a sum of range-many bits and therefore in the interval from zero to two to the range power.

The public inputs of the transfer are the input commitments, the output commitments, and the fee. The
amounts never appear. The four note circuits and the range gadgets are bound to those commitments, so a
proof commits to a specific set of inputs, outputs, and fee.

In version 2 the held value is read directly from the absorbed cell, with no difference column; the input values are range-checked in the circuit as well as the output
values, the range gadget is a direct decomposition into 62 bit columns, the public inputs include a chain
identifier, and the verifier rejects a transfer that names the same input commitment twice.

### 3.5 In-runtime verification

The verifier is small and deterministic and does not depend on the prover. It is written to be compiled
into the chain runtime, so that confidential validity is checked identically by every validator as part of
the state-transition function. In that arrangement there is no host function and no native node component
for the post-quantum path, which means a confidential transfer cannot cause a consensus split between nodes
that do and do not run a side service, and an upgrade that changes the verifier propagates as an ordinary
on-chain runtime upgrade.

For version 2 the evidence in the repository is that the verifier library builds for the wasm32 target
without the standard library, and that the verifiers return false without panicking on every input of the
adversarial fuzz test (docs/FIX-EVIDENCE.md). The repository contains no runtime code. The integration of
version 2 into the QBC network runtime is the upgrade referred to in the status note above, and until it is
live this section describes a design property, not a deployed one.

### 3.6 The natively zero-knowledge path, version 2

The current construction (`plonky3/` in the repository, crate release 0.2.0) implements the three circuits
on Plonky3 with its hiding FRI polynomial-commitment scheme. Each row carries the twelve Rescue state cells
and twelve intermediate cells, so that a round is two degree-seven constraints with the round constants
added rather than nested inside a power; each round constraint is multiplied by a periodic round selector,
so the symbolic constraint degree is eight, within the blowup factor of eight. Every trace has 128 rows. The Rescue computation occupies rows 0 to 7
and the digest is read on row 7; the remaining rows are padding that the Rescue block does not constrain, and
the round and digest constraints are gated to their rows by periodic selectors. The hiding scheme
interleaves one random row per trace row, so the committed domain has 256 points and an honest proof
carries a `degree_bits` value of 8. The scheme also appends four random codewords to every committed
matrix and salts the Merkle leaves. The note commitment absorbs the value and a four-element blinding. The
transfer trace has 348 columns: four note blocks of 24 columns, four held-value columns, and 62 range-bit
columns for each of the two outputs and the two inputs. The FRI configuration is 56 queries at a blowup
factor of eight with 16 bits of query proof of work. The hiding consequences of these parameters are
analysed in Section 5.2.

**Verifier hardening.** Version 2 validates its inputs before the proving system is invoked. Each verifier
accepts only the one proof shape an honest prover produces, a `degree_bits` value of 8, and rejects any
other. Commitments must be canonical field encodings: a limb at or above the field modulus is rejected. The
public-value opening rejects a public value at or above two to the sixty-second power. Its public inputs
carry an operation tag that separates shield from unshield, with the rule that a shield uses the all-zero
context and an unshield does not, so a proof made for one operation is not accepted as the other. Every
statement carries a 32-byte chain identifier in its public inputs, so a proof made for one chain is not
accepted on another.

## 4. On-chain protocol

A note is an unspent commitment in a pool keyed by the commitment. Three operations move value. This
section specifies the protocol; its status on the QBC network is given in the status note and in
Appendix B.

**Shield.** A holder burns a plaintext output of value V and mints a note. The operation is authorised by a
post-quantum lattice signature (ML-DSA-87, FIPS 204, the standardised form of Dilithium at NIST Level 5) over a message that binds the spent output, the
minted commitment, and V. The minted commitment is proven, by the public-value opening with the shield
operation tag and context, to open to exactly V, so no value is created on the way in.

**Transfer.** A party that knows the openings of two notes spends them and creates two, with the amounts
hidden. The single transfer proof establishes balance and range. The spent commitments move to a spent set,
which prevents replay, and the new commitments enter the pool. The fee is the only public quantity and is
destroyed, which is deflationary and safe.

**Unshield.** A party that knows the opening of a note spends it and mints a plaintext output of value V at
a destination. The public-value opening with the destination as context shows that the prover knows the
opening, which is what authorises the spend, and binds the destination, so the operation cannot be
re-pointed in transit. A running pool total is decremented under a checked, fail-closed subtraction, so that
any accounting desync aborts the operation rather than silently minting.

**Spend authority.** Spending a note is authorised by knowledge of its opening (its value and blinding).
Recipient-exclusive notes need an owner key proved in the circuit, which is built
but not independently reviewed, not released and not connected to any runtime (Section 10).

The proof is generated on the prover's own device. A relayer that submits the transaction and pays the
outer fee sees only commitments, a public fee, an opaque proof, and, for unshield, a destination that is
bound into that proof. The prover's amounts and blindings are not sent to the relayer. How a payer conveys
the opening of an output note to a recipient is outside the construction as specified.

## 5. Security analysis

### 5.1 Soundness: no inflation

The balance constraint is enforced over the field as the sum of input values minus the sum of output values
minus the fee equal to zero. If any of these quantities is unbounded, a malicious prover can exploit the
field modulus: set the fee to p minus X, where X is the amount to mint, and the field equation holds while
the integer relation has the outputs exceed the inputs by X. We close this by bounding every value and the
fee below two to the sixty-second power. With two inputs and two outputs, the sum of inputs is below two to
the sixty-third power and the sum of outputs plus fee is below three times two to the sixty-second power, both
of which are below the modulus. The field equation therefore equals the integer equation, and no wraparound is
possible. The bound is far above the maximum supply of the chain, so no legitimate amount is excluded. Output
range is enforced in-circuit, and input range holds inductively because every note enters the pool through a
range-checked path, namely a shield of a bounded plaintext amount or an output of a prior bounded transfer.
In version 2 of the current path the input range is also enforced in the circuit, the public-value opening
rejects a public value at or above the bound, and the verifier rejects a fee at or above it.
Commitment binding ties each value in the balance to the committed value through the difference column and the
digest boundary.

### 5.2 Zero-knowledge: amount-hiding

The amounts are not in the public inputs, so the on-chain data of a transfer is exactly the commitments, the
fee, and the proof. Hiding therefore reduces to the commitments and the proof revealing nothing about the
witness. The evidence differs between the two constructions, and we give each in turn.

**Current construction (natively zero-knowledge path, version 2).** Hiding on this path comes from the
hiding polynomial-commitment scheme, and it depends on the randomness that scheme adds exceeding what a
proof opens. Version 2 sets the parameters so that this holds with a margin, and checks it mechanically.
Every trace has 128 rows, and the scheme adds one random row per trace row, so each committed column
carries 128 random degrees of freedom. A proof opens each column at the FRI query positions and at two
out-of-domain points. There are 56 queries. We count two rows per query, which is conservative and allows
for the next-row constraints of the circuits. The two out-of-domain values lie in the quadratic extension
field, so each fixes two base-field coordinates of a column and the two points count as four. The total is
2 x 56 + 4 = 116 opened values. The hiding margin is 128 minus 116, which is 12, against a required minimum
of 8. The check
is enforced twice. It is a compile-time assertion in `plonky3/src/config.rs`, so a parameter change that
breaks the margin does not build. It is also a test, `plonky3/tests/hiding_margin.rs`, which reads the
query count, the opened rows and the committed domain size from real proofs of all three circuits and
asserts the same margin.

The count covers the openings of the committed trace columns. It does not count the openings of the
quotient chunks and of the random codewords, whose randomness is separate from the trace's; whether those
openings, taken together with the trace openings, can reveal more about a trace column than the count
allows is part of the formal argument that Section 8 lists as open.

The scheme also appends four random codewords to every committed matrix and salts the Merkle leaves, and
the prover draws this randomness from a ChaCha20 generator seeded with two independent 256-bit values from
the operating system. The note commitment uses a four-element blinding of about 256 bits, so the commitment
hides the value computationally.

Empirically, the leakage distinguisher (`plonky3/tests/zk_leakage_p3.rs`) generates transfer proofs that
differ only in a hidden amount, 120 proofs per class with fresh randomness each time, and trains a held-out
linear distinguisher over the proof bytes. Over three runs the measured accuracy was 0.514, 0.500 and 0.542
against a chance value of 0.5, and a positive control with an injected signal was recovered with accuracy
1.000 each time (docs/FIX-EVIDENCE.md). With 120 proofs per class, differences of this size between runs
are sampling noise. Two proofs of one statement differ.

We say plainly what this evidence is. The margin is a counting argument. The distinguisher is empirical
evidence from one simple statistical test, which would detect gross leakage and cannot rule out structured
leakage. Neither is a formal zero-knowledge proof. We take the hiding of the library's commitment scheme,
for our pinned version and parameters, as an assumption (Appendix A.7, Track I), and that assumption has
not been independently reviewed.

**Prior construction (masking path).** The figures in the rest of this subsection are those reported in
version 1 of this paper for the masking path. The masking margin is reproduced by a test in the repository;
the empirical figures were not re-measured for this revision. We give two forms of evidence.

First, the masking margin is correct against the library, not merely assumed, once the extension field is
counted properly. The implementation reveals one trace row per query position, for forty two queries, plus an
out-of-domain frame of two rows. The query openings are base-field values, but the out-of-domain frame is
evaluated over the cubic extension field, so each of its two rows fixes three base-field coordinates per
column, not one. The number of base-field linear constraints the verifier places on each trace-column
polynomial is therefore forty two from the queries plus six from the out-of-domain frame, which is forty
eight, not forty four. The masking budget is sixty-two free random rows per column. Since sixty-two exceeds
forty-eight, the trace polynomials remain underdetermined, with a margin of fourteen free rows. We correct
the earlier count, which treated the two out-of-domain rows as two base-field constraints rather than six;
the conclusion is unchanged but the true margin is fourteen rather than eighteen.

Second, we ran a battery of empirical witness-indistinguishability tests over the full proof bytes, which
include the trace openings, the constraint composition, the FRI layers, and the Merkle paths. In each test
we generate large families of proofs that differ only in a hidden quantity, with fresh randomness each
time, and train a held-out linear distinguisher; under zero knowledge the accuracy must be one half. The
measured results, with the proof length at roughly forty-five kilobytes, are as follows. The amount
distinguisher across twelve independent trials had mean accuracy 0.478 with a ninety-five percent
confidence interval of plus or minus 0.032, which brackets one half. A per-byte two-sample scan over the
whole proof found a maximum effect size of 0.385 and zero bytes exceeding a Bonferroni-corrected threshold
of 5.24 standard deviations, so no single byte separates the classes. A sweep over adjacent, wide, and
mid-range amount pairs stayed at chance. A distinguisher trained to recover a bit of the secret blinding,
rather than the amount, reached 0.403, so the hiding randomness itself does not leak. A distinguisher
restricted to the FRI and Merkle region of the proof, which is the channel the formal argument reduces to a
standard result, reached 0.472, again at chance. An information-theoretic upper bound on the leakage,
derived from the best accuracy any of these distinguishers achieved through Fano's inequality, is 0.014
bits. In every case a positive control with an injected signal was recovered with accuracy 1.000, which
shows the methodology detects leakage when it is present. Two proofs of one witness differ, and the hidden
amounts are confirmed absent from the public inputs.

We are explicit that this is statistical and empirical evidence, not a formal proof. Winterfell is not a
natively zero-knowledge library, and a complete argument must also reduce the constraint-composition and
FRI-layer commitments, not only the trace openings. The empirical test exercises the whole proof and is
therefore broader than the masking-margin argument alone, but a formal zero-knowledge proof or a simulator
remains the principal open problem.

### 5.3 Non-malleability and authorisation

The transfer outputs are committed in the proof, so a transfer cannot be redirected. The unshield destination
is bound by the Fiat-Shamir context, so a captured unshield proof cannot be re-pointed by a relayer or a
mempool observer. In version 2 the operation tag and the chain identifier are bound in the same way. The
shield is authorised by an ML-DSA-87 signature over the spent output, the commitment, and the value. Replay
is prevented by the spent set: a re-submitted transfer fails because its inputs are no longer unspent.

Spending a note is authorised by knowledge of its opening, as stated in Section 4. Recipient-exclusive
notes need an owner key proved in the circuit, which is built
but not independently reviewed, not released and not connected to any runtime (Section 10).

### 5.4 Quantum resistance across layers

Commitment hiding is computational: it rests on the Rescue-Prime hash with a blinding of about 256 bits,
and it is not information-theoretic. Proof hiding rests on the hiding commitment scheme under the
parameters of Section 5.2. Soundness rests only on a collision-resistant hash. The shield is authorised by
a lattice signature. None of these relies on a problem that Shor's algorithm solves. Authority to spend a
note is knowledge of its opening, which involves no number-theoretic assumption either. Recipient-exclusive
notes need an owner key proved in the circuit, which is built but not independently reviewed, not released and not connected to any runtime (Section 10).

### 5.5 Recent algebraic cryptanalysis of the hash

Rescue-Prime is used here as a sponge with a capacity of four elements on a twelve-element state, with seven
rounds and S-box exponent seven. Algebraic attacks on such a sponge are modelled as constrained-input
constrained-output (CICO) problems on its permutation. In the mapping of [14] (Appendix A.3), which its
authors say "is not intended as an exhaustive list", a collision attack corresponds to fixing as many input
and output elements as the capacity, (in, out) = (c, c), and a preimage attack to (c, r), or (c, dig) for a
digest shorter than the rate. With a capacity of four and a four-element digest, both fix four input and
four output elements; we write CICO-4 for these problems on the full permutation. We read four recent public papers on algebraic attacks against
arithmetisation-oriented permutations [12-15] against this instance. This subsection is the authors'
reading of those papers, not an independent review of the hash.

**What the papers attack.**

- Yang, Zheng, Yang, Liu and Tang [12] solve CICO with one fixed element (CICO-1) on Rescue-Prime with three
  branches and S-box exponent three, over the prime 2^64 minus 59 of the Ethereum Foundation challenge, by
  iterated resultants. The full instance has 11 rounds. They solve 4 rounds in practice in 885.5 seconds and
  5 rounds in about one day (Sections 3.2 and 4.4, Table 5); 6 to 8 rounds are estimates (Tables 2 and 4).
- Bariant, Boeuf, Briaud, Hostettler, Øygarden and Raddum [13] improve the resultant attack on CICO-1. On
  Rescue they treat three branches and exponent three. In practice, over a 55-bit prime, they reach 6 of 18
  rounds, in 2 days 4 hours with 570 GB of memory (Table 6). Their estimate for the full 18-round variant at
  the 128-bit level is 137 bits (Table 3), and they report breaking the 512-bit variant: the abstract says "For the first time, we successfully
  break a parameter set of Rescue, namely its 512-bit security variant", and Section 5.4 that "the 512-bit
  level fails to guarantee this amount of security".
- Bak, Bariant, Boeuf, Briaud, Øygarden and Phanse [14] extend efficient Gröbner-basis computation from
  CICO-1 to CICO with several fixed elements (CICO-k). The framework applies to Poseidon, Neptune and
  XHash8, with looser bounds for Griffin and ArionHash (abstract). XHash8 is derived from Rescue-Prime
  Optimized and has the same field (Goldilocks), width (12), capacity (4) and exponent (7) as our instance,
  but some of its nonlinear layers act on 8 of the 12 elements only (Section 4.1). Its experiments use
  reduced versions with exponent three (Table 7).
- Bak, Bariant, Hostettler and Neiger [15] give a CICO-2 attack, applied to Anemoi and Griffin, and a
  start-from-the-middle CICO-1 attack, applied to Rescue with three branches (Section 5.2). In practice, on
  a 55-bit prime with exponent three, the reach on Rescue stays at 6 rounds, now in 22 hours 17 minutes with
  295 GB (Table 3). The paper reports breaking full-round instances in its own words: its abstract describes
  "successfully breaking 128-bit and 256-bit security instances of Rescue in the CICO-1 setting", and its
  introduction "the first attacks on full-round instances of Rescue with 128-bit and 256-bit security".
  Its Table 1, for width-three Rescue, moves the estimates for exponent three from 137 to 112 bits against
  a 128-bit level and from 257 to 215 bits against a 256-bit level, for exponent five from 145 to 128 bits,
  and for exponent seven from 145 to 131 bits, each against a 128-bit level. These are width-three
  instances with one fixed element (CICO-1). The hash of this construction has width twelve and fixes four
  elements, and no formula in these papers covers that case.

**What none of them covers.** We are not aware of a published attack on, or cost formula for, CICO-4 on a
full Rescue-Prime permutation of width twelve, and none of the four papers gives one. Three of them treat
CICO-1 on width three. The fourth [14] is the only one on CICO-k, and it excludes this permutation in terms:
"It is for that reason that our framework directly applies to XHash8, and not to its siblings Rescue,
Rescue-Prime, RPO and XHash12" (Section 4.1). Its abstract states: "While our results do not threaten the
security of any full-round hash function, they provide new insights into the security of these primitives
under more general CICO problems." It also states that for the other three papers "the condition out = 1
... is a requirement for the applicability of their attacks and no straightforward adaptation exists for
larger out values" (Section 2.1), and that "for smaller fields, such as 64 or 31-bit prime fields, a larger
capacity is required for guaranteeing 128 bits of security. In this setting, a study of the CICO-k problem
for k > 1 is more relevant for assessing the security of the hash function" (Section 1).

**Yardstick (a proxy, not the cost of the problem this construction relies on).** As an orientation only,
we evaluate the published CICO-1 cost formulas at width t = 12, exponent alpha = 7 and r = 7 rounds. The
formula of [13] for alpha above three (Section 5.1, the bound after Equation (9)) is
d (2 alpha - 1)^(n+1) (n + 1) alpha log(alpha) log(D) log(log(D)) with D = alpha d (2 alpha - 1)^(n+1),
where for Rescue n = t (r - 1) and d = 1 (Section 5.4); with n = 72 it gives about 2^292 field
multiplications for CICO-1, which is a proxy and not the cost of CICO-4. The formula of [15] (Section 5.2) has
ideal degree D_I = alpha^(t (r - 1) + 1), here 7^73, about 2^205, and leading term
D_I^((4 omega - 2) / (3 omega - 1)), which with omega = 2.81 (as in its Table 1) is about 2^255 for CICO-1,
again a proxy and not the cost of CICO-4. Both evaluations take the factors hidden in the O-notation as one, take logarithms
to base two, and assume that the one-round bypass and the degree behaviour the authors describe for width
three carry over to width twelve; the authors applied these formulas to width three only. On a field of
about 2^64 elements a single fixed element is not the relevant problem in any case, so these figures are not
attack costs on the construction, and they are not a security margin. What the yardstick shows is how
fast the algebraic cost of the easier one-element problem grows with the round count on these formulas at
this width: on the formula of [15], about 2^213 at six rounds, 2^255 at seven and 2^297 at eight, about 42
bits per round. No published attack that we have read reaches the problem this hash is used for. The
script `docs/analysis/cico1_yardstick.py` evaluates both formulas, prints these figures and reproduces
Table 3 of [13] as a self-check.

**Limits of this reading.** There is no published analysis of CICO-4 on this permutation, so the cost of
the problem the construction relies on is not known from the literature, and an attack designed for four
fixed elements could use structure that CICO-1 attacks do not. The attacks on small instances have improved
from paper to paper: for width-three Rescue with exponent three at 18 rounds, the 128-bit design target
became 137 bits in [13] and 112 bits in [15], and for exponent seven at its full 128-bit round number the estimate went from
145 bits [13] (as listed in Table 1 of [15]) to 131 bits [15]. Three questions are not covered by these
papers: recovering a short secret part of a hash input when the rest of the input is known, which gives an
overdetermined system and which [14] places out of scope (Appendix A.1); guess-and-determine attacks that
exploit a field of about 2^64 elements, where [14] assumes a field "large enough that it will not be
feasible to guess inputs" (Appendix A); and quantum algebraic attacks, which none of the four papers
discusses.

**What this reading is.** It is one reading of these four papers by the authors, made on 13 December 2026;
it is not an audit. Later and neighbouring work was not read: among others, the security analysis of
XHash8 and XHash12, the design papers of Rescue-Prime Optimized and XHash and their own CICO-k arguments,
the FreeLunch attack, the first-round bypass for Rescue, and the 2026 round-skipping work aimed at
Poseidon. Non-algebraic attacks (differential, linear, rebound, integral, invariant subspaces) are not
analysed for Rescue in these papers and were not studied here.

**The round count of the instance.** None of the four papers proposes a round count. The Rescue-Prime
specification [5] sets the number of rounds by a rule (its Algorithm 7) with a floor of five rounds and a
factor of 1.5, a 50 per cent margin. For the parameters of this instance (this field, width twelve,
capacity four, exponent seven, 128 bits) our implementation of the rule gives 8 rounds (Section 5.6). The
Winterfell library, whose Rp64_256 instance the construction uses, sets 7, and its source says so: "We set
the number of rounds to 7, which implies a 40% security margin instead of the 50% margin used in the
specifications (a 50% margin rounds up to 8 rounds)". The seven-round instance on which the published
statements of this paper rest is therefore one round below what the specification's own rule gives for
these parameters.

### 5.6 Round constants and matrix of the hash instance

The construction uses the Rp64_256 round constants and MDS matrix exactly as the Winterfell library ships
them (winter-crypto 0.9.0); `plonky3/src/constants.rs` is a copy of the library's tables, and the script
below checks that the two are identical. The library's source states that the round constants were
"computed using algorithm 5" of the Rescue-Prime specification [5]. We tried to reproduce them. This
subsection records that attempt.

**What we did.** We implemented the specification's procedure for round constants (Algorithm 5):
SHAKE-256 of the ASCII seed `Rescue-XLIX(p,m,capacity,security level)`, cut into chunks of one byte more
than a field element, each chunk read little-endian and reduced modulo p. We also implemented its procedure
for the MDS matrix (Algorithm 4) and its round rule (Algorithm 7). Algorithms 4, 5 and 7 were implemented without
the specification's text to hand, from our knowledge of it. They were checked by reproducing published
parameter sets that cite them, and that is the only way they were checked: the round constants of
RpJive64_256 (Algorithm 5), the MDS matrix of Rp62_248 (Algorithm 4) and the round count the library's
notes give for the specification's margin (Algorithm 7). A comparison with the specification's text is
still owed. With the parameters of the same library's RpJive64_256 instance (the
same field, width eight, capacity four, 128 bits) our Algorithm 5 reproduces all 112 of its round constants
exactly. Our Algorithm 4 reproduces all 144 entries of the MDS matrix of the library's Rp62_248 instance,
whose source describes it as "Computed using algorithm 4". Our Algorithm 7 gives 8 rounds for the Rp64_256
parameters, the figure the library's notes give for the specification's margin. This shows that our
implementation follows the procedures where the library applied them.

**What we found.** With the Rp64_256 parameters (the field 2^64 minus 2^32 plus 1, width twelve, capacity
four, 128 bits) our Algorithm 5 reproduces 0 of the 168 round constants. A search over 1,267,200 seeds of
the same form (width 1 to 32, capacity 0 to 32, security level 1 to 300, four moduli, chunks of eight and
nine bytes) found no stream that begins with any of the 168 constants. About 960,000 further variants, tried
by hand and not repeated by the script (big-endian chunks, SHAKE-128, chunks of ten and sixteen bytes, every
byte offset, other names in the seed, spaces after the commas, the capacity in bits, seeds of one to five
arguments in any order), also gave no match: about 2.2 million variations in all.

**What this means.** We do not know how these round constants were generated. We have no evidence that
they are weak. Constants of unknown derivation are a gap in provenance, not a break. The analysis of the
construction does not depend on a special property of the constants beyond what the specification's
analysis assumes of its constants. The matrix is a different case. It is a circulant matrix with small
entries (first row 7, 23, 8, 26, 13, 10, 9, 7, 6, 22, 21, 8), and the library's notes say that "Instead of
using Vandermonde matrices as a standard way of generating an MDS matrix as described in Rescue Prime paper,
we use a methodology ... to find an MDS matrix with coefficients which are small powers of two in frequency
domain". Its origin is documented, but it is not the specification's matrix. In short: round constants of
unknown derivation, a matrix of documented derivation that is not the specification's, and a round count
one below the specification's rule (Section 5.5). This version of the paper does not change the instance
used by its published statements.

The check is `docs/analysis/rescue_constants_check.py`. It needs the source of the winter-crypto 0.9.0
crate (MIT licence, not included here; for example the copy Cargo places under
`~/.cargo/registry/src/` when `plonky3/` is built), and it runs the three reproductions above as its
self-check before it prints the results. The hand-tried variants are not in the script.

## 6. Adversarial review and remediation

Version 1 of this construction went through internal adversarial review and internal reviewer passes.
Findings were remediated, and the revision of 8 December 2026 is described in the revision note and in
Sections 3.6, 4 and 5. No independent review has been performed.

## 7. Performance

We report sizes for both constructions, since they differ.

For version 2 of the natively zero-knowledge path the figures are measured natively, in a single run of a
release build (docs/FIX-EVIDENCE.md). The transfer proof is about 506,800 bytes and verifies in about
10 milliseconds (9.8 to 10.9 over three runs). The opening proof is about 322,000 bytes and verifies in
about 6 milliseconds (6.2 to 6.6 over three runs). The public-value
opening proof is about 322,000 bytes, and its verification was not timed. These proofs are large, and
proving costs rise with them, because the traces have 128 rows and the configuration uses 56 queries.

Version 1 of this paper also reported a browser proving time, in-runtime verification times, and the growth
of the compressed runtime. Those were version 1 figures. They have not been re-measured for version 2, and
we have removed them rather than restate them. In-runtime verification is expected to be slower than native
verification and has not been measured for version 2. Whether the version 2 proof sizes fit a runtime's
proof size limit and block weight must be checked before deployment.

On the prior masking path, version 1 reported proofs of approximately forty-six to fifty kilobytes for a
transfer and thirty kilobytes for an opening. These are version 1 figures and were not re-measured.

The verifier library builds for native targets and for the wasm32 target without the standard library. The
provers in the repository are native command-line tools; a browser prover is not part of the repository.

## 8. Limitations and open problems

The zero-knowledge property is not formally proven on either path. On the current path it is supported by
the counting argument and the empirical distinguisher of Section 5.2, and it assumes the hiding of the
library's commitment scheme, which has not been independently reviewed for our pinned version. On the prior
path it is supported by a verified masking margin and an empirical distinguisher at chance. Obtaining a
formal proof, or a security reduction to a clearly stated assumption, is the main item we put forward for
peer review.

Spending a note is authorised by knowledge of its opening. Recipient-exclusive notes need an owner key
proved in the circuit, which is built but not independently
reviewed, not released and not connected to any runtime (Section 10).

The construction hides amounts. It does not hide which notes a transfer spends and creates: the input and
output commitments are public inputs of the transfer.

The soundness level of the version 2 FRI configuration is about 96 bits proven (list decoding), as computed
by the security calculator of Plonky3 0.6.1 for the three circuits. It is a classical figure: the configuration has 16 bits of
query proof of work, the same calculator gives about 83 bits without it, so about 13 of the 96 bits are
grinding work rather than statistical soundness, the calculator omits the initial batching term of
the committed columns (which would lower it by a few bits), and no post-quantum level (quantum random-oracle
Fiat-Shamir, quantum collision search on the hash) is stated. Our estimate of the omitted term: the script's formula has been compared with the calculator's source
(p3-uni-stark 0.6.1, `src/security.rs`) by a second reader; the form of the omitted term is assumed, not
proven; it is not a calculator result and has not been reviewed outside the project. If the term has the usual form for
batching N functions with powers of one challenge, namely the calculator's own per-round folding error
multiplied by N - 1, the level of the published transfer statement is about 90 to 92 bits with the proof of
work and 81 to 82 without it, for N between 348 and 1,408, and that of the two opening statements about 92
to 94 and 82 (`docs/analysis/batching_term_estimate.py`, which first reproduces the calculator's 96 and 83).
N is not known exactly, and the form of the term is assumed. Until the term is bounded, the level we state
is the calculator's 96 bits together with this estimate. Under the estimate the proof of work is worth
about 9 to 10 bits (90 to 92 against 81 to 82 for the transfer) rather than the 13 of the calculator's
figures. Notes made under version 1 are not valid under
version 2: the blinding is four field elements and the statements carry new domain tags, so the note format
is not forward compatible. The version 2 proofs are several hundred kilobytes, and their fit
within a runtime's limits is not established here. All reviews to date were internal; no independent review
or third-party audit exists.

The confidential calls on the QBC network are being upgraded; the upgrade uses this revision together with the owner key of
docs/SPEND-AUTHORITY.md, and the network should not be relied on for the properties described here
until that upgrade is live.

The hash rests on the hardness of a problem with four fixed elements on the full Rescue-Prime permutation of
width twelve. We are not aware of a published analysis of that exact problem; Section 5.5 sets out what
recent algebraic cryptanalysis covers, a proxy yardstick, and what it leaves open. The seven-round Rp64_256
instance used by the published statements is one round below what the specification's own round rule gives
for its parameters (8), as the Winterfell library documents. Its round constants could not be reproduced from
the specification's procedure, and we do not know how they were generated; its MDS matrix is documented by
the library and is not the specification's (Section 5.6).

On the prior path the provable output range is slightly below two to the sixty-second power because of an
accumulator representation detail, which is far above supply and not a limitation in practice. Other
confidential paths on the network are outside the scope of this paper.

## 9. Related work

Confidential transactions originate with Maxwell's value commitments and were combined with range proofs in
Confidential Transactions and later with Bulletproofs, which removed the trusted setup but retained a
discrete-logarithm soundness assumption. Monero's RingCT and Mimblewimble adopt the same commitment and range
machinery. Zerocash and the Sapling protocol of Zcash use zk-SNARKs over pairing-friendly curves, which give
succinct proofs but require a trusted setup and rest on assumptions that are not post-quantum. Hash-based
proof systems, namely STARKs and the FRI low-degree test, provide transparent setup and plausibly
post-quantum soundness, and have been used for scaling rollups. Algebraic cryptanalysis of
arithmetisation-oriented permutations has advanced quickly through resultant and Gröbner-basis attacks on
the constrained-input constrained-output problem [12-15]; Section 5.5 relates it to our instance. Our contribution is to apply a hash-based,
transparent, post-quantum proof system to confidential payments with a verifier designed to run in consensus,
and to place both amount hiding and no-inflation soundness on hash-based assumptions on a sovereign chain.
Spend authority that is exclusive to a recipient is built but not independently reviewed or released
(Section 10).

## 10. Work in progress: the spend statement

Version 2.0.1 withdrew version 1's statement about who can spend a note, and Sections 4 and 5.3 give the
property that holds for the statements of this paper: spending is authorised by knowledge of the note's
opening. This section states the status of the replacement.

**Status.** A replacement spend-authority statement is built: spending a note requires proof, in the
circuit, of knowledge of an owner secret key, and the spend publishes a nullifier derived from that key and
the note. It consists of a two-input spend, a single-input spend and a shield statement. It has had one
internal cryptographic read. It is not independently reviewed, not released, and not connected to any
runtime, and nothing on the QBC network uses it. The status of the confidential calls on the network is as
given in the status note and in Appendix B.

**Two design decisions a reader of this paper should know.**

1. Its hash is Rescue-Prime with 12 rounds rather than 7, over the same field with the same width (twelve),
   capacity (four) and exponent (seven), with the round constants and the MDS matrix generated by the
   specification's procedures (Algorithms 5 and 4 of [5]) for those parameters, so that every constant has
   a stated, repeatable origin. The specification's round rule gives 8 rounds for these parameters
   (Sections 5.5 and 5.6); the Rp64_256 instance used by the published statements of this paper uses 7; the
   work in progress uses 12, a margin we chose above the rule, not the output of any formula. The published
   seven-round statements of this paper are unchanged.
2. Its transfer statement binds the data that accompanies a transfer: a 32-byte value derived from that
   data is part of the statement, so a proof verifies only together with the data it was made for.

**Measured, on an unreviewed build.** On one machine (release build, single thread, two runs of 20
proofs and 50 verifications per statement, the median of each run given), moving that build's hash from 7 to 12
rounds did not move the proof size, the proving time, the native verification time, the constraint counts,
the calculator's figures (96 bits with the proof of work, 83 without; the calculator has no batching term,
Section 8) or the hiding margin (12) outside the
run-to-run spread. With 12 rounds the two-input spend proof was 661,829 and 661,725 bytes, proved in 291.3
and 279.3 ms and verified natively in 12.49 and 12.60 ms; the single-input spend 550,750 and 550,623
bytes, 209.1 and 217.3 ms, 10.34 and 10.58 ms; the shield 338,141 and 338,233 bytes, 104.5 and 96.1 ms,
6.49 and 6.20 ms. These are measurements of an unreviewed build, not of a released artifact.

The specification, code and test vectors of this work will be published in this repository with a further
version of this paper once the 12-round build and its review are complete.

## 11. Conclusion

We have described a confidential transaction system whose amount hiding and no-inflation soundness rest on
hash-based assumptions, and whose verifier is designed to run inside the chain runtime. Version 2 of the
construction is built and tested in the artifact repository. Soundness is argued and tested, including the
closure of a field-wraparound inflation that we found and fixed. Amount hiding on the current path is
supported by a counting argument that is enforced at build time and by test, and by an empirical
distinguisher at chance; it is not formally proven. Spending a note is authorised by knowledge of its
opening; recipient-exclusive notes need an owner key proved in the circuit, which is built but not
independently reviewed, not released and not connected to any runtime (Section 10). The
confidential calls on the QBC network are being upgraded; the upgrade uses this revision together with the owner key of
docs/SPEND-AUTHORITY.md, and the network should not be relied on for the properties described here
until that upgrade is live. The principal open problem is a
formal zero-knowledge proof, and it is for that, and for adversarial scrutiny of the constraint system, that
we invite peer review.

## References

1. G. Maxwell. Confidential Transactions. 2015.
2. B. Bunz, J. Bootle, D. Boneh, A. Poelstra, P. Wuille, G. Maxwell. Bulletproofs: Short Proofs for
   Confidential Transactions and More. IEEE S&P, 2018.
3. E. Ben-Sasson, I. Bentov, Y. Horesh, M. Riabzev. Scalable, transparent, and post-quantum secure
   computational integrity (STARKs). 2018.
4. E. Ben-Sasson, L. Goldberg, S. Kopparty, S. Saraf. DEEP-FRI: Sampling outside the box improves soundness.
   2019.
5. A. Szepieniec, T. Ashur, S. Dhooghe. Rescue-Prime: a Standard Specification. 2020.
6. E. Ben-Sasson, A. Chiesa, E. Tromer, M. Virza. Succinct non-interactive zero knowledge for a von Neumann
   architecture (Zerocash). USENIX Security, 2014.
7. Zcash. The Sapling protocol specification.
8. T. Jedusor. Mimblewimble. 2016.
9. NIST. FIPS 204: Module-Lattice-Based Digital Signature Standard (ML-DSA / CRYSTALS-Dilithium). 2024.
10. Winterfell: a STARK prover and verifier (Rust). Open-source library.
11. Plonky3: a toolkit for polynomial IOPs (Rust). Open-source library.
12. H.-S. Yang, Q.-X. Zheng, J. Yang, Q.-F. Liu, D. Tang. A New Security Evaluation Method Based on Resultant
    for Arithmetic-Oriented Algorithms. IACR ePrint 2024/886.
13. A. Bariant, A. Boeuf, P. Briaud, M. Hostettler, M. Øygarden, H. Raddum. Improved Resultant Attack against
    Arithmetization-Oriented Primitives. IACR ePrint 2025/259.
14. A. Bak, A. Bariant, A. Boeuf, P. Briaud, M. Øygarden, A. Phanse. The CheapLunch attack: Extending
    Efficient Gröbner Basis Computation on AO Primitives to CICO-k. IACR ePrint 2025/2040.
15. A. Bak, A. Bariant, M. Hostettler, V. Neiger. Resultants Meet Resultant: Improving CICO-1 and CICO-2
    Attacks on ZK-Friendly Permutations. IACR ePrint 2026/1281.

## Appendix A: Toward a formal zero-knowledge proof of the masking construction

This appendix states the zero-knowledge property we aim to prove, gives the simulator-based argument
as far as it goes, identifies the single remaining obligation, and lays out the work to close it. We
write it so that an independent cryptographer can review a complete argument rather than reconstruct
one. We are deliberate about the boundary between what is proven, what is reduced to a standard
sub-result, and what is supported only by evidence. Sections A.1 to A.6 concern the prior masking
construction. The current construction is treated in A.7 (Track I) and A.8.

### A.1 The protocol as a non-interactive argument

The transfer proof is a Fiat-Shamir compilation of an interactive oracle proof. The prover commits to
the trace low-degree extension by a Merkle root, the verifier (modelled as a random oracle) returns
out-of-domain challenge points and constraint-batching coefficients, the prover answers with the
out-of-domain frame and commits to the constraint composition, and the two run a DEEP quotient and a
FRI low-degree test whose query positions are derived from the random oracle. The verifier transcript
is therefore: the trace and composition Merkle roots, the out-of-domain evaluations, the trace and
composition openings at the query positions with their authentication paths, and the FRI commit and
query transcript. The public statement is the input and output commitments and the fee. The witness is
the note values and blindings. We work in the random-oracle model and assume the Merkle hash is
collision resistant.

### A.2 Definition

The argument is honest-verifier zero-knowledge if there is a probabilistic polynomial-time simulator S
that, on input the public statement alone, outputs a transcript whose distribution is statistically
close to that of real proofs, where the closeness is over the randomness of the prover, the simulator,
and the random oracle. Because the verifier is public-coin and the protocol is compiled by Fiat-Shamir,
honest-verifier zero-knowledge in the interactive oracle model lifts to non-interactive zero-knowledge
in the random-oracle model by programming the oracle at the challenge points.

### A.3 The leakage surface and the masking budget

Every field element of the witness lives in the execution trace. The verifier observes the trace only
through three channels: the query openings, the out-of-domain frame, and the FRI transcript. We account
for these per column, because each trace column is an independent polynomial of degree below the trace
length and is masked independently.

The construction sets the trace length to one hundred twenty eight, runs the real computation in the
first sixty six rows, and fills the trailing sixty two rows with field elements drawn from a
cryptographically secure generator, with the transition constraints exempted over that tail so the
random rows are unconstrained. Each column therefore carries sixty two free uniform values. The verifier
reads each column at the query positions, one base-field value per query, for forty two queries, plus the
out-of-domain frame at the two points z and the shifted point. The out-of-domain frame is evaluated over
the cubic extension field, so each of its two rows contributes three base-field coordinates per column, for
six base-field constraints, and the total number of base-field linear constraints on each column polynomial
is forty eight. Since sixty two exceeds forty eight, the restriction of each column polynomial to the
observed points is, conditioned on the unobserved random rows, uniform and independent of the witness, with
a margin of fourteen free rows. We verified against the prover and verifier source that exactly one trace
row is opened per query position and that the out-of-domain frame is two rows over the cubic extension, so
forty eight is the exact count rather than an estimate. (An earlier draft counted the out-of-domain frame as
two base-field constraints and reported a margin of eighteen; the corrected margin is fourteen, and the
masking still strictly dominates the leakage.)

### A.4 The simulator

S(statement) proceeds as follows. It samples the out-of-domain frame for each column uniformly at random,
consistent with the public commitments through the boundary relations, which fixes the digest cells to the
public commitment values and leaves the value and blinding cells uniform. It samples the query positions
as the programmed oracle dictates. For each opened column at each query position it outputs a uniform field
element, which is identically distributed to a real opening by the argument of A.3. It builds Merkle
commitments over the simulated leaves and programs the oracle so that the roots are consistent. It computes
the composition openings as the public function of the simulated trace openings and the batching
coefficients, which it can do because the composition value at a point is determined by the trace frame at
that point, so it introduces no new degrees of freedom. The balance and range relations are public and are
satisfied by construction of the simulated openings, since the simulator chooses a witness-free assignment
that meets the public constraints at the opened points only, which suffices because the constraints are
checked only there.

### A.5 What is proven and the one remaining obligation

The trace openings, the out-of-domain frame, and the composition openings are simulatable by A.3 and A.4,
since each is either uniform under the masking budget or a public function of values that are. This
establishes zero-knowledge for everything except the FRI transcript. FRI is run on the DEEP polynomial,
which is a public combination of the masked trace and the out-of-domain frame, so its query openings at
layer zero coincide with values already accounted for, but the FRI commit-phase roots and the folded query
openings at later layers are a separate object whose simulation requires the standard FRI zero-knowledge
argument. That argument shows that, when the number of FRI queries is bounded relative to the randomness in
the tested polynomial, the FRI transcript leaks nothing beyond the bounded openings, and it is the
component we reduce to rather than reprove here. Two routes close it cleanly. The first adds an independent
random low-degree polynomial to the first FRI layer so that the folded transcript is masked outright, which
is the construction used in transparent zero-knowledge STARK deployments and makes the simulation immediate.
The second invokes the query-bounded leakage analysis directly, which our parameters already satisfy by the
margin of A.3, but which we have not yet written out in full for our exact instantiation. We state plainly
that obtaining one of these two, written for this construction and independently reviewed, is the open item.

### A.6 Empirical corroboration

The argument of A.3 to A.5 predicts that no efficient adversary recovers the witness from a proof. We test
the prediction directly. We generate large families of proofs that differ only in a hidden amount or in a
hidden blinding bit, with fresh randomness each time, and we train held-out distinguishers over the full
proof bytes, which include the FRI and Merkle material that A.5 leaves to the standard argument. Across many
independent trials the distinguisher accuracy is statistically indistinguishable from one half, the largest
per-byte effect is within the multiple-testing noise floor, the same tests on the FRI region alone are at
chance, and an information-theoretic upper bound derived from the best observed accuracy is approximately
zero bits, while a positive control with an injected signal is recovered perfectly. The exact figures are
reported in the security section and reproduced by the evidence harness in the source repository. This is
corroboration, not proof, and it specifically exercises the one channel that A.5 reduces to a standard
result, which is the channel we most want independent eyes on.

### A.7 A formal proof plan

The circuits have been reimplemented on a natively zero-knowledge proving stack, and version 2 of that
reimplementation is built (appendix A.8). What remains is the mathematics, and this section sets out the
plan for it in two tracks. Track I is the inherited-hiding argument for the natively zero-knowledge path.
Version 1 of this paper called it nearly complete. We no longer do: it depends on a library assumption
that has not been reviewed and on a parameter-adequacy lemma that is at present a counting argument.
Track II is the full simulator-based proof for the original masking path. Both tracks are open, and both
target the same definition.

**Target definition.** We prove non-interactive honest-verifier zero-knowledge for the Fiat-Shamir-compiled
argument in the random-oracle model. The obligation is to exhibit a probabilistic polynomial-time simulator
S that, given only the public statement x (the input and output commitments, the public fee, the destination
context and, in version 2, the operation tag and the chain identifier) and the ability to program the random
oracle, outputs a transcript whose distribution is indistinguishable from a real proof produced for any
witness w consistent with x. The distinguishing advantage is bounded by a quantity epsilon that we tie to
the security parameter: statistically for Track II, and computationally modulo one stated library assumption
for Track I.

**The transcript object.** So that the simulator's obligations are explicit, a proof consists of: the trace
Merkle root; the out-of-domain evaluation frame at the challenge point and its shift, over the challenge
extension field (cubic on the masking path, quadratic on the version 2 path); the constraint-composition commitment; the DEEP quotient data; the FRI commit-phase roots;
the FRI query-phase answers with their Merkle authentication paths; and the grinding nonce. Fiat-Shamir
derives every challenge (the out-of-domain point, the constraint-batching coefficients, the FRI folding
challenges, the query positions, the grinding) from these commitments through the oracle. The simulator must
reproduce all of it without w.

**Track I (the natively zero-knowledge path): open.** The argument reduces to four lemmas.

- L0, library zero-knowledge (assumption). The hiding polynomial-commitment scheme and its FRI integration
  are honest-verifier zero-knowledge: salted Merkle leaves, random codewords, and randomised batching make
  the commit-and-query transcript simulatable independently of the committed polynomials. We state this as
  the proving system's theorem and discharge it by citing the system's published analysis and, for our exact
  pinned version, by an independent review (a milestone below), not by re-proving the scheme.
- L0-P, parameter adequacy (ours). The library theorem can apply only when the randomness the scheme adds to
  each committed column exceeds the number of points at which a proof opens that column. For version 2 this
  is the count of Section 5.2: 128 random rows against at most 116 opened values, counted in base-field
  coordinates. It is enforced by a compile-time assertion and a test. Turning the count into a proof for our
  exact pinned library version, including the quotient and random-codeword commitments, is part of this
  track.
- L1-PI, public-input injectivity (ours). Our algebraic intermediate representation exposes as public inputs
  only x itself: the commitments as field elements, the fee, the operation tag, and the destination context
  and chain identifier packed injectively into field elements. We prove the packing is injective and a
  function of x alone, so the public inputs carry no witness information. This is a few lines of field
  arithmetic and is what the adversarial public-input battery already exercises empirically.
- L1-FS, Fiat-Shamir witness-independence (ours). The context and every other transcript-seeding value are
  functions of x, so the induced challenge distribution depends only on x; a simulator that fixes x induces
  the same challenges.

Given L0 and L0-P, the simulator runs the library simulator on our AIR with public inputs x, and L1-PI
together with L1-FS guarantee nothing else depends on w. This would yield honest-verifier zero-knowledge
for the path modulo L0. The deliverable is a written argument plus an L0 review. Both are planned; neither
exists yet.

**Track II (the masking path): the principal open problem.** We build the simulator as a hybrid sequence
from the real transcript to the simulated one, discharging one lemma per leakage channel.

- L2, trace openings (the masking margin). Over the cubic extension the verifier observes Q query rows in
  the base field plus the two out-of-domain rows, and each out-of-domain row contributes three base-field
  coordinates per column, for Q plus six base-field linear constraints per column polynomial. The
  construction supplies B free uniform rows per column with B greater than Q plus six (concretely B is
  sixty-two against forty-eight). The lemma proves that, conditioned on the unobserved random rows, the
  restriction of each column polynomial to the observed points is uniform and independent of the witness, so
  the trace openings are simulatable with statistical distance zero. The task is to write the cross-extension
  counting and the conditional-uniformity argument in full.
- L3, the out-of-domain frame. Show it is simulatable by sampling uniformly subject to the boundary
  relations that fix the digest cells to the public commitments, leaving the value and blinding cells
  uniform.
- L4, composition openings. The DEEP composition polynomial is a fixed public linear combination of the
  trace columns and the out-of-domain frame, so its openings are a deterministic function of L2 and L3 and
  are simulatable once those are.
- L5, the FRI transcript (the open obligation). The tested codeword is a public combination of the masked
  trace and the out-of-domain frame. There are two routes. Route (a), direct: prove that the masking
  randomises the first FRI layer so the entire commit-and-query transcript is independent of w, by carrying
  the L2 underdetermination through the folding. Route (b), reductionist: show our instantiation meets the
  preconditions of a published FRI zero-knowledge theorem and invoke it. We take route (a) as primary and
  route (b) as fallback, and the plan names the precise sublemma each needs.
- L6, Merkle and commitment hiding. The roots and authentication paths must hide the unopened leaves; reduce
  this to the hash assumption soundness already relies on, or adopt salted leaves to make it
  information-theoretic.
- L7, Fiat-Shamir composition. Assemble L2 through L6 into one simulator in the random-oracle model,
  programming the oracle so the simulated commitments induce the simulated challenges, and bound the composed
  statistical distance by the sum of the per-channel distances, which is zero for L2 through L4 under the
  margin plus the L5 and L6 terms.

The quantitative target is a theorem of the form: for every witness consistent with x, the real and
simulated transcript distributions are within epsilon, where epsilon is an explicit expression in the
masking margin and the hash advantage, giving at least k bits of statistical hiding.

**Mechanisation and corroboration.** Milestone M1 is done: the margin count is now a regression test rather
than a hand calculation. A function derives the free masking rows, the query count, and the out-of-domain
base-field constraints (two rows times the cubic degree) directly from the actual proof parameters and the
trace layout, and the test asserts the margin B minus Q minus six equals fourteen and is strictly positive,
so lowering the masking or raising the query count fails continuous integration instead of silently eroding
the hiding margin. The remaining mechanisation steps stand: where feasible we will sketch the algebraic lemmas
L2, L3, and L4 in a proof assistant, treating L5 and L6 as paper lemmas pending the FRI result. The empirical
battery of A.6 is retained as corroboration that the implementation matches the proven design, not as a
substitute for the proof.

We note for completeness that the masking path is the prior construction. It remains documented here as
such and as the subject of the Track II proof, which is of record-keeping and academic value.

**External review and definition of done.** An independent cryptographer reviews L2 through L7 for Track II
and L0 and L0-P together with our L1 lemmas for Track I. The plan is done when Track I is written and
reviewed, so the natively zero-knowledge path's hiding is proven modulo the cited library theorem and its
parameter condition, and when Track II's L2 through L4 are written in full with the cross-extension
counting, at least one route of L5 is discharged, L6 is reduced, and L7 is assembled with an explicit
epsilon, all reviewed. At that point the masking path's hiding claim moves from evidenced to proven and the
principal open problem of this paper is closed.

**Milestones.** M1, mechanise the margin counting as a regression test. M2, write Track I and commission the
L0 review. M3, write L2 through L4 with the cross-extension counting. M4, resolve L5, route (a) primary and
route (b) fallback. M5, reduce L6 and assemble L7 with an explicit epsilon. M6, external review. M7, publish
the revision.

### A.8 Reimplementation status

All three circuits, the opening, the public-value opening, and the two-input two-output transfer, have been
reimplemented on the hiding AIR stack. Status of version 2 (release 0.2.0 of the `plonky3/` crate): built.
The following is established by the test suite in the repository, with results recorded in
docs/FIX-EVIDENCE.md.

- The Rescue-Prime permutation is reproduced over the new stack's field, and the note digest is
  cross-checked against the Winterfell Rp64_256 hash of the same five elements. The version 2 note
  commitment and proof format differ from version 1: proofs and commitments made with one do not verify
  under the other.
- Each circuit proves and verifies under the hiding polynomial-commitment scheme, and the openings bind to
  their commitments. The public-value opening binds its value, operation tag, destination context and chain
  identifier, so a re-pointed proof is rejected, and a shield proof is rejected as an unshield and the
  reverse. The transfer enforces balance and a sixty-two bit range on inputs and outputs, and rejects a
  forged fee, a forged commitment, a tampered proof and a repeated input. Two proofs of one statement
  differ.
- The verifiers reject every `degree_bits` value tried other than 8, every non-canonical commitment limb
  tried, and a public value at or above two to the sixty-second power, without panicking.
- A valid transfer proof was rejected under each of 531 altered statements, and 22,835 adversarial
  verifications (run 1) produced no panic.
- The hiding margin of Section 5.2 holds for all three circuits, read from real proofs, and the leakage
  distinguisher is at chance (accuracy 0.514, 0.500 and 0.542 over three runs; positive control 1.000).
- The verifier library builds for the wasm32 target without the standard library.

The low-degree layout is the one described in Section 3.6: one intermediate S-box-output column per state
cell, so each round is two degree-seven constraints with the constants added rather than nested. Each is
multiplied by the periodic round selector, so the symbolic constraint degree is eight, and the FRI blowup
factor of eight suffices.

The following were reported for version 1 and are not established for version 2: a browser prover and its
proving time, browser-prove to native-verify interoperability (the interoperability test in the repository
skips unless a browser-prover output is staged, and no browser prover is in the repository), in-runtime
verification time, the growth of the compressed runtime, and any runtime integration. We have removed the
version 1 figures for these rather than restate them.

Version 1 of this paper made claims about amount hiding on this path that are withdrawn; hiding is
supported by the evidence of Section 5.2 and is not formally proven. Other statements in version 1
that went beyond the evidence are also withdrawn; this version states the properties that hold. The confidential calls on the QBC network are being
upgraded; the upgrade uses this revision together with the owner key of docs/SPEND-AUTHORITY.md, and the
network should not be relied on for the properties described here until that upgrade is live.

## Appendix B: Deployment status

Version 1 of this paper carried a record of the runtime upgrades and finalised transactions by which
version 1 of the natively zero-knowledge path was exercised on the QBC network. That record concerns
version 1 and is not evidence for any property of version 2, so it is not reproduced here; it remains in
version 1 of this paper.

Status at the date of this revision, in the four terms we use:

| Item | Status |
|---|---|
| Version 2 circuits, provers and verifiers (`plonky3/`, release 0.2.0) | built |
| Version 2 with the owner key on the QBC network | planned (after the owner key is reviewed and released); not live |
| Owner key for recipient-exclusive notes (design note docs/SPEND-AUTHORITY.md; Section 10) | built; one internal cryptographic read; not independently reviewed, not released, not connected to any runtime; not used on the QBC network |
| Formal zero-knowledge argument (Appendix A.7) | planned |
| Independent review | planned |

The confidential calls on the QBC network are being upgraded; the upgrade uses this revision together with the owner key of
docs/SPEND-AUTHORITY.md, and the network should not be relied on for the properties described here
until that upgrade is live.
