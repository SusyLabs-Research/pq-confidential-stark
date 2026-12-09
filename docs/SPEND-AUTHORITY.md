# Spend authority (design note)

Status: designed, not built. Applies to the `plonky3/` statements (`opening`, `open_pub`,
`transfer`).

## Scope

Spending a note is authorised by knowledge of its opening. Recipient-exclusive notes need an owner
key proved in the circuit, which is designed and not built. This note records the design.

## Design

Each recipient holds a spending secret `sk` (4 Goldilocks elements, about 256 bits) and publishes
an owner key derived from it.

1. Keys
   - `pk_owner = H(DOM_PK, sk)` (Rescue, 4-element digest)
   - `nk = H(DOM_NK, sk)` (nullifier key)
2. Note commitment
   - `note = H(value, blinding[4], pk_owner)`, so the note is bound to its owner.
   - The payer knows `value`, `blinding` and `pk_owner` but not `sk`.
3. Spend statement (in-circuit)
   - the input note opens to `(value, blinding, pk_owner)`;
   - the prover knows `sk` with `H(DOM_PK, sk) = pk_owner` (proof of secret-key knowledge);
   - nullifier `nf = H(nk, note)` with `nk = H(DOM_NK, sk)` is a public input;
   - the chain keeps a nullifier set and rejects a repeated `nf`, instead of keying spent-ness on
     commitment bytes.
   - With nullifiers, the input commitment can stay private behind a Merkle membership proof
     against a public root, so a spend no longer names the note it spends.
4. Alternative (no in-circuit key proof)
   - Bind a recipient ML-DSA (Dilithium) public key into the note:
     `note = H(value, blinding, H(pk_dilithium))`;
   - the spend transaction carries an ML-DSA signature by that key over the full statement
     (public inputs, chain identifier, operation tag) and the runtime verifies it beside the STARK.
   - Simpler circuit; larger transactions; the signature reveals the key hash unless the key is
     hidden behind a re-randomisable commitment, so it gives weaker unlinkability than option 3.

## Recommendation

Option 3: an owner key and a nullifier proved in the circuit.

## Notes

- The spending secret is part of the witness, so this design depends on the hiding of the proof
  system (see docs/FIX-EVIDENCE.md for the evidence in this release). The trace height and the
  input checks of release 0.2.0 apply to the spend statement unchanged.
- Domain tags `DOM_PK`, `DOM_NK` must differ from each other and from the commitment's element
  count encoding.
- Nothing in this note is implemented or tested in this release.
