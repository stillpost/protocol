# hybrid-combiner: assumption H2 for the PAMP combiner

Artifact for CONF-2 (properties draft), discharging assumption H2 for
the core draft's hybrid KEM combiner:

```
ss = SHA-512(ss_ml || ss_x || ct_x || pk_x || "pamp/intro/1")
```

H2 says the combiner is a dual-PRF: its output is pseudorandom if at
least one of `ss_ml` (ML-KEM-1024) and `ss_x` (X448) is unknown to the
adversary. No published analysis covered this instance (SHA-512, X448,
ML-KEM-1024, this label); these two CryptoVerif 2.13 games cover it,
one per half. The construction checked is the one `pamp` runs
(`pamp/src/crypto.rs`, the same input order).

## Result

Both halves are proved, and every mutant is refuted.

| Game | Setting | Bound |
|---|---|---|
| `classical-half.ocv` | ML-KEM fully broken (the adversary chooses `ss_ml`); X448 holds; SHA-512 a random oracle; default library | `(2 + 2·Nch)·pDistRerandom + 2·Nch·pGDH(t, 2·qH) + 2·qH·Nch·Pcoll1rand(Z) + 2·Nch·Ndec/\|Z\| + 2·Nch²·Pcoll2rand(Z)` |
| `pq-half.ocv` | X448 fully broken (the adversary chooses `ss_x`, `ct_x`, `pk_x`); `ss_ml` uniform; standard model; post-quantum-sound library | `2·Nch·Pprf(t, Noth + 1)` |

`Nch` challenges, `Ndec` decapsulation queries, `Noth` other
evaluations under a challenge `ss_ml`, `qH` random-oracle queries.

- **Classical half.** The challenge output for an honest X448
  ephemeral is indistinguishable from random, even with a decapsulation
  oracle on every `(ss_ml, ct_x)` pair except a challenge pair. The
  bound is the gap computational Diffie-Hellman advantage on X448 with
  `2·qH` DDH-oracle calls (the decapsulation oracle exponentiates
  adversary-chosen points, which is why the gap variant is needed), the
  X448 re-randomisation term (2^-221 for curve448), and scalar
  collisions.
- **Post-quantum half.** The output is indistinguishable from random,
  even with an oracle that evaluates the combiner under the same secret
  `ss_ml` on any other classical inputs (the same ML-KEM ciphertext
  paired with a mauled X448 part). The only assumption is that SHA-512
  keyed by its first 32 input bytes is a PRF over the remaining inputs,
  against quantum adversaries: no random oracle is used, and
  CryptoVerif's post-quantum-sound library admits only assumptions that
  are sound against quantum adversaries.

## What is not covered

- **H2b stays an assumption.** Both decapsulation-style oracles refuse
  exactly the challenge inputs. That a different ML-KEM ciphertext
  cannot reach the same `ss_ml` with the same `ct_x` is ciphertext
  binding of ML-KEM-1024 (H2b). It rests on ML-KEM's hashes, not on
  lattice hardness, so it survives a lattice break, as the X-Wing
  analysis argues; it is not proved here.
- **The PRF assumption on keyed SHA-512 is argued on paper.** Every
  PAMP combiner input has the same fixed length (32 + 56 + 56 + 56
  bytes and the 12-byte label), so the inputs are prefix-free and
  Merkle-Damgård length extension does not apply. By the cascade
  theorem of Bellare, Canetti and Krawczyk (FOCS 1996), the keyed
  cascade over prefix-free inputs is a PRF if the SHA-512 compression
  function is one. That step is not mechanised.
- **X448 is an abstract prime-order group.** The cofactor of 4 is
  absorbed by clamping in the implementation and is not modelled.
- **The label is folded into the function.** Sound because every input
  field is fixed-width, so the concatenation is injective.
- **The protocol half of CONF-2** (`tamarin/core-pq`, the protocol with
  a break oracle) is separate.

## Mutants

`mutants/` holds deliberately broken variants. Each must NOT prove;
`scripts/run-cryptoverif.sh` fails if one does, so a later edit cannot
silently make a game vacuous.

| Mutant | Change | Expected |
|---|---|---|
| `m1-no-exclusion-classical` | the decapsulation oracle answers the challenge pair | refuted |
| `m2-no-exclusion-pq` | the second oracle answers the challenge inputs | refuted |
| `m3-leak-sk` | the recipient's X448 secret key is published | refuted |

## Running

CryptoVerif 2.13 (opam package `cryptoverif`), from `pamp-proofs/`:

```
make cryptoverif
```

The libraries are found beside the `cryptoverif` binary; set
`CRYPTOVERIF_DEFAULT_LIB` and `CRYPTOVERIF_PQ_LIB` (paths without the
`.ocvl` suffix) to override.
