# pamp-proofs

Formal models and proofs for the Private Asynchronous Messaging Protocol
(PAMP), cited by property ID from the architecture draft's property
catalogue.

## Layout

```
tamarin/      Tamarin models (primary): secrecy, authentication, metadata
proverif/     ProVerif models for selected properties
cryptoverif/  CryptoVerif game-based models for deniability and combiners
models/       Shared model fragments and parameters
scripts/      Run helpers
```

## Status

Each `.spthy`/`.pv`/`.cv` file states which property IDs it covers in
its header.

Real artifacts (each has sanity or mutant checks, so a vacuous model
fails):

- `cryptoverif/hybrid-combiner`: assumption H2 for CONF-2, proved
  (see its README).
- `tamarin/rooms-deny.spthy`: DENY-2 (Tamarin part) and ROOM-3. All
  eight lemmas verify, with Tamarin's generated sources lemma
  (`AUTO_typing`, also proved): run it with `--auto-sources` (`make
  tamarin` does), each lemma in seconds under 4 GB. Without the flag
  the search does not terminate: the receive rules' pattern matching
  on adversary-supplied ciphertexts needs sources reasoning. The two
  exists-trace forgery lemmas are the stated cost (in-room forgery
  without a reveal), the two honest-run lemmas keep the rest from being
  vacuous.

The other seventeen Tamarin theories are SKETCHES, not proofs. Each has
one to four rules, and several lemmas hold by construction rather than
by protocol design: tautologies (`deniability`, and `rooms`'s
`deniability`), duplicates (`auth`'s `kci_resistance` restates
`injective_agreement`, with no key-reveal rule), secrecy lemmas over
theories where no rule ever outputs the secret (`core-confidentiality`,
`metadata`, `metadata-extra`, `sync`, `rooms`), and enumerations
(`censorship`). They verify, but they say nothing about PAMP. Every
property backed only by a sketch has status "target", not "proved".

## Running

```
make tamarin   # requires tamarin-prover
make proverif  # requires proverif
make cryptoverif # requires cryptoverif
```

Until the provers are installed, `make` only type-checks the file layout.

CryptoVerif: `cryptoverif/hybrid-combiner` proves assumption H2 for the
core draft's combiner (both halves; see its README), with mutants that
must not prove.
