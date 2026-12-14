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

Models run with Tamarin 1.13.0 in Docker. All 17 theories carry verified
safety lemmas (all-traces), not reachability checks. Each
`.spthy`/`.pv`/`.cv` file states which property IDs it covers in its
header.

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
