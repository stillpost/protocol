---
section: "PAMP"
title: "PAMP security models"
---

The models are in
[`pamp-proofs`](https://github.com/stillpost/protocol/tree/main/pamp-proofs).

- Tamarin models cover the property catalogue in the architecture draft:
  secrecy, authentication, availability, censorship resistance, devices,
  identity, metadata, pairing, rooms, replay, and the ratchet.
- ProVerif models cover message confidentiality and authenticity.
- Every theory carries safety lemmas, and every model states the
  property IDs it covers in its header.

Run them with Tamarin 1.13.0:

```
docker run --rm -v "$PWD":/work protocolresearch/tamarin \
  tamarin-prover --prove /work/pamp-proofs/tamarin/<file>.spthy
```

The models are evidence, not a replacement for review.
