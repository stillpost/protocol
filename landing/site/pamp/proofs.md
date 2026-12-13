---
section: "PAMP"
title: "PAMP security models"
---

The models are in
[`pamp-proofs`](https://github.com/stillpost/protocol/tree/main/pamp-proofs).

These are early sketches. The specification defines forty-five
properties, all at target status. The models below are small theories,
mostly with trace lemmas, and their lemma names and scope do not yet
match the artifacts the [properties draft](/pamp/drafts/properties/)
names, so none of them establishes a property yet. The deniability
games, the key transparency log model, the computational combiner proof
and the models of the hostile-middle properties do not exist yet.

## Tamarin

- [auth](/pamp/models/auth-spthy/)
- [availability](/pamp/models/availability-spthy/)
- [censorship](/pamp/models/censorship-spthy/)
- [core confidentiality](/pamp/models/core-confidentiality-spthy/)
- [deniability](/pamp/models/deniability-spthy/)
- [devices](/pamp/models/devices-spthy/)
- [identity](/pamp/models/identity-spthy/)
- [implementation](/pamp/models/impl-spthy/)
- [metadata](/pamp/models/metadata-spthy/)
- [metadata extra](/pamp/models/metadata-extra-spthy/)
- [pairing](/pamp/models/pairing-spthy/)
- [ratchet forward secrecy](/pamp/models/ratchet-fs-spthy/)
- [ratchet post-compromise security](/pamp/models/ratchet-pcs-spthy/)
- [replay](/pamp/models/replay-spthy/)
- [rooms](/pamp/models/rooms-spthy/)
- [rooms takeover](/pamp/models/rooms-takeover-spthy/)
- [sync](/pamp/models/sync-spthy/)

## ProVerif

- [authentication](/pamp/models/auth-pv/)
- [confidentiality](/pamp/models/confidentiality-pv/)

## Running

Tamarin 1.13.0 runs in Docker:

```
docker run --rm -v "$PWD":/work protocolresearch/tamarin \
  tamarin-prover --prove /work/pamp-proofs/tamarin/<file>.spthy
```

The models are evidence, not a replacement for review.
