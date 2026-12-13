---
section: "PAMP"
title: "PAMP security models"
---

The models are in
[`pamp-proofs`](https://github.com/stillpost/protocol/tree/main/pamp-proofs).
Every model states the property IDs it covers in its header.

The specification defines forty-four properties. The models below cover
the earlier ones. The ten properties added in December 2026 (SEIZ-1,
DELAY-1, CANARY-1, PROBE-1, CUST-1, CUST-2 and PERF-1 to PERF-4) have no
artifact yet, and the deniability games, the key transparency log model
and the computational combiner proof are also still to come. The
[properties draft](/pamp/drafts/properties/) gives the status of each
row.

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
