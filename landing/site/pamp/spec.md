---
section: "PAMP"
title: "PAMP specification"
---

The specification is a set of twenty Internet-Drafts at revision 00,
posted to the IETF Datatracker on 14 December 2026. All twenty in one
list: [Datatracker
search](https://datatracker.ietf.org/doc/search/?name=draft-malakar-pamp).
The text is licensed CC-BY-4.0.

## Drafts

| Document | Title |
|---|---|
| Document | Title | IETF Datatracker |
|---|---|---|
| [architecture](/pamp/drafts/architecture/) | Architecture and Threat Model | [Datatracker](https://datatracker.ietf.org/doc/draft-malakar-pamp-architecture/) |
| [core](/pamp/drafts/core/) | Core: Identity, Sessions and Key Schedule | [Datatracker](https://datatracker.ietf.org/doc/draft-malakar-pamp-core/) |
| [locator](/pamp/drafts/locator/) | Locator and Contact Token | [Datatracker](https://datatracker.ietf.org/doc/draft-malakar-pamp-locator/) |
| [relay](/pamp/drafts/relay/) | Relay Protocol | [Datatracker](https://datatracker.ietf.org/doc/draft-malakar-pamp-relay/) |
| [https](/pamp/drafts/https/) | PAMP over HTTPS | [Datatracker](https://datatracker.ietf.org/doc/draft-malakar-pamp-https/) |
| [direct](/pamp/drafts/direct/) | The Direct Channel | [Datatracker](https://datatracker.ietf.org/doc/draft-malakar-pamp-direct/) |
| [onion](/pamp/drafts/onion/) | Onion Deposits | [Datatracker](https://datatracker.ietf.org/doc/draft-malakar-pamp-onion/) |
| [envelopefile](/pamp/drafts/envelopefile/) | PAMP over Envelope Files | [Datatracker](https://datatracker.ietf.org/doc/draft-malakar-pamp-envelopefile/) |
| [ble](/pamp/drafts/ble/) | PAMP over Bluetooth LE | [Datatracker](https://datatracker.ietf.org/doc/draft-malakar-pamp-ble/) |
| [lora](/pamp/drafts/lora/) | PAMP over LoRa | [Datatracker](https://datatracker.ietf.org/doc/draft-malakar-pamp-lora/) |
| [rooms](/pamp/drafts/rooms/) | Rooms and Channels | [Datatracker](https://datatracker.ietf.org/doc/draft-malakar-pamp-rooms/) |
| [groups](/pamp/drafts/groups/) | The Epoch Tree | [Datatracker](https://datatracker.ietf.org/doc/draft-malakar-pamp-groups/) |
| [devices](/pamp/drafts/devices/) | Devices, Backup and Migration | [Datatracker](https://datatracker.ietf.org/doc/draft-malakar-pamp-devices/) |
| [threshold](/pamp/drafts/threshold/) | Threshold Custody | [Datatracker](https://datatracker.ietf.org/doc/draft-malakar-pamp-threshold/) |
| [content](/pamp/drafts/content/) | Messages and Content Types | [Datatracker](https://datatracker.ietf.org/doc/draft-malakar-pamp-content/) |
| [calls](/pamp/drafts/calls/) | Calls | [Datatracker](https://datatracker.ietf.org/doc/draft-malakar-pamp-calls/) |
| [shaping](/pamp/drafts/shaping/) | Traffic Shaping and Transports | [Datatracker](https://datatracker.ietf.org/doc/draft-malakar-pamp-shaping/) |
| [performance](/pamp/drafts/performance/) | Performance | [Datatracker](https://datatracker.ietf.org/doc/draft-malakar-pamp-performance/) |
| [properties](/pamp/drafts/properties/) | Security Properties and Formal Verification | [Datatracker](https://datatracker.ietf.org/doc/draft-malakar-pamp-properties/) |
| [stillcode](/pamp/drafts/stillcode/) | Stillcode (informative) | [Datatracker](https://datatracker.ietf.org/doc/draft-malakar-pamp-stillcode/) |

Each draft is named `draft-malakar-pamp-<document>-00`.

The sources are in
[`pamp-spec/drafts`](https://github.com/stillpost/protocol/tree/main/pamp-spec/drafts).

## CDDL

The normative schemas are in
[`pamp-spec/cddl`](https://github.com/stillpost/protocol/tree/main/pamp-spec/cddl).

## Test vectors

Golden vectors are in
[`pamp-spec/testvectors`](https://github.com/stillpost/protocol/tree/main/pamp-spec/testvectors).
The `pamp` crate reproduces the key schedule and decodes and re-encodes
every wire vector byte for byte.
