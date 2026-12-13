---
section: "PAMP"
title: "PAMP specification"
---

The specification is a set of twenty Internet-Drafts at revision 00. They
are not yet posted to the IETF. The text is licensed CC-BY-4.0.

## Drafts

| Document | Title |
|---|---|
| [architecture](/pamp/drafts/architecture/) | Architecture and Threat Model |
| [core](/pamp/drafts/core/) | Core: Identity, Sessions and Key Schedule |
| [locator](/pamp/drafts/locator/) | Locator and Contact Token |
| [relay](/pamp/drafts/relay/) | Relay Protocol |
| [https](/pamp/drafts/https/) | PAMP over HTTPS |
| [envelopefile](/pamp/drafts/envelopefile/) | PAMP over Envelope Files |
| [ble](/pamp/drafts/ble/) | PAMP over Bluetooth LE |
| [lora](/pamp/drafts/lora/) | PAMP over LoRa |
| [rooms](/pamp/drafts/rooms/) | Rooms and Channels |
| [devices](/pamp/drafts/devices/) | Devices, Backup and Migration |
| [content](/pamp/drafts/content/) | Messages and Content Types |
| [shaping](/pamp/drafts/shaping/) | Traffic Shaping and Transports |
| [calls](/pamp/drafts/calls/) | Calls |
| [stillcode](/pamp/drafts/stillcode/) | Stillcode (informative) |
| [properties](/pamp/drafts/properties/) | Security Properties and Formal Verification |
| [direct](/pamp/drafts/direct/) | The Direct Channel |
| [onion](/pamp/drafts/onion/) | Onion Deposits |
| [groups](/pamp/drafts/groups/) | The Epoch Tree |
| [threshold](/pamp/drafts/threshold/) | Threshold Custody |
| [performance](/pamp/drafts/performance/) | Performance |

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
