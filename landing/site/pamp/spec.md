---
section: "PAMP"
title: "PAMP specification"
---

The specification is a set of Internet-Drafts. Draft 0 is current and is
not submitted anywhere.

## Drafts

| Document | Title |
|---|---|
| architecture | Architecture and Threat Model |
| core | Core: Identity, Sessions and Key Schedule |
| locator | Locator and Contact Token |
| relay | Relay Protocol |
| https | PAMP over HTTPS |
| envelopefile | PAMP over Envelope Files |
| ble | PAMP over Bluetooth LE |
| lora | PAMP over LoRa |
| rooms | Rooms and Channels |
| devices | Devices, Backup and Migration |
| content | Messages and Content Types |
| shaping | Traffic Shaping and Transports |
| calls | Calls |
| stillcode | Stillcode (informative) |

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
