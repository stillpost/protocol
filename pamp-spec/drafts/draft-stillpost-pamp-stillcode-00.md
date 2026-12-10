---
title: "Stillcode: Circular Codes for PAMP Pairing"
abbrev: "PAMP Stillcode"
docname: draft-stillpost-pamp-stillcode-00
category: info
submissiontype: independent
ipr: trust200902
area: "Applications and Real-Time"
workgroup: "Independent Submission"
keyword:
  - messaging
  - qr
  - pairing
  - code
date: 2026-12-10
author:
    name: Rajdeep Malakar
    organization: Stillpost
    email: "raj@isworking.dev"
normative:
informative:
  RFC3552:
  RFC6973:
  RFC7942:
--- abstract

This document is informative. It describes Stillcode, the circular
scannable code used by PAMP for pairing and verification. It defines the
two sizes, the payload formats and the pairing commitment. It does not
define a wire format: the code is a transport for bytes, and the bytes
are defined by the core and locator documents.

--- middle

# Introduction

PAMP needs a way to move a small secret from one device to another
through a camera. QR codes work, but they are ugly and they carry no
brand. Stillcode is a circular code in the shape of the Stillpost mark:
it carries the same bytes as a QR code and decodes the same way, but it
looks like the seal.

This document is informative. A client may use QR codes instead and
still be conformant, as long as the bytes match. Stillcode is offered as
the default because it is prettier and because it carries a larger
payload in the same area.

## Requirements language

{::boilerplate bcp14-tagged}

# Terminology

| Term | Meaning |
|---|---|
| Stillcode | The circular scannable code. |
| Small code | The code that carries a handle and a host. |
| Large code | The code that carries a full pairing payload. |
| Payload | The bytes encoded in the code. |
| Commitment | A hash of the key bundle, carried in the large code. |

# The two sizes

## Small code

The small code carries a handle and a host: 8 bytes of handle and up to
64 bytes of host. It is resolved live: the scanner asks the host for the
full locator. The small code is for sharing an address, not for pairing.

## Large code

The large code carries a full pairing payload:

- a 32-byte commitment to the key bundle;
- a 256-bit single-use PSK;
- a delivery capability (32 bytes);
- a relay hint (up to 64 bytes).

Total: up to 160 bytes. The code uses 416 cells in 10 tracks, with
Reed-Solomon (52, 38) correcting up to 7 bytes. It tolerates rotation,
mirror, inversion and noise.

# Pairing flow

The pairing flow is defined in the core document. The code is the carrier
for step 3: the existing device computes the commitment, generates the
PSK and shows the large code. The new device scans it, extracts the
commitment, the PSK and the hint, and fetches the bundle over any
bearer. It verifies the bundle against the commitment. If they differ, it
aborts.

The code is a secret. A camera at shoulder height reads it. The client
says so before it shows one.

# Rendering

A Stillcode is rendered as a circle of 10 tracks, each with 41 cells,
plus a centre mark. The mark is the Stillpost seal. The tracks carry
data and error correction in a fixed order. The renderer is not part of
the protocol; a renderer MUST produce a decodable code and is otherwise
not constrained.

A decoder accepts rotation in 90-degree steps, mirror and inversion. It
does not correct perspective tilt; the code must be scanned flat.

# Security considerations

**The code is a secret.** It carries a PSK and a capability. A
photograph of it is a compromise of the pairing. The client warns before
showing one.

**The code is not the bundle.** The bundle travels over a bearer, not
over the code. The code carries only the commitment, so a code that is
intercepted does not reveal the bundle.

# Privacy considerations

The code carries no account identifier, only a commitment. A scanner
learns nothing about the account until it fetches the bundle and verifies
the commitment.

# IANA considerations

This document makes no IANA requests. Stillcode is an implementation
choice, not a protocol value.

# Implementation status

A reference implementation exists in the `stillcode` crate. It is not
part of PAMP and is not required for conformance.

# References

## Normative references

- {{RFC2119}}, {{RFC8174}}: requirement language.

## Informative references

- {{RFC3552}}: security considerations.
- {{RFC6973}}: privacy considerations.
- {{RFC7942}}: implementation status.

--- back

# Appendix A. Cell counts

| Item | Value |
|---|---|
| Tracks | 10 |
| Cells per track | 41 |
| Total cells | 410 (plus centre) |
| Error correction | RS(52, 38), 7 bytes |
| Small code payload | 8 bytes handle + up to 64 bytes host |
| Large code payload | up to 160 bytes |