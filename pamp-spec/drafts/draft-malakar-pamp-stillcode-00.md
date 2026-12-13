---
title: "Stillcode: Circular Codes for PAMP Pairing"
abbrev: "PAMP Stillcode"
docname: draft-malakar-pamp-stillcode-00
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
date: 2026-12-13
author:
    name: Rajdeep Malakar
    organization: Stillpost
    email: "raj@stillpost.dev"
normative:
informative:
  RFC3552:
  RFC6973:
  RFC7942:
--- abstract

This document is informative. It describes Stillcode, the circular
scannable code that Stillpost clients may use instead of a QR code to
move short values through a camera, and states how PAMP's two pairing
payloads relate to it. The code is a carrier for bytes; the bytes are
defined by the core and locator documents. Stillcode version 1 carries
at most 36 payload bytes, which fits the small code but not the large
pairing code, so the large code uses a QR code until a larger Stillcode
layout is specified.

--- middle

# Introduction

PAMP moves two kinds of value through a camera: an address to share,
and a pairing payload that bootstraps a new device or a new contact.
Any two-dimensional code can carry them. Stillcode is a circular code
in the shape of the Stillpost mark, specified and implemented in the
`stillcode` crate; a QR code carrying the same bytes is always an
acceptable alternative, and a client that never draws or reads a
Stillcode is fully conformant.

This document records the version 1 format so that implementers can
check capacity against PAMP's payloads, and it states the one gap
plainly: the large pairing payload does not fit version 1.

## Requirements language

{::boilerplate bcp14-tagged}

# Terminology

| Term | Meaning |
|---|---|
| Stillcode | The circular scannable code described here. |
| Cell | One dot of the code; it carries one bit. |
| Codeword | The 52 bytes of a version 1 code, data and parity. |
| Kind | The first data byte, naming the payload type. |
| Small code | A PAMP payload that carries an address hint. |
| Large code | A PAMP payload that carries a full pairing payload. |

# Stillcode version 1

## Geometry

A code is a locator ring, open over 60 degrees as an orientation mark,
a centre dot, and ten concentric data tracks. The tracks hold 416 cells
in total; a large dot is a 1 bit and a small dot a 0 bit. The exact
radii and cell positions are in the `stillcode` specification.

## Coding

- The codeword is 52 bytes: 38 data bytes and 14 Reed-Solomon parity
  bytes over GF(256), correcting up to 7 wrong bytes.
- The data bytes are a kind byte, a length byte, and at most 36 payload
  bytes, zero padded.
- The codeword is masked with a fixed pseudorandom byte stream before
  it is drawn, and bit i of the codeword is cell i.

## Reading

A reader finds the ring, fits a circle, locates the opening, samples
each cell, thresholds, removes the mask and runs Reed-Solomon. Any
rotation is accepted because the opening fixes orientation; readers
retry mirrored, and either polarity is accepted. Version 1 assumes a
roughly frontal view.

# PAMP payloads

## Small code

The small code carries an address hint: a handle and a host, which the
scanner resolves live through the locator. A payload of at most 36
bytes fits a version 1 code. A longer one MUST use a QR code.

## Large code

The large code carries the pairing payload of the core document:

- a 32-byte commitment to the key bundle;
- a 32-byte single-use PSK;
- a 32-byte delivery capability;
- a relay hint, up to 64 bytes.

That is 96 to 160 bytes, more than version 1 can carry. Until a larger
Stillcode layout is specified, a client MUST carry the large code in a
QR code. A future layout needs roughly four times the cells of
version 1 and is out of scope for this revision.

No version 1 kind is assigned to PAMP payloads yet. The kinds defined
in the `stillcode` specification belong to the Stillpost Protocol 1.x
line.

# Pairing flow

The pairing flow is defined in the core document. The code is the
carrier for the step in which the existing device shows the large code:
it computes the commitment, generates the PSK and shows the code; the
new device scans it, fetches the bundle over any bearer, and verifies
it against the commitment. If they differ, it aborts.

# Security considerations

This section follows {{RFC3552}}.

**A code is an encoding, not a protection.** Like a QR code, a
Stillcode adds no secrecy and no authentication. A scanned address is
the same untrusted input as a typed one.

**The large code is a secret.** It carries a PSK and a capability, so a
photograph of it compromises the pairing. A client warns before it
shows one, and the PSK is single use. The code carries only a
commitment to the key bundle; the bundle travels separately and is
verified against it.

# Privacy considerations

This section follows {{RFC6973}}.

The large code carries no account identifier, only a commitment. A
scanner learns nothing about the account until it fetches the bundle
and verifies the commitment.

# IANA considerations

This document makes no IANA requests. Stillcode is an implementation
choice, not a protocol value.

# Implementation status

This section follows {{RFC7942}}.

The `stillcode` crate implements version 1, with test vectors that every
implementation must reproduce. It is not part of PAMP and is not
required for conformance. No PAMP payload kind is implemented.

--- back

# Appendix A. Version 1 capacity

| Item | Value |
|---|---|
| Data tracks | 10 |
| Cells | 416, one bit each |
| Codeword | 52 bytes: 38 data, 14 parity |
| Error correction | Reed-Solomon over GF(256), up to 7 byte errors |
| Payload | at most 36 bytes |
| Small code | fits when the handle and host total at most 36 bytes |
| Large code | 96 to 160 bytes; does not fit, uses a QR code |
