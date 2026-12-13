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
informative:
  STILLCODE:
    title: "Stillcode specification"
    target: https://github.com/stillpost/stillcode/blob/v0.2.0/SPEC.md
    author:
      - name: Rajdeep Malakar
    date: 2026-12
  ISO18004:
    title: "Information technology - Automatic identification and data capture techniques - QR Code bar code symbology specification"
    author:
      - org: ISO/IEC
    date: 2024
    seriesinfo:
      ISO/IEC: "18004:2024"
  RFC3552:
  RFC6973:
  RFC7942:
--- abstract

This document is informative. It describes Stillcode, the circular
scannable code that Stillpost clients may use instead of a QR code to
move short values through a camera, and states how PAMP's address hint
and pairing payload are carried in it. Stillcode has two layouts:
version 1 carries up to 36 payload bytes and version 2 up to 82, which
holds PAMP's pairing payload. The code is a carrier for bytes; the bytes
are defined by the core and locator documents.

--- middle

# Introduction

PAMP moves two kinds of value through a camera: an address hint to share,
and a pairing payload that adds a new device to an account. Any
two-dimensional code can carry them. Stillcode is a circular code in the
shape of the Stillpost mark, specified and implemented in the
`stillcode` crate. A QR code {{ISO18004}} carrying the same bytes is always an
acceptable alternative, and a client that never draws or reads a
Stillcode is fully conformant.

This document records both layouts so that implementers can check
capacity against PAMP's payloads, and lists the two PAMP payload
kinds, which the Stillcode specification {{STILLCODE}} assigns.

## Requirements language

{::boilerplate bcp14-tagged}

# Terminology

| Term | Meaning |
|---|---|
| Stillcode | The circular scannable code described here. |
| Layout | One version of the geometry and coding: version 1 or version 2. |
| Cell | One dot of the code; it carries one bit. |
| Codeword | The data and parity bytes of one code. |
| Kind | The first data byte, naming the payload type. |
| Small code | A code carrying the PAMP address hint (kind 7), in either layout. |
| Large code | A code carrying the PAMP pairing payload (kind 6), in layout 2. |

# Layouts

## Common structure

A code is a locator ring, open over 60 degrees as an orientation mark, a
centre dot, and concentric data tracks between them. A large dot is a 1
bit and a small dot a 0 bit. The data bytes are a kind byte, a length
byte and the payload, zero padded. The codeword is the data bytes
followed by Reed-Solomon parity over GF(256), masked with a pseudorandom
byte stream before it is drawn; bit i of the codeword is cell i. The
exact radii, cell positions, generator and mask are in the `stillcode`
specification.

## The two layouts

| Item | Version 1 | Version 2 |
|---|---|---|
| Data tracks | 10 | 16 |
| Cells | 416 | 997 (992 carry the codeword; the last 5 are 0) |
| Codeword | 52 bytes: 38 data, 14 parity | 124 bytes: 84 data, 40 parity |
| Corrects | up to 7 wrong bytes | up to 20 wrong bytes |
| Payload | at most 36 bytes | at most 82 bytes |
| Mask seed | 0x5EA1C0DE | 0x2C0DE5EA |

Version 2 packs its cells more tightly, so it needs a larger drawing:
in synthetic frames version 1 reads from about 40 pixels per unit of
symbol radius and version 2 from about 60. A client SHOULD draw a
version 2 code at least 1.5 times as large as a version 1 code, and
SHOULD use the smallest layout that holds the payload.

## Telling the layouts apart

A reader tries each layout it supports. The layouts differ in cell
count and in mask, and the test vectors of the Stillcode specification
check that the cells of one do not form a valid codeword of the other. An implementation MAY support only one layout and then
ignores the other; the `stillcode` crate selects its layouts with the
Cargo features `v1` and `v2`.

## Reading

A reader finds the ring, fits it, locates the opening, samples each
cell, thresholds, removes the mask and runs Reed-Solomon. Any rotation
is accepted because the opening fixes orientation; readers retry
mirrored, and either polarity is accepted. The reference reader also
corrects moderate tilt, perspective and lens distortion.

# PAMP payloads

## Kinds

| Kind | Payload | Layout |
|---|---|---|
| 6 | The pairing payload of the core document: 32-byte commitment, 32-byte PSK, UTF-8 host of 1 to 16 bytes | version 2 only (65 to 80 bytes) |
| 7 | The address hint: UTF-8 `handle@host`, at most 82 bytes | version 1 when it fits, else version 2 |

Kinds 1 to 5 belong to the Stillpost Protocol 1.x line. A reader that
sees a kind it does not know MUST ignore the code.

## Small code

The small code carries an address hint, which the scanner resolves live
through the locator. A hint longer than 82 bytes MUST be shown as a QR
code.

## Large code

The large code carries the pairing payload defined in the core
document. The delivery capability, the pairing mailbox token and the
key that seals the key bundle are derived from the PSK, so the code
does not carry them. A host longer than 16 bytes does not fit a
Stillcode, and the payload MUST then be shown as a QR code.

# Pairing flow

The pairing flow is defined in the core document. The code is the
carrier for the step in which the existing device shows the large code:
it computes the commitment, generates the PSK, deposits the sealed
bundle and shows the code; the new device scans it, derives the pairing
values from the PSK, fetches and opens the bundle, and verifies it
against the commitment. If they differ, it aborts.

# Security considerations

This section follows {{RFC3552}}.

**A code is an encoding, not a protection.** Like a QR code, a
Stillcode adds no secrecy and no authentication. A scanned address hint
is the same untrusted input as a typed one.

**The large code is a secret.** It carries the PSK, from which the
pairing mailbox, its capability and the bundle key all follow, so a
photograph of it compromises the pairing. A client warns before it
shows one, and the PSK is single use. The code carries only a
commitment to the key bundle; the bundle travels separately, sealed,
and is verified against it.

**Error correction is not authentication.** Reed-Solomon repairs a
damaged reading; it does not detect a substituted code. The commitment
in the large code is what binds the bundle.

# Privacy considerations

This section follows {{RFC6973}}.

The large code carries no account identifier, only a commitment and a
host. A scanner learns the home's name and nothing about the account
until it opens the bundle and verifies the commitment.

# IANA considerations

This document makes no IANA requests. Stillcode kinds are assigned in
the Stillcode specification {{STILLCODE}}, not by IANA.

# Implementation status

This section follows {{RFC7942}}.

The `stillcode` crate (0.2.0) implements both layouts with Cargo
features `v1` and `v2`, test vectors for each layout including a
full-length kind 6 payload, and a frame reader tested on synthetic
frames with rotation, mirroring, inversion, noise and small sizes.
Version 2 has not yet been tested with real cameras. It is not part of
PAMP and is not required for conformance. No PAMP client draws kind 6
or kind 7 yet.

--- back

# Appendix A. Capacity against PAMP payloads

| Payload | Bytes | Version 1 | Version 2 |
|---|---|---|---|
| Address hint, typical | 20 to 36 | fits | fits |
| Address hint, long | 37 to 82 | no | fits |
| Pairing payload | 65 to 80 | no | fits |
| Pairing payload, host over 16 bytes | 81 to 317 | no | no; QR code |
