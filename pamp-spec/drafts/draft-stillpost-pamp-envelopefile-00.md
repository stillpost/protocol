---
title: "PAMP over Envelope Files"
abbrev: "PAMP Envelope File"
docname: draft-stillpost-pamp-envelopefile-00
category: info
submissiontype: independent
ipr: trust200902
area: "Applications and Real-Time"
workgroup: "Independent Submission"
keyword:
  - messaging
  - file
  - offline
date: 2026-12-10
author:
    name: Rajdeep Malakar
    organization: Stillpost
    email: "raj@isworking.dev"
normative:
  RFC8949:
  RFC2046:
informative:
  RFC3552:
  RFC6973:
  RFC7942:
--- abstract

This document defines the envelope-file binding of the Private
Asynchronous Messaging Protocol (PAMP). An envelope file is a single
sealed envelope, or a small batch of them, carried on removable media or
any file transfer channel. It is the bearer that needs no network, and it
is first class rather than an afterthought. It carries first contact.

--- middle

# Introduction

The envelope-file bearer moves bytes the way a letter moves: someone
carries it. A user writes a file to a USB stick, an SD card, a QR code
printed on paper, or an email attachment, and the recipient reads it. No
network is involved, no operator is involved, and no account is needed at
either end beyond what the protocol already requires.

The binding is the simplest of the four. It has no connection, no
session, no push and no rate limit. It has a frame, a file format and a
reading rule. Because there is no size limit, it is the bearer of choice
for the first message in a pairing, for a full history export, and for
any message larger than the largest size class (1 MiB).

## Requirements language

{::boilerplate bcp14-tagged}

# Terminology

| Term | Meaning |
|---|---|
| Envelope file | A file carrying one or more PAMP envelopes. |
| Container | The outer CBOR structure of an envelope file. |
| Entry | One envelope inside a container. |

# File format

An envelope file is deterministic CBOR. Its media type is
`application/pamp-envelope`. The file extension is `.pamp`. The structure
is:

~~~
envelope-file = {
  1 => uint,                  ; format version (1)
  2 => [1* envelope-entry],  ; entries
  3 => bytes,                 ; signature, or empty when unsigned
}
~~~

An `envelope-entry` is:

~~~
envelope-entry = {
  1 => mailbox-token,         ; routing label
  2 => size-class,            ; bucket
  3 => time-class,            ; bucket
  4 => bytes,                 ; sealed body
  5 => bytes,                 ; envelope nonce (16 bytes)
}
~~~

Field 3 is a hybrid signature by the writing device over fields 1 and 2,
and may be empty when the writer has no roster device key (for example a
first-contact file). The signature proves who wrote the file, which the
sealed envelopes cannot: a file can carry entries for several recipients,
so a single MAC keyed by "the recipient's device key" does not exist. The
signature provides no confidentiality; the envelopes are already sealed,
and each entry's AEAD authenticates its own body.

# Reading rule

A client that receives an envelope file reads every entry and attempts to
open each one with its sessions. Entries it cannot open are skipped and
logged; they may belong to a different account on the same device, or to
a session the device does not hold. A client MUST NOT delete the file
after reading; deletion is the user's decision.

A client that writes an envelope file writes one entry per recipient
session. It fills each entry to its size class before writing. It signs
the file last, or leaves field 3 empty.

# First contact

The envelope-file bearer carries first contact. A pairing payload that is
too large for a code travels as an envelope file: the existing device
writes a file, the new device reads it. The PSK is still carried in the
code, so the first session is post-quantum secure even though the bundle
travelled on a stick.

# Shaping

Shaping is on. A client pads entries to the size class before writing
and batches entries so that the file size does not reveal the number of
messages. A file with one message is padded to look like a file with
several. The padding is inside the sealed body and the size class is in
the clear, so a reader of the file learns the bucket, not the count.

# Capabilities

~~~
bearer-capabilities = {
  1 => uint,                 ; max frame: 0 = no limit
  2 => bool,                 ; supports resume: false
  3 => bool,                 ; supports push wake-up: false
  4 => uint,                 ; rekey cadence: 32 messages or 7 days
  5 => uint,                 ; shaping budget: on
}
~~~

There is no resume: a file is read whole or not at all. There is no push:
the recipient polls the file location or is told by the carrier.

# Properties carried by this document

The envelope-file binding carries no property of its own; it inherits
CONF-1, FS-1 and AUTH-1 from the core document, because the envelopes it
carries are the same envelopes.

# Security considerations

**The carrier sees the file.** A USB stick can be read by anyone who holds
it. The envelopes are sealed, so content is safe, but the existence of
the file, its size class and its timing are visible. A user who needs
stronger protection encrypts the stick or uses a different bearer.

**The file signature is optional.** Sender authentication is inside each
sealed envelope; the file signature only binds the set of entries to a
device. A file with an empty field 3 is valid, and a reader must not treat
it as authenticated beyond its entries.

# Privacy considerations

**Minimisation.** The file carries tokens, size classes, time classes and
sealed bodies. No sender, no recipient, no content. The file-level MAC
is keyed by the recipient's device key and reveals nothing to a third
party.

# IANA considerations

This document asks for the media type `application/pamp-envelope` and
the file extension `.pamp`.

# Implementation status

The `pamp` crate implements the envelope-file, entry and file-MAC types,
including enrolment of the nonce per entry. The file signature, the
reader/writer rules and the padding above are not implemented; the type
still carries the older 16-byte MAC field. That is a known deviation and
the code must follow this document before the binding is called complete.

# References

## Normative references

- {{RFC2119}}, {{RFC8174}}: requirement language.
- {{RFC8949}}: deterministic CBOR.
- {{RFC2046}}: media types.

## Informative references

- {{RFC3552}}: security considerations.
- {{RFC6973}}: privacy considerations.
- {{RFC7942}}: implementation status.

--- back

# Appendix A. Constants

| Constant | Value |
|---|---|
| Format version | 1 |
| File-level MAC | HMAC-SHA-512 truncated to 16 bytes |
| Media type | `application/pamp-envelope` |
| Extension | `.pamp` |
| Rekey cadence | 32 messages or 7 days |