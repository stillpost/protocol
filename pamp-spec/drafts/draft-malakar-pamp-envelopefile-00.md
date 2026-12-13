---
title: "Private Asynchronous Messaging Protocol (PAMP) over Envelope Files"
abbrev: "PAMP Envelope File"
docname: draft-malakar-pamp-envelopefile-00
category: info
submissiontype: independent
ipr: trust200902
area: "Applications and Real-Time"
workgroup: "Independent Submission"
keyword:
  - messaging
  - file
  - offline
date: 2026-12-13
author:
    name: Rajdeep Malakar
    organization: Stillpost
    email: "raj@stillpost.dev"
normative:
  RFC8949:
  RFC2046:
informative:
  RFC6838:
  RFC3552:
  RFC6973:
  RFC7942:
--- abstract

This document defines the envelope-file binding of the Private
Asynchronous Messaging Protocol (PAMP). An envelope file is a single
sealed envelope, or a small batch of them, carried on removable media or
any file transfer channel. It is the bearer that needs no network. It
carries first contact.

--- middle

# Introduction

The envelope-file bearer moves bytes the way a letter moves: someone
carries it. A user writes a file to a USB stick, an SD card, a QR code
printed on paper, or an email attachment, and the recipient reads it.
On removable media or paper no network is involved; as an email
attachment the network carries an opaque file. No operator is involved,
and no account is needed at either end beyond what the protocol already
requires.

The binding is the simplest of the four. It has no connection, no
session, no push and no rate limit. It has a frame, a file format and a
reading rule. Each entry is an ordinary envelope, padded to a size class
of at most class 6 (1 MiB). A file has no size limit of its own, so it
can carry many entries, including the chunks of an attachment transfer:
it is the bearer of choice for a pairing bundle, for a full history
export, and for attachments too large for the network bearers.

## Requirements language

{::boilerplate bcp14-tagged}

# Terminology

| Term | Meaning |
|---|---|
| Envelope file | A file carrying one or more PAMP envelopes. |
| Container | The outer CBOR structure of an envelope file. |
| Entry | One envelope inside a container. |

# File format

An envelope file is deterministic CBOR {{RFC8949}}. Its media type is
`application/vnd.pamp.envelope`, a MIME type in the sense of {{RFC2046}}. The file extension is `.pamp`. The structure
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
  5 => bytes,                 ; envelope nonce (12 bytes)
}
~~~

Container field 3 is a hybrid signature by the writing device over the
deterministic CBOR encoding of `{1: "pamp/envelope-file/sig/1",
2: version, 3: entries}`, built from container fields 1 and 2. It may
be empty, for example on a file whose writer does not want it linked to
a device (see the privacy considerations). The signature proves who wrote the file, which the
sealed envelopes cannot: a file can carry entries for several recipients,
so a single MAC keyed by "the recipient's device key" does not exist. The
signature provides no confidentiality; the envelopes are already sealed,
and each entry's AEAD authenticates its own body.

# Reading rule

A client that receives an envelope file reads every entry, selects the
entries whose mailbox token is one of its own for a bearer with no home
(the relay document's derivation with a home-id of 32 zero bytes, or
its intro mailbox tokens), and opens those with its sessions. Entries it cannot open are skipped and
logged; they may belong to a different account on the same device, or to
a session the device does not hold. A client MUST NOT delete the file
after reading; deletion is the user's decision.

A client that writes an envelope file writes one entry per recipient
session, under the recipient's mailbox token for a bearer with no home. It fills each entry to its size class before writing. It signs
the file last, or leaves field 3 empty.

# First contact

The envelope-file bearer carries device pairing. The pairing bundle can
travel as an envelope file instead of through the pairing mailbox: the
existing device writes the bundle, sealed under `K_bundle` as the core
document specifies, and the new device reads it, opens it and checks it
against the commitment in the code. The PSK still travels only in the
code and enters the key schedule (PAIR-1, PAIR-2, target status in the
properties document), so the file is no weaker a path than the
mailbox.

A first message to a new contact can also travel this way when the
sender already holds the recipient's locator (for example from an
earlier exchange): it goes under the intro mailbox token of the
recipient's first home, and no capability is checked, because no home
is involved.

# Shaping

Shaping is at the full level. A client pads each entry to its size
class before writing; the padding is inside the sealed body and the
size class is in the clear, so a reader of the file learns each entry's
bucket, not its length. The entries are a cleartext array, so a reader
also learns their number and their mailbox tokens. A client MAY add
dummy entries (random bytes under random tokens, padded like real
ones) to hide the number of messages; without them, the count is
visible to whoever holds the file.

# Capabilities

~~~
bearer-capabilities = {
  1 => 0,                    ; max frame: no limit
  2 => false,                ; supports resume
  3 => false,                ; supports push wake-up
  4 => 32,                   ; rekey cadence: 32 messages
  5 => 3,                    ; shaping level: full
  6 => 7,                    ; or 7 days
}
~~~

There is no resume: a file is read whole or not at all. There is no push:
the recipient polls the file location or is told by the carrier.

# Properties carried by this document

The envelope-file binding carries no property of its own. It inherits
CONF-1, FS-1 and AUTH-1, which the properties document defines and the
core document carries, at target status, because the envelopes it
carries are the same envelopes.

# Security considerations

This section follows {{RFC3552}}.

**The carrier sees the file.** A USB stick can be read by anyone who holds
it. The envelopes are sealed, so content is safe, but the existence of
the file, its size class and its timing are visible. A user who needs
stronger protection encrypts the stick or uses a different bearer.

**The file signature is optional.** Sender authentication is inside each
sealed envelope; the file signature only binds the set of entries to a
device. A file with an empty field 3 is valid, and a reader must not treat
it as authenticated beyond its entries.

# Privacy considerations

This section follows {{RFC6973}}.

**Minimisation.** The file carries tokens, size classes, time classes and
sealed bodies. No sender and no content. The mailbox tokens are in the
clear, so anyone holding the file can link its entries to the
recipients' mailboxes until those tokens rotate.

**A signed file names its writer.** Container field 3 is a signature by
a device key, so anyone holding the file and that device's public key
can tell which device wrote it. A client SHOULD leave field 3 empty on
files that travel through hands it does not trust.

# IANA considerations

This document describes the media type `application/vnd.pamp.envelope`,
with the file extension `.pamp`, for registration in the vendor tree
under the procedure of {{RFC6838}}. The architecture document lists it
and this document holds its template:

- Type name: application
- Subtype name: vnd.pamp.envelope
- Required parameters: none
- Optional parameters: none
- Encoding considerations: binary
- Security considerations: see the Security considerations section of
  this document
- Interoperability considerations: none
- Published specification: this document
- Applications that use this media type: PAMP clients
- Fragment identifier considerations: none
- Additional information: deprecated alias names: none; magic
  number(s): none; file extension: `.pamp`
- Person and email address to contact: Rajdeep Malakar,
  raj@stillpost.dev
- Intended usage: COMMON
- Restrictions on usage: none
- Author and change controller: Rajdeep Malakar

# Implementation status

This section follows {{RFC7942}}.

The `pamp` crate implements the envelope-file and entry types, including
the per-entry nonce and the signature field. `stillpost-client` can write
and read an envelope file. Signing the file and padding each entry to its
size class are not implemented.

--- back

# Appendix A. Constants

| Constant | Value |
|---|---|
| Format version | 1 |
| Media type | `application/vnd.pamp.envelope` |
| Extension | `.pamp` |
| Rekey cadence | 32 messages or 7 days |