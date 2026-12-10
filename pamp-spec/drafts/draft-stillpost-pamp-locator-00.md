---
title: "PAMP Locator and Contact Token"
abbrev: "PAMP Locator"
docname: draft-stillpost-pamp-locator-00
category: info
submissiontype: independent
ipr: trust200902
area: "Applications and Real-Time"
workgroup: "Independent Submission"
keyword:
  - messaging
  - post-quantum
  - key-transparency
  - locator
date: 2026-12-10
author:
    name: Rajdeep Malakar
    organization: Stillpost
    email: "raj@isworking.dev"
normative:
  RFC8949:
  RFC5869:
  RFC7748:
  RFC8032:
  FIPS203:
    title: "Module-Lattice-Based Key-Encapsulation Mechanism Standard"
    author:
      - org: NIST
    date: 2024-08
    seriesinfo:
      FIPS: "203"
  FIPS204:
    title: "Module-Lattice-Based Digital Signature Standard"
    author:
      - org: NIST
    date: 2024-08
    seriesinfo:
      FIPS: "204"
informative:
  I-D.ietf-keytrans-protocol:
  I-D.ietf-keytrans-architecture:
  RFC9420:
  RFC6973:
  RFC3552:
  RFC7942:
--- abstract

This document defines the locator and the contact token of the Private
Asynchronous Messaging Protocol (PAMP). The locator is the signed record
that maps an account to its current devices, its two homes and its intro
key. The contact token is the rotatable, unlinkable pointer that a
person hands to another person. It also defines the key transparency log
that lets a client detect that a locator was equivocated, and the DNS
discovery records that let a client find a home from a domain. It carries
the properties ID-1, ID-2 and META-4.

--- middle

# Introduction

PAMP has no account directory. A device that wants to reach an account
for the first time needs three things: a way to name the account without
learning its identifier, a way to learn where its homes are, and a way to
know that the record it received is the same one every other client sees.
This document provides all three.

The locator is the single source of truth for an account's reachability.
It is signed by the root key, versioned by a monotone counter, and
committed to a key transparency log. The contact token is a public,
rotatable value that resolves to an account through the locator without
revealing the account identifier to anyone who holds the token. DNS
discovery lets a domain advertise a home without the client having to
trust the domain for anything but a pointer.

## Requirements language

{::boilerplate bcp14-tagged}

# Terminology

| Term | Meaning |
|---|---|
| Contact token | A 32-byte public, rotatable value that points at an account. |
| Locator | The signed record mapping an account to its devices, homes and intro key. |
| Locator version | A monotone counter on the locator, incremented on every change. |
| Home entry | One home inside a locator: URL, home public key, bearer profile. |
| Intro key | The long-term hybrid KEM key a stranger uses to start a session. |
| Key transparency log | The append-only, audited log of committed locator records. |
| Witness | A party that co-signs a tree head and holds nothing else. |
| VRF label | A pseudorandom label under which a client looks up a record, hiding which account it asked about. |
| Merge delay | The published window between a record being committed and being mergeable. |
| Forward record | A DNS TXT record that maps a domain to a home root and endpoint. |
| Reverse record | A DNS TXT record that maps a home endpoint back to the domain it serves. |

# Contact token

## What it is

A contact token is 32 bytes. It is derived from the account identifier
and a per-token salt:

```
contact-token = SHA-512("pamp/contact-token/1" || account_id || salt)[0:32]
```

where `account_id` is the 48-byte canonical form and `salt` is 16 random
bytes chosen by the account. The salt is stored in the sync blob and is
never published. The token is public: it may be printed, scanned, sent in
a message, or posted.

## What it does not reveal

A contact token does not contain the account identifier. A party that
holds a token cannot derive the identifier from it without the salt, and
the salt is not on the wire. Two tokens for the same account are
unlinkable unless the account publishes both and a client links them by
timing, which the shaping profile bounds (META-4).

## Rotation and blocking

An account may hold many tokens and rotate them at will. Issuing a new
token costs nothing but a sync-blob update. Revoking a token means
deleting its salt from the sync blob; the token then resolves to nothing.
Blocking a correspondent is done by revoking the token it holds, which
reveals nothing about the account to that correspondent.

## Resolution

A client that holds a contact token resolves it to an account by asking a
home for the locator whose VRF label matches the token. The home learns
only the label, not the token, and the label is pseudorandom under the
VRF (Section 4). The client then verifies the locator against the key
transparency log before it trusts the account identifier inside it.

# Locator record

## Schema

A locator record is a CBOR map with the following fields. The CDDL is in
`cddl/locator.cddl` in the `pamp-spec` repository and wins on any
disagreement.

```
locator-record = {
  1 => account-id,           ; 48-byte canonical account identifier
  2 => locator-version,      ; monotone counter
  3 => [1* device-id],       ; current devices
  4 => [1* home-entry],      ; homes, exactly two in normal operation
  5 => intro-key,            ; hybrid KEM public key
  6 => contact-token,        ; a current contact token (rotatable)
  7 => unix-seconds,         ; issued at, bucketed by the profile
  8 => hybrid-sig,           ; root signature
  9 => kt-proof,             ; key transparency proof
}
```

`home-entry` is:

```
home-entry = {
  1 => tstr,                 ; home URL or hint
  2 => bytes,                ; home public key
  3 => bearer-profile-id,    ; preferred bearer profile (0..15)
}
```

`intro-key` is the hybrid KEM public key: an X448 public key (56 bytes)
concatenated with an ML-KEM-1024 public key (1568 bytes), 1624 bytes in
total. The KEM combiner is the one in the core document.

## Signing

The locator is signed by the root key with the hybrid signature scheme:
Ed448 plus ML-DSA-87, combined as a composite signature under the
PAMP COSE profile (see the core document and RFC 10073). The signature
covers the canonical CBOR encoding of fields 1 through 7, with field 9
(the KT proof) excluded, because the proof is added by the log operator
and is not part of the signed content.

A device that receives a locator verifies the root signature before it
uses any field. A device that cannot obtain the root public key out of
band cannot verify a locator; it obtains it through pairing.

## Versioning

The locator version is a monotone counter scoped to the account. A
client accepts a locator only if its version is greater than any version
it has seen for that account. A stale or equal version is rejected with
no further processing. This is what stops a home from serving an old
record (ID-1).

## Homes, exactly two

An account has two homes in normal operation. Setup may start with one;
the client nags until the second exists. A home entry carries the home's
public key, which the client pins on first use and checks on every
subsequent use. A home that presents a different key is treated as a
different home and the client refuses to use it until the locator is
replaced.

## Device list

Field 3 lists the current device identifiers. A device that is not on
the list has no authority: homes refuse its envelopes and rooms remove
it. The list is signed as part of the locator, so a home cannot add or
remove a device without the root key.

## One-time prekey spool

The intro key is long-lived. Forward secrecy for the first message comes
from the one-time prekey spool published alongside the locator: a list
of hybrid KEM public keys, each usable once. The spool is refilled by the
device when it is low. The relay reports the remaining count so the pool
cannot starve silently. If the spool is empty, the sender uses the intro
key alone and the first message has reduced forward secrecy; the client
tells the user.

## Key transparency proof

Field 9 carries the proof that this locator record is in the log and that
the log has not equivocated. Its structure is:

```
kt-proof = {
  1 => uint,                 ; log tree size
  2 => bytes,                ; inclusion proof
  3 => bytes,                ; consistency proof
  4 => bytes,                ; VRF output (label mask)
  5 => [1* bytes],           ; witness signatures (2f+1)
}
```

The proof is checked by the client against a pinned log configuration
before the locator is trusted. A locator without a valid proof is
rejected, even if its root signature is valid.

# Key transparency

## Design

PAMP uses the combined-tree design of draft-ietf-keytrans-protocol-06.
A single tree holds commitments to locator records. Each account's record
is stored under a VRF-derived label, so a log operator cannot tell which
account a lookup is for, and a client can prove that its record is in
the tree without revealing the account.

The tree is append-only. A new locator version produces a new leaf; old
leaves remain for the published merge delay. A client that fetches a
record also fetches the inclusion proof and, when it has seen an older
head, the consistency proof between the two heads.

## Witnesses

A tree head is co-signed by 2f+1 witnesses out of 3f+1. A client that
receives a head checks that at least 2f+1 witness signatures verify
against its pinned witness set. A log operator that equivocates MUST
produce two different heads with valid witness signatures, which requires
colluding with f+1 witnesses. The witness set is pinned in the client at
build time and is updated only through a signed client update.

## In-band gossip

Clients gossip tree heads among themselves inside the encrypted session.
A client that sees a head newer than its own asks the log for the
consistency proof. A client that sees a head older than its own sends the
newer head to its peer. This is the defence against a log operator that
serves one head to one client and a different head to another: the
clients compare heads without trusting the log.

The gossip message is a normal encrypted message with a special content
type `kt-head`. It carries the tree size and the root hash. It does not
carry a proof; the proof is fetched from the log on demand.

## Merge delay

A locator record becomes mergeable only after a published delay, default
24 hours, from the time it was committed. During the delay, a client
that committed a record may withdraw it by committing a newer one. After
the delay, the record is permanent in the log and can only be superseded
by a newer version. The delay is published in the log configuration and
is the same for all accounts.

The merge delay is the defence against a rushed compromise: an attacker
who steals a root key cannot silently replace the locator, because the
old record remains visible for 24 hours and the client can detect the
change.

## VRF labels

The label under which a record is stored is the output of a VRF keyed by
the log's VRF key, evaluated on the account identifier. The VRF key is
published in the log configuration. A client computes the label itself
and checks that the proof it receives matches. Because the VRF is
pseudorandom, a log operator cannot tell which account a lookup is for,
and cannot serve a different record to a different client without the
clients detecting the inconsistency through gossip.

## kt-log-entry

The leaf stored in the tree is:

```
kt-log-entry = {
  1 => account-id,
  2 => locator-version,
  3 => bytes,                ; commitment to the locator record
  4 => unix-seconds,         ; timestamp, bucketed
}
```

The commitment is SHA-512 over the domain label `"pamp/locator-commit/1"`
and the canonical encoding of the locator record excluding the KT proof.
A client that receives a locator recomputes the commitment and checks it
against the leaf.

## Properties

ID-1 (locator binds to root and roster): a locator is bound to the root
key by the hybrid signature and to the roster by the device list it
contains. A home cannot substitute a different device list without
breaking the signature.

ID-2 (key transparency detects equivocation): the combined tree, the
witness co-signing, the in-band gossip and the merge delay together
ensure that a log operator that serves different records to different
clients is detected within one gossip round.

# DNS discovery

## Forward record

A domain that hosts a home publishes a TXT record at `_spt1.<domain>`:

```
v=spt1 root=<server-id> endpoint=https://<host>
```

where `server-id` is the home's pinned public key identifier and `endpoint`
is the home's URL. A client that adds a home by domain fetches this
record, extracts the endpoint and the root, and pins the root on first
use. The record is a pointer only: it does not authenticate the home
beyond the pinned key.

## Reverse record

A home publishes a TXT record at `_spt1.<home-host>`:

```
v=spt1 root=<server-id> serves=<domain>
```

which states that the home serves the domain. A client that resolves a
home by endpoint checks the reverse record and refuses the home if the
reverse record does not match the forward record's root. This is the
defence against a home that claims to serve a domain it does not.

## No first contact over LoRa

DNS discovery requires a network. A LoRa-only device cannot discover a
home this way and MUST be paired with a home hint already in its locator.
This is a stated limit, not a bug.

## Re-resolution

A client that already trusts a home re-runs discovery on descriptor
refresh. It updates the home's URL only if the forward record's root
equals the pinned root. It never downgrades on a lookup failure. This
lets a home move endpoints without breaking existing clients.

# Properties carried by this document

| ID | Property | Status in this draft |
|---|---|---|
| ID-1 | Locator binds to root and roster | target |
| ID-2 | Key transparency detects equivocation | target |
| META-4 | Contact graph not disclosed | target |

"target" means the statement exists and the artifact does not.

# Security considerations

**A stolen root key can replace the locator.** The merge delay limits
the damage to a 24-hour window, and gossip detects the change, but the
account MUST be recovered from the phrase. The protocol does not promise
to prevent a compromise of the root key; it promises to make it visible.

**A home can serve a stale locator.** Version monotonicity stops an
older version from being accepted, but a home can withhold a newer one.
The client detects withholding through gossip and through the two-home
redundancy.

**A log operator can equivocate.** The witness co-signing and the gossip
rule are the defence. An operator that colludes with more than f
witnesses can equivocate undetected; the witness set size is chosen so
that this requires a large collusion.

**DNS is not authenticated.** The forward and reverse records are
pointers. Authentication comes from the pinned home key, not from DNS.
A client that trusts DNS without pinning is broken.

# Privacy considerations

**The contact graph is not disclosed.** A home sees mailbox tokens and
envelope sizes. It does not see which account a token belongs to, which
contact token resolved to which account, or who is talking to whom. The
VRF label hides the account from the log operator. The contact token is
rotatable and unlinkable.

**The log sees commitments, not records.** A log operator holds
commitments to locator records, not the records themselves. It cannot
read a locator from the log. It can see the size of the tree and the
timing of commits, which is metadata about activity, not about content.

**Gossip leaks head sizes.** A gossip message carries the tree size and
root hash. A peer learns that the sender has seen a head of that size,
which is a weak signal about the sender's activity level. The shaping
profile may batch gossip messages to bound this.

# IANA considerations

This document asks for:

- the `pamp:` URI scheme, for contact tokens, pairing codes and locator
  hints, as described in the architecture document;
- the key-transparency head content type `kt-head` (value 17), used for
  in-band gossip of tree heads;
- a registry of PAMP key transparency log modes, with the combined-tree
  mode as the initial entry;
- the DNS TXT record formats above to be documented in the PAMP
  registry section.

# Implementation status

The reference implementation is the `pamp` crate. The locator and the key transparency log are
the second components to build, after the core, because every other
document depends on them.

# References

## Normative references

- {{RFC2119}}, {{RFC8174}}: requirement language.
- {{RFC8949}}: deterministic CBOR.
- {{RFC5869}}: HKDF.
- {{RFC7748}}: X448.
- {{RFC8032}}: Ed448.
- {{FIPS203}}, {{FIPS204}}: ML-KEM and ML-DSA.

## Informative references

- {{I-D.ietf-keytrans-protocol}} and {{I-D.ietf-keytrans-architecture}}:
  key transparency.
- {{RFC9420}}: MLS, for the comparison of room membership hiding.
- {{RFC6973}}: privacy considerations.
- {{RFC3552}}: security considerations.
- {{RFC7942}}: implementation status.

--- back

# Appendix A. CDDL module

The normative schema is `cddl/locator.cddl` in the `pamp-spec`
repository. The types in this document are the human-readable form; the
CDDL wins on any disagreement.

# Appendix B. Constants

| Constant | Value |
|---|---|
| Account identifier (canonical) | 48 bytes |
| Account commitment | 32 bytes |
| Contact token | 32 bytes |
| Device identifier | 16 bytes |
| Intro key | 1624 bytes (56 + 1568) |
| Default merge delay | 24 hours |
| Witness threshold | 2f+1 of 3f+1 |
| Default homes | 2 |
| Skipped-key window | 1000 keys, 7 days |