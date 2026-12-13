---
title: "Private Asynchronous Messaging Protocol (PAMP): Threshold Custody"
abbrev: "PAMP Custody"
docname: draft-malakar-pamp-threshold-00
category: info
submissiontype: independent
ipr: trust200902
area: "Applications and Real-Time"
workgroup: "Independent Submission"
keyword:
  - messaging
  - post-quantum
  - custody
  - coercion
date: 2026-12-13
author:
    name: Rajdeep Malakar
    organization: Stillpost
    email: "raj@stillpost.dev"
normative:
  RFC8949:
informative:
  RFC3552:
  RFC6973:
  RFC7942:
  SHAMIR:
    title: "How to Share a Secret"
    author:
      - name: Adi Shamir
    date: 1979-11
    seriesinfo:
      "Communications of the ACM": "22(11), 612-613"
  BIP39:
    title: "Mnemonic code for generating deterministic keys"
    author:
      - name: Marek Palatinus
      - name: Pavol Rusnak
      - name: Aaron Voisine
      - name: Sean Bowe
    date: 2013-09
    seriesinfo:
      "Bitcoin Improvement Proposal": "39"
--- abstract

This document defines optional threshold custody for the Private
Asynchronous Messaging Protocol (PAMP), in two directions. Root
custody: the recovery phrase entropy is split into n shards so that no
single custodian, however coerced, can restore an account. Home
custody: a home's signing key is split into shares at creation and not
stored whole afterwards, so no single seized operator can forge a
receipt, sign a seizure disclosure, or keep a canary alive. Losing
custodians degrades a home to a visible outage, which clients detect
through the canary and answer with migration. Both modes have stated
limits, and both are profile choices, not requirements.

--- middle

# Introduction

The threat model of the architecture document assumes every
intermediary may be coerced: the canary makes compulsion of an
operator visible and migration restores service. It does not address a
coerced person. Two persons matter in this protocol:

1. **The custodian of the recovery phrase.** Whoever holds the words
   that derive the root key holds the account. A custodial deployment
   (a military unit, a newsroom, an embassy) cannot accept that one
   captured person is the account.

2. **The operator of a home.** Whoever holds the home signing key can
   forge receipts, sign a false disclosure, or keep a canary alive
   under compulsion. A home run by one person makes that person the
   direct target of coercion.

Threshold custody removes both single points, with the same primitive
both times: the secret is generated once, split, erased, and never
assembled again except in a stated window for a stated act. The
failure modes are asymmetric by design. Below the threshold, and
assuming no live compromise of an assembling process, nothing can be
forged and the outage is visible through the existing canary
machinery. At or above the
threshold, the adversary has the key (the same boundary any
t-collusion has), and the profile's job is to make that collusion the
hardest attack on the identity.

## Requirements language

{::boilerplate bcp14-tagged}

# Terminology

| Term | Meaning |
|---|---|
| Custodian | A holder of one shard. |
| Shard | One Shamir share of a secret. |
| Threshold | The pair (t, n): t of n custodians assemble the secret. |
| Assembly window | The stated period in which the assembled secret exists. |
| Custody declaration | The published (t, n) and custodian commitments. |

# Root custody

## Splitting

At setup, with threshold custody chosen, the 256-bit phrase entropy is
split with Shamir secret sharing {{SHAMIR}} over GF(256), byte by byte,
into n shards, with 2 <= t <= n <= 255. A shard is a share index from 1
to n and 32 share bytes. Each shard is presented to its custodian as a
24-word BIP-39 {{BIP39}} phrase of its 32 share bytes, together with its
share index, written as a decimal number, which the custodian keeps
with it and enters again at assembly. A single shard reveals
nothing about the entropy. The declaration below publishes a
commitment to the shard set, which is only computationally hiding, so
against an adversary who also holds the declaration the guarantee is
computational.

~~~
root-custody = {
  1: uint,   ; t
  2: uint,   ; n
  3: bstr,   ; commitment to the shard set, domain pamp/custody/shards/1
  4: bstr,   ; root key commitment
  5: bstr,   ; root signature over fields 1 to 4
}
~~~

The commitments are:

~~~
shard-set   = SHA-512("pamp/custody/shards/1"
                || encode([* [index, SHA-512(shard)]]))
root-commit = SHA-512("pamp/custody/root/1" || encode(bstr(root-pk)))
~~~

where the array lists the shards in index order, `SHA-512(shard)` is
taken over the share bytes only (the index is listed beside it), and `encode` is
deterministic CBOR {{RFC8949}}. Field 5 is the root key's signature over
the deterministic CBOR encoding of fields 1 to 4. The declaration is
carried in the roster, as its optional field 7. Every current device can see that the account is under
threshold custody and what (t, n) is; no device can see the shards.

## Assembly

The root key exists only inside the recovery path, as the devices
document states. With custody, the recovery path begins with
assembly: t custodians contribute shards, the recovering device
reconstructs the entropy in memory, derives the root key, performs the
act it assembled for, and discards both. DEV-2 is unchanged in
substance: no device ever stores the root key, and no person ever
holds the words alone.

## Emergency actions

A roster action that requires the root key (issuing a roster when no
current device exists, or a phrase-derived locator update) requires
assembly. The veto window and the staged-update rules of the locator
document apply unchanged to the result; threshold custody changes who
can act, not what an action can do.

## Limits

- At assembly, the full entropy exists in one process. A live
  compromise of that process during the window is the compromise of
  the account. The window is minutes and the act is deliberate.
- t custodians acting together are the account. That is the design,
  not a leak; the profile exists to choose custodians so that t
  collusion is the hardest attack on the identity.
- Lost shards reduce availability of recovery, not security: below t
  surviving shards, the account cannot be restored from custody at
  all, which is the correct way for a threshold to fail.

# Home custody

## Splitting

A home under threshold custody generates its signing key (the
composite Ed448 plus ML-DSA-87 suite of the core document, used as the
home key of the relay document) in a creation ceremony, splits it into
n shards and erases it. This document does not specify distributed
key generation, so the whole key exists once, in the ceremony; after
it, the key is never written to disk and never held by any single
operator. The home's custody declaration is served by the home at `GET
/pamp/v1/home-custody` (relay document), beside its home key, and is
pinned with it, so every client can see the
home's custody posture: (t, n) and a commitment to the custodian set.

~~~
home-custody = {
  1: uint,   ; t
  2: uint,   ; n
  3: bstr,   ; custodian set commitment, pamp/custody/custodians/1
  4: bstr,   ; home key commitment
  5: bool,   ; key kept assembled continuously
  6: bstr,   ; home signature over fields 1 to 5
}
~~~

`custodians = SHA-512("pamp/custody/custodians/1" || encode([* [index,
SHA-512(shard)]]))`, over the home key's shards in index order as for
root custody (custodians hold shards and no keys of their own), and `home-commit =
SHA-512("pamp/custody/home/1" || encode(bstr(home-pk)))`.

All fields are the home's own statement. A client can check the
signature on the declaration but cannot verify that the home follows
it.

## Assembly windows

The assembled key exists in one process for a stated window. Two
windows are defined:

- **Signing window**: short, per batch of receipts. The profile states
  the batch cadence; the reference posture is minutes.
- **Canary window**: per canary bucket. The canary is assembled and
  signed, then discarded.

An implementation MAY keep the key assembled continuously; it MUST then
set field 5 of its declaration, because a continuously assembled key
removes this document's home-custody guarantees. The field is
self-declared and cannot be verified.

## Failure behaviour

Threshold home custody is specified for its failure behaviour:

- Seizure of fewer than t custodians cannot produce a valid receipt, a
  seizure disclosure, or a canary. The canary gap appears, exactly as
  CANARY-1 defines it, and clients migrate. Below the threshold, the
  failure is the outage itself: nothing can be forged, unless an
assembling process was compromised during a window.
- Loss of custodians below t, for any reason (seizure, death,
  defection) produces the same visible outage. Availability degrades
  to zero for signing while the sealed mailboxes and their envelopes
  remain inert ciphertext, as the relay document's seizure inventory
  states.

An adversary who wants a home to keep signing must assemble t
custodians and keep doing so. Above t, its signatures are valid and
look like normal operation; nothing in the protocol makes them
visible. The defence above t is the choice and dispersal of
custodians, not detection.

## Limits

- During a signing or canary window, the assembled key exists in one
  process. Live compromise of that process in the window is full key
  compromise. Windows are short and stated.
- t colluding custodians hold the home's identity. The profile's job
  is dispersal (geographies, institutions, jurisdictions), the same
  discipline the witness set already requires of the transparency
  log.
- Shard transport and ceremony are out of protocol scope: shards move
  out of band and are treated as top-level secrets. A shard handed to
  a custodian is a trust act the declaration can commit to but not
  verify.

# Profiles

Threshold custody is off by default: a single custodian holds the
phrase, a single operator holds the home key, and every guarantee of
the rest of the document set applies unchanged. The custodial profile
of this document sets both: root 2-of-3, home 2-of-3, custodians
dispersed by the deployment's own rules. A deployment with harder
adversaries raises n and t together; the declaration carries the
choice and the client carries no assumption about it.

# Properties carried by this document

| ID | Property | Status in this draft |
|---|---|---|
| CUST-1 | A shard alone is information-theoretically empty; the assembled secret exists only inside a stated window | target |
| CUST-2 | Seizure of fewer than t home custodians cannot forge a receipt, a disclosure or a canary, and the gap is visible per CANARY-1 | target |

"target" means the statement exists and the artifact does not.

# Security considerations

This section follows {{RFC3552}}.

Threshold custody narrows coercion. Its limits are the complement:
assembly windows, t-collusion, the creation ceremony and shard
transport are all outside what a protocol can enforce. What the
protocol provides is the failure behaviour: below t, and without a
live compromise of an assembling process, forgery is impossible and
the outage is visible; above t, the adversary holds the key, and its
signatures are indistinguishable from the home's. The Shamir split
hides the secret from fewer than t shards unconditionally; the
assembly discipline is an implementation invariant of the same class
as DEV-2, and is to be tested the same way once an implementation
exists.

# Privacy considerations

This section follows {{RFC6973}}.

A custody declaration is public posture information: (t, n) and a
commitment, served by the home beside its home key for homes and
carried in the root-signed roster for accounts. It names no custodian
(the commitment is opaque), and it tells an adversary only that
coercion has a threshold. An account or home that wants no posture
disclosed keeps the default profile and publishes nothing.

# IANA considerations

This document requires no IANA actions.

# Implementation status

This section follows {{RFC7942}}.

No implementation exists. Threshold custody is target status. The
primitives it assembles are existing definitions: the recovery phrase
and root derivation of the core and devices documents, the composite
home key of the relay document, and the canary of the relay document.

--- back

# Appendix A. CDDL module

An informative CDDL copy of these types is `cddl/custody.cddl` in the `pamp-spec` directory,
checked together with the other modules. On any disagreement between
the module and this document, this document is authoritative and the
module is a defect.
