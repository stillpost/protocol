---
title: "Private Asynchronous Messaging Protocol (PAMP): Threshold Custody"
abbrev: "PAMP Custody"
docname: draft-stillpost-pamp-threshold-00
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
    email: "raj@isworking.dev"
normative:
  RFC8949:
informative:
  RFC3552:
  RFC6973:
  RFC7942:
--- abstract

This document defines optional threshold custody for the Private
Asynchronous Messaging Protocol (PAMP), in two directions. Root
custody: the recovery phrase entropy is split into n shards so that no
single custodian, however coerced, can restore an account. Home
custody: a home's signing key is generated in shares and never stored
whole, so no single seized operator can forge a receipt, sign a
seizure disclosure, or keep a canary alive. Losing custodians degrades
a home to a visible outage, which
clients detect through the canary and answer with migration, while
forgery remains impossible below the threshold. Both modes carry
their honest limits, and both are profile choices, not requirements.

--- middle

# Introduction

The hostile-middle doctrine of the architecture document prices in a
coerced operator: the canary makes compulsion visible and migration
restores service. It does not price in a coerced person. Two persons
matter in this protocol, and no existing messenger specifies custody
for either:

1. **The custodian of the recovery phrase.** Whoever holds the words
   that derive the root key holds the account. A custodial deployment
   (a military unit, a newsroom, an embassy) cannot accept that one
   captured person is the account.

2. **The operator of a home.** Whoever holds the home signing key can
   forge receipts, sign a false disclosure, or keep a canary alive
   under compulsion. A home run by one person makes that person the
   direct target of coercion.

Threshold custody removes both single points, with the same primitive
both times: the secret is generated, split and never assembled except
in a stated window for a stated act. The failure modes are asymmetric
by design. Below the threshold, nothing can be forged and the outage
is visible through the existing canary machinery. At or above the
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
split with Shamir secret sharing into n shards, and each shard is
presented to its custodian as its own BIP-39 phrase. A single shard is
information-theoretically empty: it reveals nothing about the entropy
beyond its length.

~~~
root-custody = {
  1: uint,   ; t
  2: uint,   ; n
  3: bstr,   ; commitment to the shard set, domain pamp/custody/1
  4: bstr,   ; root key commitment, as in the identity document
}
~~~

The custody declaration is signed by the root key over its
deterministic CBOR {{RFC8949}} encoding and carried in the
roster. Every current device can see that the account is under
threshold custody and what (t, n) is; no device can see the shards.

## Assembly

The root key exists only inside the recovery path, as the identity
document already states. With custody, the recovery path begins with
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

## Honest limits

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
composite Ed448 plus ML-DSA-87 suite of the core document) into n
shards at creation. The whole key is never written to disk and never
held by any single operator. The home's custody declaration is
published in the key transparency log beside the home key, so every
client can see the home's custody posture: (t, n) and a commitment to
the custodian set.

~~~
home-custody = {
  1: uint,   ; t
  2: uint,   ; n
  3: bstr,   ; commitment to the custodian set (pamp/custody/1)
  4: bstr,   ; home key commitment
}
~~~

## Assembly windows

The assembled key exists in one process for a stated window. Two
windows are defined:

- **Signing window**: short, per batch of receipts. The profile states
  the batch cadence; the reference posture is minutes.
- **Canary window**: per canary bucket. The canary is assembled and
  signed, then discarded.

An implementation MAY keep the key assembled continuously; the
declaration MUST say so, because a continuously assembled key
nullifies this document's home-custody guarantees and clients reading
the declaration can see it.

## The safety inversion

Threshold home custody is worth specifying for its failure shape:

- Seizure of fewer than t custodians cannot produce a valid receipt, a
  seizure disclosure, or a canary. The canary gap appears, exactly as
  CANARY-1 defines it, and clients migrate. Below the threshold, the
  failure is the outage itself: nothing can be forged.
- Loss of custodians below t, for any reason (seizure, death,
  defection) produces the same visible outage. Availability degrades
  to zero for signing while the sealed mailboxes and their envelopes
  remain inert ciphertext, as the relay document's seizure inventory
  states.

An adversary who wants a home to keep forging quietly must assemble t
custodians and keep doing so while every pinned client watches the
canary chain. Sustained, coordinated compulsion at scale is a different
class of attack from coercing one operator, and this document treats
it as such: coercion below t is useless, and the scale attack above
it is visible.

## Honest limits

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

Threshold custody narrows coercion, and its honest limits are the
complement: assembly windows, t-collusion, and shard ceremony are all
outside what a protocol can enforce. What the protocol does enforce
is the failure shape: below t, forgery is impossible and the outage is
visible; above t, the adversary holds a key whose every use lands in
signed artifacts (receipts, disclosures, canaries) that witnesses,
gossip and pinned clients can all check. The Shamir split is
information-theoretically sound; the assembly discipline is an
implementation invariant of the same class as DEV-2, and it is tested
the same way.

# Privacy considerations

This section follows {{RFC6973}}.

A custody declaration is public posture information: (t, n) and a
commitment, published through the transparency log for homes and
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
and root derivation of the devices and identity documents, the
composite home key of the core document, the canary of the relay
document, and the transparency log's publishing machinery for the
declarations.

--- back

# Appendix A. CDDL module

The normative schema is `cddl/custody.cddl` in the `pamp-spec` directory,
checked together with the other modules. The types in this document
are the human-readable form; the CDDL wins on any disagreement.
