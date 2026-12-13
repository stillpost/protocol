---
title: "Private Asynchronous Messaging Protocol (PAMP): Performance"
abbrev: "PAMP Performance"
docname: draft-malakar-pamp-performance-00
category: info
submissiontype: independent
ipr: trust200902
area: "Applications and Real-Time"
workgroup: "Independent Submission"
keyword:
  - messaging
  - post-quantum
  - performance
date: 2026-12-13
author:
    name: Rajdeep Malakar
    organization: Stillpost
    email: "raj@stillpost.dev"
normative:
  RFC8949:
informative:
  RFC5510:
  RFC8032:
  RFC7748:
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
  RFC3552:
  RFC6973:
  RFC7942:
--- abstract

The guarantees of the Private Asynchronous Messaging Protocol (PAMP)
cost bytes and cycles: hybrid post-quantum wraps, padded envelopes,
two-home delivery, cover traffic and proof chains all cost the
protocol's users. This document lists those costs and reduces the ones
that buy nothing. One
rule governs every mechanism here: no mechanism may weaken any row of
the security property catalogue. A mechanism that trades a property
away is rejected regardless of its gain. Four performance properties
join the catalogue as normative, measurable rows.

--- middle

# Introduction

A protocol built against a hostile middle has costs in every operation.
Most are deliberate, but not all of them buy something. This document splits the costs into two classes:

- **Design costs** buy rows of the property catalogue. Shaping buckets
  buy META-3. Cover mailboxes and fetch cadence buy META-3 and
  META-4. Two-home deposits buy AVAIL-1. Onion layers buy the path
  privacy of the onion document. These costs are left alone and named
  in the inventory below, so no implementer "optimizes" away a
  property by accident.
- **Waste costs** buy nothing. Verifying every envelope at fetch
  instead of at open, catching up a transparency log through a chain
  of proofs, retransmitting a whole envelope because a few fragments
  were lost, sealing attachment chunks one at a time: none of these
  protects anything. This document removes these costs.

Every mechanism in this document carries a note naming the catalogue
rows it must not disturb, and the verification program treats that
note as a test obligation: a performance change that breaks a
property row is a defect, not a tuning choice.

## Requirements language

{::boilerplate bcp14-tagged}

# Terminology

| Term | Meaning |
|---|---|
| Design cost | A cost that buys a property row; named, not removed. |
| Waste cost | A cost that buys nothing; removed by this document. |
| Hedged fetch | A fetch issued to both homes at once, rendered from the first answer, completed at both. |
| Checkpoint | A witness-signed snapshot of the transparency log. |
| Erasure symbol | One fragment of an erasure-coded envelope. |

# The cost inventory

Per-operation costs of the protocol as specified:

| Mechanism | Per-operation cost | Class |
|---|---|---|
| Hybrid KEM wrap (ML-KEM-1024 {{FIPS203}} + X448 {{RFC7748}}) | ~1.7 KB per ciphertext | design |
| Epoch-tree commit | log2(n) wraps in a full tree, ~14 KB at 256 members | design |
| Signed receipt (ML-DSA-87 {{FIPS204}} + Ed448) | ~4.7 KB per deposit | design; verification partly batchable |
| Locator catch-up | one consistency proof per missed window | waste above one window |
| Two-home deposit | double upload | design (AVAIL-1) |
| Fetch cadence and cover mailboxes | scheduled traffic volume | design (META-3, META-4) |
| Onion layer | ~1.7 KB per hop, profile-chosen | design |
| Bucket padding | fill to the size class | design (META-3) |
| Fetch-time verification | MAC chain walk for every envelope at fetch | waste |
| Lossy-bearer retransmission | whole envelope on any fragment loss | waste |
| Serial attachment sealing | one chunk at a time | waste |
| Per-operation round trip | one channel exchange per operation | waste |

# Mechanisms

## Lazy verification

An envelope fetched from a home is stored sealed and is verified when
its conversation is opened, not when it is fetched. A fetch of any
size therefore costs storage, not a MAC chain walk per envelope, and
the time to open a conversation is independent of the size of the
inbox. Does not disturb: CONF-1 and AUTH-1 are unchanged because the
envelope stays sealed until open; REPL-1 is unchanged because the
replay check runs at open against the same window. The scope of a
corrupt envelope is that envelope alone, found at open. The one bound
is the skipped-key window of the core document (1000 keys, 7 days),
which discards keys by age and count whether or not a conversation was
opened. A client therefore opens at fetch, as an exception, every
envelope whose key the window would otherwise discard before the
conversation is opened, and stores its plaintext under its local
storage key. Keys are not kept longer than the window allows, so FS-1
is unchanged; the exception is bounded by the window.
PERF-1 is the measurable statement.

## Hedged fetches

Availability machinery already pays for two homes: a sender deposits
to both, and a recipient polls both. The client therefore issues both
fetches at once and renders from the first answer, but completes both:
the slower answer is still read and compared, because AVAIL-2 and
DELAY-1 need each home's view, and a deposit may be held at one home
only. The time to first render drops to that of the faster home. Does not
disturb: both homes already see the deposits and the fetches
(AVAIL-1); nothing new is observable, and the fetch cadence of the
shaping document still governs when the pair is issued.

## Batch receipt verification

The Ed448 halves of composite receipts verify in batches:
random-coefficient batching checks N Ed448 ({{RFC8032}}) signatures at
a total cost below that of N individual verifications. ML-DSA-87 has no such batch
verification, so its halves are verified one by one; the saving is the
Ed448 share of the cost.
A batch failure falls back to individual verification, and any
individual failure is a loud refusal under AVAIL-2, exactly as before.
Does not disturb: forgery resistance is unchanged under the batch
relation; the fallback closes the standard batching slack. PERF-3 is
the measurable statement.

## Checkpointed transparency

The witnesses of the transparency log co-sign a checkpoint per merge
window: the current tree head plus the window index. A client whose
head is inside the last window catches up by fetching one checkpoint
and one inclusion proof instead of a chain of consistency proofs.
Amortized catch-up is constant. Does not disturb: a checkpoint
carries the same 2f+1 witness signatures as a head (ID-2), and a
forged checkpoint fails the same way a forged head does.

## Parallel attachment pipelines

Attachment chunks are sealed and opened independently by construction.
A profile MUST permit N-way parallel chunk work, with N a profile
constant. Does not disturb: per-chunk authentication is unchanged;
parallelism changes scheduling, not cryptography.

## Frame multiplexing

A direct-channel frame MAY carry, in its field 3, a CBOR {{RFC8949}}
array of up to m operation bodies instead of one, with m a profile
constant. The home processes them in array order and answers with an
array of results in the same order. One round trip then moves a window
of deposits and fetches instead of one operation.
Does not disturb: each body is the same operation the relay document
defines; multiplexing changes framing only.

## Erasure-coded bearers

An envelope fragmented for a store-and-forward bearer is erasure-coded
first: the fragments become n symbols, of which any k reconstruct the
envelope. A lossy bearer retransmits the missing symbols, not the
envelope. The code is the Reed-Solomon code over GF(2^m) of
{{RFC5510}} with m = 8, which fixes the generator matrix, the symbol
layout and the padding of the last source symbol: n <= 255 encoding
symbols, the first k of which are the envelope in order, each one
fragment payload of the bearer and tagged with its index. The transfer
length (the envelope's padded length) and the symbol length travel
with every symbol, as that document's object transmission information. Does not disturb: the code runs over sealed bytes
and adds no trust; the bearer profile gains two constants, n and k.
PERF-4 is the measurable statement. The BLE and LoRa bindings of this
revision fragment without erasure coding; adopting it is a target for
their next revision.

# What is deliberately not optimized

| Cost | The row it buys |
|---|---|
| Bucket padding | META-3 |
| Cover mailboxes and fetch cadence | META-3, META-4 |
| Two-home deposits | AVAIL-1 |
| Onion layers | The onion document's path privacy |
| Composite signatures on long-lived records | ID-1, ID-2, AVAIL-2 |
| The seizure inventory's storage discipline | SEIZ-1 |

A profile MAY lower any budget, and the row it lowers is named in the
profile. A client that removes a budget silently is out of profile.

# Properties carried by this document

| ID | Property | Status in this draft |
|---|---|---|
| PERF-1 | Inbox load: first-message render after a fetch is O(1) in session state (lazy verification) | target |
| PERF-2 | Locator catch-up is amortized O(1) via witness-signed checkpoints | target |
| PERF-3 | N composite receipts: Ed448 halves batch-verified below N single verifications, ML-DSA-87 halves individually, with fallback | target |
| PERF-4 | A fragmented envelope survives the loss of any n-k erasure symbols | target |

"target" means the statement exists and the artifact does not.

# Security considerations

This section follows {{RFC3552}}.

The security statement of this document is its rule: a performance
mechanism that weakens any row of the catalogue is a defect. Each
mechanism above names the rows it must not disturb, and the
verification program of the properties document turns those names into
test obligations. Lazy verification narrows the failure scope of a
corrupt envelope to that envelope, at open. Batch verification falls
back to individual verification on any failure. Checkpoints trust
exactly what heads trust: 2f+1 witnesses. Erasure coding runs over
sealed bytes.

# Privacy considerations

This section follows {{RFC6973}}.

No mechanism here changes what any intermediary observes. Hedged
fetches hit homes that already see the fetches; multiplexing stays
inside the channel; erasure symbols are fragments of already-sealed
envelopes; the budgets of the shaping document are untouched, and the
inventory table says which costs buy which privacy rows.

# IANA considerations

This document requires no IANA actions.

# Implementation status

This section follows {{RFC7942}}.

No implementation exists. The mechanisms are target status. Of the
primitives they reuse, the direct channel is the direct document, the
checkpoints are the transparency machinery of the locator document,
and the erasure code uses the same field as the Stillcode codec.
