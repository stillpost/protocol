---
title: "Private Asynchronous Messaging Protocol (PAMP): the Epoch Tree"
abbrev: "PAMP Groups"
docname: draft-malakar-pamp-groups-00
category: info
submissiontype: independent
ipr: trust200902
area: "Applications and Real-Time"
workgroup: "Independent Submission"
keyword:
  - messaging
  - post-quantum
  - groups
  - deniability
date: 2026-12-13
author:
    name: Rajdeep Malakar
    organization: Stillpost
    email: "raj@stillpost.dev"
normative:
  RFC5869:
  RFC8949:
informative:
  I-D.ietf-mls-pq-ciphersuites:
  RFC3552:
  RFC6973:
  RFC7942:
  RFC9420:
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
--- abstract

This document defines the native group key agreement of the Private
Asynchronous Messaging Protocol (PAMP): the epoch tree. Members occupy
the leaves of a padded binary tree whose every node holds a hybrid
post-quantum key pair; a commit rotates a member's path with a ladder
of hashed secrets, delivers it with hybrid KEM wraps to the copath (one
per level in a full tree), and
derives the epoch secret at the root. Commits authenticate under the
room's profile (a composite signature, or a deniable epoch MAC), and the
delivery service stores the tree as opaque, shaped blobs. MLS remains as an interop profile with
a mapping and a bridge: deployed MLS clients can join a bridged room
and get MLS semantics, which is less than PAMP semantics. The native
tree is normative; MLS is not the foundation.

--- middle

# Introduction

The rooms document defines what a room is, its two protection profiles
(signed, and MAC-only with a collective and a bounded mode) and its
channels, and defers the group machinery to this document.

Three things were inherited with MLS that PAMP pays for:

1. **HPKE-shaped path updates.** Stock TreeKEM wraps path secrets with
   classical Diffie-Hellman HPKE. Post-quantum MLS suites are still
   being specified {{I-D.ietf-mls-pq-ciphersuites}}, and this protocol
   does not want its group security to depend on which suite a room
   selects.
2. **Signature-shaped commits.** MLS commits are signed, so the
   MAC-only deniable room profile reads as a fight against the commit
   machinery rather than a first-class mode.
3. **A ciphersuite choice.** An MLS profile as strong as the rest of
   the protocol needs a private-use suite, which deployed MLS clients
   do not implement.

The epoch tree keeps the logarithmic update structure, the most
analyzed part of MLS, and defines the rest natively:

- every node key pair is the protocol's own hybrid KEM, ML-KEM-1024
  {{FIPS203}} plus X448 {{RFC7748}} under the core document's combiner,
  so a path update is post-quantum by construction, not by suite
  selection;
- commits authenticate under the room's profile: a composite signature
  (Ed448 {{RFC8032}} plus ML-DSA-87 {{FIPS204}}) in the signed profile,
  or a deniable epoch MAC in the MAC-only profile, each native to the
  commit;
- the tree the delivery service stores is opaque, encrypted and padded
  to the room's size bucket, so group state has a shape and the shape
  is the message shape.

The research risk stated in the rooms document carries over: the
MAC-only profile lets any member forge a commit any member could
honestly have proposed. The bounded mode bounds message forgery, not
commit forgery.
No row here is claimed proved; every property is target status.

## Requirements language

{::boilerplate bcp14-tagged}

# Terminology

| Term | Meaning |
|---|---|
| Epoch tree | The padded binary tree of member key pairs defined here. |
| Direct path | The nodes from a leaf to the root, inclusive. |
| Copath | The sibling subtree roots adjacent to a member's direct path. |
| Path secret | The per-node secret from which a node key pair is derived. |
| Commit | A member's update: new path secrets, wraps, roster version. |
| Epoch secret | The root-derived secret of one epoch. |
| Sender-epoch key | A per-sender key published once per epoch (bounded mode). |

# The tree

## Shape

A room with n members has a left-balanced binary tree with n leaves
and a size padded to the next power of two, up to the room's size
bucket. Padding is the membership privacy of the rooms document made
concrete: the tree shape publishes cardinality only to the bucket, and
the delivery service stores even the padding as opaque blobs.

## Node key pairs

Every node holds a hybrid KEM key pair. The private half is held by
the members of the subtree rooted at that node; the public half is
stored with the node. A node key pair is always derived from a path
secret, never chosen directly, so that one decapsulation is enough to
climb a whole path:

~~~
path-secret[v] = HKDF-Expand(
    HKDF-Extract(room-id || epoch, path-secret[child(v)]),
    "pamp/tree/1" || node-index(v), 64)
node-keypair[v] = DeriveKeypair(path-secret[v])
~~~

`DeriveKeypair(s)` returns the hybrid KEM key pair of the core
document: the ML-KEM-1024 key pair is generated deterministically from
the 64-byte seed `HKDF-Expand(s, "pamp/tree/kem/1", 64)` (the `d || z`
seed of {{FIPS203}}), and the X448 private key is
`HKDF-Expand(s, "pamp/tree/x448/1", 56)`. HKDF is {{RFC5869}} with
SHA-512 throughout. A member generates its own leaf secret and
publishes the public half of its leaf key pair, so no other member
learns its leaf secret; every secret above the leaf is a ladder step.
How a new member receives the tree and the current epoch secret when
it is added (the equivalent of an MLS welcome message) is not specified
in this revision.

## Tree hash

Each node's public key is committed into its parent's hash input, and
the root hash chains the roster version and the epoch:

~~~
node-hash[v] = SHA-512("pamp/treehash/1" || node-index(v)
                      || node-public[v]
                      || node-hash[l] || node-hash[r])
root-binding  = SHA-512("pamp/tree/root/1" || room-id || epoch
                        || roster-version || node-hash[root])
~~~

A tree whose hashes do not bind is a forged tree, and a receiver
rejects it before it processes a single wrap. The root binding is the
value a commit carries and every member checks.

# Commits

## The commit map

~~~
tree-commit = {
  1: uint,          ; epoch
  2: uint,          ; committer leaf index
  3: uint,          ; roster version this commit is made against
  4: bstr,          ; root binding after the update
  5: [+ tree-wrap],      ; one per non-blank copath node or
                         ; node of a blank node's resolution
  6: bstr,          ; auth: composite signature or epoch MAC
  7: uint,          ; sequence, the split-brain tie-break
  ? 8: uint,        ; DS takeover: candidate index (rooms document)
}

tree-wrap = {
  1: uint,          ; copath node index the secret is wrapped to
  2: bstr,          ; hybrid KEM ciphertext to that node's public key
  3: bstr,          ; AEAD of the path secret under the KEM secret
}
~~~

## The update

A committer generates a fresh leaf secret and climbs, deriving a new
secret and a new node key pair for each node on its direct path. For
every node above the leaf, it wraps the new path secret to the public
key of the sibling on its copath. Every member of that sibling's
subtree holds the sibling's private half, so every member of that
subtree can unwrap the one secret it needs and derive the rest of its
own path with the ladder above. A copath node may be blank: it holds no
key pair, after a removal or in padding. The committer then wraps to
every node in that node's resolution, its nearest non-blank
descendants, as MLS does. In a full tree one wrap per level reaches the
whole tree; a tree with blank nodes needs more wraps, up to one per
member below a blank node. Each member of a subtree receives only the
secrets on its own path to the root, and the wraps are hybrid KEM
ciphertexts, so the delivery is post-quantum everywhere, not on a
chosen suite.

Receivers unwrap the single wrap addressed to their copath node or a
node of its resolution,
derive their path to the root, check the root binding against the
commit, and only then accept the epoch secret.

## Cost

In a full tree the cost is one hybrid wrap per level; blank nodes add
wraps, as above. With the default KEM a wrap is about 1.7 KiB. For a
full tree:

| Members (padded) | Levels | Path wraps | Commit size |
|---|---|---|---|
| 8 | 3 | 3 | ~5 KiB |
| 64 | 6 | 6 | ~10 KiB |
| 256 | 8 | 8 | ~14 KiB |
| 1024 | 10 | 10 | ~17 KiB |

A room on a constrained bearer uses a small tree or the rooms
document's channel mode; the tree profile is part of the room's
metadata and the rooms document states the choice at creation.

# The epoch key schedule

The root secret of an epoch becomes one secret with named children:

~~~
epoch-secret = HKDF-Expand(
    HKDF-Extract(room-id || epoch, path-secret[root]),
    "pamp/epoch/1", 64)
K_aead      = HKDF-Expand(epoch-secret, "pamp/epoch/aead/1",     32)
K_room_mac  = HKDF-Expand(epoch-secret, "pamp/epoch/mac/1",      32)
K_member    = HKDF-Expand(epoch-secret, "pamp/epoch/member/1",   32)
K_exporter  = HKDF-Expand(epoch-secret, "pamp/epoch/exporter/1", 64)
~~~

`K_aead` seeds the room's application AEAD; `K_room_mac` is the group MAC
key of the MAC-only profile; `K_member` keys the encrypted member list
that the delivery service stores as an opaque blob, which is how
membership stays hidden from it (rooms document); `K_exporter` is the
only surface a room ever exports, under the label `pamp/room/1`, and
the calls document draws its media keys from it under `pamp/call/1`. Every child is domain-separated and none is ever used outside its
label.

A key exported from a room is

~~~
K_export = HKDF-Expand(K_exporter, label || context, L)
~~~

with the label `pamp/room/1` for generic exports and `pamp/call/1` for
call keys, whose context is the room identifier and whose length is 64
(calls document).

# Authentication profiles

A room uses one of the rooms document's two profiles, recorded at room
creation:

1. **Signed.** The committer signs the deterministic CBOR {{RFC8949}}
   encoding of the commit with its composite key. Group management is
   attributable and not deniable.
2. **MAC-only.** The commit carries a truncated HMAC under `K_room_mac`.
   Any member could have produced it, so a commit is as deniable as a
   message. The cost is the rooms document's stated cost: any member
   can forge a membership change it could honestly have proposed.
   This holds in both of the profile's modes. In the bounded mode,
   messages, not commits, are bounded: each sender publishes its own
   sender-epoch key (content type 18) in its first message of an
   epoch, as the rooms document specifies, so a message's authenticator
   can be produced only by members who could read that epoch
   (authorship equals readership, ROOM-3).

The profile cannot change after creation. A room that needs another
profile is a new room.

# Epoch rules

- A member MUST NOT accept a commit whose epoch is below its own. The
  rooms document's epoch floor and its fetch-the-missing-commits rule
  apply unchanged.
- Two commits for the same epoch with different root bindings are
  equivocation evidence under the relay document's rule: the holder of
  both refuses the delivery service loudly and starts the takeover
  procedure.
- A split brain resolves by lowest sequence, then by candidate order,
  as the rooms document states.

# Healing

A member whose device triggers the 1:1 heal-on-send cadence of the core
document also publishes a self-update for the tree: a commit with no
membership change that rotates its own path. Group state heals on the
same automatic schedule as pairwise state, with no user action. The
property is ROOM-4, and its bound is the same as PCS-1: healing is
claimed after the cadence, not after one message. While a call runs in
the room, a self-update that falls due waits for the call's next hourly
key rotation (calls document), so the bound grows by at most one hour.

# Interop: the MLS profile

MLS {{RFC9420}} is not the foundation; it is a mapping, for rooms that
need to bridge to deployed MLS clients.

| PAMP native | MLS 9420 | Note |
|---|---|---|
| Epoch | Epoch | Same meaning |
| Commit | Commit | Same role; CBOR here, the TLS presentation language in MLS |
| Path wraps | UpdatePath | KEM wraps in place of HPKE |
| Node key pairs | Ratchet Tree node keys | Hybrid KEM, not DH |
| Roster version | Credential group / tree hash | PAMP binds the roster |
| Epoch MAC profile | (no equivalent) | The deniability gap MLS cannot bridge |
| Sender-epoch keys | (no equivalent) | Bounded authenticity is native |
| Private-use suite | Ciphersuite | PAMP side of the bridge only; the MLS side uses a suite the MLS clients implement |

A bridge is a member of both rooms that translates commits both ways.
The limits are stated once: MLS members of a bridged room get
MLS semantics (signed commits, no deniability through the bridge, no
bounded mode), and the bridge is a trusted member of both rooms whose
compromise is a member compromise, bounded by the same profile rules
as any member. Because MLS commits are signed, a bridged room is
created with the signed profile; a MAC-only room cannot be bridged, and
the room's metadata says so at creation. The MLS side of a bridge uses
a suite the MLS clients implement, which in practice is not post-quantum,
so content that crosses the bridge loses CONF-2.

What the mapping buys: the analyzed logarithmic structure carries its
analyses over for the parts the two share, and that support is claimed
for exactly those parts and nothing else. The ROOM-1 artifact models
the deltas: hybrid node keys, KEM path wraps, the two native commit
authenticators.

# Properties carried by this document

| ID | Property | Status in this draft |
|---|---|---|
| ROOM-1 | Room security under the PAMP profile | target |
| ROOM-2 | No split brain under DS takeover | target |
| ROOM-3 | Bounded authenticity: authorship equals readership | target |
| ROOM-4 | Automatic post-compromise recovery for group state | target |
| DENY-2 | Room deniability under the MAC-only profile, with its stated cost | target |
| META-2 | Hidden room membership (size is not hidden when a room is small) | target |
| SEIZ-1 | A fully exposed intermediary's state yields no account linkage: the dump holds only values already served to it | target |

"target" means the statement exists and the artifact does not.

# Security considerations

This section follows {{RFC3552}}.

The tree inherits the analyzed structure of logarithmic group updates
and changes three things, each of which is exactly what the ROOM-1
artifact must model: node key pairs are hybrid KEM derivations, path
delivery is hybrid KEM wraps, and commits authenticate under a profile
instead of a mandatory signature. The forgery limits of the MAC-only
and bounded profiles are stated in the rooms document and are not
restated as strengths here. The epoch floor and the sequence tie-break
are the rollback and split-brain defences; a commit below a member's
floor is refused without exception.

A member cannot unwrap a wrap addressed to a copath node outside its
own path: the wrap is a KEM ciphertext to a public key whose private half
only that subtree holds, and the tree hash binds the public keys the
wrap is addressed to, so a wrap re-aimed at a forger's node fails the
root binding check.

# Privacy considerations

This section follows {{RFC6973}}.

The delivery service stores node blobs that are opaque, encrypted and
padded to the room's size bucket, and learns the tree shape only to the
bucket. Commit traffic is shaped with the message traffic of the rooms
document. What remains for the delivery service to see is commit
frequency. The fetch-cadence rule of the shaping document covers fetch
rhythm; commit rhythm is visible to the delivery service and is not
hidden by this revision.

# IANA considerations

This document requires no IANA actions. The MLS interop profile uses a
private-use ciphersuite value (rooms document), which needs no
assignment.

# Implementation status

This section follows {{RFC7942}}.

No implementation exists. The epoch tree and the bridge are target
status. The hybrid KEM and the domain-separation style are existing
definitions of the core document and are implemented in the `pamp`
crate; `DeriveKeypair` is defined here.

--- back

# Appendix A. CDDL module

An informative CDDL copy of these types is `cddl/groups.cddl` in the `pamp-spec` directory,
checked together with the other modules. This document is authoritative; a disagreement is a defect in the module.
