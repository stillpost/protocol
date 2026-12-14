---
title: "PAMP Rooms and Channels"
abbrev: "PAMP Rooms"
docname: draft-malakar-pamp-rooms-00
category: info
submissiontype: independent
ipr: trust200902
area: "Applications and Real-Time"
workgroup: "Independent Submission"
keyword:
  - messaging
  - mls
  - rooms
  - post-quantum
date: 2026-12-13
author:
    name: Rajdeep Malakar
    organization: Stillpost
    email: "raj@stillpost.dev"
normative:
  RFC8949:
  RFC9420:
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
  I-D.ietf-mls-pq-ciphersuites:
  RFC9605:
  RFC3552:
  RFC6973:
  RFC7942:
  I-D.irtf-cfrg-hybrid-kems:
  RFC7748:
  RFC8032:
--- abstract

This document defines rooms and channels in the Private Asynchronous
Messaging Protocol (PAMP). A room is a group on the epoch tree of the
groups document, with a MAC-only application profile as the default and
a signed profile as the alternative, and an MLS (Messaging Layer
Security) interop profile through which deployed MLS clients can join a
bridged room; only a room on the signed profile can be bridged. Membership is hidden from the delivery service. A channel
is a broadcast with signed posts. The document carries ROOM-1, ROOM-2,
ROOM-3, ROOM-4, META-2 and DENY-2.

--- middle

# Introduction

A 1:1 conversation in PAMP is a ratchet. A room is a group, and groups
need a different tool. PAMP rooms run on the epoch tree of the groups
document, a tree-based group key agreement in the style of MLS
{{RFC9420}}. This document fixes the room's application protection
level and the delivery-service (DS) contract, and defines an MLS
interop profile. A deployed MLS client cannot join a PAMP room
directly, because the profile's ciphersuite is in the MLS private-use
range; it joins through a bridge, as the groups document describes,
with the limits stated there. Only a room on the signed profile can be
bridged, so a room on the default MAC-only profile has no MLS members.

The largest design decision in this document is the MAC-only application
profile. It replaces the per-message signature that standard MLS uses
with a MAC under a group key, which gives deniability at the cost of
in-room forgery. The trade-off is stated in the section on the MAC-only
profile and its cost, and the property catalogue scopes ROOM-1
accordingly.

Messages inside a room are ordinary PAMP content items: deterministic
CBOR {{RFC8949}}, sealed under the room's epoch protection.

## Requirements language

{::boilerplate bcp14-tagged}

# Terminology

| Term | Meaning |
|---|---|
| Room | A group conversation keyed by an epoch tree, with hidden membership. |
| Channel | A large, public, broadcast-only group. |
| Delivery service (DS) | The party that orders a room's commits. |
| Epoch | A generation of the room's epoch tree. |
| Commit | A transition of the epoch tree to the next epoch. |
| MAC-only profile | The PAMP room profile using a MAC, not a signature, per message. |
| Signed profile | The alternative room profile using a per-message signature. |
| Hidden membership | Membership that is invisible to the DS. |

# The PAMP MLS profile

The native group machinery of this protocol is the epoch tree, defined
in the groups document: the tree, the commit format, the epoch key
schedule and the authentication profiles are specified there, and
every statement in this document is written against it. This section
defines the MLS interop profile: how a PAMP room maps onto MLS {{RFC9420}}
so that deployed MLS clients can join a bridged room, and which
semantics they get and lose. Where the two disagree, the epoch tree is
normative for PAMP rooms.

## Ciphersuite

The MLS interop profile uses a ciphersuite from the private-use range
of the MLS ciphersuite registry {{RFC9420}}; private-use values are
chosen by the deployment and not assigned by IANA. It combines:

- a hybrid KEM for key agreement: X448 {{RFC7748}} plus ML-KEM-1024 {{FIPS203}}, with the dual-PRF
  combiner of the core document but the label `pamp/room/kem/1` in
  place of `pamp/intro/1`, so a room secret and an intro secret cannot
  collide;
- a hybrid signature for authentication: Ed448 {{RFC8032}} plus ML-DSA-87 {{FIPS204}}, combined
  as the two concatenated signatures of the core document;
- AES-256-GCM or ChaCha20-Poly1305 for the AEAD, chosen at room
  creation and fixed for the room's life.

This profile does not depend on whether a registered or proposed suite
{{I-D.ietf-mls-pq-ciphersuites}} pairs a hybrid KEM
{{I-D.irtf-cfrg-hybrid-kems}} with a post-quantum signature at the
ML-KEM-1024 and ML-DSA-87 level; it fixes its own. The code point is
stable within an edition and is used only between PAMP members and on
the PAMP side of a bridge.

## Key schedule

In the interop profile, the MLS key schedule is used as {{RFC9420}}
specifies, with the PAMP ciphersuite's hash (SHA-512) and the exporter
label `pamp/room/1` for any key exported from a room. Call keys are
exported from it under `pamp/call/1` (calls document), in both the
native media frames and the SFrame {{RFC9605}} interop profile. Native rooms use the epoch
key schedule of the groups document.

## Application protection

Two profiles exist:

- **MAC-only (default)**: application messages are protected by an AEAD
  under a group key, with a MAC under a separate group MAC key. There is
  no per-message signature.
- **Signed**: application messages carry a per-message signature under
  the sender's long-term hybrid key, as standard MLS requires.

The profile is chosen at room creation and recorded in the room's
metadata. It cannot be changed after creation; a room that needs the
other profile is a new room.

# The PAMP TreeKEM profile

Stock MLS TreeKEM leaves three things to deployment policy that PAMP
makes normative. Together they are the improvements PAMP claims over
the stock tree:

## Automatic self-update

A member whose device triggers the 1:1 heal-on-send cadence (the core
document, on send) also publishes a self-update for the room tree: an
ordinary path update of the groups document. Group state heals on the
same automatic schedule as pairwise state: no user action and no
admin. A compromised member's exposure is bounded by the cadence in
both the 1:1 and the group direction (ROOM-4), plus at most one hour
while a room call runs (calls document). As with any path update, the members of each copath subtree
receive new path secrets and every member receives the new epoch
secret.

## Deniable commits

In the MAC-only profile, in both of its modes, tree commits are
authenticated with the epoch MAC key, not with a long-term signature: a commit is as deniable as a
message. The cost carries over: any member could have produced a
commit, so group-management actions are collectively authored, and a
hostile member can forge a membership change it could also have
requested honestly. Rooms that need attributable group management use
the signed profile. The proof is required to show that deniable
commits do not weaken the tree's confidentiality or the takeover safety
of ROOM-2.

## Delivery-service-blind, shaped tree storage

The delivery service stores tree nodes as opaque encrypted blobs and
learns neither the tree structure nor the membership beyond what the
commit traffic shows. The tree size is padded to the room's size
bucket, so membership cardinality leaks only through the same shaping
buckets as message traffic.

# The MAC-only profile and its cost

Standard MLS makes every message non-repudiable: each one is signed by a
long-term key. PAMP's MAC-only profile replaces the per-message
signature with a MAC under a group key. The benefit is deniability: every
member could have produced the message, so no member can prove to a
third party that another member said it (DENY-2).

A MAC-only room chooses one of two authenticity modes at creation, and
the choice is recorded in the room state:

- **Collective (default).** One group MAC key. Any member can produce
  any member's message. The room states this as collective authorship:
  within an epoch, the room is the author of everything it carries.
- **Bounded.** Each sender publishes a fresh per-epoch sending MAC key
  once per epoch, as a sender-epoch-key content item (type 18) sealed
  under the collective epoch protection, in its first message of the
  epoch. From then on its messages in that epoch authenticate under that
  key alone. A member who joins in a later epoch never receives the
  sending keys of earlier epochs, so it cannot forge history that
  predates its join. A member that is removed keeps the keys of the
  epochs it could read, so its forgery power never exceeds its read
  power.

This yields the **authorship-equals-readership** property for bounded
rooms: for every message, the set of principals who could have produced
its authenticator is exactly the set of members who can read it.
Deniability is unchanged (no signatures exist), in-epoch forgery by
co-members remains and is stated, and the proof is required to show the
post-join non-forgeability lemma.

The client shows which profile and mode a room uses, and a user who
joins a MAC-only room is told about the forgery risk before they send
their first message. The cost of bounded mode is one extra sealed
message per sender per epoch, which lands in the smallest size bucket.

This is the largest research risk in the document set. The proof is
required to show which properties survive (confidentiality, forward secrecy, healing,
membership hiding) and which do not (in-room authenticity, in the
forgery sense). If the proof cannot separate them, the signed profile
becomes the default and the deniability claim is withdrawn.

# Hidden membership

The DS orders commits but does not see who is in the room. It sees a room
identifier, an epoch and opaque commit blobs. Member identifiers appear
only inside the encrypted group state. Envelopes are addressed per
member, per epoch, so the DS cannot count members by counting
recipients.

The room-create object, which names the initial members, travels only
sealed to those members and never reaches the DS.

The trade-off is that a member MUST fetch its own envelope per epoch,
which the shaping profile prices in. A room of N members produces N
envelope fetches per epoch at the DS. The DS learns the number of fetches
and the mailbox tokens they use; it does not learn which account a token
belongs to. Size is therefore not hidden from the DS when a room is small
enough to count, and META-2 covers membership, not size. A room that
needs size hiding must batch fetches so that the count carries no signal.

# Delivery-service takeover

A DS that fails is replaced by the next DS on a candidate list signed by
the room owner. A takeover is a commit naming that candidate by its
index in the list (field 8 of `tree-commit` in the groups document),
authenticated as every commit of the room is: by signature in the
signed profile, by the epoch MAC in the MAC-only profile. The owner's
signature on the list is what authorises the candidate. A commit below
the member's own epoch is rejected. A split brain resolves by the lowest
sequence number, then by candidate order. The property is ROOM-2.

## Candidate list

The room owner signs a candidate list at room creation and carries it in
`room-create` (field 7), where the owner's signature covers it. The list names
the DS candidates in priority order by the fingerprints of their home
keys, so it names services and no member device. A member that detects DS failure
proposes the next candidate in a commit. Every member MUST accept it if
the candidate is the next one on the signed list, and rejects it
otherwise.

## Epoch floor

A member never accepts a commit whose epoch is below its own. This
stops a replayed or stale commit from rewinding the room state. A member
that falls behind fetches the missing commits from a peer before it can
participate again.

## Probing the delivery service

The delivery service is checked the same way a home is checked. A member MUST
be able to check, without special traffic, that the commits it sees are
the commits others see:

1. a commit is authenticated by the room's own machinery and not by the
   DS: composite signatures under the signed profile, the epoch MAC under the
   MAC-only profile;
2. two commits that authenticate for the same room epoch but disagree
   are equivocation evidence in the sense of the relay document: a
   member that holds both MUST refuse the DS loudly and start the
   takeover procedure;
3. a commit below a member's own epoch floor is refused, as the epoch
   floor rule states.

A DS that withholds commits from one member only delays that member. It
cannot split the room's history without producing the two-commit
evidence of rule 2, and the takeover procedure is the known continuation
of that evidence.

# Channels

A channel is a broadcast with signed posts. Anyone may read; a bounded
set may write. Confidentiality is explicit and weak: a channel's content
is public by intent, and the protocol does not pretend otherwise.

## Structure

A channel has a channel identifier, a writer set and a sequence of posts.
Each post is signed by a writer under their long-term hybrid key. The
post carries a content type, a body and a timestamp bucket. Readers
fetch posts by sequence number and verify the writer's signature.

## Why channels exist

A room of ten thousand members is not a room. Pretending otherwise
produces metadata that is worse than an honest broadcast, because the
protocol would try to hide membership that is, by the nature of the
content, public. A channel is the honest option.

## Confidentiality

A channel's content is public. A client that joins a channel is told
that its messages are readable by anyone, including the DS and any
passer-by. The protocol provides authenticity of posts (the writer
signed them) and ordering (the sequence numbers), not confidentiality.

# Properties carried by this document

| ID | Property | Status in this draft |
|---|---|---|
| ROOM-1 | Room security under the PAMP profile | target |
| ROOM-2 | No split brain under DS takeover | target |
| ROOM-3 | Bounded authenticity: authorship equals readership | target |
| ROOM-4 | Automatic post-compromise recovery for group state | target |
| META-2 | Hidden room membership (size is not hidden when a room is small) | target |
| DENY-2 | Room deniability under the MAC-only profile, with its stated cost | target |

"target" means the statement exists and the artifact does not.

# Security considerations

This section follows {{RFC3552}}.

**The DS can withhold commits.** A member that does not receive a commit
within the room's timeout asks another member for it, through that
member's own mailbox, which needs no DS. Selective withholding delays
the affected member; it is noticed only if that member reaches another
member who has the commit. A DS that withholds from everyone is a
denial of service, which is out of scope.

**The MAC-only profile allows in-room forgery.** The section on the
MAC-only profile states it. The
client shows it. ROOM-1 is scoped accordingly. In bounded mode the
forgery is bounded by readership (ROOM-3): a member can forge only what
it can read.

**A member can be removed.** Removal is a commit. The removed member
loses the group key and cannot read new messages. It keeps what it
already has. The DS learns that an epoch advanced, not whether a member
was removed or who.

**A compromised member is a compromised room.** A member holds the group
key and can forge messages under the MAC-only profile in collective
mode; in bounded mode it can forge the epochs it can read. The only
remedy
is removal and rekey. The protocol does not promise to detect a
compromised member on its own.

# Privacy considerations

This section follows {{RFC6973}}.

**Hidden membership.** The DS sees a room identifier, an epoch and opaque
commits. It does not see members or content. It can count the fetches
of each epoch, which gives the size of a small room (see Hidden
membership). The property is META-2.

**Unlinkability of rooms.** A room identifier is derived from a random
salt at creation and is not linked to its members' accounts. A home that
stores envelopes for room members cannot tell that two envelopes belong
to the same room.

# IANA considerations

This document requests no MLS code point: the interop profile uses a
value from the private-use range, which IANA does not assign. It asks
for the channel post content type (value 16) and the sender epoch key
content type (value 18) to be registered in the PAMP Content Types
registry created by the architecture document.

# Implementation status

This section follows {{RFC7942}}.

The `pamp` crate defines the room create, commit and channel post types
and their CBOR. No MLS stack, private-use ciphersuite, DS, candidate list
or channel feed is implemented. `stillpost-client` stores room objects but
cannot create or run a room. Every property in this document remains
"target", and META-2 is scoped to membership as the hidden-membership
section says.

--- back

# Appendix A. Constants

| Constant | Value |
|---|---|
| Room identifier | 32 bytes |
| DS candidate list | signed by room owner |
| Epoch floor | monotone, never rewinds |
| MAC-only profile | default |
| Signed profile | alternative |
