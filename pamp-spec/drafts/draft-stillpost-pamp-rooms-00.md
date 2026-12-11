---
title: "PAMP Rooms and Channels"
abbrev: "PAMP Rooms"
docname: draft-stillpost-pamp-rooms-00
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
date: 2026-12-10
author:
    name: Rajdeep Malakar
    organization: Stillpost
    email: "raj@isworking.dev"
normative:
  RFC8949:
  RFC9420:
  RFC9750:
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
Messaging Protocol (PAMP). A room is an MLS group with the PAMP profile:
a private-use hybrid ciphersuite, a MAC-only application profile that is
the default, and a signed profile offered as the alternative. Membership
is hidden from the delivery service. A channel is a broadcast with signed
posts. The document carries ROOM-1, ROOM-2, META-2 and DENY-2.

--- middle

# Introduction

A 1:1 conversation in PAMP is a ratchet. A room is a group, and groups
need a different tool. PAMP uses MLS ({{RFC9420}}) for rooms, with a
profile that fixes the ciphersuite, the application protection level and
the delivery-service contract. The profile is not interoperable with
other MLS {{RFC9420}} deployments, and this document says so rather than implying
otherwise.

The largest design decision in this document is the MAC-only application
profile. It replaces the per-message signature that standard MLS uses
with a MAC under a group key, which gives deniability at the cost of
in-room forgery. The trade-off is stated in Section 4 and the property
catalogue scopes ROOM-1 accordingly.

Messages inside a room are ordinary PAMP content items: deterministic
CBOR {{RFC8949}}, sealed under the room's epoch protection.

## Requirements language

{::boilerplate bcp14-tagged}

# Terminology

| Term | Meaning |
|---|---|
| Room | A group conversation with MLS state and hidden membership. |
| Channel | A large, public, broadcast-only group. |
| Delivery service (DS) | The party that orders MLS commits for a room. |
| Epoch | An MLS state generation. |
| Commit | An MLS state transition. |
| MAC-only profile | The PAMP room profile using a MAC, not a signature, per message. |
| Signed profile | The alternative room profile using a per-message signature. |
| Hidden membership | Membership that is invisible to the DS. |

# The PAMP MLS profile

## Ciphersuite

PAMP registers a private-use MLS ciphersuite. It combines:

- a hybrid KEM for key agreement: X448 {{RFC7748}} plus ML-KEM-1024 {{FIPS203}}, with the dual-PRF
  combiner of the core document but the label `pamp/room/1` in place of
  `pamp/intro/1`, so a room secret and an intro secret cannot collide;
- a hybrid signature for authentication: Ed448 {{RFC8032}} plus ML-DSA-87 {{FIPS204}}, combined
  as a composite signature under the PAMP COSE profile;
- AES-256-GCM or ChaCha20-Poly1305 for the AEAD, chosen at room
  creation and fixed for the room's life.

No registered MLS ciphersuite has both a hybrid KEM {{I-D.irtf-cfrg-hybrid-kems}} and a post-quantum
signature at the 1024/87 level. PAMP is therefore deliberately not
interoperable with other MLS deployments. The code point is in the
private-use range and is stable within an edition.

## Key schedule

The MLS key schedule is used as specified in, with the PAMP
ciphersuite's hash (SHA-512) and the exporter label `pamp/room/1` for
any key exported from a room (for example, an SFrame {{RFC9605}} key for calls).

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

# The MAC-only profile and its cost

Standard MLS makes every message non-repudiable: each one is signed by a
long-term key. PAMP's MAC-only profile replaces the per-message
signature with a MAC under a group key. The benefit is deniability: every
member could have produced the message, so no member can prove to a
third party that another member said it (DENY-2).

The cost is stated plainly: every member holds the group MAC key, so a
member can forge a message attributed to another member, and the
protocol cannot stop it. A room that needs in-room authenticity MUST use
the signed profile. The client shows which profile a room uses, and a
user who joins a MAC-only room is told about the forgery risk before
they send their first message.

This is the largest research risk in the document set. The proof MUST
show which properties survive (confidentiality, forward secrecy, healing,
membership hiding) and which do not (in-room authenticity, in the
forgery sense). If the proof cannot separate them, the signed profile
becomes the default and the deniability claim is withdrawn.

# Hidden membership

The DS orders commits but does not see who is in the room. It sees a room
identifier, an epoch and opaque commit blobs. Member identifiers appear
only inside the encrypted group state. Envelopes are addressed per
member, per epoch, so the DS cannot count members by counting
recipients.

The trade-off is that a member MUST fetch its own envelope per epoch,
which the shaping profile prices in. A room of N members produces N
envelope fetches per epoch at the DS. The DS learns the number of fetches
and the mailbox tokens they use; it does not learn which account a token
belongs to. Size is therefore not hidden from the DS when a room is small
enough to count, and META-2 covers membership, not size. A room that
needs size hiding must batch fetches so that the count carries no signal.

# Delivery-service takeover

A DS that fails is replaced by a candidate list signed by the room owner,
then by seniority. A takeover is a signed commit. A commit below the
member's own epoch is rejected. A split brain resolves by the lowest
sequence number, then by candidate order. The property is ROOM-2.

## Candidate list

The room owner signs a candidate list at room creation. The list names
the DS candidates in priority order. A member that detects DS failure
proposes the next candidate; the proposal is an MLS commit that all
members MUST accept. A member that receives a commit from a candidate
not on the list rejects it.

## Epoch floor

A member never accepts a commit whose epoch is below its own. This
stops a replayed or stale commit from rewinding the room state. A member
that falls behind fetches the missing commits from a peer before it can
participate again.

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
| ROOM-1 | MLS room security under the PAMP profile | target |
| ROOM-2 | No split brain under DS takeover | target |
| META-2 | Hidden room membership and size | target |
| DENY-2 | Room deniability under the MAC-only profile | target |

"target" means the statement exists and the artifact does not.

# Security considerations

This section follows {{RFC3552}}.

**The DS can withhold commits.** A member that does not receive a commit
within the room's timeout asks a peer for it. A DS that withholds
selectively is detected. A DS that withholds from everyone is a
denial of service, which is out of scope.

**The MAC-only profile allows in-room forgery.** Section 4 states it. The
client shows it. ROOM-1 is scoped accordingly. In bounded mode the
forgery is bounded by readership (ROOM-3): a member can forge only what
it can read.

**A member can be removed.** Removal is an MLS commit. The removed member
loses the group key and cannot read new messages. It keeps what it
already has. The DS learns that a removal happened (an epoch advanced)
but not who was removed.

**A compromised member is a compromised room.** A member holds the group
key and can forge messages under the MAC-only profile in collective
mode; in bounded mode it can forge the epochs it can read. The only
remedy
is removal and rekey. The protocol does not promise to detect a
compromised member on its own.

# Privacy considerations

This section follows {{RFC6973}}.

**Hidden membership.** The DS sees a room identifier, an epoch and opaque
commits. It does not see members, count, or content. The property is
META-2.

**Unlinkability of rooms.** A room identifier is derived from a random
salt at creation and is not linked to its members' accounts. A home that
stores envelopes for room members cannot tell that two envelopes belong
to the same room.

# IANA considerations

This document asks for a private-use MLS ciphersuite code point {{I-D.ietf-mls-pq-ciphersuites}}, following MLS {{RFC9420}} and its extensions {{RFC9750}}, in the
MLS registry, as described in Section 3.1, and for the channel post
content type (value 16) to be registered in the PAMP Content Types
registry.

# Implementation status

This section follows {{RFC7942}}.

The `pamp` crate defines the room create, commit and channel post types
and their CBOR. No MLS stack, private-use ciphersuite, DS, candidate list
or channel feed is implemented. `stillpost-client` stores room objects but
cannot create or run a room. ROOM-1, ROOM-2, META-2 and DENY-2 remain
"target", and META-2 is scoped to membership as Section 6 says.

--- back

# Appendix A. Constants

| Constant | Value |
|---|---|
| Room identifier | 32 bytes |
| DS candidate list | signed by room owner |
| Epoch floor | monotone, never rewinds |
| MAC-only profile | default |
| Signed profile | alternative |
