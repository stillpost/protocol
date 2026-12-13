---
title: "Private Asynchronous Messaging Protocol (PAMP): Architecture and Threat Model"
abbrev: "PAMP Architecture"
docname: draft-malakar-pamp-architecture-00
category: info
submissiontype: independent
ipr: trust200902
area: "Applications and Real-Time"
workgroup: "Independent Submission"
keyword:
  - messaging
  - post-quantum
  - metadata
  - asynchronous
date: 2026-12-13
author:
    name: Rajdeep Malakar
    organization: Stillpost
    email: "raj@stillpost.dev"
normative:
  RFC8949:
informative:
  RFC8126:
  RFC7595:
  RFC7301:
  RFC3552:
  RFC6973:
  RFC7942:
  RFC9420:
  RFC9750:
  RFC9605:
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
  RFC10073:
  I-D.ietf-mls-pq-ciphersuites:
  I-D.ietf-keytrans-protocol:
  I-D.ietf-keytrans-architecture:
  I-D.irtf-cfrg-hybrid-kems:
  SP800-227:
    title: "Recommendations for Key-Encapsulation Mechanisms"
    author:
      - org: NIST
    date: 2025-09
    seriesinfo:
      NIST: "SP 800-227"
  RFC8610:
--- abstract

This document describes the architecture of the Private Asynchronous
Messaging Protocol (PAMP), a messaging protocol designed for asynchronous
delivery over any bearer, with no accounts at the service, sealed
envelopes, hidden room membership, hybrid post-quantum cryptography,
deniable authentication and proof targets for a named property
catalogue. It
defines the roles, the trust boundaries, the envelope, the identity and
device model, the bearer abstraction and the threat model. It carries the
security property catalogue that the other documents in the set must
satisfy, with the proof artifact that each property must cite before it
may be called proved.

The word "asynchronous" in this document does not only mean "the other
party is offline". It means four separate freedoms: of path (any bearer),
of trust (no account at the service), of time (a message waits, and the
session heals later) and of presence (no presence signal is required to
be sent). Each one is defined below, and every design decision in this
document follows from them.

--- middle

# Introduction

The Private Asynchronous Messaging Protocol (PAMP) is a complete messaging
protocol. It replaces the Stillpost Protocol 1.x line without
interoperation: no PAMP message is readable by a 1.x client and no 1.x
message is readable by a PAMP client. The two protocols share a product
family, not a wire format.

Most deployed protocols treat the network path as given (one transport,
usually HTTPS and a provider), the account as given (a service holds an
identifier for the user), the session as synchronous (keys advance as
messages flow) and presence as given (a client is online or not). PAMP
removes all four assumptions. It is written this way because each
assumption leaves metadata with a party that has no need for it.

## The document set

The protocol is specified in twenty documents. This one is the entry
point and holds the threat model; the properties document holds the
precise statement of every property this document lists.

| Document | Defines |
|---|---|
| draft-malakar-pamp-architecture | Roles, the hostile middle, the threat model, the property catalogue |
| draft-malakar-pamp-core | Identity, root and device keys, sessions, the ratchet and key schedule |
| draft-malakar-pamp-locator | Contact tokens, the locator record, the key transparency log, discovery |
| draft-malakar-pamp-relay | The bearer interface, relay operations, the exposed and deviating home |
| draft-malakar-pamp-https | The HTTPS binding (camouflage profile) |
| draft-malakar-pamp-direct | The native two-message transport channel |
| draft-malakar-pamp-onion | Stateless onion-wrapped deposits |
| draft-malakar-pamp-envelopefile | The envelope-file bearer |
| draft-malakar-pamp-ble | The Bluetooth LE bearer |
| draft-malakar-pamp-lora | The LoRa bearer |
| draft-malakar-pamp-rooms | Rooms, channels, takeover, and the MLS interop profile |
| draft-malakar-pamp-groups | The epoch tree: group key agreement and commit profiles |
| draft-malakar-pamp-devices | Devices, leases, revocation, sync, backup and migration |
| draft-malakar-pamp-threshold | Threshold custody of the root phrase and the home key |
| draft-malakar-pamp-content | Message content types and media hygiene |
| draft-malakar-pamp-calls | Call keying, native media frames, media paths, signalling |
| draft-malakar-pamp-shaping | Size and time buckets, fetch cadence, cover traffic, transports |
| draft-malakar-pamp-performance | The cost inventory and non-degrading performance mechanisms |
| draft-malakar-pamp-properties | The formal statement of every property and the verification program |
| draft-malakar-pamp-stillcode | Stillcode, the circular scannable code (informative) |

## Requirements language

{::boilerplate bcp14-tagged}

## Terminology

| Term | Meaning |
|---|---|
| Account | An identity, defined by a root key. No service holds it. |
| Device | A client installation that holds device keys and acts for one account. |
| Root key | The long-lived key that signs the account's roster and locator. It is derived from the recovery phrase and is not held on a device after setup. |
| Roster | The signed, ordered list of an account's current devices and their leases. |
| Lease | The time for which a device may act, renewed by a current device. |
| Home | A relay that stores envelopes for a mailbox token. An account has two. |
| Mailbox token | An unlinkable routing label that a home uses to store envelopes. |
| Delivery capability | A rotatable secret that grants the right to deliver to a mailbox token. |
| Bearer | A way to move bytes: HTTPS, an envelope file, Bluetooth LE, or LoRa. |
| Envelope | The sealed unit a home stores and a device fetches. |
| Locator | The signed record that maps an account to its current devices, homes and intro key. |
| Intro key | The long-term KEM key that lets a stranger start a session without a round trip. |
| Room | A group conversation keyed by the epoch tree, with hidden membership. |
| Channel | A large, public, broadcast-only group with weaker confidentiality by design. |
| Delivery service (DS) | The party that orders a room's commits. It may be hostile. |
| Key transparency log | The append-only, audited log of locator records. |
| Bearer profile | The normative parameters for one bearer: fragment size, rekey cadence, shaping level, TTL. |

## Design principles

P1. **The service holds nothing it does not need.** A home holds a mailbox
token, ciphertext and a size. It holds no account registration, no
handle, no contact list, no group and no user key (public locator
records and each account's intro mailbox aside); its only key is its own signing key.

P2. **Authentication is deniable unless a record must outlive a
relationship.** Messages carry ratchet MACs. Only long-lived records
(roster, locator, room commits, sync blobs) carry signatures.

P3. **Every cryptographic choice is hybrid.** A message stays secret if
either the classical or the post-quantum half holds. Authentication is
post-quantum as well, at the cost of size.

P4. **Metadata is designed, not leaked.** Sizes, times and sender identity
are outputs of a shaping profile, not of user behaviour.

P5. **Bytes are the interface.** The protocol is a bearer interface plus a
profile per bearer, so a radio link and a file on a USB stick are first
class, not an afterthought.

P6. **One encoding.** Deterministic CBOR {{RFC8949}} with normative CDDL {{RFC8610}}. No second
parser family, no ASN.1, no JSON.

P7. **Claims are artefacts.** A property is "proved" only when a
machine-checked artifact in the proofs repository is cited and runs in
CI. Everything else is "target".

P8. **The client is not the root.** A stolen device holds device keys.
The root key exists only when the user derives it from the recovery
phrase.

P9. **Failure is visible.** A relay that withholds, a log that equivocates
and a device that expired all produce a signal the user can see. Silent
failure is a design defect.

P10. **No lock-in to one operator.** Setup may begin with one home, but an
account is complete only when it has two; the client says so and keeps
nagging. A user can run both homes, or choose two operators.

## Non-goals

- Anonymity against a global active adversary who watches every link.
  Shaping and optional onion routing mitigate; they do not defeat.
- Protection of data already on a fully compromised endpoint.
- Interoperability with other messaging protocols. PAMP talks to PAMP.
- Cryptographic proof of who said what. Deniability is deliberate.
- Availability against an adversary who controls every relay and every
  bearer.

# The four asynchronies

This section is the definition that the rest of the document assumes.

**Asynchrony of path.** A message does not name a transport. It names a
mailbox token and a delivery capability, and any bearer that can carry an
envelope may carry it. The same account is reachable over HTTPS, a file
handed over on removable media, Bluetooth LE in a room with no internet,
and a LoRa link at 51 bytes per packet. The section on the bearer
abstraction defines the bearer interface and lists the normative
bindings.

**Asynchrony of trust.** No service holds an account. Identity is a key
pair, not a registration. A relay stores ciphertext under a token keyed
by a secret it does not hold, and a room's membership is invisible to it. Two
homes are required to complete setup, so no single operator can deny
service or observe the full picture.

**Asynchrony of time.** A message waits as long as its profile allows,
without a clock assumption for security. Sessions heal after a compromise:
a ratchet rekey repairs the session once the peer returns, even if the
peer was offline for weeks. Messages carry an optional time-to-live,
sealed with the message; the recipient's client enforces it. A home
cannot read it and deletes undelivered ciphertext only at its own
retention limit.

**Asynchrony of presence.** No presence signal is required. A client does
not tell a server that it is online, typing, or reading. Read state and
typing travel inside the encrypted session, and the shaping profile
decides how often they may be sent.

# Roles and trust boundaries

## Roles

| Role | Holds | Must not learn |
|---|---|---|
| Device | Device keys, session state, history, contacts | The root key (after setup), other accounts' contact sets |
| Root (offline) | Root signature key, derived from the phrase | Anything else; it has no network |
| Home (relay) | Mailbox tokens, envelopes, sizes, times, the public locator records it serves | Sender, message content, group membership, contact graph; which account a session mailbox belongs to |
| Room delivery service | Room identifiers, commits, epochs | Member identities, message content; member count beyond the room's size bucket (in a small room the fetch count reveals it) |
| Key transparency log | Locator records, tree heads | Contacts and contact graphs; the locator document states what the log operator learns from lookups |
| Witness | Tree heads | Nothing beyond the head |
| Bearer | Bytes in transit | Nothing it is not given: envelopes are already sealed |
| Auditor | Tree heads, proofs and leaves (labels and commitments) | Records it does not fetch |

## Trust boundaries

The device is trusted for the account it holds and for nothing else. A
home is untrusted: it may drop, delay, reorder, replay, serve stale data
and collude. The log operator is untrusted: it may equivocate. The DS is
untrusted: it may attempt a takeover. The bearer is untrusted. The
recovery phrase is the only secret that survives the loss of every device,
and it is never stored on one.

## Collusion

Two homes that collude learn the set of mailbox tokens they serve and the
times at which envelopes arrive. They do not learn which tokens belong to
one account unless the client links them by timing, which the shaping
profile bounds. A log operator that colludes with a home can hide a record
from one client; the witness co-signing and the gossip rule in the key
transparency section of the locator document are the defence, and its
split-view section states the exact limit.

# The hostile middle

This protocol assumes, from the first line, that every intermediary is
fully exposed and fully malicious. "Exposed" means its complete state
is public: database, memory, configuration and keys. "Malicious" means
it deviates at will: it withholds, reorders, replays, injects,
equivocates, mis-times and colludes. "Coerced" means an operator acting
under law or under force. The three modes compose one posture, and the
property catalogue is stated against that posture.

No property in this document set assumes an honest home, delivery
service, log operator, push provider or DNS path. An intermediary can
deny service, which is the availability boundary the non-goals state.
The design target, stated in the rows below and at target status in
the properties document, is that it cannot learn content, identity,
membership or the contact graph; cannot forge a message, a receipt, a
locator record or a tree head; and cannot deviate without either
failing closed against client-side verification or producing evidence
the client can present.

The middle is checked continuously:

| Failure mode | The protocol's answer | Property |
|---|---|---|
| Exposure: state dumped, operator read out | Every document lists what its intermediary holds and what a dump of it proves | SEIZ-1 |
| Deviation: withhold, reorder, equivocate, mis-time | Client-side verification fails closed; what remains produces signed, attributable evidence | DELAY-1, AVAIL-2, ROOM-2, ID-2 |
| Coercion: seizure, compelled disclosure | The canary and the seizure disclosure are normative; a missing canary makes clients refuse the home and migrate | CANARY-1 |
| Dishonesty at large | Homes are probeable; capability enforcement, sequence monotonicity and log consistency are client-observable | PROBE-1 |

A home holds only what it must to route opaque bytes. It is replaced
when it misbehaves. The design target (SEIZ-1) is that its operator can
hand a seizing authority the entire database without yielding an
account linkage, a contact, a membership or a plaintext; the relay
document lists exactly what a home holds, including the locator records
it serves.

A home always knows, by
construction, that a mailbox received bytes at a time in a size bucket;
the seizure inventory says so. Two compromised homes cost availability,
not confidentiality. A fully compromised endpoint remains out of scope
for the data it already holds.

# Identity

## Root and device keys

An account has one root key pair. Its public half identifies the account.
Its private half exists only when a user enters the recovery phrase, at
setup, at recovery, or for a rare administrative action such as issuing a
roster for a new device when no current device is available.

A device has its own hybrid signature key pair (Ed448 {{RFC8032}} plus
ML-DSA-87, as a concatenation of two signatures; the core document
explains how this differs from the composite construction of
{{RFC10073}}) and its own KEM keys (X448 {{RFC7748}} plus ML-KEM-1024). It
acts for the account only while its roster entry is valid and its lease
has not expired. A device never holds the root key.

## Account identifiers

The canonical account identifier is 48 bytes: the hash of the root public
key under a fixed domain label. It is too long to print or scan
comfortably. A short form for reading aloud, such as six words, is left
to implementations. It is not a protocol value and MUST NOT be accepted
where the 48-byte identifier is required. (The 32-byte commitment in a
pairing code commits to the key bundle, not to the identifier; see the
core document.)

## Contact token

A contact token is a public, rotatable value that a person gives to
another person. It is not an account identifier: it is a pointer that
resolves, through the locator, to an account. A published token is
linkable to its account by anyone who resolves it; tokens handed out
privately are not linked to each other. A user may hold
many tokens and rotate them; blocking a token does not reveal an account.

## Roster and lease

The roster is a signed, ordered list of devices. Each entry holds a device
public key, a lease start and end, a role and a status. The roster is
signed by the root key, derived from the recovery phrase for that one
signature and then erased, or by a current device under the devices
document's signer rules. A device that is offline past its lease end loses authority: homes
refuse its envelopes and rooms remove it. The default lease is 30 days and
the user may change it.

Two revocation flavours exist, and an implementation MUST keep them
distinct:

- **Retired**: the device is removed forward. It cannot read new messages,
  and the room rekeys. It keeps what it already has.
- **Compromised**: as retired, plus a signed remote-wipe request and a
  forced rekey of every contact's session with the account.

The protocol does not promise that a wipe executes. A thief keeps the
device offline and the request waits.

## Pairing

A new device joins by scanning a code shown by an existing device, or by
showing a code that the existing device scans. The code carries a
commitment to the key bundle, a single-use 256-bit pre-shared secret
(PSK) and the name of the existing device's home. Everything else the
pairing needs (a mailbox, a capability to deposit to it, and the key
that seals the bundle) is derived from the PSK. The key bundle itself
travels sealed over any bearer, because it is too large for a code. The
PSK gives the session between the two devices a post-quantum secret
from its first message, alongside the hybrid KEM ({{FIPS203}}).

The code is a secret. A camera at shoulder height reads it. The client
says so before it shows one.

# The envelope and the bearer interface

## What a home sees

A home sees a fixed-length envelope. It contains:

- a session mailbox token (opaque, keyed by session secrets, not
  linkable to an account by the home);
- a size class, filled to the bucket length;
- a time class, filled by the sending schedule;
- a sealed body, encrypted to the recipient's session or intro key.

It does not contain a sender name, a sender identifier, a recipient
identifier, a content type in clear, or a group identifier.

## Mailbox token and delivery capability

A mailbox token is keyed by a secret of the session between the two
parties and is per direction, per home and per epoch, so a home cannot
compute it from account identifiers; a first message goes to an intro
mailbox the locator publishes. A token is rotated when a device is
removed. The delivery capability is a rotatable
secret that a sender needs in order to deposit. Without it a home refuses
the envelope, which bounds spam without an account system. A user can
issue a fresh capability to a new correspondent and revoke it silently,
which is what "block" means here.

## Homes, two of them

An account registers with two homes. Setup may start with one; the client
nags until the second exists. A sender deposits to both, and a recipient
pulls from both. A home failure costs latency, not messages.

## The bearer abstraction

A bearer carries opaque frames. Its interface has seven operations:
`open`, `send`, `recv`, `poll`, `resume`, `close` and `capabilities`. Each
operation has an error vocabulary of its own, and the protocol above it
sees only a queue of frames of bounded size.

Four bindings are normative in PAMP 1.0:

| Binding | Frame size | Rekey cadence | Shaping level | First contact |
|---|---|---|---|---|
| HTTPS | up to 1 MiB envelope (size class 6), 1052672-byte frame | 32 messages or 7 days | full | yes |
| Envelope file | unbounded | 32 messages or 7 days | full | yes, by file |
| Bluetooth LE | 182 bytes | 8 messages or 7 days | reduced | yes, in person |
| LoRa | 51 to 222 bytes, by region | 64 messages or 30 days | minimal | no (pairing only) |

The direct channel of the direct document is a transport for the HTTPS
binding's operation bodies, with the same parameters.

LoRa carries no first contact: an ML-KEM-1024 ciphertext is 1568 bytes and
a single introduction would consume dozens of packets and most of a duty
cycle. A session must exist before a LoRa link is useful. Rekeys on an
existing LoRa link carry the same ciphertext, at the airtime cost the
LoRa document states.

# Message flow

A sender that holds a session seals a message into an envelope, fills it
to the profile's bucket, and deposits it at both homes of the recipient
under the current mailbox token and capability. The recipient's device
polls, or receives a wake-up, fetches, opens and acknowledges. The home
answers each deposit with a receipt, signed by the home's signing key as
the relay document specifies, which the sender keeps; the recipient's
acknowledgement to the home is unsigned.

A sender that holds no session fetches the locator, verifies it against
the transparency log {{I-D.ietf-keytrans-protocol}}, checks that the
contact token hashes from the record's account identifier and salt
(locator document), and starts a session with the intro key, depositing
the first message in the recipient's intro mailbox under the intro
capability its contact code gives. This is one round trip on
a rich bearer and a slow exchange on a poor one; the document for each
bearer states which is which.

A message TTL is sealed inside the body; a home cannot read it. A home
deletes an undelivered envelope when its own retention limit expires, not
at the message TTL. The recipient enforces the message TTL. A home that
deletes an envelope early cannot prove it did not deliver it; that is why
delivery reports are optional and at-least-once.

# Rooms and channels

## Rooms

A room is keyed by the epoch tree of the groups document: a padded
binary tree of hybrid KEM key pairs, updated by commits that carry one
hybrid wrap per level, authenticated under one of two profiles chosen
at room creation (signed, or MAC-only with a collective and a bounded
mode). The tree keeps the logarithmic update structure of MLS
({{RFC9420}}, {{RFC9750}}) and replaces its HPKE (hybrid public key
encryption) path updates and mandatory commit signatures. The
DS stores the tree as opaque blobs and never sees membership.

MLS remains as an interop profile, defined in the rooms document. No
registered MLS ciphersuite has both a hybrid KEM
{{I-D.irtf-cfrg-hybrid-kems}} and a post-quantum signature at the
1024/87 level, so the profile uses a private-use ciphersuite
{{I-D.ietf-mls-pq-ciphersuites}}, and MLS members of a bridged room get
MLS semantics, not PAMP's.

## The MAC-only profile and its cost

Standard MLS makes every message non-repudiable: each one is signed by a
long-term key. PAMP's room profile replaces the per-message signature with
a MAC under a group key. The benefit is deniability: every member could
have produced the message. The cost is stated plainly: every member holds
the group MAC key, so a member can forge a message attributed to another
member, and the protocol cannot stop it. The specification offers the
signed profile as an alternative per room, and the client tells the user
which one a room uses.

This is the largest research risk in the document set. The proof must
show which properties survive (confidentiality, forward secrecy, healing,
membership hiding) and which do not (in-room authenticity, in the
forgery sense). If the proof cannot separate them, the signed profile
becomes the default and the deniability claim is withdrawn.

## Channels

A channel is a broadcast with signed posts. Anyone may read; a bounded
set may write. Confidentiality is explicit and weak: a channel's content
is public by intent, so the protocol does not pretend otherwise. Channels
exist because a room of ten thousand members is not a room, and pretending
otherwise produces metadata that is worse than an honest broadcast.

## Hidden membership

The DS orders commits but does not see who is in the room: it sees a room
identifier, an epoch and opaque commit blobs. Member identifiers appear
only inside the encrypted group state. Envelopes are addressed per member,
per epoch, so the DS cannot count members by counting recipients. The
trade-off is that a member must fetch its own envelope per epoch, which
the shaping profile prices in.

## Delivery-service takeover

A DS that fails is replaced by a candidate list signed by the room owner,
then by seniority. A takeover is a signed commit. A commit below the
member's own epoch is rejected. A split brain resolves by the lowest
sequence number, then by candidate order. The property is ROOM-2.

# Devices, backup and migration

A new device may receive history from an existing device at pairing: none,
the last 30 days (the default), or everything. History never travels
through a stored relay blob. The sync blob is separate: it holds the
conversation list, read watermarks and settings, is encrypted under a
rotating sync key, and is signed by a roster device.

A backup is a container encrypted under a key derived from the
recovery phrase. The phrase derives the root key, so a restored device can
issue itself a roster, but it MUST also revoke the device that was lost.

Migration from the Stillpost Protocol 1.x is one-way and deliberate. A 1.x
backup container imports into a PAMP client, keys are re-derived under new
domain labels, and a signed succession statement is published: it names
the old account root and the new one, and it travels over 1.x as an
ordinary message so old contacts can see where the account went.

# Threat model

This section follows the structure of {{RFC3552}}.

## Assets

| ID | Asset |
|---|---|
| AS1 | Message content and attachments |
| AS2 | Sender and recipient identity per message |
| AS3 | Contact graph |
| AS4 | Room membership and size |
| AS5 | Timing, size and frequency |
| AS6 | Root key and recovery phrase |
| AS7 | Device keys and session state |
| AS8 | Roster and locator |
| AS9 | Sync blob |
| AS10 | Message history on devices |

## Adversaries

| ID | Adversary | Capability |
|---|---|---|
| A1 | Passive network observer | Reads links it controls |
| A2 | Active network attacker | Drops, delays, replays, modifies, injects |
| A3 | Malicious home | Deviates from the protocol, withholds, serves stale data, colludes |
| A4 | Malicious contact | A legitimate peer or room member acting adversarially |
| A5 | Malicious delivery service | Orders or suppresses commits |
| A6 | Device thief, locked | Physical possession, offline attack |
| A7 | Device thief, unlocked, or coercer | App access or forced unlock |
| A8 | Endpoint malware | Code execution on a device |
| A9 | Global passive adversary | Sees most links at once |
| A10 | Quantum adversary | Records now, decrypts later |
| A11 | Legal or administrative compeller | Acts on operators, stores, registries, hosts |
| A12 | Compromised sync storage | Reads, withholds or replays stored blobs |

## Composites of the middle

The catalogue rows name single adversaries for clarity. The design
posture is the composite of them:

| Composite | Definition | What is designed to survive (all target) |
|---|---|---|
| M1 | One home, fully exposed and deviating (A3 with its whole state public) | Every property except availability at that home |
| M2 | Both of an account's homes compromised | Confidentiality, identity and deniability hold; availability does not |
| M3 | A coerced operator (A11 applied to a home) | The canary and the seizure disclosure make compulsion visible; migration restores service |
| M4 | Homes, delivery service, log operator, push provider and DNS compromised at once | Content, identity, membership and deniability hold; delivery falls back to the remaining bearers, two of which need no network at all |

The proofs and the tests are expected to use the composites, not only
the single rows.

## Out of scope

A fully compromised endpoint for data it already holds; a user who
reveals secrets; side channels below the implementation requirements;
global active adversary with unbounded resources against anonymity.

# Security property catalogue

The catalogue is normative for this document set. Each row names the
statement, the adversaries it addresses, the method and the artifact. A
row is "proved" only when the artifact exists and passes in CI. At the
time of this draft every row is "target": early model sketches exist
for some rows, but no artifact establishes any statement yet.

| ID | Property | Adversary | Method | Artifact |
|---|---|---|---|---|
| CONF-1 | Message and attachment confidentiality | A1-A3, A5, A12 | Tamarin, CryptoVerif | `tamarin/core-confidentiality` |
| CONF-2 | PQ confidentiality if either half holds | A10 | CryptoVerif, Tamarin with break oracle | `cryptoverif/hybrid-combiner` |
| FS-1 | Forward secrecy | A6-A8 | Tamarin | `tamarin/ratchet-fs` |
| PCS-1 | Healing after k rekey rounds, no live peer required | A8 | Tamarin, game | `tamarin/ratchet-pcs` |
| AUTH-1 | In-session authenticity | A2-A4 | Tamarin, CryptoVerif | `tamarin/auth` |
| AUTH-2 | Key-compromise impersonation resistance | A8 | Tamarin | `tamarin/auth` |
| DENY-1 | 1:1 deniability | A4 | EasyCrypt game | `easycrypt/deniability` |
| DENY-2 | Room deniability under the MAC-only profile, with its stated cost | A4 | Tamarin, EasyCrypt | `tamarin/rooms-deny` |
| META-1 | Sealed sender | A3, A5 | Tamarin equivalence | `tamarin/metadata` |
| META-2 | Hidden room membership (size is not hidden when a room is small) | A3, A5, A9 | Tamarin equivalence | `tamarin/rooms-metadata` |
| META-3 | Shaping bucket independence | A1, A9 | exhaustive property test | `shaping/bucket_independence` |
| META-4 | Contact graph not disclosed | A3, A9 | Tamarin, model | `tamarin/metadata` |
| ID-1 | Locator binds to root and roster | A3 | Tamarin | `tamarin/identity` |
| ID-2 | Key transparency detects equivocation | A3 | Tamarin, log model | `tamarin/keytransparency` |
| ID-3 | Locator takeover needs the phrase or survives the veto window | A3, A6 | Tamarin | `tamarin/identity` |
| DEV-1 | Revoked device is cut off | A6, A7 | Tamarin | `tamarin/devices` |
| DEV-2 | Root key absent from devices | A6, A8 | code invariant | `invariants/root_absent` |
| DEV-3 | Expired lease removes authority | A6 | Tamarin | `tamarin/lease` |
| SYNC-1 | Sync blob secrecy and rollback detection | A12, A3 | Tamarin | `tamarin/sync` |
| SEARCH-1 | Search never leaves the device | A3, A8 | code invariant | `invariants/search_local` |
| ABUSE-1 | Abuse reports are deniable | A4 | game-based | `games/abuse_report` |
| PAIR-1 | Pairing authenticity | A2, A3 | Tamarin | `tamarin/pairing` |
| PAIR-2 | PSK single use and mixed into the schedule | A2 | Tamarin | `tamarin/pairing` |
| ROOM-1 | Room security under the PAMP profile | A3-A5 | cite MLS analyses, profile model | `tamarin/rooms` |
| CALL-1 | Media confidentiality and key separation | A1-A4 | media-frame AEAD and MAC model, key-separation game; SFrame {{RFC9605}} analyses for the interop profile | `calls/media-keys` |
| ROOM-2 | No split brain under DS takeover | A5 | Tamarin, state machine | `tamarin/rooms-takeover` |
| ROOM-3 | Bounded authenticity: authorship equals readership | A4 | Tamarin | `tamarin/rooms` |
| ROOM-4 | Automatic post-compromise recovery for group state | A8 | Tamarin, state machine | `tamarin/rooms-pcs` |
| REPL-1 | Replay rejected without a clock | A2 | Tamarin | `tamarin/replay` |
| AVAIL-1 | Delivery with two homes | A3 | state machine | `state/delivery` |
| AVAIL-2 | Silent loss and ack equivocation are attributable to a home | A3 | state machine | `state/delivery` |
| CENS-1 | Blocking resistance | A2, A11 | empirical | report |
| IMPL-1 | Memory safety, constant time, fuzzing | A8 | CI evidence | CI |
| IMPL-2 | Independent implementations agree | all | differential test | CI |
| IMPL-3 | Reproducible builds with published attestations | A11, A8 | CI evidence | CI |
| SEIZ-1 | A fully exposed intermediary's state yields no account linkage: the dump holds only values already served to it | A3, A11 | state-inventory model, Tamarin | `state/seizure` |
| DELAY-1 | Malicious withholding and delay are attributable from signed ack sequences and time buckets | A3 | state machine | `state/delivery` |
| CANARY-1 | Compelled disclosure is visible: the canary is normative, pinned and checked, and silence triggers loud refusal and migration | A11 | state machine | `state/canary` |
| PROBE-1 | Honest-home behaviour is client-observable: capability enforcement, sequence monotonicity and log consistency are probeable | A3 | test suite | `state/probes` |
| CUST-1 | A shard alone is information-theoretically empty; the assembled secret exists only inside a stated window | A6, A7, A11 | model, invariant | `state/custody` |
| CUST-2 | Seizure of fewer than t home custodians cannot forge a receipt, a disclosure or a canary, and the gap is visible per CANARY-1 | A11 | state machine | `state/custody` |
| PERF-1 | Inbox load: first-message render after a fetch is O(1) in session state (lazy verification) | none (resource) | benchmark, CI | `perf/inbox-load` |
| PERF-2 | Locator catch-up is amortized O(1) via witness-signed checkpoints | A3 | benchmark + log model | `perf/kt-catchup` |
| PERF-3 | N composite receipts: Ed448 halves batch-verified below N single verifications, ML-DSA-87 halves individually, with fallback | A3 | benchmark + batch soundness | `perf/batch-verify` |
| PERF-4 | A fragmented envelope survives the loss of any n-k erasure symbols | A2 | test | `perf/bearer-loss` |

The precise statements are in the properties document of this set.

# Security considerations

This section follows {{RFC3552}}.

**Deniability is a trade-off, not a free property.** A deniable message is
one that the recipient could have forged. PAMP accepts that for 1:1
messages and offers it as an option for rooms. A user who needs
non-repudiation, for example for a contract, MUST use signatures outside
the protocol.

**Hybrid means "secure if either half holds", not "twice as secure".**
CONF-2 rests on the combiner being a dual-PRF. The core document's
combiner is its own dual-PRF combiner in the sense of {{SP800-227}},
shaped like X-Wing, and no published analysis covers that instance, so CONF-2
rests on that assumption until its artifact exists.

**The MAC-only room profile allows in-room forgery.** Section 8.2 states
it, the room client shows it, and ROOM-1 is scoped accordingly. In
bounded mode forgery is bounded by readership (ROOM-3): a member can
forge only the epochs it can read.

**A stolen unlocked device is lost.** No protocol fixes that. The
compromised-revocation flow limits the damage forward and does not
recover what the thief already read.

**Traffic analysis is bounded, not removed.** Shaping makes size and time
independent of content within buckets. A global observer still counts
packets and correlates links.

**The recovery phrase is a single point of failure.** It is also the only
way back from a lost device. Clients MUST explain this and MUST NOT store
the phrase.

**Clients can be tampered with.** A server that ships the client can
disable verification for one user. Mitigations are reproducible builds, a
pinned log configuration and published release transparency. This is an
implementation property (IMPL-3), not a protocol one.

**PQ signature sizes are large.** ML-DSA {{FIPS204}}-87 signatures are 4627 bytes.
They appear only on records, never on chat messages, and the bearer
profiles account for them.

# Privacy considerations

This section follows {{RFC6973}}.

**Minimisation.** A home holds what the relay document's seizure
inventory lists. No profile, no contact, no group, no user key.

**Unlinkability.** Session tokens rotate, are per home, and are keyed by
a session secret, so a home cannot test them against account
identifiers. Sender identity never
appears on the wire in a form a home can verify.

**Observability.** A user can see what a home can see: the client shows
the tokens it uses, the buckets it fills, and the shaping profile in
force. This applies the data minimisation and user participation
guidance of {{RFC6973}} concretely.

**Secondary use and retention.** A home deletes an envelope once it is
delivered and acknowledged, or at the home's own retention limit; it
cannot see a message's TTL. An
operator that keeps logs is out of profile, and the operator guide says so.

**Distribution.** The threat model includes a legal compeller (A11). The
answer is architectural: no account registrations to hand over, no
content to produce,
two homes, mirrors, and clients that install without an app store.

# IANA considerations

This document requests the creation of the following registries, with
initial contents defined by the companion documents. Each uses the
Specification Required policy ({{RFC8126}}) and reserves a range for
private use where its document says so.

1. **PAMP Algorithm Identifiers**: hybrid KEM, signature, AEAD and hash
   identifiers (core document).
2. **PAMP Content Types**: the content types of the content document,
   with call control, channel post, key transparency head and
   sender-epoch key from the calls, rooms and locator documents.
3. **PAMP Bearer Identifiers**: HTTPS, direct channel, envelope-file,
   BLE, LoRa.
4. **PAMP Envelope Versions**.
5. **PAMP Key Transparency Log Modes** (locator document).
6. **PAMP Relay Operations**: the relay document's operations and the
   onion document's `onion-forward`.
7. **PAMP Relay Errors** (relay document).

It also requests:

- a provisional registration of the URI scheme `pamp` ({{RFC7595}}),
  for contact tokens, pairing codes and locator hints. Scheme name:
  pamp. Status: provisional. Applications: PAMP clients. Contact and
  change controller: Rajdeep Malakar, raj@stillpost.dev. Reference:
  this document and the locator document.
- the ALPN identifier `pamp/1` ({{RFC7301}}), identification sequence
  0x70 0x61 0x6d 0x70 0x2f 0x31, for the HTTPS binding (https
  document).
- the media type `application/vnd.pamp.envelope`, in the vendor tree,
  for the envelope-file binding; its template is in the envelope-file
  document.

It requests no MLS code point: the MLS interop profile of the rooms
document uses a private-use value, which IANA does not assign.

Other documents of the set make these requests, listed here so the set
has one index: the `PAMP` HTTP authentication scheme (https document);
the underscored DNS names `_pamp` and `_pamp-home` (locator document);
content types 1 to 19 (content, calls, rooms and locator documents);
relay operations and relay errors (relay and onion documents). Initial
values for the Algorithm Identifiers, Bearer Identifiers and Envelope
Versions registries are to be fixed in the next revision; this
revision names their entries but assigns no numbers.

# Implementation status

This section follows {{RFC7942}}.

Three artifacts exist. `pamp` 0.4.3 implements the
wire types, hybrid root and device keys, the hybrid KEM, the key
schedule, the recovery phrase, the backup container, the per-message
MAC, BLE and LoRa fragmentation and the signed-ack input.
`stillpost-client` 0.5.3 is a PAMP-only client
library with setup, join, recover, a local store, 1:1 sealing, a
skipped-key window, a replay check, an HTTPS transport and signed-ack
verification. `pamp-relay` 0.2.0 is a Rust relay that serves five of
the eleven relay operations (deposit, fetch, ack, mailbox-delete and
prekey-count, which the relay document now reserves) and the home-key endpoint from memory, signs deposit
acknowledgements and proxies the legacy Stillpost Protocol 1.x relay.

Automatic healing triggers, the key transparency
{{I-D.ietf-keytrans-architecture}} log, push delivery, the epoch tree,
calls (beyond the SFrame media protection and the call leg in
`stillpost-client`), the BLE, LoRa and envelope-file bindings, the direct channel,
onion deposits, threshold custody, the canary, probes and the
performance mechanisms are not implemented. No property row is proved; the catalogue above says
"target" and the documents say so in the present tense only where they
describe the design, not a result.

Reproducible builds (IMPL-3) are a target: the crates pin their
toolchains, and the release attestation and the rebuild check that
IMPL-3 describes are not yet in place.

--- back

# Acknowledgements

The design borrows deliberately from the published work of the Signal
team, Apple's PQ3 team, the MLS working group, the key transparency
working group, and the academic groups behind the analyses cited here.
Their results set the bar that this protocol must meet.

# Appendix A. The envelope diet

The envelope is small on purpose. Its unsealed header is three fields:
token, size class, time class. Everything else is inside the sealed body.
The body carries the ratchet header (which names keys and counters), the
content, and the shaping fill. A client MUST NOT compress the plaintext
before sealing it: compression before encryption leaks length. A user
who wants a smaller attachment compresses the file before attaching it.
