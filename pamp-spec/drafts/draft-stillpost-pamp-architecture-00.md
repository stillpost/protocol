---
title: "Private Asynchronous Messaging Protocol (PAMP): Architecture and Threat Model"
abbrev: "PAMP Architecture"
docname: draft-stillpost-pamp-architecture-00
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
date: 2026-12-10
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
--- abstract

This document describes the architecture of the Private Asynchronous
Messaging Protocol (PAMP), a messaging protocol designed for asynchronous
delivery over any bearer, with no accounts at the service, sealed
envelopes, hidden room membership, hybrid post-quantum cryptography,
deniable authentication and proofs for a named property catalogue. It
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
| Room | A group conversation with MLS state and hidden membership. |
| Channel | A large, public, broadcast-only group with weaker confidentiality by design. |
| Delivery service (DS) | The party that orders MLS commits for a room. It may be hostile. |
| Key transparency log | The append-only, audited log of locator records. |
| Bearer profile | The normative parameters for one bearer: fragment size, rekey cadence, shaping budget, TTL. |

## Design principles

P1. **The service holds nothing it does not need.** A home holds a mailbox
token, ciphertext and a size. It holds no account, no handle, no contact
list, no group and no key.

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

P6. **One encoding.** Deterministic CBOR with normative CDDL. No second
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
and a LoRa link at 50 bytes per packet. Section 5 defines the bearer
interface; Section 5.3 lists the four normative bindings.

**Asynchrony of trust.** No service holds an account. Identity is a key
pair, not a registration. A relay stores ciphertext under a token it
cannot link to a person, and a room's membership is invisible to it. Two
homes are required to complete setup, so no single operator can deny
service or observe the full picture.

**Asynchrony of time.** A message waits as long as its profile allows,
without a clock assumption for security. Sessions heal after a compromise:
a ratchet rekey repairs the session once the peer returns, even if the
peer was offline for weeks. Messages carry an optional signed
time-to-live; a client enforces it, and a home enforces it only for
undelivered ciphertext.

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
| Home (relay) | Mailbox tokens, envelopes, sizes, times | Sender, recipient identity, message content, group membership, contact graph |
| Room delivery service | Room identifiers, commits, epochs | Member identities, member count, message content |
| Key transparency log | Committed locator records, tree heads | Which records a client looked up (VRF labels), the plaintext of a record beyond its commitment |
| Witness | Tree heads | Nothing beyond the head |
| Bearer | Bytes in transit | Nothing it is not given: envelopes are already sealed |
| Auditor | Log proofs, auditor updates | Labels and values (commitments only) |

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
transparency document are the defence, and Section 9 states the exact
limit.

# Identity

## Root and device keys

An account has one root key pair. Its public half identifies the account.
Its private half exists only when a user enters the recovery phrase, at
setup, at recovery, or for a rare administrative action such as issuing a
roster for a new device when no current device is available.

A device has its own hybrid signature key pair and its own KEM keys. It
acts for the account only while its roster entry is valid and its lease
has not expired. A device never holds the root key.

## Account identifiers

The canonical account identifier is 48 bytes: the hash of the root public
key under a fixed domain label. It is too long to print or scan
comfortably, so two derived forms exist:

- a 32-byte commitment, used inside pairing codes and stillcode payloads.

A six-word form for reading aloud is left to implementations. It is not a
protocol value and MUST NOT be accepted where the 48-byte identifier is
required.

A client that receives a commitment MUST obtain the full identifier over
the pairing channel and verify the commitment before it trusts anything
else.

## Contact token

A contact token is a public, rotatable value that a person gives to
another person. It is not an account identifier: it is an unlinkable
pointer that resolves, through the locator, to an account. A user may hold
many tokens and rotate them; blocking a token does not reveal an account.

## Roster and lease

The roster is a signed, ordered list of devices. Each entry holds a device
public key, a lease start and end, a role and a status. The roster is
signed by the root key for a new device and by a current device for a
renewal. A device that is offline past its lease end loses authority: homes
refuse its envelopes and rooms remove it. The default lease is 30 days and
the user may change it.

Two revocation flavours exist and the spec MUST NOT merge them:

- **Retired**: the device is removed forward. It cannot read new messages,
  and the room rekeys. It keeps what it already has.
- **Compromised**: as retired, plus a signed remote-wipe request and a
  forced rekey of every contact's session with the account.

The protocol does not promise that a wipe executes. A thief keeps the
device offline and the request waits.

## Pairing

A new device joins by scanning a code shown by an existing device, or by
showing a code that the existing device scans. The code carries a
commitment to the key bundle, a delivery capability and a single-use
256-bit pre-shared secret (PSK). The key bundle itself travels over any
bearer, because it is too large for a code. The PSK makes the first
session post-quantum secure immediately, even over a link that cannot
carry an ML-KEM ciphertext, and the hybrid rekey upgrades it in the
background.

The code is a secret. A camera at shoulder height reads it. The client
says so before it shows one.

# The envelope and the bearer interface

## What a home sees

A home sees a fixed-length envelope. It contains:

- a mailbox token (opaque, unlinkable);
- a size class, filled to the bucket length;
- a time class, filled by the sending schedule;
- a sealed body, encrypted to the recipient's session or intro key.

It does not contain a sender name, a sender identifier, a recipient
identifier, a content type in clear, or a group identifier.

## Mailbox token and delivery capability

A mailbox token is derived per account, per home and per epoch, and it is
rotated when a device is removed. The delivery capability is a rotatable
secret that a sender needs in order to deposit. Without it a home refuses
the envelope, which bounds spam without an account system. A user can
issue a fresh capability to a new correspondent and revoke it silently,
which is what "block" means here.

## Homes, two of them

An account registers with two homes. Setup may start with one; the client
nags until the second exists. A sender deposits to both, and a recipient
pulls from both. A home failure costs latency, not messages. Inter-relay
delivery uses a resolve step, so a sender that knows only one home of a
recipient can still deliver.

## The bearer abstraction

A bearer carries opaque frames. Its interface has seven operations:
`open`, `send`, `recv`, `poll`, `resume`, `close` and `capabilities`. Each
operation has an error vocabulary of its own, and the protocol above it
sees only a queue of frames of bounded size.

Four bindings are normative in PAMP 1.0:

| Binding | Frame size | Rekey cadence | Shaping budget | First contact |
|---|---|---|---|---|
| HTTPS | up to 1 MiB (size class 6) | 32 rounds | on | yes |
| Envelope file | unbounded | 32 rounds | on | yes, by file |
| Bluetooth LE | 182 bytes usable | 8 rounds | reduced | yes, in person |
| LoRa | 51 to 222 bytes | 4 rounds | minimal | no (pairing only) |

LoRa carries no first contact: an ML-KEM-1024 ciphertext is 1568 bytes and
a single introduction would consume dozens of packets and most of a duty
cycle. A session must exist before a LoRa link is useful. This is a stated
limit, not a bug.

# Message flow

A sender that holds a session seals a message into an envelope, fills it
to the profile's bucket, and deposits it at both homes of the recipient
under the current mailbox token and capability. The recipient's device
polls, or receives a wake-up, fetches, opens and acknowledges. The
acknowledgement carries the sequence number and travels back over the
same bearer; this edition reserves a signature field but defines no
signing key, so a signature is not required.

A sender that holds no session fetches the locator, verifies it against
the transparency log, checks the account identifier against the contact
token, and starts a session with the intro key. This is one round trip on
a rich bearer and a slow exchange on a poor one; the document for each
bearer states which is which.

A message TTL is sealed inside the body; a home cannot read it. A home
deletes an undelivered envelope when its own retention limit expires, not
at the message TTL. The recipient enforces the message TTL. A home that
deletes an envelope early cannot prove it did not deliver it; that is why
delivery reports are optional and at-least-once.

# Rooms and channels

## Rooms

A room is an MLS group (see {{RFC9420}}) with the PAMP profile. The profile
fixes a hybrid ciphersuite and a MAC-only application profile, and it
hides membership from the DS. Because no registered MLS ciphersuite has
both a hybrid KEM and a post-quantum signature at the 1024/87 level, PAMP
registers a private-use ciphersuite and is deliberately not interoperable
with other MLS deployments.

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

A backup is a container encrypted under a hybrid key derived from the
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

## Out of scope

A fully compromised endpoint for data it already holds; a user who
reveals secrets; side channels below the implementation requirements;
global active adversary with unbounded resources against anonymity.

# Security property catalogue

The catalogue is normative for this document set. Each row names the
statement, the adversaries it addresses, the method and the artifact. A
row is "proved" only when the artifact exists and passes in CI. At the
time of this draft every row is "target": no artifact exists yet, and this
document says so rather than implying otherwise.

| ID | Property | Adversary | Method | Artifact |
|---|---|---|---|---|
| CONF-1 | Message and attachment confidentiality | A1-A3, A5, A12 | Tamarin, CryptoVerif | `tamarin/core-confidentiality` |
| CONF-2 | PQ confidentiality if either half holds | A10 | CryptoVerif, Tamarin with break oracle | `cryptoverif/hybrid-combiner` |
| FS-1 | Forward secrecy | A6-A8 | Tamarin | `tamarin/ratchet-fs` |
| PCS-1 | Healing after k rekey rounds | A8 | Tamarin, game | `tamarin/ratchet-pcs` |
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
| DEV-1 | Revoked device is cut off | A6, A7 | Tamarin | `tamarin/devices` |
| DEV-2 | Root key absent from devices | A6, A8 | implementation invariant | `invariants/root_absent` |
| DEV-3 | Expired lease removes authority | A6 | Tamarin | `tamarin/lease` |
| SYNC-1 | Sync blob secrecy and rollback detection | A12, A3 | Tamarin | `tamarin/sync` |
| PAIR-1 | Pairing authenticity | A2, A3 | Tamarin | `tamarin/pairing` |
| PAIR-2 | PSK single use and mixed into the schedule | A2 | Tamarin | `tamarin/pairing` |
| ROOM-1 | MLS room security under the PAMP profile | A3-A5 | cite MLS analyses, profile model | `tamarin/rooms` |
| CALL-1 | Media confidentiality and key separation | A1-A4 | SFrame analysis, key-separation game | `calls/sframe-keys` |
| ROOM-2 | No split brain under DS takeover | A5 | Tamarin, state machine | `tamarin/rooms-takeover` |
| REPL-1 | Replay rejected without a clock | A2 | Tamarin | `tamarin/replay` |
| AVAIL-1 | Delivery with two homes | A3 | state machine | `state/delivery` |
| CENS-1 | Blocking resistance | A2, A11 | empirical | report |
| IMPL-1 | Memory safety, constant time, fuzzing | A8 | CI evidence | CI |
| IMPL-2 | Independent implementations agree | all | differential test | CI |

The precise statements are in the companion catalogue file of the project
and are reproduced in the core document for the properties it owns.

# Security considerations

This section follows {{RFC3552}}.

**Deniability is a trade-off, not a free property.** A deniable message is
one that the recipient could have forged. PAMP accepts that for 1:1
messages and offers it as an option for rooms. A user who needs
non-repudiation, for example for a contract, MUST use signatures outside
the protocol.

**Hybrid means "secure if either half holds", not "twice as secure".** The
combiner is a dual-PRF; the proof for CONF-2 depends on the combiner being
an approved construction. A custom combiner voids the claim.

**The MAC-only room profile allows in-room forgery.** Section 8.2 states
it, the room client shows it, and ROOM-1 is scoped accordingly.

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
implementation property (IMPL-1), not a protocol one.

**PQ signature sizes are large.** ML-DSA-87 signatures are 4627 bytes.
They appear only on records, never on chat messages, and the bearer
profiles account for them.

# Privacy considerations

This section follows {{RFC6973}}.

**Minimisation.** A home holds a token, a ciphertext and a bucket. No
profile, no contact, no group, no key.

**Unlinkability.** Tokens rotate, are per home, and are not derived from
the account identifier in a way a home can test. Sender identity never
appears on the wire in a form a home can verify.

**Observability.** A user can see what a home can see: the client shows
the tokens it uses, the buckets it fills, and the shaping profile in
force. This is the "observability" and "dissociability" guidance of
{{RFC6973}} applied concretely.

**Secondary use and retention.** The protocol defines no retention: a home
deletes an envelope once delivered and acknowledged, or at its TTL. An
operator that keeps logs is out of profile, and the operator guide says so.

**Distribution.** The threat model includes a legal compeller (A11). The
answer is architectural: no accounts to hand over, no content to produce,
two homes, mirrors, and clients that install without an app store.

# IANA considerations

This document requests the creation of the following registries, with
initial contents defined by the companion documents:

1. **PAMP Algorithm Identifiers**: hybrid KEM, signature, AEAD and hash
   identifiers, with a "Private Use" range.
2. **PAMP Content Types**: text, attachment, reaction, reply, edit, poll,
   view-once, thread, sticker, receipt, typing, read state, room control.
3. **PAMP Bearer Identifiers**: HTTPS, envelope-file, BLE, LoRa.
4. **PAMP Envelope Versions**.
5. **PAMP Key Transparency Log Modes**.

It also requests:

- a URI scheme `pamp:` for contact tokens, pairing codes and locator
  hints;
- an ALPN identifier `pamp/1` for the HTTPS binding;
- a media type `application/pamp-envelope` for the envelope-file binding;
- a private-use MLS ciphersuite code point in the MLS registry, as
  described in the rooms document.

# Implementation status

Three artifacts exist. `pamp` 0.4.0 implements the wire types, hybrid root
and device keys, the hybrid KEM, the key schedule, the recovery phrase, the
backup container and the per-message MAC. `stillpost-client` 0.5.0 is a
PAMP-only client library with setup, join, recover, a local store, 1:1
sealing and an HTTPS transport. `pamp-relay` is a Rust relay that serves five of the eleven
relay operations from memory and proxies the legacy SPT/1 relay.

The skipped-key ratchet window and healing, key transparency log, push
delivery, rooms, calls and the BLE, LoRa and envelope-file bindings are
not implemented. No property row is proved; the catalogue below says
"target" and the documents say so in the present tense only where they
describe the design, not a result.

# References

## Normative references

- {{RFC2119}} and {{RFC8174}}: requirement language.
- {{RFC8949}}: deterministic CBOR.
- {{FIPS203}} and {{FIPS204}}: ML-KEM and ML-DSA.

## Informative references

- {{RFC3552}}, {{RFC6973}}, {{RFC7942}}: document structure.
- {{RFC9420}} and {{RFC9750}}: MLS and its architecture.
- {{RFC10073}}: composite ML-DSA signatures.
- {{I-D.ietf-mls-pq-ciphersuites}}: ML-KEM and hybrid MLS suites.
- {{I-D.ietf-keytrans-protocol}} and {{I-D.ietf-keytrans-architecture}}:
  key transparency.
- {{I-D.irtf-cfrg-hybrid-kems}} and {{SP800-227}}: hybrid combiners.
- {{RFC9605}}: SFrame, used for calls.
- {{RFC7748}} and {{RFC8032}}: X448 and Ed448.

# Comparison with existing protocols

A sourced comparison is maintained in the project's comparison matrix.
This section states only what the comparison settles, with the primary
sources named.

Signal ships a post-quantum ratchet (SPQR, October 2025; required in
libsignal from August 2026) and a key transparency system (Automatic Key
Verification, August 2026), with published analyses (ProVerif,
CryptoVerif, Tamarin, and a machine-code-level Lean proof). Apple's PQ3 is
analysed in Tamarin (USENIX Security 2025). MLS has a published analysis
lineage (RFC 9750, Section 8.7).

PAMP therefore does not claim to be first with a post-quantum ratchet, a
formal analysis or key transparency. It claims the rows where the others
have a gap, each with an artifact: hidden room membership including size,
sealed sender with hidden recipient sets, deniable rooms, four normative
bearers of which two need no network, shaping on by default with a stated
budget, and post-quantum authentication (Signal's PQ authentication is
classical today; the MLS PQ suites that move authentication to ML-DSA are
not deployed).

# Open issues and research risks

1. **The MAC-only room profile.** The proof must separate deniability from
   in-room forgery. If it cannot, the signed profile becomes the default.
2. **The private-use MLS ciphersuite.** It needs a stable code point and a
   contribution to the MLS PQ suite work, or the profile pins an
   unassigned value and accepts churn.
3. **The COSE composite signature format.** No profile exists; PAMP
   defines one and should propose it to LAMPS.
4. **LoRa profiles.** The duty-cycle budget and the rekey cadence are
   engineering estimates until measured on hardware.
5. **Witness operation.** Who runs the witnesses, and how they are paid,
   is an operations problem that the key transparency document must
   answer before the log is public.

# Change control

PAMP/1.0 is published as a dated edition. There are no minor versions on
the wire: a change is an erratum (no wire effect) or a new edition. The
CDDL, the registries and the test vectors ship together, and a client
states its edition in every handshake.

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
content, and the shaping fill. A bearer profile MUST NOT compress the envelope:
compression before encryption leaks length, so PAMP does not do it. A user
who wants a smaller attachment compresses the file before attaching it.
