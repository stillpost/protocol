---
title: "PAMP Locator and Contact Token"
abbrev: "PAMP Locator"
docname: draft-malakar-pamp-locator-00
category: info
submissiontype: independent
ipr: trust200902
area: "Applications and Real-Time"
workgroup: "Independent Submission"
keyword:
  - messaging
  - post-quantum
  - key transparency
  - locator
date: 2026-12-13
author:
    name: Rajdeep Malakar
    organization: Stillpost
    email: "raj@stillpost.dev"
normative:
  RFC8949:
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
  RFC8552:
  I-D.ietf-keytrans-protocol:
  I-D.ietf-keytrans-architecture:
  RFC6973:
  RFC3552:
  RFC7942:
  I-D.irtf-cfrg-hybrid-kems:
  RFC8610:
--- abstract

This document defines the locator and the contact token of the Private
Asynchronous Messaging Protocol (PAMP). The locator is the signed record
that maps an account to its current devices, its two homes and its intro
key. The contact token is the rotatable pointer that a person hands to
another person. It also defines the key transparency log that lets a
client detect that a locator was equivocated, and the DNS discovery
records that let a client find a home from a domain. It carries the
properties ID-1, ID-2, ID-3 and META-4.

--- middle

# Introduction

PAMP has no account directory. A device that wants to reach an account
for the first time needs three things: a way to name the account that
can be handed out and rotated, a way to learn where its homes are, and a way to
know that the record it received is the same one every other client sees.
This document provides all three.

The locator is the single source of truth for an account's reachability.
It is signed by the root key, versioned by a monotone counter, and
committed to a key transparency log {{I-D.ietf-keytrans-architecture}}. The contact token is a public,
rotatable value that resolves to an account through the locator; the
token itself does not contain the account identifier. DNS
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
| VRF label | A pseudorandom label under which a record is stored; only the log operator can map it to an account. |
| Merge delay | The published window between a record being committed and being mergeable. |
| Forward record | A DNS TXT record that maps a domain to a home root and endpoint. |
| Reverse record | A DNS TXT record that maps a home endpoint back to the domain it serves. |

# Contact token

## What it is

A contact token is 32 bytes. It is derived from the account identifier
and a per-token salt:

~~~
contact-token = SHA-512(
  "pamp/contact-token/1" || account_id || salt)[0:32]
~~~

where `account_id` is the 48-byte canonical form and `salt` is 16 random
bytes chosen per token by the account. The salt is stored in the sync
blob. A sender checks that a token belongs to the account it resolves
to with the token's salt: the salt of the token published in the
record is in field 14, and the salt of any other token travels in the
contact code that carried it, so privately handed-out tokens are
checkable without being published or linked to each other. The token is public: it
may be printed, scanned, sent in a message, or posted.

What a person hands to a new contact is a contact code: the token, its
16-byte salt and a 16-byte intro secret, 64 bytes in all. The intro
secret is chosen per token and never published; it lets its holder
deposit a first message (relay document), which the token alone does
not. A code lives as long as its token: revoking or rotating a token
withdraws its intro capability at every home.

## What it does not reveal

A contact token does not contain the account identifier. A party that
holds only a token, without its code or the record, cannot derive the
identifier from it. A token is not unlinkable from its account
once it is published, however: the log operator's token-to-label index
ties every published token to its account's label, and field 6 of the
locator record carries the current token next to the account
identifier, so anyone who fetches the record links the two. Unlinkability
therefore holds only against a party that sees neither the index nor the
records, such as a correspondent who was given a single token. A token
that is never published in a record, and is resolved out of band, avoids
the index.

## Rotation and blocking

An account may hold many tokens and rotate them at will. Issuing a new
token costs nothing but a sync-blob update. Revoking a token means
deleting its salt from the sync blob and publishing a locator version
without it; the log operator then removes the token from its index, and
the token resolves to nothing.
Blocking a correspondent is done by revoking the token it holds, which
reveals nothing about the account to that correspondent.

## Resolution

A client that holds a contact token resolves it to a label by asking the
log operator, which stores the token-to-label index built when the
record was published. The operator learns the token and returns the
label. The client fetches the record by label and checks that the token equals `SHA-512("pamp/contact-token/1" ||
account_id || salt)[0:32]` for the record's account identifier and the
token's salt (field 14, or the contact code); a token
that does not check is a forged index entry, and the client refuses
loudly. Because the account identifier is the hash of the root public
key in the record, an operator cannot point a token at another account.
The client also verifies the record against the key transparency log
before it trusts the account identifier inside it.

Because the operator built the index from the record, it knows which
account the token belongs to; the request tells it that someone is
looking that account up. The oblivious resolution below hides who
is asking, not which account is asked for.

## Oblivious resolution

A client that does not want the log operator to learn who is asking MAY
resolve through an onion hop of the onion document: the request peels
at the hop, the hop performs the resolve and the locator-get, and the
operator sees the hop's address, not the client's, so the operator no
longer learns who asked. It still learns which account was
looked up, because it maps every token and label to its account. The
limit: the hop now sees the asker, so the client treats the hop with
the same probe and pinning rules as any relay.

# Locator record

## Schema

A locator record is a CBOR map with the following fields. The CDDL {{RFC8610}} is in
`cddl/locator.cddl` in the `pamp-spec` repository; on any disagreement,
this document is authoritative.

~~~
locator-record = {
  1 => account-id,           ; 48-byte canonical account identifier
  2 => locator-version,      ; monotone counter
  3 => [1* device-id],       ; current devices
  4 => [1* home-entry],      ; homes, exactly two in normal operation
  5 => intro-key,            ; hybrid KEM public key and one-time spool
  6 => contact-token,        ; a current contact token (rotatable)
  7 => unix-seconds,         ; issued at, bucketed by the profile
  8 => hybrid-sig,           ; root or device signature
  9 => kt-proof,             ; key transparency proof
  10 => roster,              ; the roster this record answers to
  11 => locator-signer,      ; who signed field 8
  ? 12 => unix-seconds,      ; staged update: effective at this time
  13 => bytes,               ; root public key (4217 bytes)
  14 => bytes,               ; salt of the field 6 token (16 bytes)
}

locator-signer = {
  1 => uint,                 ; 0 = root, 1 = device
  2 => device-id,            ; present only when field 1 is 1
}
~~~

`home-entry` is:

~~~
home-entry = {
  1 => tstr,                 ; home URL or hint
  2 => bytes .size 32,       ; home-id (relay document)
  3 => bearer-profile-id,    ; preferred bearer profile (0..15)
  4 => tstr,                 ; optional TURN URL, empty when absent
  5 => bytes .size 32,       ; intro mailbox token (relay document)
}
~~~

`intro-key` is a map `{1: intro-kem-pk, 2: [* one-time-kem]}`. Field 1
is the hybrid KEM public key of the core document: an X448 {{RFC7748}}
key and an ML-KEM-1024 {{FIPS203}} key, 1624 bytes. Field 2 is the
one-time prekey spool, each entry `{1: key id, 2: hybrid KEM public
key}`; it may be empty.

## Signing

The signature covers the deterministic CBOR {{RFC8949}} encoding of a
map that holds fields 1 through 7, 10, 11, 13, 14 and, when present, 12.
Field 13 carries the root public key, so that a sender with no prior
contact can verify the record: it checks that the account identifier
in field 1 is the hash of field 13, as the core document defines it,
then verifies the signatures with that key. It does not cover field 8 (the
signature itself) or field 9 (the KT proof): the proof is added by the log
operator and is not part of the signed content. The signature algorithm
is the hybrid ML-DSA-87 {{FIPS204}} plus Ed448 {{RFC8032}} of the core document.

A new locator and a locator that changes the root-signed roster are signed
by the root key. A locator that only changes homes, intro key, contact
tokens or the one-time spool and carries an unchanged, valid roster may be
signed by a current device from that roster. Field 11 names the signer:
`{1: 0}` for the root, `{1: 1, 2: device-id}` for a device. A verifier
checks the root signature against the root key it holds; for a device
signature it checks the roster's own root signature first, then the device
signature, then the device's lease. This is what lets a device renew a
locator without the phrase.

A device that receives a locator verifies its signature under the
signer rules above, including the roster's root signature, before it
uses any field.

## Versioning

The locator version is a monotone counter scoped to the account. A
client accepts a locator only if its version is greater than any version
it has seen for that account. A stale or equal version is rejected with
no further processing. This is what stops a home from serving an old
record (ID-1).

A new locator and a locator that changes the root-signed roster are
signed by the root key; a locator that only rotates homes, intro key,
contact tokens or the spool may be signed by a current device, under
the signer rules of the devices document. A
staged update (field 12 set) is signed the same way; what differs is
when it takes effect, not who signed it.

## Staged updates and the veto window

There are no accounts, so a hostile locator update is the account
takeover of this protocol. A locator record may carry field 12, an
effective time in the future. A device-signed record that changes the
homes or the intro key MUST carry it, so such a change is always
staged and can be vetoed. A record whose effective time has not
arrived is **staged**: homes MUST keep serving the current record until
that time, and clients that observe a staged record MUST surface a
"locator change pending" notice to the account's devices. The staged
record enters the key transparency log like any other, so contacts see
it as pending. A client accepts no record until its leaf has merged
into the log; a merged staged record takes effect at its field 12 time,
and until then a client uses the current record and shows the pending
change.

Any current device MAY veto a staged update by publishing a locator with
a higher version and an effective time at or before the staged one. A
veto wins because the version rule accepts only higher versions. A
client that holds a live device MUST veto automatically when it sees a
staged update it did not author. The veto window is 24 hours by default,
which matches the locator refresh cadence; a root-signed roster policy
MAY shorten it, including to zero for users who prefer convenience.

The recovery phrase bypasses the veto window: it derives the root key,
and a root-signed locator takes effect without a veto window. This is
the intended escape hatch, and it is safe because the root key exists
nowhere except when derived from the phrase. The merge delay of the log
still applies: the new record is visible as pending in the log for 24
hours, and the account's live devices see it, so a stolen root key
cannot replace a locator unseen.

The property is ID-3: a locator takeover requires the recovery phrase,
or a staged update that survives its veto window with no live device
objecting.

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
it. The list is signed as part of the locator, and field 10 carries the
signed roster that the list must match. A home cannot add or remove a
device without either the root key or a current device, and a client that
sees a list that does not match the roster rejects the record.

## One-time prekey spool

The intro key is long-lived. Forward secrecy for the first message comes
from the one-time prekey spool published alongside the locator: a list
of hybrid KEM {{I-D.irtf-cfrg-hybrid-kems}} public keys, each usable once. The spool is refilled by the
device when it is low; each device tracks its own use of the spool (core
document), so the pool cannot starve silently. If the spool is empty, the sender uses the intro
key alone and the first message has reduced forward secrecy; the client
tells the user.

## Key transparency proof

Field 9 carries the proof that this locator record is in the log and that
the log has not equivocated. Its structure is:

~~~
kt-proof = {
  1 => uint,                 ; log tree size
  2 => bytes,                ; inclusion proof
  3 => bytes,                ; consistency proof
  4 => bytes,                ; VRF output (label mask)
  5 => [1* bytes],           ; witness signatures (2f+1)
  6 => bytes,                ; VRF proof for the label
}
~~~

The proof is checked by the client against a pinned log configuration
before the locator is trusted. A locator without a valid proof is
rejected, even if its root signature is valid.

# Key transparency

## Design

This document defines the leaf format, the labels, the witnesses, the
gossip rule and the merge delay. It does not yet fix the VRF algorithm,
the tree hash or the proof encodings; it follows the structure of the
key transparency protocol {{I-D.ietf-keytrans-protocol}} for them, and
fixing them for PAMP is an item for the next revision. Where the two
disagree, this document governs PAMP records.

A single tree holds commitments to locator records. Each account's
record is stored under a VRF-derived label, so a party without the VRF
key cannot compute an account's label, and a client can check that a
record is in the tree.

The log operator also holds a contact index: at publish it sees the
record's account id (it must, to compute the label) and stores the pair
`contact-token -> label` for the tokens in the record. A resolve request
names a contact token and gets a label back. Every token of an account
maps to that account's label, so the index ties all of an account's
published tokens together.

Merged leaves are append-only. A new locator version produces a new
leaf; a leaf still inside its merge delay is pending and can be
superseded, as the merge delay section describes. A client that fetches a
record also fetches the inclusion proof and, when it has seen an older
head, the consistency proof between the two heads.

## Witnesses

A tree head is co-signed by 2f+1 witnesses out of 3f+1. A client that
receives a head checks that at least 2f+1 witness signatures verify
against its pinned witness set. A log operator that equivocates has to
produce two different heads with valid witness signatures, which
requires colluding with f+1 witnesses. The witness set is pinned in the client at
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

## Split views

A log operator that equivocates serves different tree heads to different
clients. Two tree heads that disagree for the same tree size, each validly
signed, are machine-checkable equivocation evidence: they cannot both
be honest, and no interpretation reconciles them. A client that holds
two such heads, or that receives a head which disagrees with one it
pinned or received in band, MUST:

1. treat the operator as equivocating, not merely faulty;
2. refuse the log loudly and fall back to its pinned heads and the
   witness co-signatures;
3. publish the two heads to its contacts in band, so the equivocation is
   evidence anyone can verify.

## VRF labels

The label under which a record is stored is the output of a VRF keyed
by the log's VRF secret key, evaluated on the account identifier. The
VRF public key is published in the log configuration. A client cannot
compute a label; it receives the label with a VRF proof and verifies the
proof against the public key and the account identifier it expects. The
log operator holds the secret key and therefore knows which account
every label belongs to; the VRF hides labels from everyone else. The
operator cannot serve a different record to a different client without
the clients detecting the inconsistency through gossip.

## kt-log-entry

The leaf stored in the tree is:

~~~
kt-log-entry = {
  1 => bytes,                ; VRF label, 32 bytes
  2 => locator-version,
  3 => bytes,                ; commitment to the locator record
  4 => unix-seconds,         ; timestamp, bucketed
}
~~~

The commitment is the first 32 bytes of SHA-512 over the domain label
`"pamp/locator-commit/1"` and the canonical encoding of the locator
record excluding the KT proof.
A client that receives a locator recomputes the commitment and checks it
against the leaf.

## Properties

ID-1 (locator binds to root and roster): a locator is bound to the root
key by the hybrid signature and to the roster by the device list it
contains. A home cannot substitute a different device list without
breaking the signature.

ID-2 (key transparency detects equivocation): the combined tree, the
witness co-signing, the in-band gossip and the merge delay together
make an operator that serves different heads to different clients
detectable when the affected clients, or an auditor, exchange heads,
unless f+1 witnesses collude; the properties document gives the exact
statement.

ID-3 (locator takeover is hard without the phrase): a locator update
signed by a device its owner does not control (a stolen current
device) is staged, and is either vetoed by a live device within the
veto window, or survives the window with no live device objecting; an
update that takes effect at once requires the root key, that is, the
recovery phrase. A staged update is visible
to contacts through the key transparency log before it takes effect.

# DNS discovery

DNS is one path, not the path. A censor or a hostile registrar can
kill a TXT record; the protocol therefore treats discovery as
redundant:

- A client MUST cache the last locator and both homes it saw for every
  contact, and MUST keep messaging with cached homes when discovery
  fails. Discovery is for first contact and for rotation, not for
  everyday delivery.
- First contact needs no DNS at all: the contact token travels by QR,
  envelope file or in person.
- The two homes give two independent discovery targets: a client that
  cannot resolve one home's records resolves against the other.

Loss of discovery costs new contacts, not existing conversations.

## Forward record

A domain that hosts a home publishes a TXT record at `_pamp.<domain>`
(the underscored naming of {{RFC8552}}):

~~~
v=pamp1 root=<home-public-key> endpoint=https://<host>
~~~

where `root` is the home's pinned public key identifier and `endpoint`
is the home's URL. A client that adds a home by domain fetches this
record, extracts the endpoint and the root, and pins the root on first
use. The record is a pointer only: it does not authenticate the home
beyond the pinned key.

## Reverse record

A home publishes a TXT record at `_pamp-home.<home-host>`, a different
owner name from the forward record, so the two do not collide when the
home's host and the domain are the same:

~~~
v=pamp1 root=<home-public-key> serves=<domain>
~~~

which states that the home serves the domain. A client that resolves a
home by endpoint checks the reverse record and refuses the home if the
reverse record does not match the forward record's root. This is the
defence against a home that claims to serve a domain it does not.

## No first contact over LoRa

DNS discovery requires a network. A LoRa-only device cannot discover a
home this way and MUST be paired with a home hint already in its locator.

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
| ID-3 | Locator takeover needs the phrase or survives the veto window | target |
| META-4 | Contact graph not disclosed | target |

"target" means the statement exists and the artifact does not.

# Security considerations

This section follows {{RFC3552}}.

**A stolen root key can replace the locator.** A client accepts a record
only once its leaf has merged, so a replacement takes effect after the
24-hour merge delay; during the delay the pending record is visible to
the account's own devices, and the user can recover the account from
the phrase. After it, the replacement is live until recovery. The protocol does not promise
to prevent a compromise of the root key; it promises to make it visible.

**A home or log operator can serve a stale locator.** Version
monotonicity stops an older version from being accepted, but an operator
can withhold a newer one.
The client detects withholding through gossip and through the two-home
redundancy.

**A log operator can equivocate.** The witness co-signing and the gossip
rule are the defence. An operator that colludes with f+1 or more
witnesses can produce two validly co-signed heads, and witness refusal
no longer stops it, and ID-2 gives no guarantee; gossip between
affected clients may still reveal it.

**DNS is not authenticated.** The forward and reverse records are
pointers. Authentication comes from the pinned home key, not from DNS.
A client that trusts DNS without pinning is broken.

# Privacy considerations

This section follows {{RFC6973}}.

**The contact graph is not disclosed.** A home sees mailbox tokens and
envelope sizes. It does not see which account a mailbox token belongs
to, or who is talking to whom. Contact tokens are a different matter:
published tokens are tied to their account by the log's index and by
the locator record, and the log operator, which holds the VRF secret
key, knows which account every label belongs to. What the operator
learns from a resolve is that some client looked an account up, not
which client, if oblivious resolution is used.

**The log operator sees records.** The tree holds commitments, but the
operator receives every record at publish and serves records through
locator-get, so it sees account identifiers, device lists, homes and
contact tokens. A locator record is public by design and holds no
contacts.

**Gossip leaks head sizes.** A gossip message carries the tree size and
root hash. A peer learns that the sender has seen a head of that size,
which is a weak signal about the sender's activity level. The shaping
profile may batch gossip messages to bound this.

# IANA considerations

This document asks for:

- the content type `kt-head` (value 17) in the PAMP Content Types
  registry, used for in-band gossip of tree heads;
- the PAMP Key Transparency Log Modes registry entry for the
  combined-tree mode, the initial entry of that registry, which the
  architecture document creates;
- the underscored DNS node names `_pamp` and `_pamp-home`, for TXT
  records, in the "Underscored and Globally Scoped DNS Node Names"
  registry ({{RFC8552}}).

The `pamp` URI scheme is requested by the architecture document.

# Implementation status

This section follows {{RFC7942}}.

The `pamp` crate implements the locator, home-entry and proof types and
their CBOR, and the `stillpost-client` crate builds and signs a locator
record. The key transparency log, VRF labels, witnesses, gossip, the
contact index, DNS discovery and the locator relay operations are not
implemented; `pamp-relay` answers `not_found` for locator-get and
locator-resolve and 501 for locator-publish. Those properties remain
"target".

--- back

# Appendix A. CDDL module

An informative CDDL copy of these types is `cddl/locator.cddl` in the `pamp-spec`
repository. This document is authoritative; a disagreement is a defect in the module.

# Appendix B. Constants

| Constant | Value |
|---|---|
| Account identifier (canonical) | 48 bytes |
| Contact token | 32 bytes |
| Device identifier | 16 bytes |
| Intro key | 1624 bytes (56 + 1568) |
| Default merge delay | 24 hours |
| Witness threshold | 2f+1 of 3f+1 |
| Default homes | 2 |