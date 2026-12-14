---
title: "PAMP Relay Protocol"
abbrev: "PAMP Relay"
docname: draft-malakar-pamp-relay-00
category: info
submissiontype: independent
ipr: trust200902
area: "Applications and Real-Time"
workgroup: "Independent Submission"
keyword:
  - messaging
  - relay
  - mailbox
  - asynchronous
date: 2026-12-13
author:
    name: Rajdeep Malakar
    organization: Stillpost
    email: "raj@stillpost.dev"
normative:
  RFC8949:
  RFC8610:
informative:
  RFC3552:
  RFC6973:
  RFC7942:
  RFC9420:
  FIPS204:
    title: "Module-Lattice-Based Digital Signature Standard"
    author:
      - org: NIST
    date: 2024-08
    seriesinfo:
      FIPS: "204"
  RFC9110:
--- abstract

This document defines the relay protocol of the Private Asynchronous
Messaging Protocol (PAMP). A relay is a home: it stores sealed envelopes
under a mailbox token and serves them to devices that hold the matching
capability. It defines the abstract bearer interface, the relay
operations, the mailbox token and delivery capability, the two-home
redundancy, the exposed and deviating home, and
the error vocabulary. It carries META-1, META-3, AVAIL-1, AVAIL-2,
REPL-1, SEIZ-1, DELAY-1, CANARY-1 and PROBE-1.

--- middle

# Introduction

A PAMP relay is a home. It holds a mailbox token, a sealed envelope and
a size. It holds no account registration, no handle, no contact list, no group
and no user key (it does serve public locator records and each
account's intro mailbox, which are published); its only key is its own signing key. Its job is to store bytes that it cannot read and to serve them to
the party that can. The protocol above the relay sees only a queue of
frames of bounded size. The model is deliberately unlike group-delivery designs such as MLS {{RFC9420}}, where the delivery service sees membership; a PAMP home sees none.

The relay protocol is deliberately small. It has eleven operations, one
of which is a capability issue, one of which is a revocation and one of
which subscribes to push wake-up. Everything else is deposit, fetch,
acknowledge, locator work, prekey counting and mailbox deletion. There is
no user registration, no login, no session with the relay and no account
state.

## Requirements language

{::boilerplate bcp14-tagged}

# Terminology

| Term | Meaning |
|---|---|
| Home | A relay that stores envelopes for a mailbox token. |
| Mailbox token | An unlinkable routing label a home uses to store envelopes. |
| Delivery capability | A rotatable secret granting the right to deposit to a mailbox token. |
| Envelope | The sealed unit a home stores and a device fetches. |
| Frame | A bounded-size unit a bearer carries. |
| Bearer | A way to move bytes: HTTPS, envelope file, BLE, LoRa. |
| Device capability | A secret held by an account's devices that authorises fetch, ack, capability and mailbox operations on a mailbox token. |
| Bearer capabilities | The parameters a bearer reports. |
| Relay error | The CBOR error map every binding returns. |

# The bearer interface

A bearer carries opaque frames. Its interface has seven operations:
`open`, `send`, `recv`, `poll`, `resume`, `close` and `capabilities`.
Each operation has its own error vocabulary, and the protocol above it
sees only a queue of frames of bounded size.

## Operations

- `open`: establish a bearer instance. May take credentials or a hint.
- `send(frame)`: transmit one frame. Returns an error if the frame
  exceeds the bearer's frame size.
- `recv()`: block or return the next frame.
- `poll()`: non-blocking check for a frame.
- `resume(token)`: resume after an interruption, using a resumption
  token.
- `close()`: tear down.
- `capabilities()`: return the bearer's capabilities.

## Capabilities

A bearer reports its capabilities as:

~~~
bearer-capabilities = {
  1 => uint,                 ; max frame size in bytes, 0 = no limit
  2 => bool,                 ; supports resume
  3 => bool,                 ; supports push wake-up
  4 => uint,                 ; rekey cadence: messages between rekeys
  5 => uint,                 ; shaping level: 0 off, 1 minimal,
                             ;   2 reduced, 3 full
  ? 6 => uint,               ; rekey cadence: most days between rekeys
}
~~~

A rekey happens after field 4 messages or field 6 days, whichever comes
first. The shaping level selects how much of the shaping profile a
bearer applies: full is every rule of the shaping document, reduced
keeps size classes and drops cover traffic, minimal keeps size classes
only, off applies none. A sender that exceeds the frame size fragments
the envelope according to the bearer's profile. A bearer that does not support resume requires the
sender to restart the deposit.

## Errors

A bearer error is one of: `too_large`, `unavailable`, `timeout`,
`auth_failed`, `refused`, `interrupted`. The relay maps these to the
appropriate HTTP {{RFC9110}} status and a relay error at the binding
layer.

# Relay operations

The relay has eleven operations. They are identified by small integers
in the CDDL {{RFC8610}} and by paths in the HTTPS binding.

~~~
relay-op = &(
  deposit: 1,
  fetch: 2,
  ack: 3,
  capability-issue: 4,
  capability-revoke: 5,
  locator-get: 6,
  locator-resolve: 7,
  locator-publish: 8,
  prekey-count: 9,
  mailbox-delete: 10,
  push-subscribe: 11,
)
~~~

The onion document adds a twelfth operation, `onion-forward: 12`, for
relays that forward onion layers.

## deposit

A sender deposits an envelope at a home. The request carries the mailbox
token, the delivery capability and the envelope; the size class is a field
of the envelope. The home checks the capability against its stored hash,
checks that the envelope's size class matches the actual body length,
stores the envelope under the token and returns an acknowledgement with
the assigned sequence number. A deposit without a valid capability is
refused. A deposit whose size class does not match the bytes is refused.

An acknowledgement is a CBOR map `{1: seq, 2: sig, 3: time-bucket}`;
it returns the time bucket so the sender can rebuild the signed input. A home with a
published signing key signs it: `sig` is the home's composite signature (the ML-DSA {{FIPS204}}-87
plus Ed448 suite of the core document) over the deterministic CBOR {{RFC8949}}
encoding of

~~~
{ 1: "pamp/ack/1",
  2: seq,
  3: envelope-hash,        ; SHA-512 of sealed envelope, cut to 32
  4: home-id,              ; SHA-512 of the home public key, cut to 32
  5: time-bucket,          ; the home's current time bucket
  6: mailbox-commit }      ; SHA-512("pamp/ack/mailbox/1"
                           ;   || mailbox-token), cut to 32
~~~

The envelope hash is SHA-512 over the sealed envelope bytes of the
deposit, cut to 32. `home-id` is SHA-512 over the home's canonical
public key encoding, cut to 32. The time bucket is Unix time divided by
60, so a receipt pins the minute of deposit and nothing finer.

The home's signing key is stable and published at `GET
/pamp/v1/home-key` (the body is the canonical public key encoding); its
fingerprint is also the home-id in the account's locator record. A
home under threshold custody also serves its custody declaration
(threshold document) at `GET /pamp/v1/home-custody`; other homes answer
`not_found` there. A
client pins the key the first time it verifies
an ack and treats a later change as a pin break. A client MUST verify
the signature
against the key it pinned for that home and MUST treat a mismatch as a
pin break (loud refusal). The ack reveals nothing but the sequence
number, the envelope hash, the home, the time bucket and a commitment
to the mailbox token; it carries no sender and no recipient. Two
clients that compare receipts can tell whether they deposited to the
same mailbox. A client that has not pinned a key for a home accepts an
empty `sig`; once it has pinned one, an empty `sig` is a pin break.

## Divergence receipts

Two homes turn redundancy into accountability. A signed deposit
acknowledgement is a receipt. A client that keeps the receipts it
receives can attribute a silent loss:

- **Loss attribution.** The sender holds the receipts; the recipient's
  devices do the fetching. If the sender holds a valid receipt from home
  H for sequence `s` in a mailbox (identified by its commitment), and the recipient reports, in an end-to-end message, that its
  fetches from H skipped `s`, then H lost an envelope it had
  acknowledged. An envelope that another device of the recipient
  acknowledged is not a loss; the recipient's devices share their
  fetch and ack log through the sync blob so that they can tell the two
  apart.
- **Equivocation.** A home MUST NOT sign two receipts with the same
  mailbox commitment and sequence number but different envelope
  hashes. A
  client that holds two such receipts holds equivocation evidence; it
  MUST treat the home's key as broken and MUST refuse that home (loud
  refusal) until the key is replaced.

Receipts are comparable out of band: two clients that compare receipts
learn the sequence numbers, hashes, homes and time buckets in them, and
whether they concern the same mailbox, and nothing else.
A home that loses state (the reference relay is in-memory today) cannot
forge a receipt it did not sign, and an attacker without the home key
cannot produce one.

A home treats an envelope as a duplicate when the whole envelope body is
byte-identical to an envelope it already holds under the same token. It
then returns the original sequence number without storing a second copy
(REPL-1; replay rejection itself is defined in the core document).

## fetch

A device fetches envelopes for its mailbox token. The request carries
the mailbox token, its device capability and a cursor; each device
keeps its own cursor. The home returns
the envelopes stored for that token with a sequence number greater than
the cursor, each with its server-assigned sequence number, plus the next
cursor. A device that holds no valid capability cannot fetch. A home MAY
return an empty list; it MUST NOT return another token's envelopes.

## ack

A device acknowledges receipt of an envelope by its sequence number. The
request carries the mailbox token, the device capability and the
sequence number. The home deletes the envelope once every device
capability bound to the token has acknowledged it, or at its retention
limit. An ack for
an envelope that does not exist returns success, so that a retry after a
network failure does not produce an error. An ack whose capability is not
bound to that mailbox token is refused.

## capability-issue

A device issues a capability. The request carries its device
capability, the mailbox token, a scope, an optional expiry and the
SHA-512 hash, cut to 32 bytes, of the new capability, which is 32
random bytes generated by the device; the home stores only that hash,
bound to the mailbox token, the scope and the expiry. Two scopes exist:
deposit, for a correspondent, and device, for another device of the
same account. A relay that forwards onions also accepts a third, hop
form: no device capability and no mailbox token, scope 3, and the hash
of a single-use onion capability (onion document). The device passes the capability on out of band, or
through the sync blob for a device capability.

A mailbox is created by the first operation that presents a mailbox
token the home does not know together with a device capability: the
home binds the token to that capability. Further device capabilities
are added with this operation and the device scope. The pairing mailbox
of the core document is created this way. Because the first claim wins,
a recipient creates each of its mailboxes before anyone else can know
the token: a sender deposits only under a token whose epoch the
recipient has announced in the session, and the recipient creates the
mailbox at both homes before it announces the epoch. The intro mailbox
is created at account setup, before the locator that names it is
published.

## capability-revoke

A device revokes a capability. The request carries the device capability
and the capability to revoke. The home deletes the stored hash; any
subsequent deposit with that capability is refused. Revocation is silent:
the correspondent is not notified by the home. The account tells it by
stopping replies.

## locator-get

A client fetches a locator record by its VRF (verifiable random
function) label. The home answers the locator operations as a front
for the key transparency log, whose operator may be a different party.
It returns the record, the inclusion proof and the consistency proof if
requested. The client verifies the proof before using the
record. A record that does not verify is discarded.

## locator-resolve

A client resolves a contact token to a VRF label. The log looks up the
token in the index the account published with its locator (locator
document) and returns the stored label. The mapping exists because a
client cannot compute a label from a token: the label is a VRF output
over the account identifier under the log's VRF key. The log operator,
which holds that key and the index, can therefore map the token to the
account, and a home that serves the record sees the account identifier
in it. The client then performs a locator-get with the label.

## locator-publish

A device publishes a new locator record. The request carries the record,
its signature and the KT proof placeholder. The log operator commits the
record to the log, records the token-to-label index and returns at once
the tree size at which the record will appear after the merge delay.
The device polls with locator-get, and does not consider the record
published until it sees it in a head it trusts.

## prekey-count

This operation is reserved in this revision. One-time prekeys are
published in the locator, so a home cannot know which have been used;
the device itself tracks consumption, as the core document says. A
later revision that adds a home-side spool will define the operation.
A home answers it with `not_found`.

## push-subscribe

A device asks the home to send it a content-free wake-up when an envelope
arrives for its mailbox. The request carries the device capability, the
push endpoint and the subscription keys. The home returns a wake-up token
and sends, at most, "fetch now": no sender, no size and no count. A home
that does not support push answers with `not_found`.

## mailbox-delete

A device deletes its mailbox token and all envelopes stored under it.
This is used when a token is rotated or an account is closed. The home
confirms deletion. A mailbox-delete for a token that does not exist
returns success.

# Mailbox token and delivery capability

## Mailbox token

A mailbox token is 32 bytes. A session's mailbox tokens are derived from
a mailbox key only the two parties hold. Epoch 0 uses a key derived
from the session's root key `K_root` of the core document; every later
epoch uses a fresh random key that the recipient chooses and sends to
its peer in a sealed epoch announcement:

~~~
K_mbox(0)     = HKDF-Expand(K_root, "pamp/mailbox/key/1", 32)
K_mbox(e)     = 32 random bytes, for e > 0, in the announcement
mailbox-token = HKDF-Expand(K_mbox(epoch),
                  "pamp/mailbox/1" || recipient-id
                  || home-id || uint64(epoch), 32)
~~~

A recipient announces a new epoch after each completed rekey, in a
message sealed under the healed chain, so mailbox keys heal as the
session does: an adversary who read the session state once does not
learn the next epoch's key. Because the announcement carries the key
itself, both sides use the same key for an epoch whatever order
messages arrive in and however rekeys cross. The recipient keeps
fetching the previous epoch's mailboxes until the peer's first deposit
to the new epoch arrives, or for one retention period, so deposits in
flight are not lost. `recipient-id` names the side that fetches the mailbox:
its account identifier, or, in a session between two devices of one
account, its device identifier, so each direction of a session has its
own tokens; `home-id` is the home's
fingerprint, or 32 zero bytes on a bearer with no home (envelope file,
BLE, LoRa); `epoch` is the recipient's mailbox epoch, a counter the
recipient announces to its peer inside the session, encoded as 8 bytes
in network byte order. A token also rotates when a device is removed or
a capability is revoked.

Because the derivation is keyed by a session secret, a home cannot
compute or test a token from account identifiers, even though it holds
the public locator records. Including the recipient and keeping one
session per pair keeps one sender's queue apart from another's. The
cost is that a home sees one token per correspondent and can count the
tokens a device fetches together; the shaping profile and cover
mailboxes bound this.

**Intro mailbox.** A first message is sent before a session exists. Each
home entry of the recipient's locator names an intro mailbox token,
random and published (field 5 of `home-entry`). Deposits there need an
intro capability, which only a holder of a contact code (locator
document) can compute, because it comes from the code's unpublished
intro secret:

~~~
intro-cap = SHA-512("pamp/intro-cap/1" || intro-secret)[0:32]
~~~

The account registers the hash of each live code's intro capability at
its homes with capability-issue (deposit scope, the intro mailbox token,
issued under a device capability), and deletes it with
capability-revoke when it revokes or rotates the token. The intro mailbox is
linked to the account by design: a home learns that someone holding a
contact code wrote to the account, and not who.

**The first message and the reply path.** The first message carries,
sealed, the sender's epoch announcement for its own mailboxes (field 7
of `session-init`). An epoch announcement, here and whenever a side
rotates, is the `epoch-announcement` map of the session CDDL module:
the new epoch, its mailbox key and, for each of the announcer's homes,
a fresh delivery capability for the announcer's mailbox at that home.
Later announcements travel as content type 20 (content document); the session-init
map of the core document names the sender's account, from which the
recipient fetches the sender's locator and homes.

## Delivery capability

A delivery capability is a 32-byte secret. It grants the right to
deposit to a mailbox token at one home. Without it the home refuses the
deposit, which bounds spam without an account system. A user can issue
a fresh capability to a new correspondent and revoke it silently, which
is what "block" means here.

A capability has a scope (deposit, for a correspondent, or device, for
another device of the same account), one mailbox token and one home,
and holds until revoked or expired. A capability that has expired is
treated as revoked.

# Homes, two of them

An account registers with two homes. Setup may start with one; the client
nags until the second exists. A sender deposits to both, and a recipient
pulls from both. A home failure costs latency, not messages. A device uses a separate
device capability for each mailbox it fetches, so that one capability
does not tie its intro mailbox to its session mailboxes.

A home is disposable. Seizing one yields what the seizure inventory
below lists; it holds no account, no contact list and no user key. A home SHOULD support address migration: the move is a
staged locator update (the locator document, field 12), so the new
address goes through the same veto window as any other identity
change, and clients repoint without losing messages. An operator who
loses a home or a domain redeploys; the protocol treats the old
address as a dead cache entry, not as an identity.

## Redundancy

A sender that holds a session deposits the envelope at both homes of the
recipient. If one deposit fails, the sender retries that home and
continues with the other. A recipient polls both homes. A message is
considered delivered when it has been fetched from at least one home and
acknowledged there.

## Inter-relay delivery

A sender that knows only one home of a recipient deposits there; it
does not ask that home to forward. Forwarding between homes would need
a home to resolve another home's tokens, which this document does not
define. A later revision may add it.

# The exposed and deviating home

This section states, normatively, what a home holds, what a dump of the
home proves, what a deviating home can and cannot achieve, and what a
coerced operator can make visible. It is written for the case where the
home is fully exposed and fully malicious at once.

## Seizure inventory

A conformant home holds the following, plus the per-address rate-limit
counters of its binding and its own sequence counters, and nothing
else:

| State | What it is | What a dump proves |
|---|---|---|
| Mailbox tokens | Keyed by a session secret, per direction, per home, per epoch | That a mailbox existed. No account, no contact, no content |
| Intro mailboxes and intro capability hashes | Published per account | That someone holding a contact token wrote to the account |
| Sealed envelopes | AEAD and MAC bodies under recipient keys | Nothing without the recipient's session state |
| Size and time classes | Bucketed and padded | That bytes moved in a bucket |
| Delivery capabilities | Stored as hashes | Which mailboxes a sender may reach, nothing more about the sender |
| Device capabilities | Stored as hashes, bound to tokens | Which tokens are read by the same set of devices |
| Ack state | Monotone sequences and the home's own signed receipts | The home's own signed behaviour, comparable out of band |
| Locator records and index | The records it serves, and contact tokens mapped to VRF labels | Account identifiers, their devices and their contact tokens: public values, but they tie tokens to accounts |
| Onion capability hashes (hops only) | Single-use hashes, marked used, kept until expiry | That some client was given a capability; nothing about any onion |
| Push endpoints | Device-chosen wake-up addresses | Where to send a content-free "fetch now" |
| Home signing key | Published at `GET /pamp/v1/home-key` | The home's identity; without it no receipt can be forged |

A seized database contains ciphertexts, opaque mailbox tokens, the
home's own signatures and the public locator records it serves. The
records name accounts and their contact tokens, and each account's
intro mailbox is linked to it by design. Nothing in the database links
a session mailbox token to an account, and no contact graph, room
membership or plaintext is in it.

## Behaviour a home MUST uphold

A conformant home:

1. enforces the delivery capability on every deposit;
2. acknowledges each mailbox monotonically and never reuses a sequence
   number;
3. serves locator records only with a proof that verifies against a
   signed tree head;
4. treats a byte-identical envelope under the same token as a duplicate
   and answers with the original acknowledgement;
5. deletes an envelope once delivered and acknowledged, and applies the
   retention bucket to what remains.

Each rule is already stated where the operation is defined. This list
exists so that a deviation from any of them is a named, probeable
violation and not an implementation detail.

## Canary and seizure disclosure

A home publishes a canary: a signed statement under the domain label
`pamp/canary/1` that as of a stated time bucket no disclosure has been
compelled:

~~~
canary = { 1: "pamp/canary/1",
           2: time-bucket }   ; the bucket this statement covers

seizure-disclosure = { 1: "pamp/seizure/1",
                       2: [+ mailbox-token],  ; affected tokens
                       3: time-bucket }

signed-statement = { 1: canary / seizure-disclosure,
                     2: hybrid-sig }  ; home signature over field 1
~~~

The home signs the deterministic CBOR encoding of the canary or the
disclosure with its signing key, as it signs receipts, and publishes
the signed statement.

Clients pin the canary with the home key. A canary that is late past the
profile's deadline, or a home that cannot publish at all, is treated as
dead or coerced: clients MUST refuse loudly and migrate. Silence is the
expected case under compulsion, which is why the canary exists.

A home that is free to sign while compelled MUST publish a seizure
disclosure naming the affected mailbox tokens. The tokens are opaque;
the disclosure burns those mailboxes and their capabilities, and the
account rotates them on next contact. The protocol cannot force a
coerced operator to sign; it can only make silence visible.

## Probes

A client SHOULD probe its homes on the profile's schedule:

- deposit a probe envelope to a second device and check the ack
  sequence and time bucket;
- attempt a deposit with a bogus capability and expect refusal;
- fetch a locator record and check the proof against the pinned tree
  head and the witnesses.

A violated expectation is reported loudly in the client interface and
counts toward migration. A probe is an ordinary deposit or fetch, so a
home cannot distinguish probes from traffic.

# Errors

Relay errors are reported as a CBOR map. It is modelled on the problem
details of RFC 9457, but it is not a Concise Problem Details object
(RFC 9290), whose keys differ. The error object is:

~~~
relay-error = {
  1 => uint,                 ; code
  2 => tstr,                 ; title
  3 => tstr,                 ; detail
}
~~~

The following codes are defined:

| Code | Title | Meaning |
|---|---|---|
| 1 | `capability_missing` | No capability was supplied. |
| 2 | `capability_invalid` | The capability does not match any stored hash. |
| 3 | `capability_expired` | The capability has expired. |
| 4 | `size_mismatch` | The envelope size does not match the size class. |
| 5 | `mailbox_unknown` | No mailbox exists for the token. |
| 6 | `rate_limited` | The client exceeded the home's rate limit. |
| 7 | `proof_invalid` | The KT proof did not verify. |
| 8 | `version_stale` | The locator version is not greater than the stored one. |
| 9 | `not_found` | The requested object does not exist. |
| 10 | `internal` | An internal error; retry later. |
| 11 | `version_unsupported` | The operation or edition is not supported. |
| 12 | `unsupported_media_type` | The body is not `application/cbor`. |

A client that receives an error it does not recognise treats it as
`internal` and retries with backoff.

# Shaping hooks

The relay exposes three hooks that a shaping profile uses. They are not
operations in the sense above; they are parameters the client sets on
deposit and fetch.

- **size class**: the bucket index the envelope is filled to. The home
  stores the class and serves it back. A home that stores a different
  class is detected by the client.
- **time class**: the bucket index the deposit is scheduled in. The home
  stores the class. A client that deposits immediately reveals timing;
  the shaping profile pads deposits to the class boundary.
- **rekey cadence**: reported by the bearer, not set by the client. The
  home does not see it.

A home that ignores the size or time class is out of profile and the
client logs it. The protocol does not force a home to honour them; it
makes the deviation visible.

# Properties carried by this document

| ID | Property | Status in this draft |
|---|---|---|
| META-1 | Sealed sender | target |
| META-3 | Shaping bucket independence | target |
| AVAIL-1 | Delivery with two homes | target |
| AVAIL-2 | Silent loss and ack equivocation are attributable to a home | target |
| REPL-1 | Replay rejected without a clock | target |
| SEIZ-1 | A fully exposed intermediary's state yields no account linkage: the dump holds only values already served to it | target |
| DELAY-1 | Malicious withholding and delay are attributable from signed ack sequences and time buckets | target |
| CANARY-1 | Compelled disclosure is visible: the canary is normative, pinned and checked, and silence triggers loud refusal and migration | target |
| PROBE-1 | Honest-home behaviour is client-observable: capability enforcement, sequence monotonicity and log consistency are probeable | target |

"target" means the statement exists and the artifact does not.

# Security considerations

This section follows {{RFC3552}}.

**A home can drop, delay or reorder.** The protocol is built for this.
A dropped envelope is retried by the sender; a delayed one arrives late
but intact; a reordered one is reassembled by the ratchet counter. A
home that drops selectively is a censorship adversary. A drop after
the home signed a receipt is attributable (see Divergence receipts); a
drop before it assigned a sequence number leaves no receipt, and the
sender sees only a failed or unacknowledged deposit.

**A home can serve stale data.** Version monotonicity and the KT proof
stop a stale locator from being accepted. A stale envelope is handled
by the replay rules of the core document.

**A home can count.** It sees mailbox tokens, sizes and times. It does
not see senders, content or group membership, and it sees recipients
only through an account's intro mailbox, which is linked to the account
by design. Two homes
that collude learn the set of tokens they serve and the times of
arrival; they do not learn which tokens belong to one account unless the
client links them by timing, which the shaping profile bounds.

**Capability leakage.** A delivery capability that
leaks grants deposit rights to a mailbox token. It does not grant read
rights, and it does not reveal the account. Rotating the mailbox token
on a capability leak cuts off the leaker.

**Replay is handled without a clock.** A replayed envelope carries the
same counter and the same nonce, and the replay rules of the core
document reject it: its key is consumed or its nonce was seen. No wall
clock is involved (REPL-1).

# Privacy considerations

This section follows {{RFC6973}}.

**Minimisation.** A home holds what the seizure inventory lists: tokens,
ciphertexts, buckets, capability hashes and the public locator records
it serves. No profile, no contact, no group, no user key.

**Unlinkability.** Session tokens rotate, are per home, and are keyed by
a session secret, so a home cannot test them against account
identifiers. Sender identity
never appears on the wire in a form a home can verify.

**Observability.** A user can see what a home can see: the client shows
the tokens it uses, the buckets it fills and the shaping profile in
force.

**Secondary use and retention.** A home deletes an envelope once it is
delivered and acknowledged, or at its own retention limit; it cannot
see a message's TTL.
An operator that keeps logs is out of profile, and the operator guide
says so.

# IANA considerations

This document asks for:

- the relay operations above, and operation 12 (`onion-forward`) of the
  onion document, to be registered in the PAMP Relay Operations
  registry created by the architecture document;
- the relay error codes above to be registered in the PAMP Relay Errors
  registry created by the architecture document.

The media type and the ALPN identifier are requested by the
architecture document.

# Implementation status

This section follows {{RFC7942}}.

The reference relay is `pamp-relay` (Rust). It serves deposit, fetch,
ack, prekey-count and mailbox-delete from an in-memory store (it still
answers prekey-count, which this document reserves), with the
shape of this document. It binds a mailbox to the first
capability it sees. It signs deposit acknowledgements with its home key and publishes the
key at `GET /pamp/v1/home-key`. It does not yet implement the
locator or key transparency operations, send push wake-ups, publish a
canary, or persist. It proxies the
legacy Stillpost Protocol 1.x relay (SPT/1 and SPT/1.1) at `/v1`, including the WebSocket stream,
so old clients keep working while PAMP is built. The `pamp` crate holds
the shared wire types.

--- back

# Appendix A. CDDL module

An informative CDDL copy of these types is `cddl/relay.cddl` in the `pamp-spec` repository.
This document is authoritative; a disagreement is a defect in the module.

# Appendix B. Constants

| Constant | Value |
|---|---|
| Mailbox token | 32 bytes |
| Delivery capability | 32 bytes |
| Envelope nonce | 12 bytes |
| Default homes | 2 |
| Merge delay | 24 hours |
| Canary deadline | 48 hours (a profile may tighten it) |