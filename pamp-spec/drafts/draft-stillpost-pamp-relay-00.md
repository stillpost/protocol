---
title: "PAMP Relay Protocol"
abbrev: "PAMP Relay"
docname: draft-stillpost-pamp-relay-00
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
date: 2026-12-10
author:
    name: Rajdeep Malakar
    organization: Stillpost
    email: "raj@isworking.dev"
normative:
  RFC8949:
  RFC9457:
  RFC8610:
informative:
  RFC3552:
  RFC6973:
  RFC7942:
  RFC9420:
--- abstract

This document defines the relay protocol of the Private Asynchronous
Messaging Protocol (PAMP). A relay is a home: it stores sealed envelopes
under a mailbox token and serves them to devices that hold the matching
capability. It defines the abstract bearer interface, the relay
operations, the mailbox token and delivery capability, the two-home
redundancy, inter-relay delivery and the error vocabulary. It carries
the properties META-1, META-3, AVAIL-1 and REPL-1.

--- middle

# Introduction

A PAMP relay is a home. It holds a mailbox token, a sealed envelope and
a size. It holds no account, no handle, no contact list, no group and no
key. Its job is to store bytes that it cannot read and to serve them to
the party that can. The protocol above the relay sees only a queue of
frames of bounded size.

The relay protocol is deliberately small. It has ten operations, one of
which is a capability issue and one of which is a revocation. Everything
else is deposit, fetch, acknowledge, locator work, prekey counting and
mailbox deletion. There is no user registration, no login, no session
with the relay and no account state.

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
| Capability | A bearer-level permission to perform an operation. |
| Problem details | An RFC 9457 error object. |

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

```
bearer-capabilities = {
  1 => uint,                 ; max frame size
  2 => bool,                 ; supports resume
  3 => bool,                 ; supports push wake-up
  4 => uint,                 ; rekey cadence (messages)
  5 => uint,                 ; shaping budget (bytes per minute)
}
```

A sender that exceeds the frame size fragments the envelope according to
the bearer's profile. A bearer that does not support resume requires the
sender to restart the deposit.

## Errors

A bearer error is one of: `too_large`, `unavailable`, `timeout`,
`auth_failed`, `refused`, `interrupted`. The relay maps these to the
appropriate HTTP status or problem detail at the binding layer.

# Relay operations

The relay has ten operations. They are identified by small integers in
the CDDL and by paths in the HTTPS binding.

```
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
)
```

## deposit

A sender deposits an envelope at a home. The request carries the mailbox
token, the delivery capability, the envelope and a size class. The home
checks the capability, checks that the envelope's size class matches the
actual size, stores the envelope under the token and returns a signed
acknowledgement. A deposit without a valid capability is refused. A
deposit whose size class does not match the bytes is refused.

A home stores at most one envelope per mailbox token per sender per
sequence number; a replay of the same sequence number returns the
original acknowledgement without storing a second copy (REPL-1, see
Section 8).

## fetch

A device fetches envelopes for its mailbox token. The request carries
the mailbox token and a device capability. The home returns the list of
envelopes stored for that token, each with its server-assigned sequence
number. A device that holds no valid capability cannot fetch. A home MAY
return an empty list; it MUST NOT return another token's envelopes.

## ack

A device acknowledges receipt of an envelope by its sequence number. The
home deletes the envelope on a valid ack. An ack for an envelope that
does not exist returns success, so that a retry after a network failure
does not produce an error. An ack from a device that does not hold the
capability is refused.

## capability-issue

A device issues a delivery capability to a correspondent. The capability
is a rotatable secret derived from the device's key and a random salt.
The home records the capability hash and returns the capability to the
device, which passes it to the correspondent out of band. A capability
may carry a scope (deposit only) and an expiry.

## capability-revoke

A device revokes a capability. The home deletes the capability hash; any
subsequent deposit with that capability is refused. Revocation is silent:
the correspondent is not notified by the home. The account tells it by
stopping replies.

## locator-get

A client fetches a locator record by its VRF label. The home, or the log
operator, returns the record, the inclusion proof and the consistency
proof if requested. The client verifies the proof before using the
record. A record that does not verify is discarded.

## locator-resolve

A client resolves a contact token to a VRF label. The home computes the
label from the token under the log's VRF key and returns it. The home
learns only the label, not the token. The client then performs a
locator-get with the label.

## locator-publish

A device publishes a new locator record. The request carries the record,
the root signature and the KT proof placeholder. The home, or the log
operator, commits the record to the log and returns the tree head after
the merge delay. The client does not consider the record published until
it sees it in a head it trusts.

## prekey-count

A device asks the home for the remaining count of one-time prekeys in
its spool. The home returns the count. The device refills the spool when
the count falls below a threshold. A home that reports a wrong count is
detected when a sender finds the spool empty, which is a degradation,
not a security failure.

## mailbox-delete

A device deletes its mailbox token and all envelopes stored under it.
This is used when a token is rotated or an account is closed. The home
confirms deletion. A mailbox-delete for a token that does not exist
returns success.

# Mailbox token and delivery capability

## Mailbox token

A mailbox token is 32 bytes, derived per account, per home and per epoch:

```
mailbox-token = SHA-512("pamp/mailbox/1" || account_id || home_id || epoch)[0:32]
```

It is rotated when a device is removed or a capability is revoked. A
home that sees a token cannot link it to an account or to another token
for the same account, because the inputs include a per-home salt that
the home does not hold.

## Delivery capability

A delivery capability is a 32-byte secret. It grants the right to
deposit to a mailbox token at one home. Without it the home refuses the
deposit, which bounds spam without an account system. A user can issue
a fresh capability to a new correspondent and revoke it silently, which
is what "block" means here.

A capability is scoped: deposit only, for one mailbox token, at one home,
until revoked or expired. A capability that has expired is treated as
revoked.

# Homes, two of them

An account registers with two homes. Setup may start with one; the client
nags until the second exists. A sender deposits to both, and a recipient
pulls from both. A home failure costs latency, not messages.

## Redundancy

A sender that holds a session deposits the envelope at both homes of the
recipient. If one deposit fails, the sender retries that home and
continues with the other. A recipient polls both homes. A message is
considered delivered when it has been fetched from at least one home and
acknowledged there.

## Inter-relay delivery

A sender that knows only one home of a recipient can still deliver,
using a resolve step. The sender's home contacts the recipient's other
home, resolves the mailbox token, and forwards the envelope. The
recipient's home checks the delivery capability before storing. This
requires the two homes to trust each other for routing only, not for
content, and it is optional: a sender that knows both homes does not use
it.

# Errors

Relay errors are reported as RFC 9457 problem details. The error object
is:

```
relay-error = {
  1 => uint,                 ; code
  2 => tstr,                 ; title
  3 => tstr,                 ; detail
}
```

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
| REPL-1 | Replay rejected without a clock | target |

"target" means the statement exists and the artifact does not.

# Security considerations

**A home can drop, delay or reorder.** The protocol is built for this.
A dropped envelope is retried by the sender; a delayed one arrives late
but intact; a reordered one is reassembled by the ratchet counter. A
home that drops selectively is a censorship adversary and is detected by
the recipient's missing-sequence report.

**A home can serve stale data.** Version monotonicity and the KT proof
stop a stale locator from being accepted. A stale envelope is detected
by the ratchet counter and discarded.

**A home can count.** It sees mailbox tokens, sizes and times. It does
not see senders, recipients, content or group membership. Two homes
that collude learn the set of tokens they serve and the times of
arrival; they do not learn which tokens belong to one account unless the
client links them by timing, which the shaping profile bounds.

**Capability leakage is account leakage.** A delivery capability that
leaks grants deposit rights to a mailbox token. It does not grant read
rights, and it does not reveal the account. Rotating the mailbox token
on a capability leak cuts off the leaker.

**Replay is handled without a clock.** A replayed envelope carries the
same sequence number and the same nonce. The ratchet counter rejects a
message whose counter is not greater than the highest accepted, and the
nonce cache rejects a seen nonce. No wall clock is involved (REPL-1).

# Privacy considerations

**Minimisation.** A home holds a token, a ciphertext and a bucket. No
profile, no contact, no group, no key. This is the minimisation
guidance of RFC 6973 applied concretely.

**Unlinkability.** Tokens rotate, are per home, and are not derived
from the account identifier in a way a home can test. Sender identity
never appears on the wire in a form a home can verify.

**Observability.** A user can see what a home can see: the client shows
the tokens it uses, the buckets it fills and the shaping profile in
force.

**Secondary use and retention.** The protocol defines no retention: a
home deletes an envelope once delivered and acknowledged, or at its TTL.
An operator that keeps logs is out of profile, and the operator guide
says so.

# IANA considerations

This document asks for:

- the relay operations above to be registered in the PAMP Relay
  Operations registry;
- the relay error codes above to be registered in the PAMP Relay Errors
  registry;
- the `application/pamp-envelope` media type for the envelope-file
  binding;
- the ALPN identifier `pamp/1` for the HTTPS binding.

# Implementation status

The reference implementation is the `pamp` crate. The relay is the third component to build,
after the core and the locator, because it depends on both.

# References

## Normative references

- {{RFC2119}}, {{RFC8174}}: requirement language.
- {{RFC8949}}: deterministic CBOR.
- {{RFC9457}}: problem details.
- {{RFC8610}}: CDDL.

## Informative references

- {{RFC3552}}: security considerations.
- {{RFC6973}}: privacy considerations.
- {{RFC7942}}: implementation status.
- {{RFC9420}}: MLS, for the comparison of delivery services.

--- back

# Appendix A. CDDL module

The normative schema is `cddl/relay.cddl` in the `pamp-spec` repository.
The types in this document are the human-readable form; the CDDL wins on
any disagreement.

# Appendix B. Constants

| Constant | Value |
|---|---|
| Mailbox token | 32 bytes |
| Delivery capability | 32 bytes |
| Envelope nonce | 16 bytes |
| Session identifier | 32 bytes |
| Skipped-key window | 1000 keys, 7 days |
| Default homes | 2 |
| Merge delay | 24 hours |