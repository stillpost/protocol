---
title: "PAMP Traffic Shaping and Transports"
abbrev: "PAMP Shaping"
docname: draft-stillpost-pamp-shaping-00
category: info
submissiontype: independent
ipr: trust200902
area: "Applications and Real-Time"
workgroup: "Independent Submission"
keyword:
  - messaging
  - shaping
  - censorship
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

This document defines traffic shaping and censorship-resistant transports
in the Private Asynchronous Messaging Protocol (PAMP). It fixes the
shaping profiles, the bucket tables for size and time, the pluggable
transport interface and the built-in onion, proxy and VPN options. It
carries META-3 and CENS-1.

--- middle

# Introduction

Metadata is designed, not leaked. PAMP does not try to remove traffic
analysis; it bounds it. Every envelope is filled to a size bucket and
scheduled in a time bucket, so that a single message's content, length
and urgency do not leak through the wire. The shaping profile decides the
buckets, and the profile is chosen per account and per bearer. The unit being shaped is the core document's envelope: deterministic CBOR {{RFC8949}}, filled to the bucket boundary.

Censorship resistance is a separate concern. Shaping makes traffic look
uniform; transports make it hard to block. PAMP builds in onion routing,
proxy support and VPN hooks, and treats them as first-class options rather
than afterthoughts.

## Requirements language

{::boilerplate bcp14-tagged}

# Terminology

| Term | Meaning |
|---|---|
| Size class | An index into a profile's size bucket table. |
| Time class | An index into a profile's time bucket table. |
| Shaping profile | The set of bucket tables and padding rules in force. |
| Transport | A way to move bytes that is not the bearer itself. |
| Onion route | A multi-hop path where each hop sees only its neighbour. |

# Shaping profiles

A shaping profile is a set of bucket tables. A client picks one profile
per account and applies it to every bearer. The profile is recorded in
the sync blob so that all devices of an account shape alike.

## Size buckets

A size class is an index 0 to 63 into a table of byte lengths. The
default table is:

| Class | Bytes |
|---|---|
| 0 | 256 |
| 1 | 1024 |
| 2 | 4096 |
| 3 | 16384 |
| 4 | 65536 |
| 5 | 262144 |
| 6 | 1048576 |
| 7-63 | reserved, profile-defined |

A client MUST pad every envelope to the smallest bucket that fits,
including the ratchet header, the content and the fill. An envelope that
does not fit in class 6 is sent as an attachment transfer, not as a
message. A bearer with a smaller frame (BLE, LoRa) fragments the padded
envelope; the size class describes the envelope before fragmentation.

## Time buckets

A bearer that carries a time class MUST round the deposit to the end of
the class window, and a home MUST store the class it received. A client
compares the class it sees at fetch with the class it deposited; a
mismatch is a deviation the client logs.

A time class is an index 0 to 63 into a table of seconds. The default
table is:

| Class | Seconds |
|---|---|
| 0 | 0 (immediate) |
| 1 | 30 |
| 2 | 60 |
| 3 | 300 |
| 4 | 900 |
| 5 | 3600 |
| 6 | 14400 |
| 7 | 86400 |

A client schedules a deposit for the time class boundary. A message with
class 0 is sent immediately; a message with class 4 waits up to 15
minutes so that it can be batched with other messages.

## Fetch cadence

Fetch rhythm is metadata. A client that fetches only when a wake-up
arrives tells the home and the network exactly when a correspondent is
active. A profile therefore sets a fetch cadence: the client fetches on
the schedule whether or not a wake-up arrived, and pads the schedule
with cover fetches up to a stated budget per window, so that an active
hour and a quiet hour look alike within the bucket bounds. The budget is
part of the profile's constants. On censored paths the cadence replaces
push entirely; wake-ups remain an optimization everywhere else.

## Cover mailboxes

Correspondence count is a leak the mailbox design itself makes: a home
sees one mailbox per (account, peer), so it can count a user's active
correspondents. A profile MAY therefore set a cover mailbox count d:
the account derives d additional mailbox tokens under a decoy domain
label, never used for correspondence, and the client deposits and
fetches across all of its mailboxes on the profile schedule, so that
per-mailbox activity lands in the same buckets whether a peer is real
or a decoy. The honest costs: storage and quota inflate by d mailboxes'
worth of cover, bounded by the profile; and the home still sees total
activity volume, which the size and time buckets already bound. A
profile that sets d = 0 has no cover, which is the default.

## Bucket independence (META-3)

The size class and the time class are independent: the size does not
reveal the time and the time does not reveal the size. A property test
checks this exhaustively for the default tables. A profile that
correlates them is broken.

# What a home sees

A home sees the size class and the time class in the clear, and the
sealed body behind them. It does not see the sender, the recipient, the
content type or the group. The shaping profile ensures that the size class
and the time class are the same for many different messages, so that the
home cannot distinguish them.

# Censorship-resistant transports

A bearer moves bytes. A transport moves a bearer. PAMP separates the two
so that a user can swap the transport without changing the protocol.

## Transport interface

A transport has three operations: `open`, `send(bytes)` and `recv()`. It
carries opaque bytes and has no knowledge of PAMP. Any transport that
implements these three operations can carry any bearer.

## Built-in options

- **Direct**: the default. The bearer connects to the home directly.
- **HTTPS proxy**: the bearer runs over an HTTPS proxy. The proxy sees
  the home's origin and the size, but not the content.
- **SOCKS5**: the bearer runs over a SOCKS5 proxy, including Tor's.
- **Onion**: the bearer runs over a three-hop onion circuit. Each hop
  sees only its neighbour. The home sees only the last hop.
- **VPN**: the bearer runs over a system VPN. The VPN operator sees the
  home's origin and the size, but not the content.

## Onion routing

Onion routing is built in, not bolted on, and its native form is not a
circuit. The onion document defines onion-wrapped deposits: each layer
is a hybrid KEM wrap, each hop peels one layer and forwards, and no
hop holds session state. The home sees only the last hop's address.
The circuit form (a live three-hop path, rotated every 10 minutes or
every 1 GiB) remains an available profile for interactive bearers,
and its exits MAY be Tor bridges. The wrap form is the one that
survives the bearers a circuit cannot: store-and-forward hand-offs,
envelope files, BLE, LoRa fragments.

Onion routing is optional and has a cost: latency and, on mobile,
battery. The client shows the cost before enabling it.

## Pluggability

A transport is a plugin. A third party can ship a transport that
carries PAMP over a channel the protocol does not know about: a mesh
network, a satellite link, a steganographic channel. The protocol does
not care how the bytes move, only that they arrive.

# Blocking resistance (CENS-1)

Blocking resistance is the property that a user can keep messaging when
an adversary blocks the usual channels. It is measured empirically, not
proved. The report covers:

- which transports survive a given blocker;
- how long a message takes on each surviving transport;
- what metadata the blocker learns.

The protocol provides the tools (transports, shaping, multiple homes).
The report provides the numbers. Neither is a guarantee.

## Decisions messengers usually do not take

These are normative positions, not aspirations. Each one exists because
a mainstream messenger took the convenient option and paid for it with
blockability:

1. **No gatekeeper, ever.** Clients install from signed direct downloads
   and reproducible builds only. No app store is required, recommended,
   or planned for. A store removal is an inconvenience, not a shutdown.
2. **No magic protocol token on the wire.** A client on a censored or
   proxied path MUST offer only standard ALPN (`h2`, `http/1.1`) so a
   censor cannot block a protocol name. The `pamp/1` ALPN is an
   optimization for direct, trusted paths only.
3. **Every home is frontable.** A home SHOULD be deployable behind
   shared CDN fronts, in the sense Tor's meek transport uses them, so
   blocking the home's own address does not block the protocol. To a
   middlebox the traffic is ordinary HTTPS to an ordinary CDN.
4. **The network is optional, permanently.** BLE and LoRa are normative
   bearers, not add-ons. A regime that switches off internet access does
   not switch off PAMP.
5. **Any byte channel is a bearer.** The envelope file is normative: an
   email attachment, a git push, a QR code on paper and a USB stick all
   carry envelopes. There is no channel a message cannot leave through.
6. **Nothing to ban.** No phone number, no email, no account, no
   identifier any platform can demand. Blocking degenerates to blocking
   IP addresses, which fronts, multiple homes and offline bearers
   absorb.
7. **Push is an optimization, never a dependency.** The client fetches
   by default and works with push disabled; a provider that drops
   notifications degrades latency, not delivery.

# Properties carried by this document

| ID | Property | Status in this draft |
|---|---|---|
| META-3 | Shaping bucket independence | target |
| CENS-1 | Blocking resistance | target |

"target" means the statement exists and the artifact does not.

# Security considerations

This section follows {{RFC3552}}.

**Shaping is bounded, not removed.** A global observer still counts
packets and correlates links. The bucket tables make individual messages
indistinguishable within a bucket; they do not make the traffic invisible.

**Transports leak to their operators.** A proxy operator sees the home's
origin and the size. An onion exit sees the home's origin. Only the
content is protected by the seal.

**Onion routing is not anonymity.** A global adversary that watches both
ends of a circuit can correlate traffic. PAMP does not claim anonymity
against such an adversary.

# Privacy considerations

This section follows {{RFC6973}}.

**Minimisation at the transport.** A transport carries bytes. It does
not need to know what they are. A transport that inspects content is
out of profile.

**Transport choice is a user decision.** The protocol offers the options
and shows the cost. The user picks. The choice is recorded in the sync
blob so that all devices agree.

# IANA considerations

This document asks for the transport identifiers above to be documented
in the PAMP registry. No new registry is requested.

# Implementation status

This section follows {{RFC7942}}.

Size and time classes exist as envelope fields in `pamp` and in the
`pamp-relay` store. No client pads to a bucket or delays to a time class
yet, the relay does not honour `time_class`, and the bucket-independence
test does not exist. META-3 remains "target". Transports and onion routing
are not implemented.

--- back

# Appendix A. Constants

| Constant | Value |
|---|---|
| Size classes | 64 (0..63) |
| Time classes | 64 (0..63) |
| Onion circuit hops | 3 |
| Onion rotation | 10 minutes or 1 GiB |
| Typing minimum interval | 5 seconds |