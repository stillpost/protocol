---
title: "Private Asynchronous Messaging Protocol (PAMP) over LoRa"
abbrev: "PAMP LoRa"
docname: draft-malakar-pamp-lora-00
category: info
submissiontype: independent
ipr: trust200902
area: "Applications and Real-Time"
workgroup: "Independent Submission"
keyword:
  - messaging
  - lora
  - radio
date: 2026-12-13
author:
    name: Rajdeep Malakar
    organization: Stillpost
    email: "raj@stillpost.dev"
normative:
  RFC8949:
informative:
  RFC3552:
  RFC6973:
  RFC7942:
  FIPS203:
    title: "Module-Lattice-Based Key-Encapsulation Mechanism Standard"
    author:
      - org: NIST
    date: 2024-08
    seriesinfo:
      FIPS: "203"
  RFC7748:
  LORAWAN-RP:
    title: "RP002-1.0.4 LoRaWAN Regional Parameters"
    author:
      - org: LoRa Alliance
    date: 2022-09
--- abstract

This document defines the LoRa binding of the Private Asynchronous
Messaging Protocol (PAMP). LoRa is the long-range, low-bandwidth bearer:
it reaches kilometres on milliwatts, at the cost of bytes and duty cycle.
It carries envelopes in frames of 51 to 222 bytes, rekeys every 64
messages and shapes traffic at the minimal level. It carries no first
contact: a session must exist before a LoRa link is useful.

--- middle

# Introduction

LoRa reaches places the other bearers do not: a field, a valley, a ship
at sea. It does so at 51 to 222 bytes per packet and a duty cycle
measured in percent. PAMP puts LoRa last in the bearer list, gives it
the smallest frames and the rarest rekey, and refuses to carry a first contact over it, because an ML-KEM-1024 {{FIPS203}}
ciphertext is 1568 bytes and a single introduction would consume dozens
of packets and most of a duty cycle.

A LoRa link is useful for short messages between devices that already
share a session. It is not useful for onboarding, for history and for
attachments. The envelope itself is deterministic CBOR {{RFC8949}}, carried in the profile's packet frames.

## Requirements language

{::boilerplate bcp14-tagged}

# Terminology

| Term | Meaning |
|---|---|
| Frame | The bytes of one LoRa packet available to a fragment. |
| Duty cycle | The fraction of time a transmitter may occupy the channel. |
| Fragment | A piece of an envelope carried in one LoRa packet. |

# Frame and fragmentation

This binding runs over raw LoRa between two radios; it does not use a
LoRaWAN network server. The frame size is a per-link constant taken
from the maximum application payload of the region and data rate in the
LoRaWAN regional parameters {{LORAWAN-RP}}: 51 bytes at the slowest
data rates up to 222 bytes at the fastest. Raw LoRa has no such
limits of its own; using LoRaWAN's keeps transmissions within the
regional dwell-time rules those limits were set for. Both ends of a link are
configured with the same frame size; nothing is negotiated. A client
MUST fragment every envelope into encoded fragments no larger than the
frame. Each fragment is:

~~~
fragment = {
  1 => bytes .size 16,       ; fragment-set id
  2 => uint,                 ; sequence number (0-based)
  3 => uint,                 ; total fragments
  4 => bytes,                ; envelope bytes
}
~~~

The fragment map costs about 28 bytes, so a fragment carries about 23
envelope bytes in a 51-byte frame and about 194 in a 222-byte frame.
The receiver reassembles by set id and sequence number. Radios
retransmit, so the receiver keeps the first copy of each fragment and
discards repeats; it drops the envelope if any fragment is still
missing when the retry window closes. This revision does not
erasure-code LoRa fragments; the erasure coding of the performance
document (PERF-4) is a target that a later revision of this binding
adopts. A link-layer CRC, if
the radio provides one, catches corruption; the protocol does not add a
second CRC inside the sealed envelope, because the AEAD already
authenticates the plaintext and a CRC over ciphertext adds nothing.

A client that cannot complete a fragment set within the link's retry
window drops the envelope and records the failure locally if the
sender asked for one.

# Duty cycle

A LoRa transmitter may occupy the channel for only a fraction of time,
defined by the region: 1% in most of Europe, 10% in some sub-bands, and
similar limits elsewhere. A client MUST track its own airtime and MUST
NOT transmit when it would exceed the limit. Radio firmware may enforce
the limit as well; a client does not rely on it.

The shaping level on LoRa is minimal: a client sends when it has
airtime and a message, and does not batch beyond what the duty cycle
already imposes.

# Discovery

There is no discovery over LoRa, and raw LoRa has no link-layer
address. Two devices agree out of band, by pairing over a richer bearer
or by an envelope file, on a link configuration: frequency, spreading
factor, bandwidth and sync word. A receiver keeps every fragment it
hears on that configuration and reassembles it; it keeps an envelope
only if its mailbox token is one of its own for a bearer with no home
(the relay document's derivation with a home-id of 32 zero bytes), and
discards the rest unopened. The configuration is stored in
the session state and is not rotated by the protocol. A long-lived
configuration on a broadcast medium is a linkable identifier; see the
privacy considerations.

# No first contact

LoRa carries no first contact. An ML-KEM-1024 ciphertext is 1568 bytes,
an X448 {{RFC7748}} ephemeral key is 56 bytes and the ratchet header is tens of bytes
more. A rekey on an existing link is as large, and is accepted every
64 messages. What rules out an introduction is not its size alone: it
needs the recipient's locator and an answer before any session exists,
which is a round trip a duty-cycled radio link serves badly, and no
home is there to check an intro capability. The protocol therefore
refuses to attempt it.

A session must exist before a LoRa link is useful. The session is
established over HTTPS, an envelope file or BLE, and then LoRa takes over
for short messages. The user is told this before relying on a LoRa
link.

The same arithmetic makes rekeying the costly part of a LoRa link: a
rekey carries a fresh hybrid KEM public key and an encapsulation, about
3.2 KiB, and pads to size class 2 (4096 bytes): about 22 fragments at
222 bytes and about 179 at 51 bytes. At the slowest data rates and a 1%
duty cycle that is hours of channel time. The cadence is therefore 64
messages or 30 days. The cost is weaker healing than on other bearers:
a compromised session state stays useful to an attacker for up to 64
messages, and the properties document's PCS-1 bound counts rounds, not
time.

# Shaping

Shaping is at the minimal level. The size class still applies: a class
0 envelope (256 bytes) is 2 fragments at 222 bytes and about 12 at 51
bytes, and a class 1 envelope (1 KiB) is 6 and about 45. The time class is not
applied: LoRa's duty cycle is the time shaper, and adding another would
only delay messages without hiding anything.

A client on LoRa MUST NOT send typing indicators or read state. These
travel only on richer bearers.

# Capabilities

~~~
bearer-capabilities = {
  1 => uint,                 ; max frame: the link's, 51 to 222
  2 => false,                ; supports resume
  3 => false,                ; supports push wake-up
  4 => 64,                   ; rekey cadence: 64 messages
  5 => 1,                    ; shaping level: minimal
  6 => 30,                   ; or 30 days
}
~~~

There is no resume: a fragment set is atomic. There is no push: the
recipient polls the channel or is told by the carrier. The day limit is
longer than on other bearers because a LoRa link may carry a message a
week and a rekey costs dozens to hundreds of packets.

# Properties carried by this document

The LoRa binding carries no property of its own. It inherits CONF-1,
FS-1 and AUTH-1, which the properties document defines and the core
document carries, at target status.

# Security considerations

This section follows {{RFC3552}}.

**LoRa is broadcast.** Anyone with a receiver in range can hear the
packets. The envelopes are sealed, so content is safe, but the existence
of traffic, its timing and its size are visible to a local observer.
Shaping does not help much on LoRa; the defence is the seal.

**LoRa link configurations are long-lived.** Because there is no
discovery, a configuration stored in a session stays there. A user who
changes devices without re-pairing keeps the old configuration.

# Privacy considerations

This section follows {{RFC6973}}.

**What a listener learns.** A LoRa packet carries a fragment of a
sealed envelope and no content. A listener in range learns the link
configuration, which is long-lived and therefore links a pair's
traffic over time; the fragment-set id, which ties the fragments of one
envelope together; the sequence number and total count, which give the
envelope's size class; timing; and, with direction finding, roughly
where a transmitter is. It does not learn the account behind a link
unless it learns that elsewhere.

# IANA considerations

The architecture document lists "LoRa" in the PAMP Bearer Identifiers
registry it creates; this document defines that entry. It requests no
other IANA action.

# Implementation status

This section follows {{RFC7942}}.

The `pamp` crate implements the fragment map, the frame-size check and
reassembly. No radio binding is implemented and no hardware has been
tested; the duty-cycle rules and size classes above are design. A client
that does not implement LoRa is conformant for the bearers it does
implement.

--- back

# Appendix A. Constants

| Constant | Value |
|---|---|
| Frame size | 51 to 222 bytes, per region and data rate |
| Rekey cadence | 64 messages or 30 days |
| Typing indicators | not sent |
| Read state | not sent |
| First contact | not supported |