---
title: "PAMP over LoRa"
abbrev: "PAMP LoRa"
docname: draft-stillpost-pamp-lora-00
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
    email: "raj@isworking.dev"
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
--- abstract

This document defines the LoRa binding of the Private Asynchronous
Messaging Protocol (PAMP). LoRa is the long-range, low-bandwidth bearer:
it reaches kilometres on milliwatts, at the cost of bytes and duty cycle.
It carries envelopes of 51 to 222 usable bytes, rekeys every 4 messages
and shapes traffic minimally. It carries no first contact: a session must
exist before a LoRa link is useful. This is a stated limit, not a bug.

--- middle

# Introduction

LoRa reaches where nothing else does: a field, a valley, a ship at sea.
It does so at 50 bytes per packet and a duty cycle measured in
percent. PAMP does not pretend otherwise. It puts LoRa last in the
bearer list, gives it the smallest envelopes and the sparsest rekey, and
refuses to carry a first contact over it, because an ML-KEM-1024 {{FIPS203}}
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
| Usable bytes | The bytes available for an envelope after LoRa overhead. |
| Duty cycle | The fraction of time a transmitter may occupy the channel. |
| Fragment | A piece of an envelope carried in one LoRa packet. |

# Frame and fragmentation

The usable frame size is 51 to 222 bytes depending on the spreading
factor and the region. A client MUST fragment every envelope into pieces
no larger than the negotiated usable size for the link. Each fragment
carries a small header:

~~~
fragment = {
  1 => bytes .size 16,       ; fragment-set id
  2 => uint,                 ; sequence number (0-based)
  3 => uint,                 ; total fragments
  4 => bytes,                ; envelope bytes
}
~~~

The receiver reassembles by set id and sequence number and rejects the
envelope if any fragment is missing or duplicated. A link-layer CRC, if
the radio provides one, catches corruption; the protocol does not add a
second CRC inside the sealed envelope, because the AEAD already
authenticates the plaintext and a CRC over ciphertext adds nothing.

A client that cannot complete a fragment set within the link's retry
window drops the envelope and records a signed failure locally if the
sender asked for one.

# Duty cycle

A LoRa transmitter may occupy the channel for only a fraction of time,
defined by the region: 1% in most of Europe, 10% in some sub-bands, and
similar limits elsewhere. A client MUST track its own airtime and MUST
NOT transmit when it would exceed the limit. The protocol does not enforce
the limit; the radio firmware does, and the protocol must not fight it.

The shaping budget on LoRa is minimal: a client sends when it has
airtime and a message, and does not batch beyond what the duty cycle
already imposes.

# Discovery

There is no discovery over LoRa. A device learns its peer's LoRa address
out of band, by pairing over a richer bearer or by an envelope file. The
address is stored in the session state and is not rotated by the
protocol.

# No first contact

LoRa carries no first contact. An ML-KEM-1024 ciphertext is 1568 bytes,
an X448 {{RFC7748}} ephemeral key is 56 bytes and the ratchet header is tens of bytes
more. A single introduction would consume dozens of packets and most of a
duty cycle, and it would still need a reply. The protocol refuses to
attempt it.

A session must exist before a LoRa link is useful. The session is
established over HTTPS, an envelope file or BLE, and then LoRa takes over
for short messages. This is a stated limit and the user is told so.

# Shaping

Shaping is minimal. The size class still applies, but the 51-to-222-byte
cap means most envelopes are one or two fragments. The time class is not
applied: LoRa's duty cycle is the time shaper, and adding another would
only delay messages without hiding anything.

A client on LoRa MUST NOT send typing indicators or read state. These
travel only on richer bearers.

# Capabilities

~~~
bearer-capabilities = {
  1 => uint,                 ; max frame size: 51 to 222 bytes
  2 => bool,                 ; supports resume: false
  3 => bool,                 ; supports push wake-up: false
  4 => uint,                 ; rekey cadence: 4 messages or 30 days
  5 => uint,                 ; shaping budget: minimal
}
~~~

There is no resume: a fragment set is atomic. There is no push: the
recipient polls the channel or is told by the carrier.

# Properties carried by this document

The LoRa binding carries no property of its own; it inherits CONF-1, FS-1
and AUTH-1 from the core document.

# Security considerations

This section follows {{RFC3552}}.

**LoRa is broadcast.** Anyone with a receiver in range can hear the
packets. The envelopes are sealed, so content is safe, but the existence
of traffic, its timing and its size are visible to a local observer.
Shaping does not help much on LoRa; the defence is the seal.

**LoRa addresses are long-lived.** Because there is no discovery, an
address stored in a session stays there. A user who changes devices
without re-pairing keeps the old address. This is a usability limit, not
a security one.

# Privacy considerations

This section follows {{RFC6973}}.

**Minimisation.** A LoRa packet carries a fragment of a sealed envelope.
No sender, no recipient, no content. The fragment header carries a
sequence number and a total count, which is metadata about the message
size but not about its content.

# IANA considerations

This document asks for the LoRa parameters above to be documented in the
PAMP registry. No new registry is requested.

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
| Usable frame size | 51 to 222 bytes |
| Rekey cadence | 4 messages or 30 days |
| Typing indicators | not sent |
| Read state | not sent |
| First contact | not supported |