---
title: "PAMP over Bluetooth LE"
abbrev: "PAMP BLE"
docname: draft-stillpost-pamp-ble-00
category: info
submissiontype: independent
ipr: trust200902
area: "Applications and Real-Time"
workgroup: "Independent Submission"
keyword:
  - messaging
  - bluetooth
  - ble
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
--- abstract

This document defines the Bluetooth LE binding of the Private
Asynchronous Messaging Protocol (PAMP). BLE is the in-person bearer: no
infrastructure, no account, no internet. It carries envelopes of up to
182 usable bytes, rekeys every 8 messages and shapes traffic in a
reduced mode. It carries first contact in person.

--- middle

# Introduction

Bluetooth LE is the bearer for two devices in the same room. It needs no
network, no relay and no pairing beyond what the protocol already does.
A user can hand a message to a friend across a table without either
device ever touching the internet.

The binding is delay-tolerant: a device that is not in range stores the
envelope and delivers it when the peer appears. It is also the bearer
that makes the "no network" property of PAMP real rather than theoretical.

## Requirements language

{::boilerplate bcp14-tagged}

# Terminology

| Term | Meaning |
|---|---|
| Usable bytes | The bytes available for an envelope after BLE overhead. |
| Advertisement | A BLE broadcast used for discovery. |
| Connection | A BLE link between two devices. |

# Frame and MTU

The usable frame size is 182 bytes. This is the space left in a single
BLE notification after the ATT, L2CAP and link-layer headers, assuming a
247-byte MTU. A client MUST NOT assume a larger MTU; if the link
negotiates one, the client still caps envelopes at 182 bytes for
interoperability.

An envelope larger than 182 bytes is fragmented into chunks of 182 bytes,
each carried as a separate notification on the same connection. The
chunks are reassembled by sequence number. A missing chunk makes the
whole envelope undeliverable; the sender retries. The size class of the
envelope is its padded length before fragmentation, so a class-0 envelope
is 256 bytes and always takes two fragments.

# Discovery

Devices discover each other by BLE advertisement. The advertisement
carries a service UUID specific to PAMP and an 8-byte rendezvous hint.
The hint is a random value chosen at pairing, stored in the sync blob and
shared with the peer; it is not derived from the account id, the root key
or a mailbox token. A device rotates it when a contact is removed. A
passive scanner learns that a PAMP device is present and that its hint
matches someone it already knows; it cannot link the hint to an account.

A device that does not want to be discovered turns off advertisements.
There is no "online" signal: advertisement is presence, and presence is
optional.

# Connection

A connection uses a single GATT service with two characteristics: one
for deposit (write) and one for fetch (notify). The client opens the
connection, writes envelopes to the deposit characteristic and reads
notifications from the fetch characteristic. The connection is closed
when the queue is empty or the user walks away.

# Delay-tolerant delivery

If the peer is not in range, the sender stores the envelope in a local
queue keyed by the peer's hint. When the peer's advertisement appears,
the sender connects and delivers. The queue has a TTL of 7 days; after
that the envelope is dropped and, if the sender asked for it, a signed
failure is recorded locally.

A device that receives an envelope over BLE acknowledges it on the same
connection. If the connection drops before the ack, the sender retries
on the next encounter.

# Shaping

Shaping is reduced. The size class still applies, but the 182-byte cap
means most envelopes are already at the smallest bucket. The time class
is applied by batching: a client holds deposits for up to 30 seconds
before sending, so that a burst of messages looks like one connection.

A client on BLE MUST NOT send a typing indicator more often than once
per 30 seconds. Read state travels only with a message.

# Capabilities

~~~
bearer-capabilities = {
  1 => uint,                 ; max frame size: 182 bytes
  2 => bool,                 ; resume: true, per connection
  3 => bool,                 ; supports push wake-up: false
  4 => uint,                 ; rekey cadence: 8 messages or 7 days
  5 => uint,                 ; shaping budget: reduced
}
~~~

Resume works within a single connection: a dropped connection can be
reopened and the chunk sequence continues. A connection that is
reopened after a full disconnect restarts the chunk sequence.

# First contact

BLE carries first contact in person. A pairing payload travels over a BLE
connection directly, with the PSK in the code and the bundle over the
link. The link is short range and the user can see the other device, so
the pairing is physical.

# Properties carried by this document

The BLE binding carries no property of its own; it inherits CONF-1, FS-1
and AUTH-1 from the core document.

# Security considerations

**BLE is observable.** Anyone in radio range can see that two devices
are talking and can count packets. The envelopes are sealed, so content
is safe, but the existence and timing of the conversation are visible.
Shaping bounds this by batching.

**BLE pairing is physical.** A pairing over BLE requires the two devices
to be in the same room. A remote attacker cannot pair. This is the
strongest pairing guarantee in the protocol and the user should be told
so.

# Privacy considerations

**Minimisation.** The advertisement carries a hint derived from the
mailbox token, not the token and not the account. A scanner learns that
a PAMP device is present and possibly that it talks to someone the
scanner already knows the hint for. It learns nothing else.

# IANA considerations

This document asks for a service UUID for PAMP to be registered in the
Bluetooth SIG base UUID space, and for the characteristics above to be
documented in the PAMP registry.

# Implementation status

The `pamp` crate implements the 182-byte fragmentation and its
reassembly. The GATT service, the advertisement and the rendezvous hint
above are design, not a tested artifact. The binding is listed as
normative for edition 0, but a client that does not implement it is still
conformant for the bearers it does implement; the conformance suite has no
BLE vector yet.

# References

## Normative references

- {{RFC2119}}, {{RFC8174}}: requirement language.
- {{RFC8949}}: deterministic CBOR.

## Informative references

- {{RFC3552}}: security considerations.
- {{RFC6973}}: privacy considerations.
- {{RFC7942}}: implementation status.

--- back

# Appendix A. Constants

| Constant | Value |
|---|---|
| Usable frame size | 182 bytes |
| Advertisement hint | 8 bytes |
| Local queue TTL | 7 days |
| Typing indicator minimum interval | 30 seconds |
| Rekey cadence | 8 messages or 7 days |
| Batch window | 30 seconds |