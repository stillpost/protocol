---
title: "Private Asynchronous Messaging Protocol (PAMP) over Bluetooth LE"
abbrev: "PAMP BLE"
docname: draft-malakar-pamp-ble-00
category: info
submissiontype: independent
ipr: trust200902
area: "Applications and Real-Time"
workgroup: "Independent Submission"
keyword:
  - messaging
  - bluetooth
  - ble
date: 2026-12-13
author:
    name: Rajdeep Malakar
    organization: Stillpost
    email: "raj@stillpost.dev"
normative:
  RFC8949:
  RFC2104:
informative:
  RFC3552:
  RFC6973:
  RFC7942:
--- abstract

This document defines the Bluetooth LE binding of the Private
Asynchronous Messaging Protocol (PAMP). BLE is the in-person bearer: no
infrastructure, no account, no internet. It carries envelopes in
182-byte frames, rekeys every 8 messages and shapes traffic at the
reduced level. It carries device pairing in person.

--- middle

# Introduction

Bluetooth LE is the bearer for two devices in the same room. It needs no
network, no relay and no pairing beyond what the protocol already does.
A user can pair a new device, or hand a message to a contact, across a
table without either device touching the internet.

The binding is delay-tolerant: a device that is not in range stores the
envelope and delivers it when the peer appears. Envelopes cross this
bearer exactly as the core document defines them: deterministic CBOR
{{RFC8949}}, framed to the profile byte budget.

## Requirements language

{::boilerplate bcp14-tagged}

# Terminology

| Term | Meaning |
|---|---|
| Frame | The bytes of one BLE notification or write available to an envelope. |
| Advertisement | A BLE broadcast used for discovery. |
| Connection | A BLE link between two devices. |
| BLE secret | A 32-byte account secret from which advertisement hints are derived. |

# Frame and MTU

The frame is 182 bytes: an ATT MTU of 185 bytes, the value common
phones negotiate, less the 3-byte ATT notification header. A client
MUST NOT assume a larger MTU; if the link negotiates one, the client
still caps frames at 182 bytes for interoperability.

An envelope is cut into 182-byte chunks, the last one shorter, each
carried as a separate notification or write on the same connection.
The chunks carry no header. BLE delivers notifications on one
connection in order, and an envelope is one deterministic CBOR data
item, which is self-delimiting, so the receiver appends chunks until
the bytes form one complete item. A connection that drops loses the
partial envelope; the sender sends it again whole on the next
connection. The size class of the envelope is its padded length before
chunking, so a class 0 envelope is 256 bytes and takes two chunks.

This revision does not erasure-code BLE chunks. The erasure coding of
the performance document (PERF-4) is a target that a later revision of
this binding adopts.

# Discovery

Devices discover each other by BLE advertisement. The advertisement
carries the PAMP service UUID (Appendix A) and an 8-byte hint. Each
account holds a random 32-byte BLE secret, kept in the sync blob and
given to each contact when the contact is added. The hint rotates
every 15 minutes:

~~~
window = floor(Unix time / 900)
hint   = HMAC-SHA-512(ble-secret,
           "pamp/ble/hint/1" || uint64(window))[0:8]
~~~

`uint64(window)` is the window as 8 bytes in network byte order. A
scanner also checks the hints of the previous and next windows, to
tolerate clock skew at a boundary. A device SHOULD change its hint at
the same moment the platform rotates its resolvable private address;
when the two rotate at different times, a scanner can link the old
hint to the new one through the unchanged address.

HMAC is {{RFC2104}}. A contact that holds the BLE secret computes the
current hint and recognises the device; a scanner without it sees an
unrelated 8-byte value each window. When a contact is removed, the
account draws a new BLE secret and gives it to the remaining contacts.

A device that does not want to be discovered turns off advertisements.
There is no "online" signal: advertisement is presence, and presence is
optional.

# Connection

A connection uses a single GATT service with three characteristics: one
for deposit (write), one for fetch (notify) and one for acknowledgements
(notify), so that acknowledgements never mix with envelope chunks. Both devices serve the
service; neither is a home. A device writes to its peer's deposit
characteristic the envelopes it holds for the peer, each still
addressed by the peer's mailbox token for a bearer with no home (the
relay document's derivation with a home-id of 32 zero bytes), and
receives the peer's
envelopes as notifications on the fetch characteristic. The connection
is closed when both queues are empty or the user walks away.

# Delay-tolerant delivery

If the peer is not in range, the sender stores the envelope in a local
queue for that peer. When the peer's current hint appears, the sender
connects and delivers. The queue has a TTL of 7 days; after that the
envelope is dropped and, if the sender asked for it, a failure is
recorded locally.

A device that receives an envelope over BLE acknowledges it on the same
connection with a 33-byte notification on the acknowledgement
characteristic: one status byte (0 accepted, 1
refused) followed by the first 32 bytes of SHA-512 over the envelope.
The acknowledgement is not signed; it only lets the sender drop the
envelope from its queue. If the connection drops before the ack, the sender sends
the envelope again on the next encounter, and the receiver's replay
rules of the core document discard the duplicate.

# Shaping

Shaping is at the reduced level. Every envelope is padded to its size
class before chunking, so the chunk count reveals the class, not the
length. The time class is applied by batching: a client holds deposits
for up to 30 seconds before sending, so that a burst of messages looks
like one connection. There is no cover traffic.

A client on BLE MUST NOT send a typing indicator more often than once
per 30 seconds. Read state travels only with a message.

# Capabilities

~~~
bearer-capabilities = {
  1 => 182,                  ; max frame size
  2 => false,                ; supports resume
  3 => false,                ; supports push wake-up
  4 => 8,                    ; rekey cadence: 8 messages
  5 => 2,                    ; shaping level: reduced
  6 => 7,                    ; or 7 days
}
~~~

There is no resume: a dropped connection loses the partial envelope,
and the sender sends it again whole.

# Device pairing and first messages

BLE carries first contact in person. The existing device shows the
pairing code; the sealed pairing bundle travels over a BLE connection
instead of through the pairing mailbox, and the new device opens it and
checks it against the commitment, as the core document specifies.

A first message to a new contact can also travel this way when the
sender already holds the recipient's locator (for example from an
earlier exchange): it goes under the intro mailbox token of the
recipient's first home, and no capability is checked, because no home
is involved.

# Properties carried by this document

The BLE binding carries no property of its own. It inherits CONF-1,
FS-1 and AUTH-1, which the properties document defines and the core
document carries, at target status.

# Security considerations

This section follows {{RFC3552}}.

**BLE is observable.** Anyone in radio range can see that two devices
are talking and can count packets. The envelopes are sealed, so content
is safe, but the existence and timing of the conversation are visible.
Shaping bounds this by batching.

**Radio range is not authentication.** A BLE relay can extend a link
far beyond the room, so seeing a device nearby proves nothing about the
other end of the connection. Pairing over BLE is as strong as the code
on the screen: the PSK and the commitment it carries (PAIR-1, target
status) are what authenticate the bundle, not the radio.

# Privacy considerations

This section follows {{RFC6973}}.

**Minimisation.** The advertisement carries the PAMP service UUID and a
hint that changes every 15 minutes. A scanner learns that a PAMP device
is present. A scanner that holds the BLE secret, which every contact
does, can recognise the device in every window, so any contact can
track the device's presence while it advertises. A scanner without the
secret cannot link two windows by the hint, but may link them by other
radio features, such as a link-layer address that the platform does
not randomise.

# IANA considerations

The service and characteristic UUIDs are random 128-bit UUIDs fixed by
this document (Appendix A); they need no registration. The architecture
document lists "BLE" in the PAMP Bearer Identifiers registry it creates;
this document defines that entry.

# Implementation status

This section follows {{RFC7942}}.

The `pamp` crate implements the 182-byte fragmentation and its
reassembly. The GATT service, the advertisement and the rendezvous hint
above are design, not a tested artifact. The binding is normative in
PAMP 1.0, but a client that does not implement it is still
conformant for the bearers it does implement; the conformance suite has no
BLE vector yet.

--- back

# Appendix A. Constants

| Constant | Value |
|---|---|
| Frame size | 182 bytes |
| Service UUID | 93a07ee6-9293-4150-9efd-0728585ad579 |
| Deposit characteristic UUID | 1b158310-03e9-47d6-91db-f05e1c19ec06 |
| Fetch characteristic UUID | 0c51c5b4-91c1-4e1f-93be-a708816a3c2a |
| Acknowledgement characteristic UUID | cec85617-c00f-4b5d-9acb-13413c78cccf |
| Advertisement hint | 8 bytes, rotated every 15 minutes |
| Local queue TTL | 7 days |
| Typing indicator minimum interval | 30 seconds |
| Rekey cadence | 8 messages or 7 days |
| Batch window | 30 seconds |