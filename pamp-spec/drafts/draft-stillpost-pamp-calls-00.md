---
title: "PAMP Calls"
abbrev: "PAMP Calls"
docname: draft-stillpost-pamp-calls-00
category: info
submissiontype: independent
ipr: trust200902
area: "Applications and Real-Time"
workgroup: "Independent Submission"
keyword:
  - messaging
  - calls
  - sframe
  - media
date: 2026-12-10
author:
    name: Rajdeep Malakar
    organization: Stillpost
    email: "raj@isworking.dev"
normative:
  RFC8949:
  RFC9605:
  RFC9420:
informative:
  RFC3552:
  RFC6973:
  RFC7942:
--- abstract

This document defines calls in the Private Asynchronous Messaging
Protocol (PAMP). Media is protected with SFrame, keyed from the MLS
epoch for rooms and from a ratchet export for 1:1 conversations.
Signalling travels inside the encrypted session. The document carries
confidentiality for media.

--- middle

# Introduction

A call is a real-time conversation. PAMP does not define a new media
protection scheme; it uses SFrame ({{RFC9605}}), which is designed for
exactly this and is already deployed. What PAMP defines is how the SFrame
key is derived from the messaging state, how signalling works, and how a
call relates to the room or 1:1 conversation it happens in.

A call is optional. A client that does not support calls can still
message. A call that fails falls back to messages, not to silence.

## Requirements language

{::boilerplate bcp14-tagged}

# Terminology

| Term | Meaning |
|---|---|
| Call | A real-time audio or video conversation. |
| SFrame | The media protection scheme from RFC 9605. |
| Signalling | The messages that set up, modify and tear down a call. |
| MLS epoch | An MLS state generation, used as a key epoch for rooms. |

# Keying

## 1:1 calls

A 1:1 call derives its SFrame key from the ratchet session. The
exporter is:

```
call-key = HKDF-Expand(chain-key, "pamp/call/1", 32)
```

where `chain-key` is the current chain key of the session. The key is
derived at call setup and is fixed for the call's life. A rekey of the
ratchet during a call does not change the call key; the next call uses
the new chain key.

## Room calls

A room call derives its SFrame key from the MLS epoch. The exporter is
the MLS exporter ({{RFC9420}}) with the label `pamp/call/1` and a
context of the room identifier. The key is fixed for the epoch in which
the call starts. A commit that advances the epoch requires a new call
key, which requires a new call.

## Key rotation

A call that lasts longer than 1 hour rotates its key by deriving a new
one from the same source with a counter appended. The counter starts at
0 and increments every hour. A receiver that misses a rotation derives
the keys it missed in order.

# Signalling

Signalling travels inside the encrypted session, as ordinary messages
with the content type `call-control` (type 15, registered by this
document). The body is:

```
call-control = {
  1 => uint,                 ; action (0=offer, 1=answer, 2=ice, 3=hangup)
  2 => tstr,                 ; session description (SDP subset)
  3 => [bytes],              ; ICE candidates
}
```

The SDP is a subset: only the fields needed for audio and video are
carried, and the protocol does not require a full SDP parser. A client that receives an offer MUST reply with an answer or a hangup. A client that
receives ICE candidates adds them to its candidate set.

## No relay in the media path

Media travels peer to peer where possible, and over a TURN relay where it
is not. The TURN relay is the home's TURN server, advertised in the
descriptor. The home provides relay but does not see the media: SFrame
protects it end to end.

A home that runs a TURN server sees the endpoints and the byte counts,
but not the content. The home's TURN server is optional; a client may
use any TURN server it trusts.

# Call lifecycle

1. Caller sends an offer inside the session.
2. Callee replies with an answer or a hangup.
3. Both sides exchange ICE candidates.
4. Media flows, protected by SFrame.
5. Either side sends a hangup; the call ends.

A call that receives no answer within 60 seconds is cancelled. A call
that drops is not automatically retried; the user must call again.

# Rooms and calls

A room call is a single call shared by all members who join. The MLS
epoch provides the key, and the DS orders the signalling messages. A
member who joins mid-call receives the current key and the current
signalling state from a peer.

A room call is not a conference bridge: there is no central mixer. Each
member sends media to every other member (full mesh) for small rooms, and
to a selected set of forwarders for large ones. The threshold is a client
decision, not a protocol one.

# Properties carried by this document

The call layer carries confidentiality for media: a party that does not
hold the call key cannot read the media. The property inherits from
CONF-1 and is not separately listed.

# Security considerations

**SFrame is the protection.** The protocol does not add its own media
protection. If SFrame is broken, media is broken. PAMP relies on
{{RFC9605}} and its analyses.

**Signalling is sealed.** The offer, answer and candidates travel inside
the encrypted session. A home cannot tell that a call is happening, only
that messages are flowing.

**The TURN relay sees endpoints.** A home that runs TURN learns the IP
addresses of the peers and the byte counts. It does not learn the
content. A user who wants to hide endpoints uses onion routing at the
transport layer.

# Privacy considerations

**Call metadata is minimal.** The home sees message flow, not call flow.
The size and timing of signalling messages are shaped like any other
message. The media path is separate and is not shaped.

**No presence for calls.** A user is not marked "in a call" anywhere. The
call exists only between the peers.

# IANA considerations

This document asks for the content type `call-control` (value 15) to be
registered in the PAMP Content Types registry, and for the SFrame key
exporter labels above to be documented.

# Implementation status

The reference implementation is the `pamp` crate. Calls are built after messaging is stable,
because they depend on the session and room layers.

# References

## Normative references

- {{RFC2119}}, {{RFC8174}}: requirement language.
- {{RFC8949}}: deterministic CBOR.
- {{RFC9605}}: SFrame.
- {{RFC9420}}: MLS.

## Informative references

- {{RFC3552}}: security considerations.
- {{RFC6973}}: privacy considerations.
- {{RFC7942}}: implementation status.

--- back

# Appendix A. Constants

| Constant | Value |
|---|---|
| Offer timeout | 60 seconds |
| Key rotation interval | 1 hour |
| SDP | subset only |
| TURN | optional, home-provided |