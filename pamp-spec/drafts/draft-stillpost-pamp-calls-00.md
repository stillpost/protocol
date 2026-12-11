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
call relates to the room or 1:1 conversation it happens in. Signalling payloads are deterministic CBOR {{RFC8949}}, like every PAMP message.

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

~~~
call-base = HKDF-Expand(chain-key, "pamp/call/1", 32)
call-key(n) = HKDF-Expand(call-base, "pamp/call/1" || n, 32)
~~~

where `chain-key` is the chain key in force at call setup, and `n` is the
rotation counter. The client copies the chain key at setup; later ratchet
steps do not change the call key. The next call uses the then-current
chain key. Both peers derive the same base because both hold the same
chain key at the moment the offer is sent.

## Room calls

A room call derives its SFrame key from the MLS {{RFC9420}} epoch. The exporter is
the MLS exporter ({{RFC9420}}) with the label `pamp/call/1` and a
context of the room identifier. The key is fixed for the epoch in which
the call starts. A commit that advances the epoch requires a new call
key, which requires a new call.

## Key rotation

A call that lasts longer than 1 hour rotates its key by incrementing the
counter `n` and deriving a new key from `call-base`. The counter starts at
0 and increments every hour. A receiver that misses a rotation derives
the keys it missed in order. Both peers start at 0 and advance on the same
hour boundary, measured from the offer's timestamp, so a clock skew of a
few seconds is tolerated by accepting `n` and `n-1`.

# Signalling

Signalling travels inside the encrypted session, as ordinary messages
with the content type `call-control` (type 15, registered by this
document). The body is:

~~~
call-control = {
  1 => uint,                 ; 0=offer, 1=answer, 2=ice, 3=hangup
  2 => tstr,                 ; session description (SDP subset)
  3 => [bytes],              ; ICE candidates
}
~~~

The SDP is a subset: only the fields needed for audio and video are
carried, and the protocol does not require a full SDP parser. A client that receives an offer MUST reply with an answer or a hangup. A client that
receives ICE candidates adds them to its candidate set.

## No relay in the media path

Media travels peer to peer where possible, and over a TURN relay where it
is not. The TURN relay is the home's TURN server, advertised as field 4 of
the home entry in the locator (`turn: <url>`). The home provides relay but
does not see the media: SFrame protects it end to end. PAMP calls do not
use the SPT/1 descriptor; that descriptor belongs to the legacy protocol.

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

| ID | Property | Status in this draft |
|---|---|---|
| CALL-1 | Media confidentiality and key separation | target |

CALL-1 says that a party without the call key cannot read the media, and
that the call key is independent of the message keys. It is listed
separately because the media path uses SFrame and a different key
exporter from the message ratchet.

# Security considerations

This section follows {{RFC3552}}.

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

**The real-time path is the most blockable surface in PAMP.** WebRTC
negotiates media over ICE with STUN and TURN servers, on UDP ports that
a censor fingerprints trivially, with DTLS handshakes that identify the
stack. Signalling is sealed inside the PAMP session, but the media path
is not. A deployment that expects censorship MUST run media through
relays it controls, on ports and shapes that mimic the bearer's ordinary
traffic, and MUST treat TURN as a fallback, never a dependency. A call
that cannot find an unblocked media path degrades to a message, not to a
silently broken call.

This section follows {{RFC6973}}.

This section follows {{RFC6973}}.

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

This section follows {{RFC7942}}.

The `stillpost-client` crate implements SFrame media protection, a WebRTC
call leg and the SFrame test vectors from RFC 9605. The signalling type,
the 1:1 exporter labels, key rotation and TURN discovery are not
implemented, and no room call exists. CALL-1 remains "target".

--- back

# Appendix A. Constants

| Constant | Value |
|---|---|
| Offer timeout | 60 seconds |
| Key rotation interval | 1 hour |
| SDP | subset only |
| TURN | optional, home-provided |