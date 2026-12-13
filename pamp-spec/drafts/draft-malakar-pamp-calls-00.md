---
title: "PAMP Calls"
abbrev: "PAMP Calls"
docname: draft-malakar-pamp-calls-00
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
date: 2026-12-13
author:
    name: Rajdeep Malakar
    organization: Stillpost
    email: "raj@stillpost.dev"
normative:
  RFC8949:
  RFC9605:
informative:
  RFC3552:
  RFC6973:
  RFC7942:
--- abstract

This document defines calls in the Private Asynchronous Messaging
Protocol (PAMP). Media is protected by PAMP media frames, keyed from
the room exporter for rooms and from a ratchet export for 1:1
conversations; SFrame remains as the interop profile for WebRTC-native
clients, keyed from the same root. Signalling travels inside the
encrypted session. The document carries confidentiality for media.

--- middle

# Introduction

A call is a real-time conversation. The media protection is native:
PAMP media frames, defined in this document, keyed from the messaging
state. SFrame ({{RFC9605}}) remains as the interop profile for
WebRTC-native clients, keyed from the same root. What PAMP defines is
how the media key is derived, how the frames are shaped and
authenticated, how signalling works, and how a call relates to the
room or 1:1 conversation it happens in. Signalling payloads are deterministic CBOR {{RFC8949}}, like every PAMP message.

A call is optional. A client that does not support calls can still
message. A call that fails falls back to messages, not to silence.

## Requirements language

{::boilerplate bcp14-tagged}

# Terminology

| Term | Meaning |
|---|---|
| Call | A real-time audio or video conversation. |
| Media frame | The native call-media protection unit of this document. |
| SFrame | The media interop profile from RFC 9605. |
| Signalling | The messages that set up, modify and tear down a call. |
| Room epoch | A generation of the room's epoch tree, used as a key epoch for room calls. |

# Keying

## 1:1 calls

A 1:1 call derives its media key from the ratchet session. The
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

A room call derives its media key from the room's exporter: the
epoch-tree exporter of the groups document, with the label `pamp/call/1`
and a context of the room identifier. The key is fixed for the epoch in
which the call starts. A commit that advances the epoch requires a new
call key, which requires a new call.

## Key rotation

A call that lasts longer than 1 hour rotates its key by incrementing the
counter `n` and deriving a new key from `call-base`. The counter starts at
0 and increments every hour. A receiver that misses a rotation derives
the keys it missed in order. Both peers start at 0 and advance on the same
hour boundary, measured from the offer's timestamp, so a clock skew of a
few seconds is tolerated by accepting `n` and `n-1`.

## Media frames

The native media protection is the same discipline as every message in
the protocol: AEAD under a key no relay holds, a MAC per frame,
padding to a fixed table, and no signature anywhere. The call key
above is the root of it:

~~~
K_send[i] = HKDF-Expand(call-key(n),
                        "pamp/call/send/1" || sender-index, 32)
~~~

Per-sender send keys keep one sender's compromise from forging
another's audio. The sender index is the sender's position in the
call, not an identity any relay can read.

~~~
media-frame = {
  1: uint,          ; per-sender sequence
  2: bstr .size 12, ; frame nonce
  3: bstr,          ; AEAD ciphertext of one media packet under K_send
  4: bstr,          ; MAC: truncated HMAC-SHA-512, 16 bytes
  5: bstr,          ; fill to the media bucket
}
~~~

Voice is constant-rate and constant-size by construction: a padded
20 ms audio frame is uniform in size and time, so voice needs no
additional shaping effort. Video lands in the media bucket table of
the profile.
Replay is the ratchet's own rule at media scale: a receiver keeps a
per-sender sequence window, accepts the unseen, refuses the consumed,
and bounds the window.

### The SFrame interop profile

A WebRTC-native client derives the SFrame key material from the same
`call-key` and speaks SFrame frames {{RFC9605}} instead. The two
protections share the key root, and a call's participants use one
scheme each, recorded in the offer, never mixed per frame. Where
SFrame and this section disagree, this section is normative for
native clients.

# Signalling

Signalling travels inside the encrypted session, as ordinary messages
with the content type `call-control` (type 15, registered by this
document). The body is:

~~~
call-control = {
  1 => uint,                 ; 0=offer, 1=answer, 2=ice, 3=hangup
  2 => tstr,                 ; session description (SDP subset)
  3 => [bytes],              ; ICE candidates
  4 => uint,                 ; media scheme: 0 native frames, 1 SFrame
}
~~~

The SDP is a subset: only the fields needed for audio and video are
carried, and the protocol does not require a full SDP parser. A client that receives an offer MUST reply with an answer or a hangup. A client that
receives ICE candidates adds them to its candidate set. An offer
records the sender's media scheme (field 4), and a receiver accepts
media only under the scheme the offer named.

## Media paths

Two paths carry media, and they trade latency against exposure. The
trade-off is a per-call choice, shown as a table:

| Path | Latency | What the path learns |
|---|---|---|
| Direct or ICE/STUN/TURN (profile) | lowest | Peers learn each other's network addresses; the STUN/TURN infrastructure learns both |
| Home-relayed media | one relay hop | The relay learns a token pair and a constant stream of fixed-size frames; neither address |

### Native: home-relayed media

The native path reuses machinery the protocol already has. A call mints
two blind media tokens (the mailbox-token construction under the domain
label `pamp/call-media/1`) and registers them with a relay
holding the media-hop role. The endpoints send sealed media frames to
the first token and pull or stream from the second; the relay forwards
between the two tokens and learns no address, no endpoint identity
and no call identity beyond the token pair's existence and its
fixed-size frame rhythm. A media relay is on probation like every
other intermediary: the frame sequence detects drops and reordering,
and a violating relay is loud-refused and probed off the hop list. A
seizure of a media relay yields the same inventory as a home: opaque
tokens and sealed frames.

### Profile: ICE, STUN and TURN

Where latency matters more than address exposure (most consumer
calls), the ICE/STUN/TURN path remains. The TURN server is the
home's, advertised as field 4 of the home entry in the locator
(`turn: <url>`), and a home that runs one sees the endpoints and the
byte counts but not the content. This is the one place in the
protocol where two endpoints learn each other's network addresses.
It is chosen per call, it is never the default for a room call, and
a caller on a hostile path SHOULD choose the relayed profile.

# Call lifecycle

1. Caller sends an offer inside the session.
2. Callee replies with an answer or a hangup.
3. Both sides exchange ICE candidates.
4. Media flows, protected by the sender's recorded media scheme.
5. Either side sends a hangup; the call ends.

A call that receives no answer within 60 seconds is cancelled. A call
that drops is not automatically retried; the user must call again.

# Rooms and calls

A room call is a single call shared by all members who join. The room
epoch provides the key (the groups document), and the DS orders the signalling messages. A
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
separately because the media path uses the call's own key exporter,
separate from the message ratchet.

# Security considerations

This section follows {{RFC3552}}.

**Media protection is the sender's recorded scheme.** Native frames
carry their own AEAD and MAC under the call key; the SFrame profile
relies on {{RFC9605}} and its analyses. If either is broken, media
under that scheme is broken, and the offer said which scheme every
sender used.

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
# Appendix B. CDDL

The `media-frame` type and field 4 of `call-control` are defined in
`cddl/content.cddl`. On any disagreement between the module and this
document, this document is authoritative and the module is a defect.
