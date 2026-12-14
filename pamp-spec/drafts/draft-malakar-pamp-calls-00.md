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
  RFC8445:
  RFC8489:
  RFC8656:
  RFC8866:
  RFC8825:
  RFC9147:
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

A 1:1 call derives its media key from the ratchet session:

~~~
call-base   = HKDF-Expand(K_ck, "pamp/call/1to1/1", 64)
call-key(n) = HKDF-Expand(call-base,
                          "pamp/call/rotate/1" || uint32(n), 32)
~~~

`K_ck` is the chain key of the caller's sending chain at the counter of
the message that carries the offer; the offer carries that counter
(field 5 of `call-control`), so the callee, which derives the same chain
from the session, finds the same key. `uint32(n)` is the rotation
counter as 4 bytes in network byte order. Later ratchet steps do not
change the call key; the next call uses the then-current chain key.

## Room calls

A room call derives its base from the room's exporter secret
(`K_exporter` of the groups document):

~~~
call-base = HKDF-Expand(K_exporter, "pamp/call/1" || room-id, 64)
~~~

and `call-key(n)` follows from it as above. A call keeps the key of the
epoch it started in. A commit that adds or removes a member ends the
call's key: the members still in the room start a new call under the
new epoch, so a member who joins the room never receives the key of a
call that began before it joined. Self-update commits (the healing of
the groups document) that fall due while a call runs are deferred to
the call's next hourly key rotation, so routine healing does not cut
the call in mid-stream. The committer of the deferred self-updates
sends a call-control message whose field 6 names a rotation counter
`n_s` above any counter it has seen in the call; every sender keeps the
old base for `call-key(n)` below `n_s` and uses `call-base` from the new
epoch's exporter for `n_s` and above, so senders switch at the same
counter whatever their clocks say. `n` and the per-sender sequences
carry on across the switch. A
deferral therefore lasts at most one hour, and ROOM-4 holds with that
added delay however long the call runs.

## Key rotation

A sender rotates its key every hour of its own clock by incrementing
`n`; every media frame carries the `n` it was sealed under (field 6), so
a receiver follows the sender and needs no shared clock. A receiver
accepts `n` equal to or one below the highest it has seen from that
sender and derives keys it missed in order. The per-sender sequence
continues across rotations and is never reset within a call, so a
nonce is never repeated under any key. Rotation limits how much
media one key protects; it does not heal a compromise within a call,
because every key follows from `call-base`.

## Media frames

The native media protection is the same discipline as every message in
the protocol: AEAD under a key no relay holds, a MAC per frame,
padding to a fixed table, and no signature anywhere. The call key
above is the root of it:

~~~
K_send[i] = HKDF-Expand(call-key(n),
                        "pamp/call/send/1" || uint32(i), 64)
~~~

The first 32 bytes are the sender's AEAD key and the last 32 its MAC
key. The sender index `i` is the sender's position in the call, not an
identity any relay can read. Per-sender keys keep the senders' nonce
and sequence spaces apart. They do not authenticate the source: every
participant can derive every `K_send[i]`, so a participant can forge
another participant's frames, as in a MAC-only room.

~~~
media-frame = {
  1: uint,          ; per-sender sequence
  2: bstr .size 12, ; frame nonce
  3: bstr,          ; AEAD ciphertext of one media packet
  4: bstr .size 16, ; MAC: truncated HMAC-SHA-512
  5: bstr,          ; fill to the media bucket
  6: uint,          ; key rotation counter n
}
~~~

The AEAD is the session's AEAD profile (core document). The nonce is
the low 4 bytes of the sequence in network byte order followed by 8
random bytes. The MAC is HMAC-SHA-512 under the MAC key, truncated to 16
bytes, over the sequence, the nonce, the ciphertext and the fill.

Voice is constant-rate and constant-size by construction: a padded
20 ms audio frame is uniform in size and time, so voice needs no
additional shaping effort. Video lands in the media bucket table of
the profile. Replay is the ratchet's own rule at media scale: a
receiver keeps a per-sender sequence window, accepts the unseen,
refuses the consumed, and bounds the window.

### The SFrame interop profile

A WebRTC-native client derives the SFrame key material from the same
`call-key` and speaks SFrame frames {{RFC9605}} instead. The two
protections share the key root, and a call's participants use one
scheme each, recorded in the offer, never mixed per frame. SFrame
itself is defined by {{RFC9605}}.

# Signalling

Signalling travels inside the encrypted session, as ordinary messages
with the content type `call-control` (type 15, registered by this
document). The body is:

~~~
call-control = {
  1 => uint,                 ; 0=offer, 1=answer, 2=ice, 3=hangup
  2 => tstr,                 ; session description (SDP subset)
  3 => [* bytes],            ; ICE candidates
  ? 4 => uint,               ; media scheme: 0 native frames, 1 SFrame
  ? 5 => uint,               ; offer only: chain counter of the 1:1 key
}
~~~

Field 4 MUST be present in an offer; when it is absent elsewhere, the
scheme of the offer applies. Field 5 MUST be present in a 1:1 offer and
is absent in room calls.

The session description is a subset of SDP {{RFC8866}}: only the
fields needed for audio and video are
carried, and the protocol does not require a full SDP parser. A client that receives an offer MUST reply with an answer or a hangup. A client that
receives ICE candidates adds them to its candidate set. An offer
records the sender's media scheme (field 4), and a receiver accepts
media only under the scheme the offer named.

## Media paths

Two paths carry media, and they trade latency against exposure. The
trade-off is a per-call choice, shown as a table:

| Path | Latency | What the path learns |
|---|---|---|
| Direct, or ICE {{RFC8445}} with STUN {{RFC8489}} and TURN {{RFC8656}} (profile) | lowest | Peers learn each other's network addresses; the STUN/TURN infrastructure learns both |
| Home-relayed media | one relay hop | The relay learns a token pair and a constant stream of fixed-size frames; neither address |

### Native: home-relayed media

The native path reuses machinery the protocol already has. A call mints
two blind media tokens,
`HKDF-Expand(call-base, "pamp/call-media/1" || uint8(i), 32)` for i of
0 and 1, and registers them with a relay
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
byte counts but not the content. On this path two endpoints learn each
other's network addresses, as do all members of a full-mesh room call
over it. It is chosen per call, it is never the default for a room call, and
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

A room call is a single call shared by the members who join it. The
room epoch provides the key (the groups document), and the delivery
service (DS) orders the signalling messages. A member who joins the
room during a call joins the next call, keyed from the new epoch, as
the Room calls section states.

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
the encrypted session. A home that only stores the signalling cannot
tell that a call is happening, only that messages are flowing; a home
that also relays the media, or runs the TURN server, sees the media
flow.

**The TURN relay sees endpoints.** A home that runs TURN learns the IP
addresses of the peers and the byte counts. It does not learn the
content. A user who wants to hide endpoints uses the home-relayed
media path.

# Privacy considerations

This section follows {{RFC6973}}.

**The real-time path is the most blockable surface in PAMP.** The
WebRTC profile ({{RFC8825}}) negotiates media over ICE with STUN and
TURN servers, on UDP ports that a censor fingerprints trivially, with
DTLS ({{RFC9147}}) handshakes that identify the stack. Signalling is
sealed inside the PAMP session in every profile. Native media frames
are sealed and padded; the WebRTC profile's transport is not shaped. A deployment that expects censorship MUST run media through
relays it controls, on ports and shapes that mimic the bearer's ordinary
traffic, and MUST treat TURN as a fallback, never a dependency. A call
that cannot find an unblocked media path degrades to a message, not to a
silently broken call.

**Call metadata is minimal.** The home that stores signalling sees
message flow, not call flow. The size and timing of signalling messages
are shaped like any other message. Native media frames are padded to
the media buckets; their rhythm is visible to whoever carries them.

**No presence for calls.** A user is not marked "in a call" anywhere in
the protocol. A relay or TURN server that carries the media can tell
that a media flow exists.

# IANA considerations

This document asks for the content type `call-control` (value 15) to be
registered in the PAMP Content Types registry. Its labels are listed in
the core document's label table and need no IANA action.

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

The `media-frame` type and fields 4 and 5 of `call-control` are
defined in
`cddl/content.cddl`. This document is authoritative; a disagreement is a defect in the
module.
