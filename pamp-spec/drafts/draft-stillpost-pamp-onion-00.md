---
title: "Private Asynchronous Messaging Protocol (PAMP): Onion Deposits"
abbrev: "PAMP Onion"
docname: draft-stillpost-pamp-onion-00
category: info
submissiontype: independent
ipr: trust200902
area: "Applications and Real-Time"
workgroup: "Independent Submission"
keyword:
  - messaging
  - post-quantum
  - anonymity
  - asynchronous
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

This document defines onion-wrapped deposits for the Private
Asynchronous Messaging Protocol (PAMP). Because a deposit is one-way
store-and-forward, the onion needs no circuits, no negotiation and no
session state: each layer is a hybrid post-quantum KEM wrap around the
next, each hop peels one layer and forwards, and nothing at any hop
persists. Acknowledgements need no reply path at all; they return to the
sender's own mailbox as ordinary asynchronous messages. Tor remains an
optional profile: the last hop MAY be a Tor bridge, and a client MAY
send the whole deposit inside a Tor circuit where one exists. The
native design exists for where Tor cannot go: bearers that carry
store-and-forward bytes, not interactive TCP.

--- middle

# Introduction

Onion routing as inherited is a circuit design: a client negotiates a
live path hop by hop, holds circuit state, rotates it, and speaks an
interactive protocol over TCP. That machinery fits anonymous browsing.
It fits asynchronous messaging badly: a deposit is one way, may wait
hours in a mailbox, and may ride a bearer with no return path at the
moment of deposit.

PAMP's asynchronity removes the problem. A deposit needs no session,
so the onion is not a circuit: it is a layered wrap around the
envelope. The sender seals the deposit for the last hop, seals that
for the middle hop, seals that for the first hop, and sends once. Each
hop peels a layer, learns only its two neighbours, forwards, and
forgets. The recipient home learns the last hop's address, never the
sender's.

Nothing in this document introduces a second cryptography stack. Each
layer is the same hybrid KEM the whole protocol already uses
everywhere, under its own domain label, with the same composite
signature machinery authenticating hop keys through the same
transparency log.

## Requirements language

{::boilerplate bcp14-tagged}

# Terminology

| Term | Meaning |
|---|---|
| Onion hop | A relay that peels one layer and forwards. |
| Peel | Decapsulate a layer, read the next hop, forward the inner bytes. |
| Onion capability | A delivery capability for the hop a layer enters. |
| Onion id | A random 16-byte value binding the layers of one deposit. |

# The onion format

A deposit of n layers is built outside in, and every layer map is
deterministic CBOR {{RFC8949}}. For each hop h_i, counted
from the first, the sender wraps what it already has:

~~~
onion-layer = {
  1: bstr,     ; next hop address (the final layer: the recipient home)
  2: bstr,     ; KEM ciphertext to h_i's channel key
  3: bstr,     ; onion capability for h_i
  4: bstr,     ; onion id, 16 bytes
  5: uint,     ; layer index, n - i
  6: bstr,     ; inner: the next onion-layer, or the deposit request
}
~~~

The KEM is the protocol's hybrid, ML-KEM-1024 plus X448, to the hop's
channel key. The layer key is:

~~~
K_i = HKDF-SHA-512(ikm = kem(h_i),
                  salt = onion-id || layer-index,
                  info = "pamp/onion/1" || hop-id)
~~~

and the inner bytes are AEAD-sealed under K_i. A hop that peels learns
the onion id, its own layer index, the next hop address, and the
ciphertext of the rest. It learns nothing about the deposit inside,
the sender, or the recipient beyond the next address.

The innermost layer wraps an ordinary deposit request exactly as the
relay document defines it. The recipient home treats it as a deposit
from the last hop: it checks the delivery capability, stores under the
mailbox token, and signs the acknowledgement to the sender's mailbox
token, as always. The home never sees the sender's network address.

## Sizing

One layer costs its KEM ciphertexts plus framing. With the default
suite, a layer is about 1.7 KiB before the inner bytes, and the whole
onion is padded to one size class, the class of the outer frame:

| Hops | Overhead | Envelope class 4 fits |
|---|---|---|
| 1 | ~1.7 KiB | class 3 envelope (16 KiB) or above |
| 2 | ~3.4 KiB | class 3 or above |
| 3 | ~5.1 KiB | class 4 (16 KiB) or above |

The profile MAY select ML-KEM-768 for hop keys under the core
document's constrained-bearer parameter rule; the default is 1024 and
the choice is stated in the profile, never negotiated.

# Peeling

A hop receives a layer, verifies the onion capability against its
stored hash, decapsulates, reads the next address and the inner bytes,
and forwards. It keeps nothing: no session, no circuit table, no
record of the onion id beyond its rate-limit window. A hop dump holds
nothing about any onion that has passed, which is the same
seizure-inventory discipline the relay document applies to homes.

A layer whose capability fails is refused. A layer whose AEAD fails
is dropped. Neither failure produces a report to the sender: the
sender's deposit times out and is retried on a fresh onion with fresh
hops. Per-hop failure attribution is deliberately absent; it would be
a side channel through the anonymity this document exists to provide.

# Choosing hops

A hop is a relay with the hop role in its locator record, authenticated
by the same composite key, pinned by the same transparency machinery as
any home. Hop lists are signed, mirrorable and carried out of band like
the relay list of the architecture document. A client SHOULD rotate its
hop choice per deposit batch and SHOULD NOT reuse a sender-side hop for
the recipient's return acks, which do not exist as onions at all.

The profile sets the hop count. The default is 2. Zero is permitted
and means an ordinary direct deposit.

# Capabilities and spam

Every layer carries a delivery capability for the hop it enters. The
capability is issued and revoked exactly as the relay document
specifies for homes: an onion hop that stops honouring revocations is
probed off the hop list. Rate limits apply at every layer, so the
spam bound composes across the chain instead of resting on the last
hop alone.

# Replies and acknowledgements

There is no reply path, and none is needed. A signed acknowledgement
is an asynchronous message like any other: the recipient home deposits
it to the sender's mailbox token through the sender's homes, and the
sender fetches it on its fetch cadence. The deposit chain is strictly
one way.

# Failure and honest limits

| Limit | Statement |
|---|---|
| Correlation | A global passive adversary that watches every bearer link can correlate entry and exit by timing, as with any onion design. The time-class padding of the shaping profile blurs but does not remove this. |
| Hop compromise | A compromised hop learns its two neighbours and shortens the path by one. Two compromised hops out of two is the worst case for the default profile; the count is the knob. |
| Latency | Deposit latency multiplies by the hop count. Acknowledgement latency does not; acks are ordinary mailbox messages. |
| Size | The whole onion is one size class, visible as such. Layers do not shrink on the wire. |
| Debuggability | No per-hop failure attribution exists, by design. A deposit that fails is retried on fresh hops. |

# Profiles and interop

## The Tor profile

Two compositions, both permitted:

1. The last hop of a native onion MAY be a Tor bridge: the final
   delivery rides a Tor circuit to the recipient home. The client
   keeps the native layers for the bearer it is actually on and hands
   the last leg to Tor.
2. A client that already has Tor MAY send the entire deposit inside a
   Tor circuit. The native onion then adds layered wrapping inside
   the circuit, which is redundant cover, not a dependency.

The native design exists for the bearers Tor cannot use: a BLE
hand-off, an envelope file on a memory card, a LoRa fragment stream.
No circuit survives those bearers; a layered wrap does.

## The HTTPS profile

Each peel rides the HTTPS binding between hops as an ordinary relay
operation, so the whole onion looks like a chain of web requests where
the web exists, and like raw sealed bytes where it does not.

# Properties carried by this document

| ID | Property | Status in this draft |
|---|---|---|
| META-1 | The recipient home does not see the sender's network address when a deposit is onion-wrapped | target |
| CENS-1 | Onions ride every bearer, including the ones with no network | empirical |
| SEIZ-1 | A hop dump holds nothing about onions that have passed | target |

"target" means the statement exists and the artifact does not.

# Security considerations

This section follows {{RFC3552}}.

The onion adds a path, not a trust: the envelope inside is sealed end
to end and the onion layers never see it. A chain of compromised hops
is a path adversary, bounded by the limits table above, and it never
becomes a content adversary. Capabilities bound spam at every layer;
the final deposit is subject to the recipient home's ordinary
capability check, dedupe and rate limits, so an onion cannot smuggle
past a home's policy, only past its view of the sender's address.

Replay of a whole onion replays a deposit the home has already seen:
the byte-identical dedupe rule of the relay document returns the
original acknowledgement and stores nothing.

# Privacy considerations

This section follows {{RFC6973}}.

The design goal is stated failure, not success: a global passive
adversary remains above the protocol's security boundary, as the
architecture document's non-goals say plainly. What the onion removes
is the recipient home's, and each hop's, knowledge of the network
address on the other side, and any single hop's knowledge of both
ends. The honest limits table is the contract; no claim beyond it is
made.

# IANA considerations

This document requires no IANA actions.

# Implementation status

This section follows {{RFC7942}}.

No implementation exists. Onion deposits are target status. The
deposit request the innermost layer wraps, the capability machinery
every layer carries, and the channel keys the hops would use are the
existing definitions of the relay and direct documents.

--- back

# Appendix A. CDDL module

The normative schema is `cddl/onion.cddl` in the `pamp-spec` directory,
checked together with the other modules. The types in this document
are the human-readable form; the CDDL wins on any disagreement.
