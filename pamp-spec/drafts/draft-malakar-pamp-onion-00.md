---
title: "Private Asynchronous Messaging Protocol (PAMP): Onion Deposits"
abbrev: "PAMP Onion"
docname: draft-malakar-pamp-onion-00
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
    email: "raj@stillpost.dev"
normative:
  RFC8949:
informative:
  TOR:
    title: "Tor: The Second-Generation Onion Router"
    author:
      - name: Roger Dingledine
      - name: Nick Mathewson
      - name: Paul Syverson
    date: 2004-08
    seriesinfo:
      "13th USENIX Security Symposium": ""
  RFC3552:
  RFC6973:
  RFC7942:
--- abstract

This document defines onion-wrapped deposits for the Private
Asynchronous Messaging Protocol (PAMP). Because a deposit is one-way
store-and-forward, the onion needs no circuits, no negotiation and no
session state: each layer is a hybrid post-quantum KEM wrap around the
next, each hop peels one layer and forwards, and nothing at any hop
persists. There is no reply path: an onion deposit trades the home's
signed receipt for hiding the sender's address. Tor remains an optional
profile: the last leg MAY ride a Tor circuit, and a client MAY send the
whole deposit inside a Tor circuit where one exists. The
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

PAMP's asynchrony removes the problem. A deposit needs no session,
so the onion is not a circuit: it is a layered wrap around the
envelope. The sender seals the deposit for the last hop, seals that
for the middle hop, seals that for the first hop, and sends once. Each
hop peels a layer, learns only its two neighbours, forwards, and
forgets. The recipient home learns the last hop's address, never the
sender's.

Nothing in this document introduces a second cryptography stack. Each
layer is the same hybrid KEM the whole protocol already uses
everywhere, under its own domain label, with the same composite
signature machinery authenticating hop records, which each hop signs
with its home key.

## Requirements language

{::boilerplate bcp14-tagged}

# Terminology

| Term | Meaning |
|---|---|
| Onion hop | A relay that peels one layer and forwards. |
| Peel | Decapsulate a layer, read the next hop, forward the inner bytes. |
| Onion capability | A delivery capability for the hop a layer enters. |
| Hop record | A relay's statement that it forwards onions, with its channel key. |

# The onion format

A deposit of n layers is built outside in, and every map is
deterministic CBOR {{RFC8949}}. For each hop h_i, counted from the
first, the sender wraps what it already has:

~~~
onion-layer = {
  1: bstr,     ; KEM ciphertext to h_i's channel key
  2: bstr,     ; AEAD ciphertext of onion-inner under K_i
  3: bstr,     ; fill: random bytes to the size class
}
onion-inner = {
  1: bstr,     ; onion capability for h_i
  2: bstr,     ; next hop address (the final layer: the recipient home)
  3: bstr,     ; the next onion-layer, or the deposit request
}
~~~

The KEM is the protocol's hybrid, ML-KEM-1024 plus X448, to the hop's
channel key. The layer key is:

~~~
K_i = HKDF-Expand(HKDF-Extract("", kem(h_i)),
                  "pamp/onion/1" || hop-id, 32)
~~~

`hop-id` is SHA-512 over the hop's channel key encoding, cut
to 32 bytes. Each K_i comes from a fresh encapsulation and seals one
message, so the AEAD nonce is zero.

Only the KEM ciphertext and the sealed bytes are on the wire. No value
repeats from one layer to the next: the KEM ciphertext, the sealed
bytes and the fill differ at every link, so two hops, or an observer
of two links, cannot match a layer to its parent by content. A hop
that peels learns its capability, the next hop address and the sealed
rest. It learns nothing about the deposit inside, the sender, or the
recipient beyond the next address.

The innermost layer wraps an ordinary deposit request exactly as the
relay document defines it. The recipient home treats it as a deposit
from the last hop: it checks the delivery capability, stores under the
mailbox token and returns its acknowledgement to the last hop, which
drops it. The home never sees the sender's network address.

## Sizing

One layer costs its KEM ciphertexts, the capability, an address and
framing: about 2 KiB with the default suite. The sender pads the outer
layer to a size class of the shaping profile, and every hop restores
that size before it forwards (see Peeling), so the onion is the same
class on every link. The class needed for an envelope of a given class:

| Envelope class | 1 hop | 2 hops | 3 hops |
|---|---|---|---|
| 0 (256 bytes) | 2 (4 KiB) | 3 (16 KiB) | 3 |
| 1 (1 KiB) | 2 | 3 | 3 |
| 2 (4 KiB) | 3 | 3 | 3 |
| 3 (16 KiB) | 4 (64 KiB) | 4 | 4 |
| 4 (64 KiB) | 5 (256 KiB) | 5 | 5 |
| 5 (256 KiB) | 6 (1 MiB) | 6 | 6 |
| 6 (1 MiB) | does not fit | does not fit | does not fit |

A class 6 envelope cannot be onion-wrapped; it is sent as an attachment
transfer, as the shaping document already requires for anything above
class 6.

# Peeling

A hop accepts a layer through one relay operation, `onion-forward`,
which this document adds to the relay operations as number 12. It
decapsulates, opens the sealed bytes, checks the onion capability
against its stored hash, reads the next address and the inner layer,
replaces the inner layer's fill with fresh random bytes so the
forwarded bytes are exactly the size class it received, and forwards.
It keeps nothing about the onion: no session and no circuit table. Its
only state is the hashes of the onion capabilities it issued, each
marked used once it has forwarded a layer, until the capability
expires. A hop dump holds those hashes and nothing about any onion that
has passed, which is the same seizure-inventory discipline the relay
document applies to homes. Because a capability is used once, a
recorded layer replayed into the hop is refused, so a replay cannot be
used to trace a layer to its exit.

A layer that does not open, or whose capability fails, is dropped.
Neither failure produces a report to the sender: the sender's deposit
is not confirmed and is retried on a fresh onion with fresh hops.
Per-hop failure attribution is deliberately absent; it would be a side
channel through the anonymity this document exists to provide. Because
the hop decapsulates before it can check the capability, each layer
costs it a decapsulation, so a hop MUST rate-limit by source address.

# Choosing hops

A relay that forwards onions publishes a hop record: its address and
its channel key, signed by its home key. A hop SHOULD rotate its channel
key at least daily and publish the new record, keeping the previous key
for one more day so that layers sealed shortly before a rotation still
open; a hop key that is later
compromised, together with recorded traffic, reveals the next-hop
addresses of every layer sealed to it, so rotation bounds that exposure
(see the limits table). Hop lists are signed by whoever publishes them, mirrorable and
carried out of band. A client SHOULD rotate its hop choice per deposit
batch.

The profile sets the hop count. The default is 2. Zero is permitted
and means an ordinary direct deposit.

# Capabilities and spam

Every layer carries an onion capability for the hop it enters. A client
obtains one by sending the hop a `capability-issue` request in hop
form (scope 3 in the relay document): no device capability and no
mailbox token, only the SHA-512 hash,
cut to 32 bytes, of a 32-byte capability the client generated. The hop
stores the hash with an expiry, rate-limited by source address. Each
capability is good for one forward, so it does not link a sender's
deposits at the hop and it doubles as the hop's replay protection. The hop that
issues a capability learns the address that asked for it, so a client
SHOULD obtain onion capabilities through another hop or through the
HTTPS or Tor profile. Rate limits apply at every layer, so the spam
bound composes across the chain instead of resting on the last hop
alone.

# Acknowledgements

There is no reply path. The recipient home's signed acknowledgement
goes to the last hop and stops there. An onion deposit therefore gives
the sender no receipt: the attribution of loss and delay that signed
receipts provide (AVAIL-2, DELAY-1) does not cover onion deposits. A
sender learns of delivery from the recipient's end-to-end receipt, if
the recipient sends one, and otherwise retries. This is the cost of
hiding the sender's address, and the profile states it.

# Failure and honest limits

| Limit | Statement |
|---|---|
| Correlation | A global passive adversary (A9) that watches every bearer link can correlate entry and exit by timing, as with any onion design. The time-class padding of the shaping profile blurs but does not remove this. |
| Hop compromise | A compromised hop learns its two neighbours and shortens the path by one. Two compromised hops out of two is the worst case for the default profile; the count is the knob. |
| Latency | Deposit latency multiplies by the hop count. |
| Receipts | No signed receipt reaches the sender (see Acknowledgements). |
| Size | The onion is one size class on every link, visible as such. |
| Hop key compromise | A hop channel key compromised later, with recorded traffic, reveals the next-hop addresses of the layers sealed to it; daily rotation, with the previous key kept one more day, bounds the window to about two days. |
| Debuggability | No per-hop failure attribution exists, by design. A deposit that fails is retried on fresh hops. |

# Profiles and interop

## The Tor profile

Two compositions, both permitted:

1. The last leg of a native onion, from the last hop to the recipient
   home, MAY ride a Tor circuit {{TOR}}. The client keeps the native
   layers for the bearer it is actually on and hands the last leg to
   Tor.
2. A client that already has Tor MAY send the entire deposit inside a
   Tor circuit. The native onion then adds layered wrapping inside
   the circuit, which is redundant cover, not a dependency.

Onion layers are bytes, so part of a path can in principle cross a
store-and-forward bearer to a hop that accepts layers there; no circuit
survives such a bearer. This revision defines hop behaviour only for
network bearers.

## The HTTPS profile

Each peel rides the HTTPS binding between hops as an ordinary relay
operation, so the whole onion looks like a chain of web requests where
the web exists, and like raw sealed bytes where it does not.

# Properties carried by this document

| ID | Property | Status in this draft |
|---|---|---|
| SEIZ-1 | A fully exposed intermediary's state yields no account linkage: the dump holds only values already served to it | target |
| CENS-1 | Blocking resistance | target |

For a hop, SEIZ-1 means a hop dump holds nothing about onions that have
passed.

"target" means the statement exists and the artifact does not. The
property this document exists for, that neither the recipient home
nor any single hop sees both the sender's address and the recipient,
has no catalogue entry yet; it is to be added to the properties
document in its next revision.

# Security considerations

This section follows {{RFC3552}}.

The onion adds a path, not a trust: the envelope inside is sealed end
to end and the onion layers never see it. A chain of compromised hops
is a path adversary, bounded by the limits table above, and it never
becomes a content adversary. Capabilities bound spam at every layer;
the final deposit is subject to the recipient home's ordinary
capability check, dedupe and rate limits, so an onion cannot smuggle
past a home's policy, only past its view of the sender's address.

Replay of a whole onion is refused at the first hop, because each
onion capability is used once.

# Privacy considerations

This section follows {{RFC6973}}.

The onion does not protect against a global passive adversary (A9 in
the architecture document), which can correlate by timing, nor against
the global active adversary that the architecture document lists as a
non-goal. What the onion removes
is the recipient home's, and each hop's, knowledge of the network
address on the other side, and any single hop's knowledge of both
ends. The honest limits table is the contract; no claim beyond it is
made.

# IANA considerations

This document asks IANA to register relay operation 12,
`onion-forward`, in the PAMP Relay Operations registry created by the
architecture document.

# Implementation status

This section follows {{RFC7942}}.

No implementation exists. Onion deposits are target status. The
deposit request the innermost layer wraps, the capability machinery
every layer carries, and the channel keys the hops would use are the
existing definitions of the relay and direct documents.

--- back

# Appendix A. CDDL module

An informative CDDL copy of these types is `cddl/onion.cddl` in the `pamp-spec` directory,
checked together with the other modules. This document is authoritative; a disagreement is a defect in the module.
