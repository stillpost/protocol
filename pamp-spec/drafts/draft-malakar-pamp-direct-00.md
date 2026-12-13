---
title: "Private Asynchronous Messaging Protocol (PAMP): the Direct Channel"
abbrev: "PAMP Direct"
docname: draft-malakar-pamp-direct-00
category: info
submissiontype: independent
ipr: trust200902
area: "Applications and Real-Time"
workgroup: "Independent Submission"
keyword:
  - messaging
  - post-quantum
  - transport
  - metadata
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
  RFC9846:
  RFC9000:
--- abstract

This document defines the native transport of the Private Asynchronous
Messaging Protocol (PAMP): the direct channel. The channel is two
messages, authenticates the home by its pinned composite key, negotiates
nothing, and contains no names and no certificates. It exists because
the inherited transport stack (TLS with X.509 certificates, Encrypted
Client Hello and ALPN) solves problems PAMP does not have and creates
problems PAMP must then work around. The HTTPS and TLS binding
remains, unchanged, as a camouflage profile: a censored path is not
distinguishable from ordinary web traffic, and that cover is the reason
to carry two transports.

--- middle

# Introduction

PAMP needs exactly three things from a transport:

1. frame confidentiality and integrity in transit, as defense in depth
   (the envelope already protects itself end to end);
2. authentication of the home, which is the pinned composite key from
   the key transparency log;
3. shaping of frame sizes and times, per the shaping profile.

Everything else that the inherited stack carries is a liability on some
path:

- X.509 certificates name servers. A name is metadata, and the whole
  certificate machinery (chains, revocation, trust stores) exists to
  protect that name. PAMP authenticates a public key, not a name, and
  it already has the machinery for key authentication: the transparency
  log and the pin.
- The TLS handshake is interactive: a round trip of negotiation before
  any payload moves, on bearers that may be disrupted, proxied or
  half-duplex.
- Negotiation is downgrade surface: downgrade attacks on TLS have come
  from the choices it offers. PAMP fixes the suite per profile;
  there is nothing to negotiate and therefore nothing to downgrade.
- Encrypted Client Hello exists to hide the name that TLS itself
  exposes. With no names in the handshake, there is nothing to hide and
  no ECH to deploy, retry on, or fingerprint.

The direct channel is therefore small by design: a two-message
establishment, a record layer, and nothing else. It is not a redesign
of record cryptography (the sealed envelope needs no help from the
channel), and it is not a replacement for the HTTPS binding, which
remains the camouflage profile and the one a censored path SHOULD use.

## Requirements language

{::boilerplate bcp14-tagged}

# Terminology

| Term | Meaning |
|---|---|
| Channel | The record-protected association between a client and a home. |
| Client init | The first message; carries the client's KEM ciphertext. |
| Home finish | The second message; carries the home's KEM ciphertext and signature. |
| Frame | One record on the channel. |
| Home channel key | The home's hybrid KEM public key, published with the home key. |

# The channel

## Establishment

The client encapsulates a hybrid ML-KEM-1024 plus X448 secret to the
home channel key and sends:

~~~
client-init = {
  1: uint,          ; version
  2: uint .le 65535, ; suite id, fixed by the profile
  3: bstr .size 16, ; client nonce
  4: bstr,          ; client ephemeral KEM public key
  5: bstr,          ; KEM ciphertext to the home channel key
}
~~~

The home encapsulates back to the client's ephemeral key and answers:

~~~
home-finish = {
  1: bstr .size 16, ; home nonce
  2: bstr,          ; KEM ciphertext to the client ephemeral key
  3: bstr,          ; signature: see below
  4: uint,          ; time bucket: Unix time divided by 60
}
~~~

The signature is the home's composite signature over the deterministic
CBOR {{RFC8949}} encoding of:

~~~
channel-input = {
  1: "pamp/channel/sig/1",
  2: version, 3: suite,
  4: client-nonce, 5: home-nonce,
  6: client-ephemeral,
  7: client-ciphertext, 8: home-ciphertext,
  9: home-id, 10: time-bucket
}
~~~

`home-id` is SHA-512 over the home's canonical public key encoding, cut
to 32 bytes, as in the relay document; the client computes it from the
pinned key. The time bucket is the one the home sends in field 4. The
client does not check it against its own clock: a captured home finish
is useless anyway, because it is bound to the client's nonce and
ephemeral key. The bucket records when the home answered, for the
client's probe log.

The client verifies the signature against the pinned home key before it
sends anything else. A mismatch is a pin break: loud refusal, as
everywhere else in the protocol.

Both KEM shared secrets and both nonces feed the schedule:

~~~
PRK   = HKDF-Extract(client-nonce || home-nonce, kem-client || kem-home)
K     = HKDF-Expand(PRK, "pamp/channel/1" || uint16(suite), 64)
K_c2h = HKDF-Expand(K, "pamp/channel/c2h/1", 32)
K_h2c = HKDF-Expand(K, "pamp/channel/h2c/1", 32)
~~~

Two AEAD keys, one per direction. The client contributes entropy and
the home proves identity; the client is anonymous at the transport by
design, exactly as at the application layer, where a capability and not
a name carries the right to deposit.

## Record layer

A frame is:

~~~
channel-frame = {
  1: uint,          ; per-direction counter
  2: bstr .size 12, ; frame nonce
  3: bstr,          ; ciphertext: one operation body, or an array
                    ; of them (performance document)
  4: bstr,          ; fill to the size class
}
~~~

The AEAD is the profile's suite, the same fixed-per-profile rule as the
envelope, keyed with `K_c2h` or `K_h2c` by direction. The nonce follows
the core document's rule: the low 4 bytes of the counter in network
byte order, then 8 fresh random bytes. The associated data is the
deterministic CBOR encoding of the counter. The fill is outside the
AEAD and carries no meaning; a receiver ignores its content. The
counter starts at 0 and increases by one per frame. A receiver accepts
only the next counter in sequence, because the channel runs over an
ordered stream; any other counter closes the channel. A frame is padded
to the profile's size class before it is sent. A frame that fails authentication closes the channel: the client
opens a new one and treats the closure as a home event, logged loudly
per the relay document's deviation rules.

The maximum frame is 1052672 bytes (1 MiB for a class 6 envelope plus
4 KiB for the request, the AEAD tag and the framing), the same ceiling
as the HTTPS binding, so operation bodies move unchanged between the
transports. A frame that carries an array of operation bodies
(performance document) stays within the same ceiling. `uint16(suite)`
above is the suite id as 2 bytes in network byte order; suite ids are
16-bit values.

## No negotiation

The client init carries a version and a suite id. A home that does not
serve that exact pair refuses. There is no offered list, no selection,
no fallback: a mismatch is a loud refusal and never a downgrade. A
censor or a middlebox that tampers with the pair either breaks the
channel or produces the same refusal as an unsupported home; it cannot
steer the endpoints onto a weaker suite.

## Channel life

A channel is cheap: two messages and one signature. Rekeying is a new
channel on the profile's cadence. There is no resumption and no 0-RTT:
a channel holds no long-term state, so there is nothing to resume, and
no replay window is introduced at the transport. A replayed client
init makes the home answer with a fresh home finish, but the replayer
cannot derive the channel keys, because it lacks the client's
ephemeral secret, so the channel carries nothing. Each client init
costs the home two decapsulations, one encapsulation and one composite
signature, so a home SHOULD rate-limit client inits per source
address.

# Trust and pinning

The home channel key is published beside the home signing key, signed
by it, and the home signing key's fingerprint is the home-id in each
account's locator record, which the key transparency log covers. The
client pins both keys on first use. A pin break is a loud refusal.
There are no certificates, no chains and no revocation lists: a key
change reaches clients through new locator records in the log.

# Bearer mapping

- **Direct TCP**: frames over a stream. The default mapping.
- **QUIC** {{RFC9000}}: frames over a stream. The record layer is
  unchanged. Datagrams are not used, because the record layer needs an
  ordered stream.
- **Tunnel**: the whole channel rides inside one HTTPS body between
  front and home, for paths that only pass web-shaped traffic.
- **Store-and-forward bearers** (envelope-file, BLE, LoRa) do not use
  the channel at all: the sealed envelope is its own record protection
  there, and a two-message interactive channel has no meaning on a
  bearer that may deliver hours later.

# Profiles and interop

## The HTTPS and TLS profile

The HTTPS binding of this document set is a profile of the same
operation bodies: every operation that moves over the direct channel
moves unchanged over HTTPS. TLS 1.3 {{RFC9846}} carries it, and the
binding keeps its certificate path for camouflage. On a
censored path, ordinary web traffic is the best cover there is, and a
protocol fingerprint is the one thing the shaping document refuses to
create. The direct channel is for the paths where the cover is not
needed or the TLS machinery cannot run: constrained devices and
private links.

## Why two transports

TLS is kept as cover, not as foundation. The direct channel is the
foundation: two messages, no names, no downgrade surface. The two
transports do not depend on each other, and the envelope depends on
neither.

# Failure modes

| Attack | Outcome |
|---|---|
| Man in the middle | Fails against the pinned composite signature; a pin break is loud |
| Downgrade | Nothing to negotiate; a tampered pair is a refusal |
| Establishment replay | The home answers, but the replayer cannot derive the keys; costs the home a signature, so it is rate-limited |
| Frame tampering | AEAD reject; the channel closes loudly |
| Home compromise | Channel keys are session-scoped; envelopes stay sealed; the hostile-middle doctrine applies |
| Censorship of the port or shape | The HTTPS profile provides cover; the store-and-forward bearers bypass the network entirely |

# Properties carried by this document

| ID | Property | Status in this draft |
|---|---|---|
| META-3 | Shaping bucket independence | target |
| CENS-1 | Blocking resistance | target |

"target" means the statement exists and the artifact does not. The
channel's own confidentiality and home authentication are defense in
depth and are not catalogued properties: message confidentiality
(CONF-1) rests on the envelope, not on the channel.

# Security considerations

This section follows {{RFC3552}}.

The channel never carries the protocol's security alone: the sealed
envelope authenticates and encrypts end to end, and a channel
compromise yields frames that remain opaque. The reverse also holds:
the envelope never depends on the channel, so a channel failure costs
latency, not messages. The one signature per channel is the only
long-lived-key operation at the transport; it binds the two KEM
ciphertexts and both nonces, so a home cannot be replayed into
vouching for a channel it did not open, and an attacker cannot splice
a channel onto another home's signature.

The client's transport anonymity is deliberate. Authentication of the
depositor happens at the operation layer, by capability, and of the
recipient, not at all: the home stores under a mailbox token it cannot
map to an account.

# Privacy considerations

This section follows {{RFC6973}}.

The handshake contains no names, no certificates and no identifiers:
two nonces, a client ephemeral key, two KEM ciphertexts, a signature
and the home's minute. For a given suite both messages have a fixed
size. A passive observer learns that a channel was opened to that
address at that minute, and nothing else. Frames are padded per the
shaping profile. The HTTPS profile, where used, inherits that
document's privacy considerations; ECH there protects a name the direct
channel never had.

# IANA considerations

The architecture document lists "direct channel" in the PAMP Bearer
Identifiers registry it creates; this document defines that entry. The suite
id in a client init is a value of the PAMP Algorithm Identifiers
registry of the same document. The channel version defined here is 1.

# Implementation status

This section follows {{RFC7942}}.

No implementation exists. The direct channel is target status. The
HTTPS profile of the same operation bodies is what the reference
implementations speak today, and the operation bodies the channel would
carry are those of the relay document.

--- back

# Appendix A. CDDL module

An informative CDDL copy of these types is `cddl/channel.cddl` in the `pamp-spec` directory,
checked together with the other modules. This document is authoritative; a disagreement is a defect in the module.
