---
title: "PAMP Core: Identity, Sessions and Key Schedule"
abbrev: "PAMP Core"
docname: draft-malakar-pamp-core-00
category: info
submissiontype: independent
ipr: trust200902
area: "Applications and Real-Time"
workgroup: "Independent Submission"
keyword:
  - messaging
  - post-quantum
  - ratchet
  - hybrid
date: 2026-12-13
author:
    name: Rajdeep Malakar
    organization: Stillpost
    email: "raj@stillpost.dev"
normative:
  RFC8949:
  RFC5869:
  RFC2104:
  RFC8439:
  RFC8610:
  FIPS180-4:
    title: "Secure Hash Standard (SHS)"
    author:
      - org: NIST
    date: 2015-08
    seriesinfo:
      FIPS: "180-4"
  SP800-38D:
    title: "Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC"
    author:
      - org: NIST
    date: 2007-11
    seriesinfo:
      NIST: "SP 800-38D"
  RFC7748:
  RFC8032:
  FIPS203:
    title: "Module-Lattice-Based Key-Encapsulation Mechanism Standard"
    author:
      - org: NIST
    date: 2024-08
    seriesinfo:
      FIPS: "203"
  FIPS204:
    title: "Module-Lattice-Based Digital Signature Standard"
    author:
      - org: NIST
    date: 2024-08
    seriesinfo:
      FIPS: "204"
informative:
  RFC3552:
  RFC9846:
  RFC6973:
  RFC7942:
  RFC9420:
  RFC9605:
  RFC10073:
  I-D.irtf-cfrg-hybrid-kems:
  SP800-227:
    title: "Recommendations for Key-Encapsulation Mechanisms"
    author:
      - org: NIST
    date: 2025-09
    seriesinfo:
      NIST: "SP 800-227"
--- abstract

This document defines the cryptographic core of the Private Asynchronous
Messaging Protocol (PAMP): the root and device key hierarchy, the
account identifier, the hybrid key agreement and key schedule, the
ratchet that gives forward secrecy and healing, the per-message
authentication by MAC (message authentication code), the AEAD
(authenticated encryption with associated data) profiles, and the
pairing protocol with its single-use pre-shared secret (PSK). It
carries the properties CONF-1, CONF-2, FS-1, PCS-1, AUTH-1, AUTH-2,
DENY-1, PAIR-1, PAIR-2, REPL-1 and DEV-2. Every message on the wire is
deterministic CBOR; this document is authoritative, and its types are
also given in CDDL (Concise Data Definition Language) modules in the
companion `pamp-spec` directory.

--- middle

# Introduction

The core document owns the parts of PAMP that must be proved first: key
agreement, key schedule, ratchet and authentication. Everything else in
the protocol set (relay, bearers, rooms, devices, messages) calls into
the core and does not change it.

## Requirements language

{::boilerplate bcp14-tagged}

# Identity

## Root keys

An account has one root key pair. The signature component is hybrid:
ML-DSA-87 ({{FIPS204}}) and Ed448 ({{RFC8032}}), both required. The KEM
component is ML-KEM-1024 ({{FIPS203}}). No part of the root is classical
only: a quantum adversary that breaks Ed448 {{RFC8032}} still cannot forge a roster
or a locator. The root private key exists only when the recovery phrase
is entered: at setup, at recovery, or for a rare administrative action.
A device does not hold it between these events (DEV-2).

The root public key is the concatenation

~~~
root-pk = ed448-pk (57) || ml-dsa-87-pk (2592) || ml-kem-1024-pk (1568)
~~~

which is 4217 bytes. A root signature is the concatenation
`ml-dsa-87-sig (4627) || ed448-sig (114)`, 4741 bytes, the post-quantum
half first. The two orders are fixed as given. This is a plain
concatenation of two independent signatures over the same message, not
the composite construction of {{RFC10073}}, which binds the halves with
a domain separator; adopting that construction is a candidate for a
later revision. A verifier MUST reject a root signature of any other
length and MUST verify both halves.

The account identifier is the 48-byte output of SHA-512 over the domain
label `"pamp/account-id/1"` followed by the deterministic CBOR {{RFC8949}} encoding
of the byte string that holds `root-pk`, truncated to 48 bytes. It is the
only form used in records. (The 32-byte commitment in a pairing code is
a commitment to the key bundle, defined under Pairing, not a form of the
account identifier.)

## Device keys

A device holds a hybrid signature key pair (Ed448 plus ML-DSA-87) and a
hybrid KEM key pair (X448 {{RFC7748}} plus ML-KEM-1024). It also holds a device
identifier: the 16-byte hash of its public key under the domain label
`"pamp/device-id/1"`. The device identifier is not secret and is not an
address; it labels a roster entry.

## Roster

The roster is a signed list of device entries. Each entry contains the
device identifier, the device public keys, the lease start and end, the
role and the status. The root key signs the first roster; a current
device signs a renewal or a removal. The roster names its signer in a
signer field (0 for the root, 1 for a device plus that device's id), so a
verifier knows which key to check; both use the same hybrid signature
algorithm. A roster is versioned by a monotone counter; a device accepts
a roster only if its version is greater than any it has seen for that
account.

## Lease

The default lease is 30 days. The user may set any value from 1 day to
365 days. A lease that has ended removes authority: homes refuse
envelopes, rooms drop the device, and the sync key rotates away from it.

## Revocation

Two flavours exist, and an implementation MUST keep them distinct:

- **Retired**: the device is removed forward. It cannot read new messages
  and rooms rekey. It keeps what it already has.
- **Compromised**: as retired, plus a signed remote-wipe request and a
  forced rekey of every contact's session with the account.

The protocol does not promise that a wipe executes. A thief who keeps the
device offline keeps the data.

# Key agreement

## Intro key

An account publishes one intro key in its locator: an ML-KEM-1024
{{FIPS203}} public key with an X448 public key, combined as a hybrid KEM
(key encapsulation mechanism). A stranger who
wants to start a session encapsulates a secret to that intro key and
sends the ciphertext in the first message. The intro key is long-lived;
rotating it is a roster-level action.

## Hybrid KEM

The KEM is an X-Wing-style construction: X448 and ML-KEM-1024, combined
with a dual-PRF. It is not the X-Wing KEM itself; the hash, the label and
the ordering are fixed below. The combiner is

~~~
ss = SHA-512(ss_ml || ss_x || ct_x || pk_x || "pamp/intro/1")
~~~

where `ss_ml` is the ML-KEM shared secret, `ss_x` is the X448 shared
secret, `ct_x` is the X448 ephemeral public key and `pk_x` is the
recipient's X448 public key. The result is 64 bytes. The label comes
last, as in X-Wing.

The construction is a dual-PRF combiner in the sense of the CFRG hybrid
KEM framework {{I-D.irtf-cfrg-hybrid-kems}} and of NIST SP 800-227
{{SP800-227}}, section 4.6.2, shaped like X-Wing, but it is its own
instance: SHA-512
instead of SHA3-256, X448 instead of X25519, ML-KEM-1024 instead of
ML-KEM-768, and its own label. No published analysis covers this exact
instance. Like X-Wing, the combiner omits the ML-KEM ciphertext and
relies on ML-KEM-1024 being ciphertext-binding (assumption H2b of the
properties document). The combiner is therefore assumed (assumption H2
of the properties document) to be a dual-PRF: if either `ss_ml` or `ss_x` is
unknown to the adversary, the output is pseudorandom. CONF-2 rests on
that assumption until the CONF-2 artifact establishes it for this
instance.

## One-time prekey spool

The account keeps a small spool of one-time KEM keys, published in the
intro key of its locator. A sender that uses one gains forward secrecy for that
first message even if the intro key is later compromised. The locator is
public, so two senders can pick the same one-time key; the device
accepts each one-time key once, and a second message to it has only the
forward secrecy of the intro key. Handing each key out once needs a
home-side spool, which is left to a later revision. The account's
devices see which keys senders used and refill the spool when it is
low.

## Exhaustion

If the spool is empty, the sender uses the intro key alone. The first
message then has reduced forward secrecy: a later compromise of the intro
key exposes it. The client tells the user when this happens.

# Key schedule

The key schedule follows the HKDF pattern of {{RFC5869}} with SHA-512 as
the hash and a domain label for every derivation. No value is ever used in
two roles.

`account_id_A` is the lexicographically smaller of the two account
identifiers and `account_id_B` the larger, so both sides compute the
same salt.

~~~
salt0  = SHA-512("pamp/salt0/1" || account_id_A || account_id_B)
PRK    = HKDF-Extract(salt0, ss_intro || ss_psk)
K_root = HKDF-Expand(PRK, "pamp/root/1", 64)
K_ck   = HKDF-Expand(K_root, "pamp/chain/1", 64)
K_mk   = HKDF-Expand(K_ck,   "pamp/msg/1",   32)   // per message
K_mac  = HKDF-Expand(K_ck,   "pamp/mac/1",   32)   // per message
~~~

`ss_psk` is the 256-bit pre-shared secret from pairing. If no pairing
PSK exists, `ss_psk` is 32 zero bytes and the schedule rests on the
hybrid KEM alone. A pairing PSK keys the session between the two paired
devices of one account, so in that session both account identifiers are
the account's own. Such a session has a post-quantum secret in its
schedule from the first message, independent of the hybrid KEM.
`ss_intro` is always required, so a session is first established over a
bearer that can carry the KEM ciphertext.

## Canonical hash inputs

Every hash in this document set starts with a domain label. A hash
input that contains a variable-length value encodes it as deterministic
CBOR ({{RFC8949}}): where a key is hashed, the input is the CBOR byte
string that holds the key bytes, not the raw bytes, so `account_id`
hashes `encode(bstr(root-pk))`, and `device_id` hashes
`encode(bstr(device-sig-pk || device-kem-pk))`. This removes the
ambiguity of a bare concatenation, where two adjacent byte strings can
be re-split. Inputs made only of fixed-width values (identifiers,
tokens, secrets and counters of fixed length) are concatenated
directly, because they cannot be re-split. The combiner above is the
one exception to "label first"; it keeps the X-Wing order.

## Domain separation

Every key derivation and every labelled hash or signature input in the
document set carries a domain label, and no label serves two purposes.
This table is the complete list for all PAMP documents; a document that
needs a new label adds it here. Some signed CBOR structures (the roster,
the locator record, the succession statement, the remote-wipe request,
the sync blob signature and the seizure disclosure) are distinguished by
their fixed field sets and carry no label yet; giving each a label is an
item for the next revision. The backup key comes from Argon2id over the
phrase (devices document) and needs no HKDF label.

| Label | Use | Defined in |
|---|---|---|
| `pamp/salt0/1` | initial salt | core |
| `pamp/root/1` | root session key | core |
| `pamp/chain/1` | chain key, ratcheted | core |
| `pamp/msg/1` | message key (AEAD) | core |
| `pamp/mac/1` | per-message MAC key | core |
| `pamp/ck/next/1` | chain-key advancement | core |
| `pamp/rekey/1` | rekey input | core |
| `pamp/rekey/salt/1` | rekey salt (hashed) | core |
| `pamp/intro/1` | hybrid KEM combiner, sessions | core |
| `pamp/sync/1` | sync blob key | core, devices |
| `pamp/contact-token/1` | contact token | core |
| `pamp/mailbox/key/1` | session mailbox key | relay |
| `pamp/mailbox/1` | mailbox token | relay |
| `pamp/intro-cap/1` | intro capability from a contact code | relay |
| `pamp/cover-mailbox/1` | cover mailbox token | shaping |
| `pamp/pair/commit/1` | pairing commitment | core |
| `pamp/pair/salt/1` | pairing salt (hashed) | core |
| `pamp/pair/cap/1` | pairing delivery capability | core |
| `pamp/pair/mailbox/1` | pairing mailbox token | core |
| `pamp/pair/bundle/1` | pairing bundle key | core |
| `pamp/root-derive/1` | recovery phrase to root seed | core |
| `pamp/device-id/1` | device identifier | core |
| `pamp/account-id/1` | account identifier | core |
| `pamp/locator-commit/1` | locator commitment in the log | locator |
| `pamp/ack/1` | signed deposit receipt | relay |
| `pamp/canary/1` | signed canary | relay |
| `pamp/seizure/1` | signed seizure disclosure | relay |
| `pamp/ack/mailbox/1` | mailbox commitment in a receipt | relay |
| `pamp/channel/sig/1` | direct channel signature input | direct |
| `pamp/channel/1` | direct channel key | direct |
| `pamp/channel/c2h/1` | direct channel, client to home | direct |
| `pamp/channel/h2c/1` | direct channel, home to client | direct |
| `pamp/onion/1` | onion layer key | onion |
| `pamp/envelope-file/sig/1` | envelope-file signature input | envelopefile |
| `pamp/ble/hint/1` | BLE advertisement hint | ble |
| `pamp/room/1` | keys exported from a room | rooms, groups |
| `pamp/room/kem/1` | hybrid KEM combiner, MLS interop profile | rooms |
| `pamp/tree/1` | epoch tree path secret | groups |
| `pamp/tree/kem/1` | node ML-KEM seed | groups |
| `pamp/tree/x448/1` | node X448 key | groups |
| `pamp/treehash/1` | epoch tree node hash | groups |
| `pamp/tree/root/1` | epoch tree root binding | groups |
| `pamp/epoch/1` | epoch secret | groups |
| `pamp/epoch/aead/1` | room application AEAD key | groups |
| `pamp/epoch/mac/1` | room MAC key | groups |
| `pamp/epoch/member/1` | room membership key | groups |
| `pamp/epoch/exporter/1` | room exporter secret | groups |
| `pamp/sync-mailbox/1` | sync mailbox token | devices |
| `pamp/search-index/1` | local search index key | devices |
| `pamp/search-conv/1` | per-conversation search key | devices |
| `pamp/search-id/1` | masked conversation id in the index | devices |
| `pamp/custody/shards/1` | commitment to a shard set | threshold |
| `pamp/custody/custodians/1` | commitment to a custodian set | threshold |
| `pamp/custody/root/1` | root key commitment | threshold |
| `pamp/custody/home/1` | home key commitment | threshold |
| `pamp/franking/1` | abuse-report franking key | content |
| `pamp/call/1` | call key exported from a room | calls |
| `pamp/call/1to1/1` | call base from a 1:1 session | calls |
| `pamp/call/rotate/1` | call key rotation | calls |
| `pamp/call/send/1` | per-sender call send key | calls |
| `pamp/call-media/1` | blind media token | calls |

The room label keys any key exported from a room: the exporter of the
epoch tree in the groups document and, in the MLS interop profile, the
MLS {{RFC9420}} exporter. The call label keys native media frames and, in the SFrame
interop profile, the SFrame {{RFC9605}} key material. Every exported key in this
table follows the TLS 1.3 exporter discipline {{RFC9846}}: one
HKDF-Expand from a labelled key, with the label and the purpose in the
derivation, so no two consumers can derive the same key material for
different purposes.

A parser or implementation that reuses a label across two roles is a bug
and breaks the proof.

## Test vectors

The companion repository holds a deterministic vector set for this
schedule in `testvectors/key-schedule.txt`. The generator,
`testvectors/generate-key-schedule.rb`, uses only RFC 5869 and SHA-512,
so a second implementation can check it without any PAMP code. Vector 1
is reproduced here.

The hexadecimal strings below are split into lines of at most 64
characters, each holding up to 32 bytes of the value above it; a
48-byte value takes a 32-byte line and a 16-byte line.

~~~
account_id_A:
000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
202122232425262728292a2b2c2d2e2f

account_id_B:
303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f
505152535455565758595a5b5c5d5e5f

ss_intro:
000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f

ss_psk:
0000000000000000000000000000000000000000000000000000000000000000

salt0:
8cd66b419372c8719bf40d80f573f149d0400523700b8a2bb183138fd26bd506
4ff128058891c93f85f47241ccccad73bbf02d8e3510f300071f982ff219ac90

PRK:
afe641cfcefcf53275d3465b3ec50f66640b457770ed77f34fb123ba8c5a6bb2
5868fe80a343116d50b8741173e30f82a32c6913513dc2185e089a89d9c0a1aa

k_root:
819ee70f1c557bcd17cd76afe8788bd25cf490d0c7e56206add1e1ca402aae24
65f58a3d3bd47fd08cfc632fd42fc71bf98709953f3e7136361baba079c0ba32

k_chain:
be494188e65d59bffbb0b53ff91cf7f9f01c11367d054b968e1639ed2ecb867c
3bab05db9d6bcc471cce770eaba0cee439e8ed01fd7df13a4e2daab18f98a259

k_msg:
54a2b9086303ed480182602da748a828e8b2b005e5f758c3a52435dab3a14bb6

k_mac:
3a01eb5ebcd1b094b374494723a1be6b05b1fbc53da23ebe0eedd55a6153b1f5
~~~

`ss_psk` is 32 zero bytes in this vector: no pairing PSK. An
implementation that produces these six values agrees with this
document.

Vector 2 uses a pairing PSK and a different `ss_intro`; vector 3 repeats
vector 2 with `account_id_A` and `account_id_B` given in the other
order. Its values differ from vector 2: an implementation that matches
vector 3 instead of vector 2 for that pair has forgotten to sort the
identifiers. Vector 4 pins the per-message
chain step (`k_msg`, `k_mac` and `k_chain` after one advance). Vector 5
pins healing: a rekey secret mixed into `k_chain` and the resulting
`k_chain`, `k_msg` and `k_mac`. All five are in the vector file.

# Ratchet

PAMP uses a symmetric hash ratchet. The sending side derives a new
message key for each message and advances the chain key. The receiving
side derives the matching key on receipt. Healing happens when a side
encapsulates a new secret to the peer's latest ratchet KEM public key
and sends the ciphertext in a message; both sides then mix the secret
into the chain key.

## Per-message derivation

For a session whose current chain key is `K_ck` (64 bytes), the message
keys and the next chain key are:

~~~
K_mk_i  = HKDF-Expand(K_ck_i, "pamp/msg/1", 32)
K_mac_i = HKDF-Expand(K_ck_i, "pamp/mac/1", 32)
K_ck_{i+1} = HKDF-Expand(K_ck_i, "pamp/ck/next/1", 64)
~~~

`K_mk_i` keys the AEAD for message `i`, `K_mac_i` keys the 16-byte
truncated HMAC placed in the ratchet header, and `K_ck_{i+1}` is the
chain key for the next message. The skipped-key window (1000 keys, 7
days) stores `K_mk_i` and `K_mac_i` for messages that arrive out of
order, so their MAC can still be checked.

## Healing

When a rekey secret `r` reaches a side, it mixes into the chain key.
`r` is the 64-byte output of the hybrid combiner for the rekey's
encapsulation:

~~~
PRK_r  = HKDF-Extract(salt_r, K_ck_i || r)
K_ck'  = HKDF-Expand(PRK_r, "pamp/rekey/1", 64)
~~~

where `salt_r = SHA-512("pamp/rekey/salt/1")`. Both sides use the same
`K_ck_i` (the chain key in force when the rekey started) and the same
`r`, so they arrive at the same `K_ck'`. After healing the per-message
derivation above continues from `K_ck'`. Healing does not change
`K_root`; the relay document instead replaces the mailbox key with a
fresh random one in each epoch announcement, sent sealed, so mailbox
tokens heal with the session.

## Cadence

Healing is not per message. An ML-KEM-1024 ciphertext is 1568 bytes and
the ratchet header that carries it is large. The cadence is per bearer
profile, and the constants are:

| Profile | Rekey every | Rationale |
|---|---|---|
| HTTPS | 32 messages or 7 days | a rekey fits in one envelope |
| Envelope file | 32 messages or 7 days | no size limit |
| BLE | 8 messages or 7 days | in-person sessions are short; a rekey pads to size class 2, about 23 chunks |
| LoRa | 64 messages or 30 days | a rekey pads to size class 2, about 22 to 179 fragments, as the LoRa document states, so rekeys are rare |

These are fields 4 (messages) and 6 (days) of the bearer capabilities
in the relay document; when field 6 is absent, the day limit is 7.
Whichever comes first triggers a rekey. A receiver that has not replied
for longer than the time bound still heals on its next message.

## Healing triggers

Healing has no interactive step. A rekey is the `rekey` structure of
the session CDDL module, sealed as part of an ordinary message: a fresh
hybrid KEM public key of its sender (the offer) and, when the sender
holds one, an encapsulation to the peer's latest ratchet KEM public key
(the answer to the peer's last offer), and a round number, the count
of rekeys its sender has sent in the session, so that a receiver can
order offers and drop a stale one. A side that receives an
encapsulation mixes its combiner output into the chain key, as above;
so does the side that produced it. The triggers are:

1. **On send.** A client MUST attach a rekey to every message whose
   count since the last rekey reaches field 4 of the bearer
   capabilities.
2. **On fetch.** A client MUST apply every pending rekey offer it
   receives before it opens any later message in the same fetch.
3. **On timer.** A client MUST send a rekey when the day limit (field 6)
   expires, even if it has sent nothing.

A peer that is offline when the offer is sent still heals: the offer
waits in its mailbox and is answered on its next fetch, and the
encapsulation reaches the offering side in the next message after
that. No simultaneous liveness is required at any point.

## Healing bound

PCS-1 is bounded: healing is claimed after `k` completed rekey rounds,
where a round completes when the encapsulation that answers an offer
has been processed by the offering side. The only case that does not
heal is a peer that never fetches again;
the property does not claim that it does. This is stated, not hidden.

## Skipped keys

A ratchet may skip messages. The receiver keeps a bounded window of 1000
skipped message keys for 7 days, then discards them. A key that is
discarded cannot decrypt its message; the message is lost.

# Authentication

## Per-message authentication

A message is authenticated by a MAC under `K_mac`, not by a signature.
The MAC is HMAC ({{RFC2104}}) with SHA-512 ({{FIPS180-4}}), truncated to
16 bytes and placed in the ratchet
header. Its input is the ratchet counter in network byte order, the AEAD
nonce, the deterministic CBOR of the content item and the fill bytes, in
that order. The recipient recomputes it and rejects on mismatch.

This is what makes 1:1 messages deniable (DENY-1). A signature on a
message would destroy deniability and is forbidden in this profile.

## AEAD

The message body is sealed with an AEAD under `K_mk`. The profile is
fixed at pairing and never negotiated inside a session:

| Profile | AEAD | When |
|---|---|---|
| HTTPS, envelope-file, BLE on phones | AES-256-GCM {{SP800-38D}} | hardware AES available |
| Terminal clients, LoRa gateways, constrained hardware | ChaCha20-Poly1305 {{RFC8439}} | no AES acceleration |

The AEAD nonce is 12 bytes: the low 4 bytes of the ratchet counter in
network byte order, followed by 8 fresh random bytes. The nonce travels
in the envelope body, so the receiver does not have to reconstruct it.
The counter alone is never used as a nonce: if a session state is ever
duplicated (for example by restoring a device image), the random half
keeps the two copies' nonces apart. A repeated nonce under one key is a fatal error and
the client MUST stop sending.

## Replay

Replay protection uses the ratchet counter and the envelope nonce. No
wall clock is involved. The receiver keeps, per session, the highest
counter it has advanced to, a window of accepted skipped counters, and a
cache of recent envelope nonces. An envelope is accepted if its nonce is not in the cache and either its
counter is above the highest counter, or its counter is one whose key is
held in the skipped-key window and not yet consumed. Every other
envelope is rejected: a counter whose key was consumed or discarded, or
a nonce already seen. Being out of order is not a reason to reject; the
skipped-key window exists to accept such messages (see Skipped keys).
REPL-1.

# Pairing

## Pairing code sizes

Two sizes exist. The small code carries an address hint, `handle@host`,
which the scanner resolves live through the locator. The large code
carries the pairing payload and is the one that pairs devices:

~~~
pairing-payload = commitment || psk || host
commitment      = 32 bytes, see the pairing flow
psk             = 32 bytes, single use
host            = the UTF-8 name of the existing device's home
~~~

The fields are fixed width except the host, which runs to the end, so
the payload needs no framing. Shown as a Stillcode, the host is 1 to 16
bytes and the payload is 65 to 80 bytes; a longer host MUST be shown as
a QR code, which carries the same bytes with a host of up to 253 bytes.
The Stillcode document lists the payload kinds.

The code carries no delivery capability and no mailbox token. Both are
derived from the PSK, so whoever holds the code already holds them, and
carrying them would add bytes and no secrecy:

~~~
K_pair    = HKDF-Extract(SHA-512("pamp/pair/salt/1"), psk)
cap_pair  = HKDF-Expand(K_pair, "pamp/pair/cap/1",     32)
mbox_pair = HKDF-Expand(K_pair, "pamp/pair/mailbox/1", 32)
K_bundle  = HKDF-Expand(K_pair, "pamp/pair/bundle/1",  32)
~~~

`mbox_pair` is the pairing mailbox token and `cap_pair` the delivery
capability for it, at the home named by the host. Ordinary mailbox
tokens are keyed by the session's `K_root` (relay document); the pairing
mailbox cannot be, because no session exists yet, so it is derived from
the PSK.
`K_bundle` seals the key bundle.

## Pairing flow

1. The existing device generates a key bundle (its hybrid KEM public key,
   its hybrid signature public key, an intro key, a delivery capability
   and the account's 32-byte sync secret) and a 256-bit PSK.
2. It computes the commitment as the first 32 bytes of SHA-512 over the
   domain label `"pamp/pair/commit/1"` and the deterministic CBOR
   encoding of the bundle.
3. It derives `cap_pair`, `mbox_pair` and `K_bundle`, registers
   `mbox_pair` and `cap_pair` at its home for one deposit and one
   collection, and deposits the bundle there sealed with AES-256-GCM
   under `K_bundle`, with a zero nonce. The key is used for this one
   encryption only, so the fixed nonce is safe.
4. It shows the large code. The code is a secret.
5. The new device scans it, derives the same values from the PSK,
   collects the sealed bundle from `mbox_pair` at the host (or receives
   it over any other bearer), and opens it.
6. It verifies the bundle against the commitment. If they differ, or the
   bundle does not open, it aborts and shows an error.
7. Both devices run the key schedule with the PSK and the intro KEM
   secret; both account identifiers are the account's own. The PSK
   gives the session a post-quantum secret from its first message.
8. The new device is added to the roster with a 30-day lease, by a
   roster update signed either by the root key, derived from the
   recovery phrase for that one signature and then erased, or by the
   existing device under the signer rules of the devices document.
9. The PSK is consumed and never used again. The existing device deletes
   the pairing mailbox.

The PSK is mixed into the key schedule as `ss_psk`; after the first
completed rekey the chain key also depends on a fresh KEM secret.

# Backup and migration

A backup is a container encrypted under a key derived from the recovery
phrase. The container holds the roster, the locator, the contact list and
the sync blob. The phrase derives the root key, so a restored device can
issue itself a roster.

Migration from the Stillpost Protocol 1.x line is one-way. A 1.x backup
container imports into a PAMP client. Keys are re-derived under the new
domain labels. A signed succession statement is published: it names the
old account root and the new one, and it travels over 1.x as an ordinary
message so old contacts can see where the account went.

# Properties carried by this document

| ID | Property | Status in this draft |
|---|---|---|
| CONF-1 | Message and attachment confidentiality | target |
| CONF-2 | PQ confidentiality if either half holds | target |
| FS-1 | Forward secrecy | target |
| PCS-1 | Healing after k rekey rounds, no live peer required | target |
| AUTH-1 | In-session authenticity | target |
| AUTH-2 | Key-compromise impersonation resistance | target |
| DENY-1 | 1:1 deniability | target |
| PAIR-1 | Pairing authenticity | target |
| PAIR-2 | PSK single use and mixed into the schedule | target |
| REPL-1 | Replay rejected without a clock | target |
| DEV-2 | Root key absent from devices | target |

"target" means the statement exists and the artifact does not. The
companion properties document holds the precise statements.

# Security considerations

This section follows {{RFC3552}}.

**The combiner is the load-bearing assumption.** CONF-2 holds only if the
combiner above is a dual-PRF, which this document assumes and does not
yet show. Implementations MUST use it and MUST NOT
substitute a simpler hash. Its input order is normative: `ss_ml`,
`ss_x`, `ct_x`, `pk_x`, then the label. Changing the order changes the
secret.

**Nonce reuse is fatal.** AES-256-GCM and ChaCha20-Poly1305 both lose
confidentiality on nonce reuse. The counter plus random construction is
required; a monotone-only counter is not enough if a session state is
ever duplicated.

**The intro key is a long-term target.** A compromise of the intro key
exposes messages sent to it that used no one-time prekey. Clients MUST
keep the spool full and MUST warn when it is empty.

**The PSK is a secret.** It leaves the device only inside the code, and
the code is shown once. A screen recording is a compromise of the pairing.

**The home sees derived values only.** It learns `mbox_pair` and
`cap_pair`, which are one-way functions of the PSK, and a sealed bundle.
It cannot learn the PSK, open the bundle, or plant a different bundle
that matches the commitment. A home that withholds the bundle stops the
pairing, which the user sees; the bundle can then travel over another
bearer. The bundle holds the account's sync secret, so it never travels
unsealed, whatever the bearer.

**Skipped keys are a liability.** A window of 1000 keys is 1000
opportunities. Implementations MUST bound the window and MUST zero keys
after use.

# Privacy considerations

This section follows {{RFC6973}}.

The core holds no metadata beyond what the ratchet needs. The ratchet
counter is per session and is not linkable across sessions. The intro
key is public, carried in the locator, and is the only long-lived
public KEM key an account publishes; it is rotated on a roster change.

# IANA considerations

This document asks for the algorithm identifiers it uses to be registered
in the PAMP Algorithm Identifiers registry: the hybrid KEM (X448 plus
ML-KEM-1024), the hybrid signature (Ed448 plus ML-DSA-87) in both its
root and device forms, the two AEAD profiles, and the hash functions. The HKDF labels are not registry values;
they are fixed by this document.

# Implementation status

This section follows {{RFC7942}}.

The reference implementation is the `pamp` crate 0.4.3. It implements
the
wire types in this document, the hybrid root and device keys, the X448 plus
ML-KEM-1024 KEM and its combiner, the key schedule and its test vectors,
phrase encoding and derivation, the backup container, and the sealed body
with its random nonce and per-message MAC. The client advances its chain,
keeps a 64-counter skipped-key window (storing chain keys, where this
document stores message and MAC keys), rejects a replay by counter and
nonce, and mixes a rekey secret when healing is requested. The automatic healing
triggers of the Ratchet section are not yet in the code, and every property that
depends on them remains "target". The `stillpost-client` crate
(0.5.3) is the first consumer.

--- back

# Appendix A. Key schedule constants

| Constant | Value |
|---|---|
| Hash | SHA-512 |
| KDF | HKDF (RFC 5869) |
| Root key length | 64 bytes |
| Chain key length | 64 bytes |
| Message key length | 32 bytes |
| MAC key length | 32 bytes |
| MAC output | 16 bytes (HMAC-SHA-512 truncated) |
| AEAD nonce | 12 bytes (4 counter + 8 random) |
| Skipped-key window | 1000 keys, 7 days |
| Default lease | 30 days |

# Appendix B. CDDL module

The types in this document are also given in CDDL {{RFC8610}}, as
informative copies, in `cddl/crypto.cddl`, `cddl/identity.cddl` and
`cddl/session.cddl` of the `pamp-spec` directory. This document is
authoritative; a disagreement is a defect in a module.
