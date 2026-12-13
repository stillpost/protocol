---
title: "PAMP Devices, Backup and Migration"
abbrev: "PAMP Devices"
docname: draft-malakar-pamp-devices-00
category: info
submissiontype: independent
ipr: trust200902
area: "Applications and Real-Time"
workgroup: "Independent Submission"
keyword:
  - messaging
  - devices
  - backup
  - migration
date: 2026-12-13
author:
    name: Rajdeep Malakar
    organization: Stillpost
    email: "raj@stillpost.dev"
normative:
  RFC8949:
  RFC5869:
informative:
  RFC3552:
  RFC6973:
  RFC7942:
  RFC8610:
  RFC9106:
  BIP39:
    title: "Mnemonic code for generating deterministic keys"
    author:
      - name: Marek Palatinus
      - name: Pavol Rusnak
      - name: Aaron Voisine
      - name: Sean Bowe
    date: 2013-09
    seriesinfo:
      "Bitcoin Improvement Proposal": "39"
  STILLPOST-1.1:
    title: "Stillpost Protocol 1.1"
    target: https://stillpost.dev/spec/v1.1/
    author:
      - name: Rajdeep Malakar
    date: 2026-12
--- abstract

This document defines device management, backup and migration in the
Private Asynchronous Messaging Protocol (PAMP). It covers the lease, the
two revocation flavours, the sync blob under its rotating key, the
recovery phrase as the root of trust, the backup container and the
one-way migration from the Stillpost Protocol 1.x line with its signed
succession statement, and local encrypted search. It carries DEV-1,
DEV-2, DEV-3, SYNC-1 and SEARCH-1.

--- middle

# Introduction

A PAMP account is a root key, and the root key lives only when the user
enters the recovery phrase. Between those moments, devices act for the
account under leases. This document defines how a device joins, how it
loses authority, how the account state travels between devices, and how
an account moves from the 1.x line to PAMP.

The recovery phrase is the single point of failure and the single way
back. The protocol does not store it and does not recover it. A user who
loses the phrase and every device loses the account.

## Requirements language

{::boilerplate bcp14-tagged}

# Terminology

| Term | Meaning |
|---|---|
| Lease | The time for which a device may act. |
| Retired | Forward removal: no new messages, keeps old ones. |
| Compromised | Retired plus remote wipe and forced rekey. |
| Sync blob | The encrypted account state that travels between devices. |
| Sync key | The key under which the sync blob is encrypted. |
| Recovery phrase | The secret from which the root key is derived. |
| Backup container | The encrypted full-account backup. |
| Succession statement | The signed record that moves an account from 1.x to PAMP. |

# Device lifecycle

## Joining

A new device joins by pairing, as defined in the core document. Its
roster entry, with a 30-day lease, is signed either by the root key,
derived from the recovery phrase for that one signature and then
erased, or by a current device under the signer rules below. Neither
path leaves the root key on a device (DEV-2). The
new device receives no history by default; the user may choose none, the
last 30 days, or everything at pairing time. History never travels
through a stored relay blob.

## Lease

The default lease is 30 days. The user may set any value from 1 day to
365 days. A lease that has ended removes authority: homes refuse
envelopes, rooms drop the device, and the sync key rotates away from it.
A device whose lease is ending is warned 7 days in advance.

## Renewal

A current device renews another device's lease by signing a roster update.
The root key is not needed for renewal. A device cannot renew its own
lease; it must be renewed by a peer. A roster update therefore carries a
signer field: 0 for the root and 1 for a device, and in the second case
the signer's device id. A verifier checks the signature against the key
that the signer field names, and accepts a device-signed update only if
the signing device is itself current and unexpired. Without this field a
verifier cannot tell a root signature from a device signature, because
both use the same hybrid signature algorithm.

## Revocation

Two flavours exist and the specification must not merge them:

- **Retired**: the device is removed forward. It cannot read new
  messages, and rooms rekey. It keeps what it already has.
- **Compromised**: as retired, plus a signed remote-wipe request and a
  forced rekey of every contact's session with the account.

The protocol does not promise that a wipe executes. A thief who keeps
the device offline keeps the data. The remote-wipe request is delivered
as an ordinary envelope and waits in the mailbox until the device
connects.

# Sync blob

## What it holds

The sync blob holds the conversation list, read watermarks, settings,
contact-token salts, and a log of the recent sequence numbers the
account's devices fetched and acknowledged at each home (used for loss
attribution, relay document). It does not hold message history, which is device-local.
It does not hold keys, which are derived.

## Encryption

The sync key is derived from a per-account sync secret, not from the root
key: a device never holds the root key (DEV-2), so a root-derived key
would make the sync blob unreadable by every device.

~~~
sync-key = HKDF-Expand(HKDF-Extract("", sync-secret), "pamp/sync/1", 32)
~~~

`sync-secret` is 32 random bytes generated at account setup and shared
with every new device at pairing. It is stored in the account state, not
in the root. It rotates when a device is removed: the rotating device
picks a new secret, re-encrypts the blob and sends the new secret to
every remaining device in a `sync-key-rotation` record, signed by a
current roster device and sent as an ordinary sealed message in a
session between the rotating device and each remaining device. Where
no such session exists yet (two devices paired through different
devices), the rotating device first opens one with an introduction to
the other device's KEM key listed in its roster entry (field 3). A
removed device keeps only the old secret, so it can read old copies of
the blob but not the new one (SYNC-1).

## Storage

The sync blob is stored as a normal envelope at both homes, under its own
mailbox token:

~~~
sync-token = HKDF-Expand(HKDF-Extract("", sync-secret),
               "pamp/sync-mailbox/1" || home-id || uint64(epoch), 32)
~~~

`home-id` and `epoch` are as in the mailbox token of the relay document.
The token is keyed by the sync secret, so a home cannot compute it from
the account identifier.

It is fetched on device startup and on manual sync. A device that cannot
reach either home uses its last cached copy and marks the sync state
stale.

## Rollback detection

The sync blob carries a monotone version counter and a hybrid signature
from a current roster device over the version and the ciphertext. A
device accepts a blob only if the signature verifies against a current
roster entry and the version is greater than any it has seen. A home that
serves an old blob, or a device that tries to replay one, is detected
(SYNC-1).

# Backup container

A backup is a container encrypted under a key derived from the recovery
phrase. The container holds the roster, the locator, the contact list,
the sync secret and the sync blob, so that a restored device can read
the blob. The phrase derives the root key, so a restored device
can issue itself a roster.

## Format

~~~
backup-container = {
  1 => uint,                  ; format version (1)
  2 => bytes,                 ; salt (16 bytes)
  3 => bytes,                 ; AEAD nonce (12 bytes)
  4 => bytes,                 ; ciphertext and 16-byte tag
}
~~~

The key is the 32-byte output of Argon2id {{RFC9106}} over the 24-word
phrase (UTF-8, NFKD) and the salt, with m = 64 MiB, t = 3, p = 1. These
parameters are part of the first edition (PAMP 1.0) and MUST NOT
change within it. The payload is deterministic CBOR {{RFC8949}}. A
backup is portable: it can be stored on paper, on a stick, or in a
cloud the user trusts. A backup is useless without the phrase. The
phrase without a backup restores the account's identity and keys, but
not its contacts and conversations.

## Restore

A restored device derives the root key from the phrase, decrypts the
container, issues itself a roster entry and publishes a new locator. It
must also revoke the device that was lost, using the compromised flavour
if the loss was a theft.

# Recovery phrase

The recovery phrase is 24 words from the fixed BIP-39 {{BIP39}} English
list, encoding 256 bits of entropy with an 8-bit checksum. It derives
the 153-byte root seed (a 57-byte Ed448 seed, a 32-byte ML-DSA-87 seed
and a 64-byte ML-KEM-1024 seed) through Argon2id {{RFC9106}} and the
label `pamp/root-derive/1`, with m = 64 MiB, t = 3, p = 1 and the label
as the salt. Those parameters are part of the first edition. The phrase is never stored on a device. A client
shows it once at setup, asks the user to write it down, and never shows
it again unless the user explicitly requests it.

A client MUST NOT transmit the phrase, MUST NOT screenshot it, MUST NOT
copy it to the clipboard without a warning, and MUST NOT store it in a
keychain or password manager on the user's behalf.

# Migration from 1.x

Migration from the Stillpost Protocol 1.x line {{STILLPOST-1.1}} is
one-way and deliberate. A 1.x backup container imports into a PAMP
client. No 1.x key is reused: the PAMP account has its own root and
keys, and its only link to the old account is the succession statement.
A signed succession statement is
published: it names the old account root and the new one, and it travels
over 1.x as an ordinary message so old contacts can see where the account
went.

## Succession statement

~~~
succession-statement = {
  1 => account-id,            ; old account identifier (48 bytes)
  2 => account-id,            ; new account identifier (48 bytes)
  3 => bstr,                  ; signature by the old 1.x root key
  4 => unix-seconds,          ; issued at
}
~~~

Field 3 is a signature by the old 1.x root key, in the 1.x signature
algorithm, over the deterministic CBOR encoding of the map without
field 3. A 1.x client can therefore verify it with the old account's
public key and needs no PAMP algorithm. It is published on the 1.x relay
as a normal message to each contact, and it is also published in the
PAMP locator log as a migration record.

## What imports

The importer brings across the contact list, the conversation list and
the message history that the user selects. It does not bring across keys,
sessions or device state. Every session is re-established under PAMP.

# Encrypted search

Search is local. A client builds a search index over the messages it
holds, encrypts it at rest, and never sends any part of it anywhere:
not to a home, not into the sync blob, not to another device. A search
query is a local computation. This is deliberate: a searchable index on
a server would be a metadata channel that no shaping profile can close,
so the protocol does not create one.

The index format is CDDL {{RFC8610}} (`cddl/search.cddl` in the
`pamp-spec` repository) so that a device can rebuild its own index
deterministically, for example after an update:

- The index key is `HKDF-Expand(HKDF-Extract("", vault-key),
  "pamp/search-index/1", 32)`, with HKDF as in {{RFC5869}}, where
  `vault-key` is the device's local storage key, which never leaves
  the device. Each
  conversation gets a subkey,
  `HKDF-Expand(index-key, "pamp/search-conv/1" || conversation-id, 32)`,
  and the index stores the conversation identifier masked as
  `HMAC-SHA-512(index-key, "pamp/search-id/1" || conversation-id)`, cut
  to 16 bytes.
- A token is the UTF-8 text normalised with NFKC and lowercased, then
  HMAC-SHA-512 with the conversation subkey, cut to 16 bytes. Postings
  store the message counter only, never the text.
- Postings are AEAD-encrypted under the index key. The index lives in
  the device vault with the rest of the vault state.

The property is SEARCH-1: no query, token or index byte leaves the
device. It is checked as an implementation invariant, in the spirit of
DEV-2, because it is a property of where the code sends bytes, not of
the cryptography.

# Properties carried by this document

| ID | Property | Status in this draft |
|---|---|---|
| DEV-1 | Revoked device is cut off | target |
| DEV-2 | Root key absent from devices | target |
| DEV-3 | Expired lease removes authority | target |
| SYNC-1 | Sync blob secrecy and rollback detection | target |
| SEARCH-1 | Search never leaves the device | target |

"target" means the statement exists and the artifact does not.

# Security considerations

This section follows {{RFC3552}}.

**The recovery phrase is a single point of failure.** It is also the only
way back from a lost device. Clients MUST explain this and MUST NOT store
the phrase.

**A stolen unlocked device is lost.** No protocol fixes that. The
compromised-revocation flow limits the damage forward and does not
recover what the thief already read.

**Backup containers are valuable.** A backup container holds the whole
account. It must be stored where the phrase is stored, or where the user
accepts the risk. A backup without the phrase is useless; a phrase
without a backup keeps the identity but loses the contacts and
conversations.

**Migration is one-way.** A user who migrates cannot un-migrate. The
succession statement is permanent and is published to every contact. The
client must warn before it starts.

# Privacy considerations

This section follows {{RFC6973}}.

**The sync blob is opaque to the home.** It is stored as an envelope and
the home cannot read it. The home sees the token, the size and the time,
as with any envelope.

**The backup container is opaque to its storage.** Wherever the user puts
it, the storage learns only the size and the time. The content is
sealed under a key derived from the phrase.

# IANA considerations

This document requires no IANA actions. The backup container and the
succession statement are defined here and in the CDDL of this document
set.

# Implementation status

This section follows {{RFC7942}}.

The `pamp` crate implements phrase encoding and derivation, the backup
container, and the roster, revocation and succession types. The
`stillpost-client` crate implements setup, join and recover. Leases,
renewal,
sync blobs, the sync-key rotation record and remote wipe are not
implemented. The client asserts that the root seed is never written to
its store, which is one part of the DEV-2 invariant; the artifact the
properties document names for DEV-2 does not exist yet, so every
property in this document remains "target".

--- back

# Appendix A. Constants

| Constant | Value |
|---|---|
| Default lease | 30 days |
| Lease range | 1 to 365 days |
| Lease warning | 7 days before expiry |
| Sync blob version | monotone counter |
| Recovery phrase | 24 words, 256 bits |
| Backup format version | 1 |
| Sync key length | 32 bytes |
