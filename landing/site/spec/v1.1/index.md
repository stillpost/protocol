---
title: "Stillpost Protocol — SPT/1.1 Specification"
section: "Protocol specification"
---

# Stillpost Protocol — Specification 1.1

**Protocol name:** Stillpost Protocol  
**Protocol identifier:** `SPT/1` (minor version 1.1)  
**Specification series:** `SPT-001` through `SPT-018`, continued  
**Version:** 1.1  
**Status:** Frozen 1.1  
**Date:** 10 December 2026  
**Errata:** 1 (10 December 2026): prose only; the successor protocol is named by its
full name instead of a version label (§2.4, §3, §3.2, §4, §9.3, §13.3); no wire, registry or
conformance change

This document is the SPT/1.1 continuation specification. It is **strictly
additive** on top of the frozen SPT/1 specification ("Frozen 1.0", 8 December
2026): every wire element 1.0 defines stays exactly as frozen, the `/v1`
endpoints stay, the descriptor stays version 1, and `SPECIFICATION.md` itself
is not modified except by errata that do not change how any released value is
parsed (§30.4 of the frozen text). The authoritative normative registries for
1.1 additions live in Appendix A of this document.

---

## Abstract

Stillpost Protocol 1.1 extends the frozen SPT/1 specification with the
continuation module agreed at the 1.0 freeze: the capability framework on
descriptor label 12, the SPT-012 encrypted backup container and recovery
phrase, device revocation, manifest refresh, last-resort delivery,
account sync, the primary-relay designation, metadata-padding hooks,
additive relay services (delivery-stream resume, quota visibility,
Retry-After), and DNS relay discovery (SPT-013: two-way records decoupling
the address domain from the relay's network endpoint), and the read watermarks that
keep unread counts right when a device joins or has been offline.

Nothing in 1.1 changes how any 1.0 value is parsed. A 1.0 client
interoperates with a 1.1 relay, and a 1.1 client degrades gracefully against
a 1.0 relay: capabilities it does not recognise are ignored, operations it
does not know are refused by the relay, and every 1.1 service that old
clients cannot use falls back to the 1.0 behaviour.

This specification is wire-normative where it defines bytes and
client-behaviour normative where it says so. Each section carries its own
status (Draft, Frozen, or Reserved); no section may be implemented before it
reads Frozen and its conformance vectors exist — the §30.4 discipline of the
frozen text, applied per section.

## 1. Conventions and terminology

### 1.1 Terms

Terms follow §1.1 of the frozen text. This document adds:

- **Backup container.** The SPT-012 encrypted envelope (§4) that carries a
  vault snapshot between clients and across protocol versions.
- **Recovery phrase.** The human-readable transcription of the account-root
  seed (§4.1); the phrase and the seed are the same secret in two forms.
- **State ladder.** The per-client integer `state_version` (§3.1) that
  governs silent in-app vault migration.

### 1.2 Relationship to the frozen 1.0 text

The frozen text reserved module homes that this document completes. Nothing
in the frozen text changes meaning; the mapping is:

| Frozen section | Completed by |
|---|---|
| §13.3 (exhaustion, last-resort reserved) | §7 of this document |
| §17.2 (revocation flows deferred) | §5 of this document |
| §18 (SPT-012 marked 1.1) | §4 of this document |
| C.6 (capability codes: none assigned) | §2 and Appendix A.1 |

### 1.3 Section status

| § | Module | Status |
|---|---|---|
| 2 | Capability framework | Frozen |
| 3 | Client upgrade and migration contract | Frozen |
| 4 | SPT-012 backup and recovery | Frozen |
| 5 | Device revocation | Frozen |
| 6 | Manifest refresh | Frozen |
| 7 | Last-resort delivery | Frozen |
| 8 | Account sync | Frozen |
| 9 | Primary relay | Frozen |
| 10 | Metadata padding | Frozen |
| 11 | Registry debt cleanup | Frozen |
| 12 | Additive relay services | Frozen |
| 13 | DNS relay discovery | Frozen |
| 14 | Read state in the device mirror | Frozen |

A section marked *Reserved* is agreed scope whose text has not been written.
It MUST NOT be implemented before it reads Draft and its conformance vectors
are registered. A section marked *Frozen* is complete: text, vectors, and
client behaviour are fixed for the 1.1 freeze.

## 2. Capability framework

SPT/1.0 froze descriptor label 12 (capabilities) with no codes assigned and
reserved code 1. This section activates the framework.

### 2.1 Capability codes

The following codes are assigned on descriptor label 12. Codes are never
reused; a retired code remains reserved forever.

| Code | Name | Meaning |
|---|---|---|
| 1 | `ACCOUNT_SYNC` | The relay offers account sync: one encrypted slot per account (§8). |
| 2 | `DEVICE_REVOCATION` | The relay implements §5–§7: it enforces device revocation (accepts root-signed manifest updates, rejects routing to revoked devices, honours the re-registration epoch tombstone), applies manifest refresh and expiry gating (§6), and offers and caps last-resort prekeys (§7). |
| 3 | `PRIMARY_RELAY` | The relay accepts and honours the primary-relay designation (§9). |

### 2.2 Advertisement rules

- A relay MUST advertise a capability code **only when the corresponding
  service is fully deployed on that relay**. Advertising a code whose
  service is absent or partial is a specification violation.
- A relay SHOULD include label 12 once it offers any service from this
  specification; an absent or empty label 12 means "no optional
  capabilities", exactly as frozen.
- Capabilities are a property of one relay and one descriptor. A relay's
  descriptor refresh MAY change the advertised set; clients MUST re-read
  capabilities on every descriptor refresh.

### 2.3 Client rules

- A client MUST ignore capability codes it does not implement (restated
  from frozen C.6).
- A client MUST NOT use a service from §4–§9 of this specification against
  a relay that does not advertise the corresponding code. There is no
  fallback: the feature is unavailable on that relay.
- **Exception:** the additive relay services of §12 (stream resume, quota
  visibility, Retry-After) carry no capability code. Clients MAY probe them
  and MUST fall back to the 1.0 behaviour when a relay rejects them.
- When a previously advertised code disappears from a refreshed descriptor,
  the client MUST stop using the corresponding service and treat its local
  state for that service as dormant, not deleted.

### 2.4 Display in registry terms

A client that shows a relay's protocol posture to the user — during
relay trust, in relay details, or in an About screen — shows two facts
side by side: what the relay ADVERTISES and what the client USES. Both
are rendered in the registry's formal terms; a version-level badge that
the client does not use renders greyed out, and a capability the client
does not implement likewise.

The advertisement is shown as version groups: the wire identifier
`SPT/1` (§2 of the frozen specification), then one group per minor
version whose additions the descriptor advertises — today `SPT/1.1`,
whose group holds the descriptor's capability codes with their registry
names from A.6 (`ACCOUNT_SYNC`, `DEVICE_REVOCATION`,
`PRIMARY_RELAY`). A relay that advertises no 1.1 additions shows no
`SPT/1.1` group. A major version beyond the descriptor's
`protocol_version` (a later major version of this protocol, should one ever
exist) appears in this same scheme when the wire defines how a relay declares it; until then it cannot be
advertised and MUST NOT be shown.

A version group whose capabilities matter to the user MAY be collapsed:
the group badge stands alone and clicking it reveals the capability
badges inside. Unrecognised codes are rendered as `capability <n>` or
omitted, never as an invented feature name. Informal feature names,
marketing labels, and version strings other than the registry's own
MUST NOT appear in these badges.

### 2.5 Conformance vectors

Registered in both reference repositories and synced by the conformance
script: (a) a descriptor carrying label 12 with codes `[1, 2, 3]`, decoded
identically by the reference implementations; (b) a descriptor carrying
unknown codes, decoded with the unknown codes carried and ignored; (c) the
frozen descriptor vector covers the absent-label case.

## 3. Client upgrade and migration contract

This section is client-behaviour normative text; it defines no wire bytes.
Its purpose is to make the 1.0 → 1.1 upgrade road deterministic
before any SPT/1.1 (Boletus) client code ships.

### 3.1 Vault state version

- Each client keeps an internal integer `state_version` in its local vault
  storage, starting at the value its 1.0 release wrote (clients that
  predate the field read as `state_version = 0` and migrate on first open).
- Upgrades that do not change the vault's *format* are silent and local:
  the client applies tested `v(n) → v(n+1)` migrations on open. These
  migrations never touch the network and are always reversible by the
  previous release's reader (a client MUST be able to write storage the
  immediately previous release of the same client can still read, so a
  downgrade-by-reinstall does not strand data).

### 3.2 The container is the only road

- Between different clients (web ↔ macOS) and between protocol versions
  (1.0 ↔ 1.1, and from either into the Private Asynchronous Messaging Protocol, a separate
  successor protocol), migration happens **only** through the
  SPT-012 encrypted container (§4). Clients MUST NOT read, import, or
  convert another client's or another version's raw vault storage, and
  MUST NOT grow per-client converters.
- When a client release changes the vault *format* (not just the state
  ladder), the release notes and in-app update notice say so, and existing
  installs migrate by the restore-from-backup flow of §4. This is a
  deliberate product tradeoff: one honest, tested road instead of many
  silent ones.

### 3.3 Downgrade and forward-format refusal

- A client MUST refuse to open a vault whose `state_version` is newer than
  it supports, with a clear message directing the user to update the app.
  It MUST NOT silently reinterpret or downgrade newer storage.
- A client MUST refuse to open a container whose format version is newer
  than it supports (§4.3), with the same clarity.

### 3.4 Update notices

How a client learns that an update exists is a product concern (app-store
or distribution channel), not a protocol one; no wire operation is defined
for it in 1.1. Clients SHOULD surface protocol-relevant updates ("this
relay now offers services your client cannot use") when a descriptor
advertises capability codes the client does not implement, phrased as an
update suggestion, never as an error.

## 4. SPT-012 backup and recovery

The encrypted backup container is the single migration artifact of SPT/1.1
(§3.2): user-facing backup export, device-to-device restore, and
cross-version migration (1.0 → 1.1, and import into the Private Asynchronous Messaging
Protocol (PAMP), a separate successor protocol) all travel through it. The
same byte envelope serves all three: as a file the user exports, and as
the account sync payload (§8) that gives single-device users a real
recovery path.

**Honesty framing (Appendix A discipline of the frozen text).** The
container protects confidentiality of its contents against someone who
obtains the bytes but not the phrase or passphrase. It does not protect
against a compromised device while logged in, and the sync copy lives on
the relay under the account's sync slot (ciphertext only; the
relay cannot open it).

### 4.1 Recovery phrase

- The recovery phrase is the human-readable transcription of the
  account-root ML-DSA-87 seed (32 octets, FIPS 204). The phrase and the
  seed are the same secret in two representations; the phrase is never
  stored by any client.
- **Words:** 24 words from the registered English wordlist (2048 words,
  11 bits each). 24 × 11 = 264 bits = 256 bits of entropy + 8-bit
  checksum. A shorter phrase would restore a weaker identity than the
  original account and is not permitted.
- **Checksum:** the first 8 bits of SHA-256 over the 32-octet entropy,
  folded into the bits of the last word (the BIP-39 arrangement). A single
  mistyped word is detected with probability 255/256.
- **Wordlist:** the BIP-39 English list, vendored verbatim into the
  protocol repository (`src/wordlist/bip39_english.txt`) with its license
  and credit note; implementations MUST NOT fetch a wordlist at runtime.
  Registered in Appendix A.3.
- **Parsing:** input is case-insensitive, whitespace-separated; exactly 24
  words; the checksum MUST verify before any key derivation.
- **No stretching step.** Unlike BIP-39's usual mnemonic-to-seed treatment,
  the phrase here maps one-to-one onto the root seed: the entropy IS the
  key material, so no PBKDF2 stretching step exists between phrase and
  seed.
- **Generation:** new accounts draw 256 bits from the CSPRNG at creation
  and derive the root seed from them; existing 1.0 accounts derive their
  phrase from the root seed their vault already holds, shown once with a
  confirm-by-reentry step. Both directions are the same math and MUST be
  covered by vectors.

### 4.2 Container envelope

A container is: the four ASCII octets `SPBC`, immediately followed by one
deterministic-CBOR map (the header), immediately followed by the AEAD
ciphertext of §4.4. Header and ciphertext are byte-contiguous; there is no
framing or padding between them. The envelope is byte-identical whether it
is exported as a file or stored in the relay's sync slot.

### 4.3 Header

The header is a plaintext, canonical-CBOR map:

| Label | Name | Type | Meaning |
|---|---|---|---|
| 0 | `fmt` | uint | Container format version; `1` for this document |
| 1 | `profile` | uint | `1` = seed-derived, `2` = passphrase-derived (§4.4) |
| 2 | `kdf` | map | `{0: id (uint), 1: m_kib (uint, argon2id only), 2: t (argon2id only), 3: p (argon2id only)}`; id `1` = Argon2id, id `2` = HKDF-SHA-256 |
| 3 | `salt` | bytes | 16 random octets, fresh on every container write |
| 4 | `nonce` | bytes | 12 random octets, fresh on every container write |
| 5 | `aead` | uint | `1` = AES-256-GCM |
| 6 | `created` | uint | Unix seconds of the write; informational, never trusted for freshness |
| 7 | `gen` | uint | Optional; the account sync generation this copy belongs to (§8). Absent in file exports |

Labels 0–6 are required. Receivers MUST reject a container whose magic
differs, whose header does not decode canonically, or whose `fmt` they do
not support (§3.3: loud refusal, never reinterpretation).

### 4.4 AEAD and key derivation

- **CEK:**
  - **Profile 1 (seed-derived).** The container holds no secret beyond
    what the phrase already unlocks, so no password-hardening work is
    spent: `CEK = HKDF-SHA-256(ikm = 32-octet root seed, salt = header
    salt, info = "Stillpost SPT/1.1 container seed-profile", L = 32)`.
    The header carries `kdf = {0: 2}`. Argon2id exists to slow brute force
    against low-entropy secrets; applying it to a 256-bit seed buys
    nothing and costs seconds on every open.
  - **Profile 2 (passphrase-derived).** For exported files. The passphrase
    is a weaker, human-chosen secret and is hardened accordingly:
    `CEK = HKDF-SHA-256(ikm = Argon2id(passphrase, salt, m = 65536 KiB,
    t = 3, p = 1, L = 32), salt = header salt, info = "Stillpost SPT/1.1
    container passphrase-profile", L = 32)`. The header carries
    `kdf = {0: 1, 1: 65536, 2: 3, 3: 1}`. The passphrase profile MUST NOT
    be represented as equivalent in strength to the phrase (the frozen
    text's recovery-secret clause); clients say "backup passphrase", never
    "recovery phrase", for it.
- **Sealing:** `ciphertext = AES-256-GCM(CEK, nonce, plaintext of §4.5,
  aad = "SPBC" ‖ encoded header)`. The magic and the full header are bound
  as associated data; any header tampering fails the tag.
- A receiver MUST reject an Argon2id header whose declared parameters fall
  below the profile floors: a container that under-derives its key was not
  built by a conforming implementation.
- Decryption failure is reported as "wrong passphrase" or "wrong account"
  per profile, with no distinction between a corrupted and a wrong-key
  container.

### 4.5 Plaintext payload

One canonical-CBOR map. **Keys are text throughout** (this is a
client-side document, not a wire registry); **byte-shaped values
(account IDs, root SPKIs, server IDs) are lowercase-hex text**; booleans
are uint `0`/`1`, the wire's own convention:

| Key | Type | Meaning |
|---|---|---|
| `state_version` | uint | The §3.1 ladder value this snapshot represents |
| `account` | map | `{account_id (hex, 48 octets), root_spki (hex, 44), manifest_epoch (uint, optional)}`. The root seed is NOT in the container — the phrase is its carrier |
| `contacts` | array | One map per contact: `{account_id (hex, 48), root_spki (hex, 44), addresses (map: relay host text → username text), nickname (text, optional), verified (uint 0/1, optional, default 0), blocked (uint 0/1, optional, default 0)}` |
| `settings` | map | Text keys → text or uint values. Keys are namespaced; receivers MUST ignore keys they do not know |
| `conversations_meta` | array | `{address (text), kind (uint: 1 peer, 2 group), ttl (uint, optional), pinned (uint 0/1, optional), last_read (uint, optional)}` — minimal metadata only |
| `groups` | array | Group **metadata** for re-joining: `{group_id (hex, 48), name (text), created_at (uint), members (array of {account_id (hex, 48), host (text), username (text), role (uint)})}` |
| `sync_state` | array, optional | One map per relay: `{server_id (hex, 16), generation (uint), last_upload (uint)}` (§8 bookkeeping) |

Keys `state_version` through `groups` are required; `sync_state` is
optional.

### 4.6 Restore semantics

- A restore reconstructs the local vault from the container and then
  behaves like a **new device of the existing account**: it generates its
  own long-term device keypairs, prekey pool, and last-resort key (§7);
  nothing per-device crosses the container. Prekey secrets and group
  chain keys are never in the container.
- Because the phrase yields the root seed, the restoring device holds
  account-root authority: it may sign its own manifest update (§5) and
  re-register on a relay that lost the account, subject to the epoch
  tombstone (§5).
- Group chain keys do not survive restore. The restored device joins
  group cryptography through the group protocol's own flow for new
  devices of an existing member; the container carries enough metadata
  (§4.5, `groups`) for the client to show and re-enter its groups. The
  group-device re-keying flow is not specified in 1.1 and is a **known open
  item**: a restored device re-enters its groups only through the means the
  frozen text already defines.
- A restore MUST NOT silently merge into an existing non-empty vault: the
  client asks (replace / merge-and-keep-mine / cancel), and says plainly
  what each does.

### 4.7 Size budget

- The container MUST be ≤ 512 KiB total (the §8 `SYNC_PUT` cap;
  file exports use the same bound). A builder that cannot fit the payload
  MUST refuse with a clear error naming what does not fit; it MUST NOT
  silently trim contacts or settings.
- Excluded by design: message history, attachment content, per-device
  prekey secrets, group chain keys, call state.

### 4.8 Conformance vectors

Registered in both reference repositories and synced by the conformance
script:

1. **Phrase round-trip:** a fixed 32-octet entropy → the exact 24-word
   phrase → back to the identical seed; the fixture phrase for entropy
   `0xAB`-repeated-32 is a pinned constant carried identically on both
   sides; plus a checksum-failure negative.
2. **Container KAT:** fixed salt, nonce, and key inputs → byte-identical
   envelope bytes in both implementations (profile 1 and profile 2).
3. **Restore decode:** the KAT containers decode to the recorded payload
   values in both implementations.
4. **Negatives:** wrong seed, wrong passphrase, tampered header byte
   (AAD failure), truncated ciphertext.

## 5. Device revocation

Status: Frozen. This section activates the revocation flows the
frozen §17.2 reserved; it changes no frozen wire value. The `DEVICE_ADD`
operation (frozen C.2 op 19) already carries the manifest and prekeys a new
device needs; revocation is the other half of the same authority.

### 5.1 The `MANIFEST_UPDATE` operation

Operation 22 `MANIFEST_UPDATE` (additive in Appendix A.5) publishes a
complete root-signed device manifest:

| Part | Value |
|---|---|
| Auth | live device of the account on the receiving relay |
| Request | `0` array of manifest COSE — the complete set, one manifest per device, all at the same new epoch |
| Response | `0` dropped (uint) — queued envelopes discarded on this relay |

The manifests are the frozen §5.7 structures, one per device, re-signed by
the account root at a shared new epoch: "complete" means every device the
relay currently holds as active is represented, not that a new list format
exists. A relay MUST verify each manifest's root signature, MUST require
every manifest in the set to carry the same account ID and the same epoch,
MUST require that epoch to be strictly greater than its stored value for
the account (§5.3), MUST require that the set covers every device it
currently holds as active, and MUST reject a set whose status changes are
not legal transitions (active → revoked; active → expired; revoked/expired
devices never return to active without re-pairing through §17.1). A device
the relay holds as revoked or expired MAY be absent from the set: the relay
carries its stored status and manifest forward unchanged, so a client never
needs to enumerate devices it can no longer see. A relay MUST NOT create,
edit, or merge manifests itself, and MUST NOT accept a partial set of
active devices: the operation carries every active device's manifest or
none of them. Delta updates are out of scope for this version.

A revoked device does not block `DEVICE_ADD`: the replacement for a
compromised device joins through the ordinary §17.1 flow at the next epoch,
while the revoked device keeps the status and manifest the relay stored for
it. A relay MUST process `MANIFEST_UPDATE` and `DEVICE_ADD` for one account
serially, so that the epoch check, the coverage check and the stores of each
are one atomic step.

A manifest update may combine refresh (§6) with revocation in one epoch: an
epoch that changes only validity values is a refresh; an epoch that changes
statuses is a revocation or expiry; both are the same operation.

### 5.2 Relay-side effects at revocation

When a relay stores a manifest in which a device's status is `revoked`, it
immediately:

- rejects every new routing request that targets that device (frozen §17.2);
- **drops every queued letter addressed to that device.** Queued letters are
  sealed to the compromised device's keys; delivering them would hand the
  attacker plaintext. The drop is acknowledged to the revoking client: the
  `MANIFEST_UPDATE` response returns `0` dropped (uint), the number of
  queued envelopes discarded on that relay, and the revoking client shows it
  in the confirmation dialog ("N queued messages were discarded"). Other
  relays holding the account drop their own queues independently;
- leaves every other device, the account identity, and the directory entry
  untouched (frozen §17.2);
- keeps the device's public keys and manifest history for historical
  signature verification.

### 5.3 The re-registration tombstone

A relay persists, per account-root fingerprint, the highest manifest epoch
it has ever accepted — and that tombstone survives account deletion. A
re-registration of the same root (frozen §8.3 returning-device flow) MUST
present a manifest whose epoch is strictly greater than the tombstone.

This closes the bypass the frozen text allows: delete the account, then
re-register it with the root's old manifest (epoch unchanged, all devices
active, any revoked device silently restored). Under this section, a
deleted account whose tombstone records epoch *n* can only come back at
epoch *n + 1* or higher, signed by the same root — so a device that was
revoked stays revoked across deletion, and an attacker holding only the
root's private key cannot resurrect a revoked device without producing a
new, higher epoch that every contact will fetch and honour.

The tombstone is per account-root fingerprint, not per account id or
username: usernames may rotate and accounts may be deleted, but the root
fingerprint is the identity a manifest signature vouches for.

### 5.4 Contact propagation

Propagation is pull-based in this version. Contacts learn a new epoch when

- an envelope arrives whose sender manifest epoch is newer than the stored
  bundle's — the receiver refreshes that contact's bundle (frozen §9.4
  stale-epoch rejection already forces this path), or
- the client reconnects: it SHOULD refresh bundles for conversations that
  are currently active in the UI.

There is no push channel for manifest changes in this version. A sender
that keeps sending to a revoked device between its own refreshes is wasting
one envelope per message, not leaking anything: the relay refuses the
route and reports it in the `SEND` result.

### 5.5 Client behaviour

- A client observing a manifest that marks one of its own devices revoked
  MUST surface that state (the device is compromised or replaced); it MUST
  NOT attempt to send under that device's keys.
- A sender selects only `active` recipient devices (frozen §12.4) and MUST
  refresh a contact's bundle on the stale-epoch path rather than continue
  encrypting to a device a newer manifest has revoked.
- A receiver MUST reject envelopes signed by a revoked device for current
  actions, and MUST keep historical display of previously accepted
  messages (frozen §17.2).
- Both clients ship a device-management view: the account's devices with
  their statuses and last-seen, a revoke action per other device, and the
  queue-drop disclosure of §5.2 before confirmation.

A relay that implements this section advertises capability code 2
(`DEVICE_REVOCATION`, §2); clients match it against the device-revocation
support they require from a relay.

## 6. Manifest refresh

Status: Frozen. Refresh re-extends the validity interval of an
account's manifest before it lapses; it rides the same operation as
revocation (§5.1) and reuses the same root signature.

### 6.1 Refresh is a manifest update

A refresh is a `MANIFEST_UPDATE` whose manifest keeps every device list and
status unchanged, increments the epoch by at least one, and carries a new
validity interval. No other difference is permitted: a client that needs to
change a status uses the same operation with the status change, and a
relay treats the result identically.

### 6.2 Expiry gating

When a relay's stored manifest for the acting device's account is expired:

- the relay MUST still accept `MANIFEST_UPDATE` (the refresh itself),
  regardless of how long the account has lapsed;
- the relay MAY reject every other authenticated operation with the new
  status `MANIFEST_EXPIRED` (Appendix A.5, code 28; additive to the frozen
  C.3, which ends at 27; codes never reused).

This makes the frozen validity model self-healing. A client that returns
after any lapse — hours or months — can always publish a fresh manifest and
resume; nothing strands an account that let its validity run out. A relay
SHOULD accept `LOOKUP` on an expired manifest (public data, and contacts
need to see that the account exists), and MUST NOT accept `SEND`, prekey
uploads, or stream subscriptions on one: an expired manifest means no
device's certificate is currently trusted for new traffic.

### 6.3 Client cadence

- On every successful connect, a client checks its own manifest's remaining
  validity: if less than half of the published interval remains, it
  refreshes (epoch + 1, new validity interval) before other traffic.
- A client that is online MUST refresh no later than 24 hours before
  expiry. Connection-driven only: no background timers, no push.
- A client whose manifest has already expired refreshes first, then
  proceeds; relays gate per §6.2.

### 6.4 Validity values

The frozen text's "seven days RECOMMENDED" (§5.7) is untouched. This
version adds one bound: a relay MUST reject a `MANIFEST_UPDATE` whose
self-declared validity interval exceeds 30 days, is empty, or has already
lapsed (a set that could not un-expire the account is not a refresh).
Together with §6.3's
cadence this formally retires the 1.0 client's practical drift, in which a
client published 30-day manifests while the frozen text recommended 7.

## 7. Last-resort delivery

Status: Frozen. This section activates the reserved mode of the
frozen §13.3: a device whose one-time prekey pool is empty can still
receive, under a disclosed, bounded, relay-enforced reuse of a separate
flagged prekey. It is the sole and narrow exception to the frozen rule
that exhaustion fails closed; the frozen text (§13.3, §12.4, Appendix B
invariant 6) is amended by this document to name that exception.

### 7.1 The last-resort prekey

Each device MAY publish, alongside its one-time prekey pool, one additional
ML-KEM-1024 prekey:

- it is a separate keypair, generated and rotated like a prekey pool entry,
  never the device's long-term encryption key (this document restates the
  frozen Appendix B invariant 6 with the flagged rotating prekey as the
  sole disclosed exception);
- its prekey record carries the last-resort flag (label 6, Appendix A.6);
  an absent flag or value 0 marks an ordinary one-time prekey;
- it is published and looked up through the ordinary mechanisms; a client
  that does not understand the flag treats the record as an ordinary
  prekey, which is harmless — see §7.2's gating.

### 7.2 Relay-enforced gating

The relay, not the sender, decides when last-resort delivery happens, and
it decides at bundle assembly — when it answers a `LOOKUP` (frozen C.2
op 2) — because that is where a prekey is handed out:

1. A `LOOKUP` for a device that has unreserved one-time prekeys behaves
   exactly as before: the relay reserves one, no flag involved.
2. When zero unreserved one-time prekeys exist for the target device, the
   relay offers the device's last-resort prekey instead, in the same
   device-entry fields, with the entry marked as last-resort (device-entry
   label 6 = 1, Appendix A.6; absent means an ordinary one-time prekey).
   Unlike a
   one-time prekey it is not consumed: it is shared by every sender it is
   offered to until it is rotated. A letter sealed to it is delivered like
   any other, marked by the sender with the disclosure label (§7.3).
3. There is no `SEND` flag and no sender request for the reduced path: a
   sender can only use the last-resort prekey if the relay offered it, so
   a sender cannot force the reduced-secrecy path while a one-time prekey
   exists. A device that published no last-resort prekey, or a relay
   without this section, yields the frozen outcome: no prekey is offered
   and the letter stays queued with the sender (`PREKEYS_EXHAUSTED`).
4. Offers are capped per target device: at most 30 per hour, and at most
   100 over the life of one last-resort prekey (Appendix A.6). The relay
   counts offers, not letters, because the offer is the event it can
   observe, and counts them per requesting account: a requester that was
   already offered the key within the hour is served the same offer
   without it counting again, so repeated lookups by one account cannot
   burn the caps (the cap bounds how many distinct senders can use the
   reduced path, and an attacker needs that many accounts to exhaust it).
   Past either cap the relay offers
   no prekey and the frozen outcome applies until the device publishes a
   replacement. The relay MUST NOT offer a last-resort prekey whose
   validity has lapsed. The caps protect the recipient's forward secrecy
   from becoming a permanent mode of operation.

### 7.3 Disclosure

A sender that seals a letter to a flagged last-resort prekey sets peer label
12 (Appendix A.6) on the inner payload. The label is the sender's
statement and is therefore not what the recipient relies on: a receiver
MUST show a letter with a reduced-forward-secrecy notice whenever the
prekey it was opened with is the device's own last-resort prekey (the
device knows which of its prekeys that is, and the envelope names the
prekey used), and also when label 12 is present. A sender that omits the
label cannot suppress the notice. The notice says: the sender had no
one-time prekey of ours to burn; this letter is readable by whoever holds
this device's last-resort key for its validity window. There is no silent
path to this state: no flag, no notice, no exception.

Appendix A's honesty table gains the row: last-resort delivery trades one
bounded window of forward secrecy for guaranteed delivery, disclosed per
letter, capped, and rotated.

### 7.4 Rotation and lifecycle

- A device rotates its last-resort prekey after 24 hours (its validity
  interval) or 100 offers (§7.2), whichever comes first. The relay tracks
  offer counts and stops offering the key at either bound, so a device that
  is offline at the bound simply stops being reachable by the reduced path
  until it returns and publishes a replacement.
- A relay replaces a device's last-resort prekey when it receives a new
  flagged record for that device through `PREKEY_UPLOAD`; one-time pool
  uploads leave it untouched. At most one last-resort prekey per device is
  held.
- An old last-resort private key is retained on the device until the
  retention window of letters sealed to it closes, then destroyed exactly
  like a consumed one-time prekey's key.
- A device that observes its own last-resort prekey being used MUST
  replenish its one-time pool; the notice the receiver shows is the same
  signal the device itself acts on.
- A new device publishes its own last-resort prekey. It is never
  transferred between devices and is excluded from the SPT-012 container
  (§4.5), like all prekey private material.

### 7.5 Security statement

During a reuse window, every letter sealed to the current last-resort
prekey is decryptable by whoever captures the device and its keys — bounded
by the device's 24-hour rotation and the relay's 100-offer cap, with the
relay refusing any flagged record whose validity exceeds the one-time
prekey maximum of frozen §13.1, and disclosed on every such letter. This is a
strict improvement over the frozen outcome, in which those letters are not
delivered at all; it is strictly weaker than the normal path, which is why
it is gated, capped, flagged, and rotated. The frozen §13.4 statement is
unchanged: this mechanism does not add post-compromise security.

## 8. Account sync

Account sync gives an account a small, end-to-end encrypted slot on its
own relay that every device of the account can read and write. In this
version the slot has one purpose, and it is load-bearing: the SPT-012 backup
container (§4) lives here, so an account that loses every device can recover
with nothing but its recovery phrase and its relay address (§8.7). The slot
is deliberately a single blob, not a database; anything richer waits for a
later version.

### 8.1 Service shape and capability

A relay that implements this section stores, for each local account, one
*sync slot*: a chain of at most 16 *generations* of a single opaque blob,
ordered by a client-chosen generation counter. The relay never interprets
blob contents. The only blob format defined in this version is the backup
container envelope of §4.2, which carries its own AEAD protection; a client
MUST NOT place plaintext, or any other unprotected data, in the slot. Any
further blob format registers in Appendix C before a client may send it.

The service is advertised with capability code 1 (`ACCOUNT_SYNC`,
Appendix A.1) in the descriptor (§2.2). A client that stores or restores the
container through the slot MUST verify the capability before first use and
MUST treat its absence as "no sync": recovery then falls back to manual
container import (§4.6).

Both operations are authenticated device operations (frozen C.2) and
address the caller's own account only; the relay resolves the slot from the
authenticated account, never from the body.

### 8.2 The `SYNC_PUT` operation (op 23)

Request body:

`{0: generation (uint ≥ 1), 1: blob (bytes, ≤ 524288 octets)}`

- A generation above the stored highest is accepted: the blob becomes the
  current generation, generations beyond the 16-generation window are
  discarded, and the relay answers `{0: stored generation (uint)}`.
- A write whose generation equals the current one and whose bytes are
  identical is an idempotent success with the same response.
- A write whose generation is at or below the current one and whose bytes
  differ from the current blob is refused with `SYNC_CONFLICT` (29) and an
  empty body. The client then fetches (§8.3), merges or rebases, and retries
  at a higher generation. A relay MUST NOT overwrite the current generation
  with a lower-numbered or divergent write.
- A blob above the size cap is `INVALID_ENVELOPE`.
- A generation above 2^32 − 1, or more than 16 (the window) above the stored
  highest generation, is `INVALID_ENVELOPE` and changes nothing. Without
  this bound a single write at a huge generation would leave every honest
  write at or below it, permanently `SYNC_CONFLICT`; with it an honest
  client can always continue from the slot's current state (§8.4's "next
  free generation" is always within reach, and a client a full window
  behind catches up in one write). An empty slot accepts any generation up
  to the absolute cap.

`SYNC_PUT` counts against the send rate limit (§24).

### 8.3 The `SYNC_GET` operation (op 24)

Request body: `{0: generation (uint, optional)}`. Response body:
`{0: generation (uint), 1: blob (bytes)}`.

- With label 0 absent, or equal to the current generation, the relay serves
  the current blob.
- With an older generation that is still inside the retained window, the
  relay serves that generation's blob.
- An empty slot, or a requested generation outside the window, is
  `SYNC_NOT_FOUND` (30).

`SYNC_GET` counts against the control rate limit (§24). The §6.2 expiry
gate applies to both operations: a device behind a lapsed manifest can
neither read nor write the slot until its account publishes a fresh
manifest.

### 8.4 Concurrency and the generation window

The generation counter is the only ordering; there are no server
timestamps. Two devices that both write generation *N*: the first commit
wins, and the loser receives `SYNC_CONFLICT` and must rebase. This is
deliberate last-writer-wins at generation granularity — the container
regenerates from local state, so a rebased write loses nothing that matters.
Clients SHOULD follow a read-modify-write cycle: `SYNC_GET`, merge,
`SYNC_PUT` at the next free generation.

The relay retains the most recent 16 generations per account and prunes
older ones on each accepted write. A device that has fallen more than 16
behind can no longer fetch the exact generation it knew, but it can always
fetch the current one and rebase; nothing in the design depends on history
older than the window.

### 8.5 Limits and retention

| Property | Value |
|---|---|
| Blob cap | 524288 octets (matches the §4.7 container budget plus margin) |
| Retained generations | 16 (8 MiB worst case per account) |
| Retention | until account deletion; no TTL |
| Quota | the 16-generation window bounds slot storage at 8 MiB per account; a relay MAY also count it toward the storage quota (§24) |

Deletion of the account removes the slot; the contents are gone by design
and are not recoverable afterwards (§17.3).

### 8.6 The backup container slot

The container envelope stored in the slot is byte-identical to the exported
file (§4.2), including the `SPBC` magic. Key binding follows §4.4: the slot
copy MUST use the seed-derived profile, so the recovery phrase alone unlocks
it. The passphrase-derived profile exists for file export; a
passphrase-protected container MUST NOT be stored in the slot, because a
recovery that holds only the phrase could not open it.

Clients SHOULD refresh the slot after material local changes (contacts,
settings, device changes, manifest epochs) and again on graceful sign-out,
debounced to at most one write per 60 seconds. When storing the container,
the client SHOULD set the envelope's `gen` header label (§4.3, label 7) to
the generation it is about to write, so a fetched copy is self-describing.
A client that never writes
the slot still functions; it simply has no cloud-side recovery.

### 8.7 Fresh-install recovery

This section specifies the recovery flow deferred from §4: a device with
nothing but the phrase and the relay address rejoins the account.

1. The user supplies the 24-word phrase (§4.1) and the relay address of the
   account to recover. The phrase carries no relay hint; clients ask for
   both, and recovery on a different relay yields a different account there
   (the slot is per root and per relay).
2. The client derives the root seed (§4.1), generates a fresh device
   keypair, and `REGISTER`s with a manifest at epoch 1.
3. If the account root has an epoch tombstone (§5.3) at or above the
   offered epoch, `REGISTER` fails with `AUTHORIZATION_FAILED` and a body
   `{0: minimum epoch (uint)}` — the lowest epoch the relay will accept.
   The body is disclosed only after the manifest has verified against the
   account root, so only the phrase holder learns it. The client retries at
   the stated epoch.
4. Registration re-joins the existing account when the root matches (frozen
   behaviour): the relay keeps the account's username even though the fresh
   client did not know it.
5. The client then `SYNC_GET`s the current blob, decrypts it with the
   seed-derived profile (§4.4), validates the header and
   `state_version` (§4.3, §4.6), and restores. Restoration follows §4.6
   exactly; the recovered device ends as a normal active device of the
   recovered account, and it refreshes the slot afterwards so its own
   changes are covered.
6. If the slot is empty (`SYNC_NOT_FOUND`), the blob fails to decrypt, or
   validation fails, the account itself still recovers — identity and
   username come from the root — but without contacts and settings. The
   client proceeds as a fresh device and offers manual container import
   (§4.6). A wrong phrase surfaces as a registration or decryption failure,
   never as silent partial recovery.
7. A deleted account leaves the tombstone in place (§5.3) and takes the
   slot with it. The phrase holder may open a new account under the same
   root at an epoch above the tombstone, on any relay; the old data is
   gone by design.

### 8.8 Security statement

The relay stores only ciphertext, and the seed-derived key means possession
of the phrase is both necessary and sufficient to open the slot. That is
the point of the design: the slot weakens nothing the phrase does not
already weaken, per the frozen recovery-secret clause. Any ACTIVE device of
the account can write the slot, which is within the existing device-trust
model; a compromised device can overwrite the container with junk, and the
16-generation window bounds how much history such a write destroys, but it
cannot be prevented cryptographically without introducing a second trust
root, which this version does not do. Recovery from an exported file
remains available independently. The slot contents authenticate nothing and
are part of no anchor; the frozen anchor set is unchanged.

### 8.9 Conformance vectors

The `spt1_1` vector block MUST gain, from both implementations:

- `SYNC_PUT` at generation 1 and then 2, with the stored generation echoed.
- An idempotent re-put of the current generation.
- A divergent write at the current generation → status 29.
- `SYNC_GET` of the latest, of a specific in-window generation, and of a
  pruned generation → status 30.
- The 16-generation window rolling over (generation 17 discards
generation 1).
- An oversize blob refusal.
- A `REGISTER` tombstone refusal disclosing the minimum epoch, and a
  successful retry at that epoch.
- A seed-profile container round trip through the slot, byte-identical on
  fetch (tying the §4.8 vectors to the wire).

## 9. Primary relay

An account registered on several relays may designate one of them as its
*primary*: the relay the account's owner treats as home. The designation
travels inside the signed profile record (frozen §31) under the
`relay.primary` key, so it inherits everything the profile machinery
already provides — root-signed, sequence-gated, served through profile
fetches and lookup bundles, verifiable by any client without trusting the
serving relay. This section registers the key and defines what the
capability code 3 commits a relay to.

The designation is advisory by design. It binds nothing on the wire: a
letter is still delivered through whatever relay the sender and recipient
share, and no operation consults the designation. What it changes is
client-side preference (§9.2) and what a relay that advertises
`PRIMARY_RELAY` promises (§9.3). Inter-relay routing built on it is
the locator model of the Private Asynchronous Messaging Protocol (PAMP), not this version.

### 9.1 The `relay.primary` key

The key is registered here as a well-known extension key (additive to
the frozen §31.5 registry): the account's preferred relay. The value is
text:

`{server id (96 hex octets)}@{host}[:port]`

- The server id is the designated relay's descriptor server id (frozen
  §7.2): 96 hex octets — the SHA-384 fingerprint of the relay's root
  SPKI, the same value clients pin.
- The host is the relay's DNS host name, as in an address; a
  development relay MAY carry a port suffix.
- The value splits on the first `@`; neither part contains `@`, so the
  split is unambiguous.
- Total length ≤ 512 octets; the value MUST NOT contain C0/C1 control
  characters or the bidirectional characters of frozen §31.4.

A reader that cannot parse the value ignores the designation — it is a
preference, never an anchor, so a malformed value is skipped, not an
error.

The designation is published on the designated relay's profile only: the
account's profile on the relay it names. A profile on any other relay
SHOULD NOT carry the key, so a reader always sees the designation
anchored at the relay it names. Clients may change the designation at any
time by publishing a higher sequence; the key may also be dropped by
publishing a record without it.

### 9.2 Reader behaviour

A client that verifies a contact's profile (frozen §31.2) and finds a
well-formed `relay.primary` records it as that contact's preferred relay.
When the client holds its own account on that relay, it MAY prefer that
address for new conversations and new letters to the contact; when it
does not, or when the designation is absent or malformed, every address
in the contact's entry remains equally usable. The preference is silently
advisory: a failed or slow designated relay never blocks a letter, and
clients MUST fall back to any shared relay.

### 9.3 The `PRIMARY_RELAY` capability (code 3)

A relay advertising capability 3 in its descriptor (§2.2) commits to:

1. Accept the `relay.primary` key on every registered account's profile,
   as if it were a core key of frozen §31.4 — the relay's own extension
   policy (frozen §31.5) does not gate it.
2. Validate the value against the §9.1 syntax and reject the whole record
   on violation, per frozen §31.6.
3. Serve the key in profile fetches and lookup bundles exactly as stored.
4. Never rewrite, filter, or reinterpret the value.

That is the whole of "honours". A relay does not act on the designation
in delivery, queueing, or lookup ordering; the word is honored in the
sense of preserved faithfully. A relay that does not advertise capability
3 treats the key as an ordinary extension key under its frozen §31.5
policy — it may reject it, and clients then re-sign without it (frozen
§31.6), which is the same behaviour they already show for any unsupported
extension key.

### 9.4 Conformance vectors

The `spt1_1` vector block MUST gain, from both implementations:

- A profile record carrying a well-formed `relay.primary` value, signed
  by the fixture root, byte-identical across implementations.
- The rejected forms: a value with no `@`, a non-hex or short server id,
  an over-length value, and a control character — each refused by a
  relay advertising capability 3 under frozen §31.6 rules.
- A reader-side fixture: the parsed server id and host for the accepted
  value (the split on the first `@`, §9.1).

## 10. Metadata padding

Padding hides the exact size of letters and attachments from the relay.
It is a client feature: the relay never decrypts peer content (§12.2),
so padding costs it nothing and carries no capability code. Timing
obfuscation and cover traffic are explicitly out of scope for 1.1.

### 10.1 The bucket ladder

The ladder is defined by exact integer arithmetic, so every
implementation computes the same buckets:

`B0 = 1024;  B(k+1) = ceil(7 * B(k) / 5)`

A sender pads to the smallest bucket greater than or equal to the
unpadded length. Padding stops at 2^24 octets (16 MiB): content at or
above that is sent unpadded, where bucketing hides nothing meaningful.

### 10.2 Letter bodies (content label 13)

The peer-message content (§12.1) gains label 13: the padding, a byte
string of zero octets. Receivers ignore it — the C.5 rule for
unassigned labels already covers it — and it exists only so the
deterministic-CBOR encoding of the content lands on a ladder bucket.

A sender that pads:

1. Encodes the content without label 13 and measures its length `L`.
2. Targets `B`, the smallest bucket ≥ `L`.
3. Adds label 13 with `n` zero octets, where `n` is the value that
   makes the re-encoded content exactly `B` octets. The byte-string
   head grows with `n`, so the sender solves for `n` directly; the rule
   is the final encoded length, never the pad length.

All peer content types are padded the same way, so the message type is
not guessable from size. Senders that predate §10 simply omit label 13.

### 10.3 Attachment last chunks (manifest label 19)

The attachment manifest (§14.4) gains label 19: `padded_size`, a uint,
inside the hashed core. The chunking profile is unchanged — chunk size
and chunk count still derive from the true plaintext size.
`padded_size` is the total the chunks occupy on the wire:

- Absent: the file is unpadded (senders that predate §10, or files
  whose last chunk needs no padding).
- Present: `padded_size ≥ size` and `≤ chunk_count × chunk_size`, and
  the last chunk's padded length — `padded_size − chunk_size ×
  (chunk_count − 1)` — equals the smallest ladder bucket ≥ the true
  tail length, with the ladder capped at the chunk size itself (a last
  chunk never exceeds one chunk).

The last chunk's plaintext is the true tail followed by zero octets up
to the padded length. The chunk associated data (§14.3) binds the
padded plaintext length of each chunk — full chunks bind the chunk
size, the last chunk binds the padded length — so a truncated or
extended chunk still fails authentication. A receiver decrypts the last
chunk under the padded length and truncates it to the true tail
(`size − chunk_size × (chunk_count − 1)`) before reassembly.

The relay observes only ciphertext: full chunks are indistinguishable,
and the last chunk lands on a bucket. File sizes are hidden to within
one ladder step, which is exactly what this version claims — no more.

### 10.4 Conformance vectors

The `spt1_1` vector block MUST gain, from both implementations:

- The ladder itself: the first 32 buckets and the bucket chosen for a
  spread of lengths, identical across implementations.
- A padded peer letter: a TEXT content whose encoding is exactly a
  ladder bucket, sealed and opened byte-identically.
- A padded attachment: a manifest carrying `padded_size`, the sealed
  padded last chunk, and the opened-and-truncated tail.

## 11. Registry debt cleanup

SPT/1.0 froze its registries with a set of assignments that lived in the
reference implementation and in review findings rather than in the document
itself (operation codes, status numbers, and descriptor labels
that the prose used without registering). This section repays that debt and
closes the 1.1 registry work.

### 11.1 Retired codes, formally marked

The following codes are RETIRED. They are never reused; an implementation
MUST treat them as reserved and refuse them deterministically.

| Registry | Code | Retired name | Note |
|---|---|---|---|
| Content type (frozen C.4) | 3 | (retired voice-note type) | superseded by `ATTACHMENT` (type 2, frozen §14.8) |
| Content type (frozen C.4) | 4 | (retired call-key type) | superseded by the call signalling of frozen §16.7 |
| Operation (frozen C.2) | 8 | (retired passkey assertion) | never reused |
| `REGISTER` body label (frozen C.2) | 6, 7 | (retired WebAuthn enrolment bodies) | never reused |

These rows restate retirements the frozen text already makes; they add no
new retirement. Operations 9 (`PROFILE_PUBLISH`) and 10 (`PROFILE_AVATAR`)
are assigned in frozen C.2 and are NOT retired.

### 11.2 The complete 1.1 registry delta

Appendix A of this document is the COMPLETE list of assignments SPT/1.1
adds or changes. An implementation follows the registries, not the prose:
where a prose section and a registry disagree, the registry wins (the
frozen document's own rule, carried into 1.1). Every registry entry cites
the section that defines its semantics.

The 1.1 delta, in full:

- Operation 22 MANIFEST_UPDATE (§5.1); 23 SYNC_PUT (§8.2); 24 SYNC_GET
  (§8.3); 25 QUOTA_GET (§12.2).
- Status 28 MANIFEST_EXPIRED (§6.2); 29 SYNC_CONFLICT; 30 SYNC_NOT_FOUND
  (§8).
- Descriptor label 12 CAPABILITIES (§2.1) and capability codes 1-3.
- Prekey-record label 6 LAST_RESORT flag (§7.1).
- Peer-content label 12 LAST_RESORT (§7.3) and label 13 PADDING (§10.2).
- Attachment manifest label 19 PADDED_SIZE (§10.3).
- Profile key `relay.primary` (§9.1, registered as a well-known §31.5
  extension key in A.8).
- The REGISTER minimum-epoch disclosure body (§8.7) and the sync
  constants (§8: one slot, 16 generations, 524288-octet blob cap).
- The three relay-service shapes of §12 (SUBSCRIBE resume token,
  QUOTA_GET body, RATE_LIMITED body).

### 11.3 Conformance

The spt1_1 vector block carries one case per registered shape above; a
conforming implementation reproduces each byte-identically.

## 12. Additive relay services

Three relay behaviours that need no capability codes and no migration:
clients probe and fall back. None of them changes what a relay stores,
signs, or forwards; a 1.0 relay that ignores them all remains conformant.

### 12.1 Stream resume tokens

A WebSocket stream that drops mid-session (§15.6 of 1.0) reconnects with a
new SUBSCRIBE. Delivery is at-least-once, so nothing is lost — but a
resume token lets the relay recognise the returning session cheaply.

The SUBSCRIBE request body (§15.5 of 1.0) gains one OPTIONAL entry:

- label 0: RESUME_TOKEN, an octet string; the token the relay last issued
  to this device, carried opaquely.

The SUBSCRIBE response body is the 1.0 fetch-response body (`{0: items,
1: prekeys_left}`); it gains one OPTIONAL entry:

- label 2: RESUME_TOKEN, a fresh token the client MAY present on its next
  reconnect.

A relay that supports resume tokens mints one on every successful
SUBSCRIBE: `exp` (4 octets, big-endian Unix seconds, now + 600) followed
by HMAC-SHA-384 over
`"Stillpost SPT/1.1 stream resume" || account_id || device_id || exp`,
keyed with a key derived from the relay's service signing key. The token
is client-opaque: a client stores it and presents it verbatim; it never
parses or validates it.

On a SUBSCRIBE whose presented token verifies (correct HMAC, unexpired,
matching the authenticated account and device), the relay MAY reorder its
backlog push for cheaper resumption. On a token that is absent, expired,
or fails verification, the relay proceeds exactly as if no token had been
presented and MUST NOT return an error: degrade-never-error. The token
confers no authority; it is meaningful only for the device it names, and
possession of one lets an attacker achieve nothing except a stream that
starts marginally faster.

### 12.2 QUOTA_GET (operation 25)

`QUOTA_GET` reports the requesting account's transfer-storage usage
against its quota (§14 of 1.0 defines the quota; a relay with no quota
configured reports it as unlimited).

- Request: an empty control body.
- Response status 0 (OK) with body `{0: used_bytes, 1: quota_bytes}`;
  `used_bytes` is the account's current unexpired attachment storage,
  `quota_bytes` the cap, with 0 meaning unlimited.

The operation is authenticated like every other registered operation and
fails identically when unauthenticated. A relay that does not implement it
answers UNSUPPORTED_OPERATION (the §30.1 rule); clients probe once per
relay and hide their quota display when the probe fails.

### 12.3 retry_after_seconds on RATE_LIMITED

A response with status 19 (RATE_LIMITED) MAY carry a body:

- label 0: RETRY_AFTER_SECONDS, the number of seconds after which the
  same request is likely to succeed.

A relay that can compute a meaningful delay SHOULD include it; a relay
that cannot sends RATE_LIMITED with no body, exactly as in 1.0. A client
that receives the body clamps it to at most 300 seconds before scheduling
its retry and MUST NOT treat the body's absence differently from a
present-but-clamped value.

## 13. DNS relay discovery

Module SPT-013. The identity of a Stillpost account is its address
(`user@host`), and the host in that address has so far had to be the
relay's own network host. This section decouples the two with a DNS
record, so a relay can move, scale, or hide behind a different name
while addresses stay stable — and so an operator who is handed an
endpoint URL learns which address domain it serves.

Discovery is a locator service with an identity hint, nothing more. DNS
is untrusted routing: every fact a record asserts is re-verified against
the root-signed descriptor, and the fingerprint ceremony of the frozen
specification (§31.5) remains the only trust anchor. No capability code
is assigned; a client that does not implement discovery behaves exactly
as in 1.0.

### 13.1 The two records

Discovery is two-way. Both records live under the underscore name
`_spt1.` prefixed to the host they describe, as TXT, and their values
are space-separated `key=value` pairs:

- **Forward** (on the IDENTITY host — the domain in addresses):
  `_spt1.<identity-host>  TXT  "v=spt1 root=<hex> endpoint=<origin>"`
  It says: the relay serving this address domain is reachable at the
  given origin.
- **Reverse** (on the ENDPOINT host — where the relay actually runs):
  `_spt1.<endpoint-host>  TXT  "v=spt1 root=<hex> serves=<identity-host>
  [label=<display name>]"`
  It says: this endpoint serves addresses in the given identity domain.

The keys:

- `v=spt1` — the protocol gate. A record whose first pair is not
  `v=spt1` is ignored entirely.
- `root=` — the relay's root-key fingerprint, 96 lowercase hex octets
  (the descriptor's server id, §2 of the frozen specification). Both
  records carry it, and it is what makes the record an identity hint
  rather than a blind redirect.
- `endpoint=` — an HTTPS origin (`https://host[:port]`), present only in
  the forward record.
- `serves=` — an identity host name (letters, digits, hyphens, dots; no
  scheme, no port), present only in the reverse record.
- `label=` — an optional display name, at most 64 characters, present
  only in the reverse record. A client shows it only after the
  descriptor's server id has matched `root=`; a spoofed label never
  reaches the user unverified. Characters are printable ASCII
  (0x21–0x7E) only: any other character makes the record malformed and
  ignored, so implementations never disagree about Unicode. The scheme
  of `endpoint=` is compared ASCII case-insensitively for the same
  reason — a non-ASCII look-alike (`httpſ`, a fullwidth `ｈ`) is not
  `https`.

A record carrying both `endpoint=` and `serves=` is malformed and
ignored, as is a record with any malformed pair (unknown keys are
ignored; known keys with malformed values make the whole record
ignored). Among several valid records the client takes the first in the
answer; the answer's TXT strings are concatenated per record before
parsing.

### 13.2 The lookup walk

When a client is given a host `H` to add as a relay, it queries
`_spt1.H` (TXT), then:

1. **No usable record** — H is treated as in 1.0: it is both identity
   host and endpoint. This is the fallback for every 1.0 relay and for
   every failure below; discovery is purely additive.
2. **A forward record** — H is an identity host. The client connects at
   the record's `endpoint=` and keeps H as the address domain; addresses
   remain `user@H`. It then queries the reverse record at the endpoint
   host and requires agreement: the reverse `serves=` is H and the
   reverse `root=` equals the forward `root=`.
3. **A reverse record** — H is an endpoint host. The client connects at
   H directly, and the record's `serves=` becomes the address domain:
   accounts created there are `user@<serves>`, never
   `user@H`. It then queries the forward record at the `serves=` host
   and requires the same agreement in the other direction. Here the
   forward record is REQUIRED, not merely checked when present: it is the
   identity domain's own statement that this endpoint is theirs, and
   without it anyone could publish a reverse record claiming to serve a
   domain they do not control. A missing, unparseable or non-matching
   forward record refuses the discovered connection exactly like a
   disagreement (step 4). (In step 2 the reverse record is the endpoint
   operator's consent and its absence is tolerated: the identity-domain
   owner is entitled to point their own domain anywhere, and the
   descriptor and fingerprint checks below still apply.)
4. **Disagreement** — if both records are present and disagree (on the
   host pair or on `root=`), the client refuses the discovered
   connection with a clear error rather than falling back silently:
   incoherent records are a misconfiguration at best.

In every discovered case the client then fetches the descriptor from
the endpoint and requires:

- the descriptor's server id equals `root=` from the record(s); and
- the descriptor's `base_url` equals the identity host.

Either mismatch refuses the relay with a clear error. The user-facing
fingerprint ceremony afterwards is unchanged — DNS has made the wrong
relay refuse earlier and louder, not replaced the anchor.

Lookups ride the platform's usual resolver; a web client, which has no
raw DNS, resolves over DNS-over-HTTPS (a public JSON resolver is a
valid means — it is untrusted routing exactly like the OS resolver).
Results are cached for the DNS TTL, clamped client-side to between
60 seconds and one hour.

### 13.3 Out of scope for 1.1

Root-key rotation grace (a list of acceptable `root=` values), multiple
endpoints per identity, and re-resolution on the descriptor-refresh
cadence are material for the Private Asynchronous Messaging Protocol (PAMP), not this version. SVCB/HTTPS records (RFC 9460) are the
carrier a future version may adopt — native port, ALPN, and ECH hints
in a structured record — with the fingerprint in a service parameter;
nothing in this section constrains that migration, and TXT remains
valid alongside it. Clients MAY validate DNSSEC when their platform
offers it; MUST NOT require it.

### 13.4 Conformance

The spt1_1 vector block carries the discovery parse cases: a forward
record, a reverse record, and the malformed forms (missing version,
bad `root=`, both roles present, malformed endpoint), each with the
exact parse outcome. The wire has no vectors — DNS is environment.

## 14. Read state in the device mirror

SPT/1 §15.9 (frozen) defines the device mirror and lists read state among the
facts it carries. It does not say how a device that has just joined, or has
been offline, learns how far the account has already read. Without that, a
backfill (§15.9's `sync-req` answer) delivers letters the account read long
ago and the new device shows every conversation as unread. This section adds
to the mirror body; it changes nothing the frozen text defines, and a device
that ignores it is unaffected.

### 14.1 The read watermark

A conversation's **read watermark** is a Unix time: letters in it at or before
that time have been read on some device of the account. It only moves forward.
A device that has no watermark for a conversation derives one: the time of its
last letter when nothing is unread, otherwise one second before the oldest
unread letter.

### 14.2 The `reads` field

A mirror body of kind `read` MAY carry, besides the frozen `conv` and `at`, a
`reads` array of `{ "conv": <contact account id>, "at": <watermark> }` objects,
so one mirror can carry the watermarks of many conversations. A sender SHOULD
put at most 100 entries in one mirror. A receiver that does not know `reads`
ignores it.

### 14.3 Receiver behaviour

For each entry, a receiver raises its watermark for that conversation to
`max(own, at)` and then recounts unread letters as those from the other party
newer than the watermark. The recount, not the arrival order, decides the
result: letters that arrive after the watermark, and a watermark that arrives
after the letters, MUST give the same unread count. Letters of the account's
own at or before the watermark may be marked read.

### 14.4 When a device sends watermarks

A device SHOULD send its watermarks (a) after the message batches when it
answers a `sync-req`, (b) unprompted when it starts syncing, and (c)
periodically while it is online, skipping a send when nothing changed since the
last one. Mirrors are never retried (§15.9), so (b) and (c) are what recover a
read event a sibling missed. Because watermarks only move forward and a receiver
keeps the larger, repeating them is harmless. A device SHOULD also send the
single-conversation form whenever its own watermark advances, including when
no unread badge was ever raised.

### 14.5 Security statement

A mirror is sealed to the account's own devices like any peer message, so the
relay learns nothing new. A malicious sibling cannot be told apart from a
legitimate one and could only mark letters read, which every sibling may
already do.

### 14.6 Conformance

This section defines no bytes of its own: the mirror body is JSON (frozen
§15.9) and sits outside the CBOR conformance vectors, so no CBOR
vector applies and conformance is behavioural:
two receivers given the same letters and the same watermark in opposite orders
MUST reach the same unread count, and a receiver that has never heard of
`reads` MUST behave exactly as before.

## Appendix A — Normative registries (SPT/1.1 additions)

Every entry here is frozen with its section.

### A.1 Capability codes (descriptor label 12)

| Code | Name | Status |
|---|---|---|
| 1 | `ACCOUNT_SYNC` | Reserved in frozen C.6; assigned by §2 |
| 2 | `DEVICE_REVOCATION` | Frozen |
| 3 | `PRIMARY_RELAY` | Frozen |
| ≥4 | (unassigned) | — |

### A.2 Backup container constants (§4)

| Constant | Value |
|---|---|
| Magic | `SPBC` (4 ASCII octets) |
| Container format version | 1 |
| Key profiles | 1 = seed-derived, 2 = passphrase-derived |
| KDF identifiers | 1 = Argon2id, 2 = HKDF-SHA-256 |
| AEAD identifier | 1 = AES-256-GCM |
| Salt length | 16 octets |
| Nonce length | 12 octets |
| Argon2id parameters (passphrase profile) | m = 65536 KiB, t = 3, p = 1, output 32 octets |
| Phrase words | 24 (256-bit entropy + 8-bit checksum) |
| Size cap | 512 KiB |

### A.3 Recovery-phrase wordlist (§4.1)

- List: BIP-39 English, 2048 words, vendored at
  `src/wordlist/bip39_english.txt` in the protocol repository (MIT per the
  BIP 39 document; credit the Bitcoin BIP-39 authors).
- Fixture phrase for entropy `0xAB`-repeated-32 (pinned conformance
  constant, both implementations): `produce front turtle firm rival still
  push install produce front turtle firm rival still push install produce
  front turtle firm rival still push infant`.

### A.4 Reserved registries

None remain open. The stream-resume labels and `QUOTA_GET` (op 25;
renumbered from 23 when §8 claimed op 23 for `SYNC_PUT`) are registered in
A.10. Codes are never reused.

### A.5 Revocation and refresh registries (§5, §6)

| Registry | Entry | Value |
|---|---|---|
| Operation (additive to frozen C.2) | 22 | `MANIFEST_UPDATE` — request `0` array of manifest COSE (one per device, same epoch); response `0` dropped (uint, queued envelopes discarded on this relay) |
| Status code (additive to frozen C.3, which ends at 27) | 28 | `MANIFEST_EXPIRED` — the account's manifest has lapsed; `MANIFEST_UPDATE` is always accepted, `SEND`, prekey uploads and stream subscriptions are refused, every other authenticated operation MAY be (§6.2) |
| Validity bound (§6.4) | — | a `MANIFEST_UPDATE` manifest's validity interval may not exceed 30 days, and must be non-empty |
| Rate constant (§7.2) | — | 30 last-resort offers per hour per target device, 100 per last-resort prekey |

### A.6 Last-resort labels (§7)

| Registry | Label | Meaning |
|---|---|---|
| Prekey record (additive to the frozen prekey-record COSE labels 0–5) | 6 | last-resort flag (uint; absent/0 = ordinary one-time prekey, 1 = last-resort prekey) |
| `LOOKUP` device entry (additive to frozen C.2 op 2 device-entry labels 0–5) | 6 | the offered prekey is the last-resort prekey (uint 1; absent = ordinary one-time prekey) |
| Peer message (additive to frozen C.5, labels 0–11) | 12 | last-resort disclosure (uint 1 = sealed to the recipient's flagged last-resort prekey) |

Lifecycle constants: the device rotates after 24 hours; the relay stops
offering the key after 100 offers or 30 offers in any hour (§7.2, §7.4);
a flagged record's validity may not exceed the one-time prekey maximum.

### A.7 Sync registries (§8)

| Registry | Entry | Value |
|---|---|---|
| Operation (additive to frozen C.2) | 23 | `SYNC_PUT` — request `0` generation (uint ≥ 1), `1` blob (bytes ≤ 524288); response `0` stored generation (uint) |
| Operation (additive to frozen C.2) | 24 | `SYNC_GET` — request `0` generation (uint, optional); response `0` generation (uint), `1` blob (bytes) |
| Status code (additive to frozen C.3, which ends at 27; 28 is §5's `MANIFEST_EXPIRED`) | 29 | `SYNC_CONFLICT` — a write at or below the current generation with different bytes (§8.2) |
| Status code (additive) | 30 | `SYNC_NOT_FOUND` — empty slot or requested generation outside the retained window (§8.3) |
| `REGISTER` failure body (§8.7) | 0 | minimum acceptable manifest epoch (uint); disclosed only after the manifest verifies against the account root |
| Constants (§8) | — | blob cap 524288 octets; retained generations 16; generation at most 2^32 − 1 and at most 16 above the stored highest (`INVALID_ENVELOPE` otherwise); retention until account deletion; `SYNC_PUT` on the send rate limit, `SYNC_GET` on the control rate limit; §6.2 expiry gate applies |

Codes are never reused. A future blob format for the slot registers here
before any client may send it (§8.1).

### A.8 Profile key registry (§9)

Additive to the frozen §31.5 registered extension keys:

| Key | Meaning | Value syntax |
|---|---|---|
| `relay.primary` | The account's preferred relay (§9) | `{server id (96 hex octets)}@{host}[:port]`, ≤ 512 octets, first-`@` split |

A relay advertising capability 3 (`PRIMARY_RELAY`, A.1) MUST accept and
validate this key as §9.3 states; other relays treat it under their frozen
§31.5 policy. The key is advisory and binds nothing on the wire (§9).

### A.9 Padding registry (§10)

Additive registries for metadata padding:

| Registry | Entry | Meaning |
|---|---|---|
| Peer-message label (C.5) | 13 | Padding octets: a byte string of zero octets, sized so the encoded content lands on a ladder bucket (§10.2). Receivers ignore it. |
| Attachment manifest label | 19 | `padded_size`: the total the chunks occupy on the wire (§10.3). Absent = unpadded. Part of the hashed manifest core. |

Ladder: `B0 = 1024; B(k+1) = ceil(7·B(k)/5)`; padding stops at 2^24
octets for letters and at the chunk size for attachment last chunks.

### A.10 Relay services (§12)

| Registry | Entry | Meaning |
|---|---|---|
| Operation | 25 | `QUOTA_GET`: report the account's transfer-storage usage and quota (§12.2). |
| SUBSCRIBE request body label | 0 | `resume_token`, opaque octet string presented on reconnect (§12.1). Optional. |
| SUBSCRIBE response body label | 2 | `resume_token`, opaque octet string to present on the next reconnect (§12.1). Optional; labels 0-1 are the fetch-response pair. |
| RATE_LIMITED body label | 0 | `retry_after_seconds` (§12.3). Optional; clients clamp to ≤ 300 s. |

The resume token's minting (HMAC construction, 600-second TTL) is
relay-internal; clients treat the token as opaque.

### A.11 DNS discovery (§13)

| Registry | Entry | Meaning |
|---|---|---|
| DNS TXT name | `_spt1.<identity-host>` | The forward record: `v=spt1 root=<hex> endpoint=<origin>` (§13.1). |
| DNS TXT name | `_spt1.<endpoint-host>` | The reverse record: `v=spt1 root=<hex> serves=<identity-host> [label=<name>]` (§13.1). |

No capability code: discovery is additive and its absence is the 1.0
behaviour. The records are published in the operator's DNS zone; the
relay never reads or serves them.
