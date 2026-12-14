---
title: "Private Asynchronous Messaging Protocol (PAMP): Security Properties and Formal Verification"
abbrev: "PAMP Properties"
docname: draft-malakar-pamp-properties-00
category: info
submissiontype: independent
ipr: trust200902
area: "Applications and Real-Time"
workgroup: "Independent Submission"
keyword:
  - messaging
  - post-quantum
  - metadata
  - formal-verification
date: 2026-12-13
author:
    name: Rajdeep Malakar
    organization: Stillpost
    email: "raj@stillpost.dev"
normative:
  RFC8949:
informative:
  I-D.irtf-cfrg-hybrid-kems:
  RFC3552:
  RFC6973:
  RFC7942:
  RFC9420:
  RFC9605:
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
  SP800-227:
    title: "Recommendations for Key-Encapsulation Mechanisms"
    author:
      - org: NIST
    date: 2025-09
    seriesinfo:
      NIST: "SP 800-227"
--- abstract

This document is the normative catalogue of the security properties of
the Private Asynchronous Messaging Protocol (PAMP). Every property used
anywhere in the PAMP document set is defined here exactly once, with a
precise statement, the adversary class it addresses, the proof tool, the
named artifact, and the honest limits of the claim. The document also
defines the composite adversaries the proofs are expected to use, the
verification program that turns properties into evidence, and what a
proof here does and does not mean. At the time of this draft every row
is "target" status: the statement exists, and no artifact that
establishes it does.

--- middle

# Introduction

The architecture document names forty-five security properties in its
catalogue. This document is their home. A property ID cited anywhere in
the PAMP document set resolves to a statement here, and nowhere else.

Three rules govern this catalogue:

1. A row is "proved" only when the named artifact exists and passes in
   CI. Until then it is "target" and every public statement of it MUST
   say so.
2. Every statement names its limit. A property that holds only
   against some adversaries, or only up to a stated bound, says exactly
   that.
3. Properties never move. IDs are stable once published; a weakened or
   narrowed property takes a new ID and the old one is retired with a
   note, never silently rewritten.

This is a companion document. It does not define protocol behaviour; it
defines what the protocol is expected to survive. The architecture
document holds the threat model, the adversary classes A1-A12 and the
composite postures M1-M4 (its threat model section); the relay, locator, core, rooms, devices,
shaping and bearer documents carry the machinery that makes each
statement true.

## Requirements language

{::boilerplate bcp14-tagged}

# Assumptions

Every statement in this document is made under the following
assumptions. A proof that drops one of them MUST say so in its header.

- H1. The AEAD (authenticated encryption with associated data) and the
  KDF (key derivation function) are key-unique: no two distinct honest calls use the
  same key and nonce.
- H2. The hybrid combiner is a dual-PRF (pseudorandom function): the
  output is pseudorandom if at least one input secret is unknown.
- H2b. ML-KEM-1024 is ciphertext-binding: its shared secret binds the
  ciphertext, which is why the combiner, like X-Wing, may omit the ML-KEM
  ciphertext from its input.
- H3. Signature schemes are EUF-CMA (existentially unforgeable under
  chosen-message attack) under the stated key, and ML-DSA
  {{FIPS204}} keys are never reused across roles.
- H4. Hash functions are collision resistant for the lengths used
  (SHA-512, and SHA3-256 or BLAKE3-256 where profiled).
- H5. The adversary controls the network fully (Dolev-Yao, plus
  corruption oracles as stated per property), and at most `c` devices
  are corrupted unless the statement says "any". (`t` is reserved for
  the custody threshold.)
- H6. Time in symbolic models is a counter passed to a `Tick` action,
  not a clock. Lease and TTL statements quantify over the counter.
  ML-KEM {{FIPS203}} and the other primitives are assumed perfect in
  symbolic models; the computational statements in this document cover
  the combiner and the AEAD chain, not the primitives.

# The catalogue

Every row is "target" in this revision. An artifact path names where
the artifact will live; most do not exist yet.

| ID | Property | Adversary | Method | Artifact |
|---|---|---|---|---|
| CONF-1 | Message and attachment confidentiality | A1-A3, A5, A12 | Tamarin, CryptoVerif | `tamarin/core-confidentiality` |
| CONF-2 | PQ confidentiality if either half holds | A10 | CryptoVerif, Tamarin with break oracle | `cryptoverif/hybrid-combiner` |
| FS-1 | Forward secrecy | A6-A8 | Tamarin | `tamarin/ratchet-fs` |
| PCS-1 | Healing after k rekey rounds, no live peer required | A8 | Tamarin, game | `tamarin/ratchet-pcs` |
| AUTH-1 | In-session authenticity | A2-A4 | Tamarin, CryptoVerif | `tamarin/auth` |
| AUTH-2 | Key-compromise impersonation resistance | A8 | Tamarin | `tamarin/auth` |
| DENY-1 | 1:1 deniability | A4 | EasyCrypt game | `easycrypt/deniability` |
| DENY-2 | Room deniability under the MAC-only profile, with its stated cost | A4 | Tamarin, EasyCrypt | `tamarin/rooms-deny` |
| META-1 | Sealed sender | A3, A5 | Tamarin equivalence | `tamarin/metadata` |
| META-2 | Hidden room membership (size is not hidden when a room is small) | A3, A5, A9 | Tamarin equivalence | `tamarin/rooms-metadata` |
| META-3 | Shaping bucket independence | A1, A9 | exhaustive property test | `shaping/bucket_independence` |
| META-4 | Contact graph not disclosed | A3, A9 | Tamarin, model | `tamarin/metadata` |
| ID-1 | Locator binds to root and roster | A3 | Tamarin | `tamarin/identity` |
| ID-2 | Key transparency detects equivocation | A3 | Tamarin, log model | `tamarin/keytransparency` |
| ID-3 | Locator takeover needs the phrase or survives the veto window | A3, A6 | Tamarin | `tamarin/identity` |
| DEV-1 | Revoked device is cut off | A6, A7 | Tamarin | `tamarin/devices` |
| DEV-2 | Root key absent from devices | A6, A8 | code invariant | `invariants/root_absent` |
| DEV-3 | Expired lease removes authority | A6 | Tamarin | `tamarin/lease` |
| SYNC-1 | Sync blob secrecy and rollback detection | A12, A3 | Tamarin | `tamarin/sync` |
| SEARCH-1 | Search never leaves the device | A3, A8 | code invariant | `invariants/search_local` |
| ABUSE-1 | Abuse reports are deniable | A4 | game-based | `games/abuse_report` |
| PAIR-1 | Pairing authenticity | A2, A3 | Tamarin | `tamarin/pairing` |
| PAIR-2 | PSK single use and mixed into the schedule | A2 | Tamarin | `tamarin/pairing` |
| ROOM-1 | Room security under the PAMP profile | A3-A5 | cite MLS analyses, profile model | `tamarin/rooms` |
| CALL-1 | Media confidentiality and key separation | A1-A4 | media-frame AEAD and MAC model, key-separation game; SFrame {{RFC9605}} analyses for the interop profile | `calls/media-keys` |
| ROOM-2 | No split brain under DS takeover | A5 | Tamarin, state machine | `tamarin/rooms-takeover` |
| ROOM-3 | Bounded authenticity: authorship equals readership | A4 | Tamarin | `tamarin/rooms` |
| ROOM-4 | Automatic post-compromise recovery for group state | A8 | Tamarin, state machine | `tamarin/rooms-pcs` |
| REPL-1 | Replay rejected without a clock | A2 | Tamarin | `tamarin/replay` |
| AVAIL-1 | Delivery with two homes | A3 | state machine | `state/delivery` |
| AVAIL-2 | Silent loss and ack equivocation are attributable to a home | A3 | state machine | `state/delivery` |
| CENS-1 | Blocking resistance | A2, A11 | empirical | report |
| IMPL-1 | Memory safety, constant time, fuzzing | A8 | CI evidence | CI |
| IMPL-2 | Independent implementations agree | all | differential test | CI |
| IMPL-3 | Reproducible builds with published attestations | A11, A8 | CI evidence | CI |
| SEIZ-1 | A fully exposed intermediary's state yields no account linkage: the dump holds only values already served to it | A3, A11 | state-inventory model, Tamarin | `state/seizure` |
| DELAY-1 | Malicious withholding and delay are attributable from signed ack sequences and time buckets | A3 | state machine | `state/delivery` |
| CANARY-1 | Compelled disclosure is visible: the canary is normative, pinned and checked, and silence triggers loud refusal and migration | A11 | state machine | `state/canary` |
| PROBE-1 | Honest-home behaviour is client-observable: capability enforcement, sequence monotonicity and log consistency are probeable | A3 | test suite | `state/probes` |
| CUST-1 | A shard alone is information-theoretically empty; the assembled secret exists only inside a stated window | A6, A7, A11 | model, invariant | `state/custody` |
| CUST-2 | Seizure of fewer than t home custodians cannot forge a receipt, a disclosure or a canary, and the gap is visible per CANARY-1 | A11 | state machine | `state/custody` |
| PERF-1 | Inbox load: first-message render after a fetch is O(1) in session state (lazy verification) | none (resource) | benchmark, CI | `perf/inbox-load` |
| PERF-2 | Locator catch-up is amortized O(1) via witness-signed checkpoints | A3 | benchmark + log model | `perf/kt-catchup` |
| PERF-3 | N composite receipts: Ed448 halves batch-verified below N single verifications, ML-DSA-87 halves individually, with fallback | A3 | benchmark + batch soundness | `perf/batch-verify` |
| PERF-4 | A fragmented envelope survives the loss of any n-k erasure symbols | A2 | test | `perf/bearer-loss` |

# Formal statements

Notation. `k` = long-term key, `ek`/`dk` = ephemeral key pair, `st` =
session state, `st_i` = state at step i, `M` = message, `=` is
equality, `!=` is inequality. "Trace" means one execution of the
protocol model. `Reveal(x)` means the adversary learns x. Each
statement names the adversary class, the tool, the artifact in the
proof tree, and its honest limit where one exists. Where a statement binds
an encoded structure, the binding is over its deterministic CBOR
{{RFC8949}} encoding.

## Confidentiality

**CONF-1 (message and attachment confidentiality).** For every trace,
every honest device `d` of account `A`, every message `M` that `d`
seals for account `B`, and every recipient device `e` of `B` that is
not revealed: if `Reveal(st_d)` and `Reveal(st_e)` are both false at the
time of sealing, then the adversary never learns plaintext(M), except
by `Reveal` of the account root key.
Adversary: A1-A3, A5, A12. Tool: Tamarin (secrecy lemma), CryptoVerif
(IND-CPA of the AEAD chain).
Artifact: `tamarin/core-confidentiality`, lemma `message_secrecy`.

**CONF-2 (post-quantum confidentiality).** Model the classical half as
broken by an oracle `BreakClassical` that reveals every X448 secret but
no ML-KEM secret, and symmetrically a `BreakPQ` oracle. For every trace
in which at most one of the two oracles is used, at any time, the
statement of CONF-1 still holds. An adversary that stores a ciphertext
and later uses both oracles is outside this statement.
Adversary: A10. Tool: CryptoVerif for the combiner, Tamarin for the
protocol with each oracle.
Artifact: `cryptoverif/hybrid-combiner`, `tamarin/core-pq`.
Dependency: assumptions H2 and H2b. The core document's combiner is a dual-PRF
combiner in the sense of SP 800-227 {{SP800-227}} and the CFRG
hybrid-KEM framework {{I-D.irtf-cfrg-hybrid-kems}}, shaped like X-Wing,
and no published analysis covers that instance; until the CONF-2 artifact
establishes the dual-PRF property for it, CONF-2 rests on H2.

**SYNC-1 (sync blob).** The adversary learns the plaintext of a sync
blob only by revealing a device that holds the current sync key, or the
root key. Serving a stale blob is detected: the client accepts blob n
only with a monotone counter and a signature from a current roster
device, so a relay that replays blob n-1 produces an observable reject.
Adversary: A12, A3. Tool: Tamarin, secrecy plus a `Reject` action on
rollback.
Artifact: `tamarin/sync`, lemmas `blob_secrecy`, `no_rollback`.

## Forward secrecy and healing

**FS-1 (forward secrecy).** Let `st_i` be the state of a session at
step i. For every trace, if the adversary reveals `st_i` at step i, then
for every message sealed at step j < i in the same session the adversary
does not learn the plaintext, provided no earlier state was revealed.
Adversary: A6-A8. Tool: Tamarin, `Reveal` restricted to one time point.
Artifact: `tamarin/ratchet-fs`, lemma `forward_secrecy`.

**PCS-1 (post-compromise security).** For every trace, if the adversary
reveals `st_i` at step i and performs no further reveal, then the
adversary cannot decrypt any message sealed after the k-th rekey round
that completes after step i. The statement is bounded: healing is claimed after k
rounds, not after one message. A round completes when the
encapsulation answering a rekey offer has been processed by the offering
side; offers wait in mailboxes, so no simultaneous liveness is required
at any point. The only non-healing case is a peer that never fetches
again, and the property does not claim that it does.
Adversary: A8. Tool: Tamarin, plus a game-based argument for the hybrid
rekey in CryptoVerif.
Artifact: `tamarin/ratchet-pcs`, lemma `healing_after_k_rounds`.

## Authentication

**AUTH-1 (in-session authenticity).** For every trace and every
message accepted by an honest device `e` as coming from device `d` in
session `S`, there is an earlier action by `d` that sealed exactly that
plaintext in `S`, unless `d` is revealed.
Adversary: A2-A4. Tool: Tamarin (agreement), CryptoVerif for the MAC.
Artifact: `tamarin/auth`, lemma `injective_agreement`.

**AUTH-2 (key-compromise impersonation resistance).** Revealing the
long-term keys of device `e` does not let the adversary impersonate
another honest device `d` to `e` in a session that `e` and `d` have
already established, for messages sealed after the session's first
completed rekey, or in a session with a non-zero pairing PSK: a message
that `e` accepts as coming from `d` in that session was sealed by `d`,
unless `d` or the session state of `e` was revealed. Before the first
rekey of an unpaired session, the chain derives from `ss_intro` alone,
which `e`'s intro key opens, so the statement does not cover that span.
The statement does not cover a new session that the adversary opens to
`e` in `d`'s name; how the initiator of a session is authenticated is
AUTH-1's concern.
Adversary: A8. Tool: Tamarin.
Artifact: `tamarin/auth`, lemma `kci_resistance`.

**ID-1 (identity binding).** For every trace, if an honest client
accepts a locator record for account `A` with device set `D`, then
`A`'s root key signed that record and each key in `D` is delegated by a
root-signed roster version; no record is accepted with a key that is
not in a roster the client has seen.
Adversary: A3. Tool: Tamarin.
Artifact: `tamarin/identity`, lemma `locator_binding`.

## Pairing

**PAIR-1 (pairing authenticity).** If an honest device `n` completes
pairing with an out-of-band code `C` shown by an honest device `d`,
then the keys `n` adopts belong to `d`'s account, and no third party
learns the pairing PSK, unless the code was captured (shoulder-surf,
camera) before use.
Adversary: A2, A3. Tool: Tamarin, with an explicit `CodeLeak` action.
Artifact: `tamarin/pairing`, lemma `pairing_agreement`.

**PAIR-2 (PSK single use).** For every trace, a pairing PSK is used in
at most one key schedule, and after the first completed rekey the
session key does not depend on the PSK alone: `K_i` for i > 0 is a
function of at least one KEM secret.
Adversary: A2. Tool: Tamarin (linear facts for single use).
Artifact: `tamarin/pairing`, lemma `psk_single_use`.

## Metadata

**META-1 (sealed sender).** Observational equivalence: for two runs
that differ only in which honest device of the same account sends a
message to the same mailbox, the adversary's view of all relay-visible
bytes is identical. The recipient mailbox token, size bucket and time
bucket are equal in both runs by construction.
Adversary: A3, A5. Tool: Tamarin `equivalence` (diff terms), or ProVerif
`choice`.
Artifact: `tamarin/metadata`, lemma `sender_blindness`.

**META-2 (hidden membership).** For two rooms with different member
sets whose sizes fall in the same size bucket and whose delivery
patterns are the same (as shaped), the relay's view of the bytes it
carries is identical up to the shaping profile. Membership is not
derivable from mailbox tokens: tokens are per (room, epoch, device) and
unlinkable. Size is hidden only to the bucket; in a small room the
fetch count gives it away, as the rooms document states.
Adversary: A3, A5, A9. Tool: Tamarin equivalence, plus a counting
argument for the traffic shape.
Artifact: `tamarin/rooms-metadata`, lemma `membership_blindness`.
Honest limit: an adversary that sees all bearer links (A9) can count
deliveries. The statement is about the bytes the relay must see, not
about a global observer.

**META-3 (shaping).** For every message and every shaping profile `P`,
the size class depends only on the padded length class of the envelope,
and the time class only on `P` and the client's send schedule: two
plaintexts whose padded envelopes fall in the same size class are
indistinguishable by size. Formally: the map from plaintext to the
observable sequence is constant on each bucket class. A simulation over the profile tables checks this
for the shipped constants.
Adversary: A1, A9. Tool: property test, exhaustive over bucket
boundaries; not a crypto proof.
Artifact: `shaping/bucket_independence`.

**META-4 (contact graph).** No relay, log operator or bearer learns the
contact set of an account beyond what delivery requires: the session
mailbox tokens it stores, which are keyed by session secrets and
unlinkable to the account; the account's intro mailbox, which reveals
that someone holding a contact code wrote, not who; and the locator
record, which lists devices and not contacts.
Adversary: A3, A9. Tool: model argument in the architecture document
plus a Tamarin equivalence for the record content.
Artifact: `tamarin/metadata`, lemma `no_contact_disclosure`.

**SEARCH-1 (local search).** No query, token or index byte leaves the
device: the index key is derived from the device key, postings are
HMAC-masked and AEAD-encrypted, and the invariant is checked in CI by
asserting that no network write path touches the index.
Adversary: A3, A8. Tool: implementation invariant, not a proof.
Artifact: `invariants/search_local`.

## Identity and transparency

**ID-2 (key transparency).** If an honest client accepts a locator
record with a KT proof, then the record is in the log at the stated
version; if the log operator shows two different roots for the same
tree size to two honest clients, then at least one auditor or gossip
exchange detects it before both clients accept, unless f+1 or more of
the 3f+1 witnesses collude (a checkpoint needs 2f+1 witness signatures,
as the locator document specifies).
Adversary: A3. Tool: Tamarin plus a Merkle-style consistency proof
model.
Artifact: `tamarin/keytransparency`, lemmas `inclusion_sound`,
`equivocation_detected`.

**ID-3 (locator takeover).** For every trace where a locator update is
accepted that its owner did not make, either the adversary used the
recovery phrase (root-signed update), or the update was signed by a
device the owner does not control, was staged, and no live device
vetoed it before the veto window elapsed, or a live device vetoed it and
the veto was ignored (which the log makes visible). A staged update
(effective time in the future) is visible to contacts through the
key-transparency log before it takes effect.
Adversary: A3, A6. Tool: log model in Tamarin plus the consistency
proof of ID-2.
Artifact: `tamarin/identity`, lemma `takeover_needs_phrase`.

## Deniability

**DENY-1 (1:1 deniability).** There exists a simulator `Sim` that, given
only the public transcript and the recipient's long-term key, produces a
transcript indistinguishable to any judge that holds both parties'
long-term keys but not the ephemeral state. Equivalently: the recipient
can forge the transcript.
Adversary: A4 (a judge who is one of the two parties). Tool: game-based
proof, written in EasyCrypt.
Artifact: `easycrypt/deniability`, theorem `deniable_1to1`.
Note: deniability depends on per-message authentication being a MAC
under a key both parties hold, not a signature. Every signature added
to a message destroys this.

**DENY-2 (room deniability, MAC-only MLS profile).** Under the MAC-only
profile, for every accepted message in a room, any member of that room
can produce a valid transcript without the sender's participation. The
cost is stated: a member can also forge a message attributed to another
member, and the protocol does not prevent it.
Adversary: A4. Tool: Tamarin for the forgery capability, EasyCrypt for
the simulation.
Artifact: `tamarin/rooms-deny`, `easycrypt/deniability-rooms`.
Gate: this is the named research risk of the profile. If the model
shows that in-room forgery also breaks ROOM-1, the choice is explicit:
accept weaker in-room authenticity, or fall back to the signed MLS
profile {{RFC9420}} and give up DENY-2. The spec presents both and the
clients expose the choice at room creation.

**ROOM-3 (bounded authenticity).** In a bounded-mode room, for every
message, the set of principals who could have produced its
authenticator is exactly the set of members who can read it: a member
who joins in a later epoch cannot forge history that predates its join,
and a removed member's forgery power never exceeds its read power.
Deniability is unchanged.
Adversary: A4. Tool: Tamarin.
Artifact: `tamarin/rooms`, lemma `authorship_equals_readership`.

**ABUSE-1 (deniable abuse reporting).** For every trace, a report (the
reported envelope plus a franking tag) is acceptable to the reported
device exactly when the tag verifies under a franking key that both
endpoints of the session can derive. Any principal who could read the
message can therefore produce a valid report, so the report attributes
nothing beyond what reading the message already implies, and no third
party learns the content.
Adversary: A4. Tool: game-based proof.
Artifact: `games/abuse_report`.

## Rooms and calls

**ROOM-1 (room security under the PAMP profile).** The epoch tree keeps
the logarithmic update structure of MLS {{RFC9420}}, so the analyses of
that structure carry over for the parts the two share. The claim is
those analyses plus a model of the deltas: hybrid KEM node key pairs,
KEM path wraps, the two commit authenticators, automatic self-updates
and shaped tree storage. In the MLS interop profile, the
claim is the MLS analyses for MLS members of a bridged room.
Adversary: A3-A5. Tool: cited MLS analyses plus a profile model.
Artifact: `tamarin/rooms`.
Limit: the profile deltas are exactly the parts the cited MLS
analyses do not cover; the artifact carries them and nothing else.

**CALL-1 (media confidentiality and key separation).** Call media is
protected by native media frames (per-sender AEAD keys and a MAC per
frame) under a key derived from the room exporter or the 1:1 ratchet
export, and that derivation is domain-separated from every message
key: no call key is a function of a message key or the reverse. An
adversary that reveals a call key learns nothing about message keys.
Every participant can derive every sender's key, so frames are not
source-authenticated within a call: a participant can forge another
participant's frames, as in a MAC-only room. In
the SFrame interop profile the same key root feeds SFrame {{RFC9605}}.
Adversary: A1-A4. Tool: an AEAD and MAC model of the media frame plus
a key-separation game; SFrame analyses for the interop profile.
Artifact: `calls/media-keys`.

**ROOM-2 (delivery-service takeover).** In every trace, two honest
members never accept two different commits for the same epoch, given
the signed candidate list and the rule "reject a commit below your own
epoch; break ties by sequence, then candidate order".
Adversary: A5. Tool: Tamarin plus a state-machine check.
Artifact: `tamarin/rooms-takeover`, lemma `no_split_brain`.

**ROOM-4 (automatic group recovery).** For every trace where a member's
device is revealed and the member then participates on the cadence, the
room's tree state recovers within k group updates without any user
action: self-updates ride the same trigger as 1:1 healing, and the
property is bounded the same way, except that during a room call a
self-update may wait until the call's next key rotation, at most one
hour (calls document).
Adversary: A8. Tool: Tamarin, state machine.
Artifact: `tamarin/rooms-pcs`, lemma `group_pcs`.

## Devices and recovery

**DEV-1 (removal soundness).** After a compromised-revocation of
device `d` at roster version `v`, no message sealed after `v` is
decryptable by `d`, and `d` cannot produce a sync blob that any current
device accepts.
Adversary: A6, A7. Tool: Tamarin.
Artifact: `tamarin/devices`, lemma `revoked_device_cut_off`.

**DEV-3 (lease expiry).** If a device `d` of account `A` has a lease
that expired `L` time units before the current counter and `L > 0`, then
no honest home accepts a new envelope from `d` and no current roster
device accepts a message authenticated by `d`.
Adversary: A6. Tool: Tamarin with the `Tick` action.
Artifact: `tamarin/lease`, lemma `expired_device_refused`.

**DEV-2 (root key custody).** In every trace where an honest device
runs the normal client, the root key is not in the device's state:
`Reveal(root)` is possible only through the recovery path, which
requires the phrase. This is a design invariant checked by an
implementation test that inspects the on-disk format and the process
memory profile after setup.
Adversary: A6, A8. Tool: implementation test, not a crypto proof.
Artifact: `invariants/root_absent`.

## Availability and replay

**REPL-1 (replay).** For every trace, an envelope accepted once is never
accepted a second time by the same recipient device, and the check
depends on a per-session counter and a random envelope nonce, not on a
clock.
Adversary: A2. Tool: Tamarin.
Artifact: `tamarin/replay`, lemma `no_replay`.

**AVAIL-1 (delivery with two homes).** For every trace where at least
one of the two homes of a recipient is honest and reachable, every
message accepted by a sender is eventually delivered to a reachable
device or produces a signed failure to the sender within the profile's
TTL.
Adversary: A3. Tool: state machine (TLA+ or an exhaustive property
test), not a crypto proof.
Artifact: `state/delivery`.

**AVAIL-2 (loss and equivocation attribution).** If a client holds a
valid signed receipt from home H for sequence `s` and a later fetch
from H skips `s`, the pair is evidence against H and nothing else. A
home that signs two receipts with the same epoch and sequence but
different envelope hashes produces equivocation evidence, and the
client refuses that home until its key is replaced through the
key-transparency log.
Adversary: A3. Tool: state machine.
Artifact: `state/delivery`.

# The hostile middle

The four properties added for the hostile-middle doctrine follow. The
architecture document defines the composites M1-M4; the proofs and
tests are expected to use the composites, not only the single
adversary rows.

**SEIZ-1 (exposed-state linkage bound).** For every trace, an adversary
that obtains the complete state of a home H at any set of time points,
together with the full network transcript, learns no link between a
session mailbox token and an account, no contact graph, no room
membership and no plaintext, except by breaking the underlying
primitives or compromising an endpoint. Public locator data that a home
serves (account identifiers, devices, published contact tokens) and
each account's intro mailbox, which is linked to its account by
design, are excluded: they are public or published by the account. The
statement assumes that each mailbox has its own device capability and
that a device fetches its intro mailbox and its session mailboxes over
paths the transcript does not link (onion or shaping profile); without
that, correlating fetch addresses and times links session tokens to the
account, and that correlation is outside the statement. Formally: the pair (dump(H), transcript) is
indistinguishable from a simulated dump produced by the seizure
inventory over the same transcript.
Adversary: A3, A11. Tool: Tamarin with an `Expose(H)` oracle, plus the
state-inventory model.
Artifact: `state/seizure`.
Honest limit: the dump does reveal per-mailbox activity that H already
observed by construction (arrivals, sizes, times, epochs). The property
bounds linkage beyond H's own view; it does not blind H to what it
routed.

**DELAY-1 (attributable delay).** For every trace, if a home H accepts
a deposit for envelope `e` at time bucket `t1` (signing receipt R), and
the recipient fetches `e` at `t2 > t1 + d`, where `d` is the profile's
delivery bound, then the pair (R, fetch record) is delay evidence
attributable to H and to nothing else: R could only have been produced
by H, and the gap is recipient-observable. A home cannot fabricate
timeliness without a receipt whose bucket contradicts a later observed
gap, and cannot suppress the evidence without refusing to sign at all,
which is itself a loud-refusal condition.
Adversary: A3. Tool: state machine over time buckets.
Artifact: `state/delivery`.
Honest limit: a home may refuse service entirely; that is
availability, not attribution.

**CANARY-1 (compulsion visibility).** For every trace, exactly one of:
(a) no compelled disclosure occurs and the canary chain over the home
key is unbroken through every bucket up to the deadline; (b) a
disclosure occurs and either the seizure disclosure names the burned
tokens, or the canary gap is observable by every pinning client no
later than the deadline. The property does NOT claim a coerced operator
signs anything; it claims silence is detectable, and detection triggers
loud refusal and migration.
Adversary: A11. Tool: state machine over canary buckets.
Artifact: `state/canary`.
Honest limit: a canary attests to the home's own disclosure only.
Interception at the bearer or the endpoint is outside what a home can
attest and is covered by the bearer documents instead.

**PROBE-1 (observability of conformance).** For each MUST-uphold rule
of the relay document there exists a client-side probe,
indistinguishable in shape from ordinary traffic, such that an honest
home passes with probability 1, and a home violating the rule either
fails the probe or fails the corresponding on-path verification
(capability refusal, receipt signature, KT proof). A violated rule is
therefore an observable event in the client model, reported loudly and
counted toward migration.
Adversary: A3. Tool: test suite over the state machine.
Artifact: `state/probes`.
Honest limit: probes sample behaviour. Persistent deviation is caught
by the probes; episodic selective deviation against non-probing traffic
is bounded instead by DELAY-1 and AVAIL-2.

## Custody

**CUST-1 (shard uselessness).** For every trace, an adversary holding
any set of fewer than t shards learns nothing about the protected
secret beyond its length (Shamir splitting is information-theoretic)
and no honest component stores the assembled secret outside a
stated assembly window: the recovery path for the root, a signing or
canary window for a home.
Adversary: A6, A7, A11. Tool: model of the split plus an
implementation invariant, tested the way DEV-2 is tested.
Artifact: `state/custody`.
Honest limit: a live compromise of the assembling process inside the
window is the compromise of the assembled secret; windows are short
and stated in the declaration.

**CUST-2 (sub-threshold seizure).** For every trace where the
adversary seizes fewer than t custodians of a home, no valid receipt,
seizure disclosure or canary is producible by the adversary alone, and
the canary gap is observable by pinning clients no later than the
deadline, per CANARY-1. The failure is visible death, not forgery.
Adversary: A11. Tool: state machine over custody windows and canary
buckets.
Artifact: `state/custody`.
Honest limit: seizure of t or more custodians is full custody of the
key, the same boundary as any t-collusion; the profile's dispersal
rules are what make that boundary hard to reach.

## Performance

**PERF-1 (inbox load).** For every fetch, the time to
render the first message of any conversation is independent of total
session state: envelopes are opened at fetch off the rendering path,
and opening a conversation parses and renders only that conversation's
stored messages. A
corrupt envelope is detected at open, and its failure scope is that
envelope alone.
Adversary: none (a resource property). Tool: benchmark in CI over a
reference corpus.
Artifact: `perf/inbox-load`.

**PERF-2 (checkpointed catch-up).** A client whose trusted head is
within the last merge window catches up by fetching one checkpoint
(2f+1 witness signatures) and one inclusion proof; amortized catch-up
per missed window is constant. A forged checkpoint fails exactly as a
forged head fails under ID-2: the mechanism adds no trust.
Adversary: A3. Tool: benchmark plus the log model of ID-2.
Artifact: `perf/kt-catchup`.

**PERF-3 (batch verification).** For N composite receipt signatures,
the Ed448 halves verify together via random-coefficient batching at a
total cost below that of N individual Ed448 verifications; the ML-DSA-87
halves, which have no such batching, are verified individually. Any
batch failure falls back to individual verification, and any
individual failure is a loud refusal under AVAIL-2.
Adversary: A3. Tool: benchmark plus the batch-soundness note.
Artifact: `perf/batch-verify`.

**PERF-4 (lossy-bearer survival).** An envelope erasure-coded into n
symbols is recoverable from any k of them. A bearer that loses at most
n-k symbols per transfer delivers without retransmission; a bearer
that loses more retransmits only the missing symbols. The code runs
over sealed bytes and adds no trust.
Adversary: A2. Tool: test suite over fragment loss patterns.
Artifact: `perf/bearer-loss`.

# Evidence, not proof

Four rows of the catalogue are evidence, and the catalogue says so.

**CENS-1.** No proof. Empirical: the pluggable transports are measured
against known blocking. The report is published; the comparison marks
the cell "empirical", and the row stays "target" in this catalogue.

**IMPL-1.** CI evidence: memory safety (Rust, audited `unsafe`),
constant-time checks, fuzzing of every CDDL parser, `cargo-deny`, SBOM.

**IMPL-2.** Differential testing: the Rust relay and an independently
written relay MUST return identical results on every vector and on
random traces. The harness is to be defined in a later revision of this
document set.

**IMPL-3.** Every crate and client pins its toolchain; CI publishes an
attestation tying a release artifact to a recorded build environment,
and a rebuild reproduces the published hash.

# The verification program

The program is mechanical.

1. **One primary artifact per property.** Each row names one artifact
   path under the proof tree; a statement that needs a second tool may
   name a second artifact. An artifact passes in CI or it does not
   exist. A path names where the artifact will live; in this revision
   most do not exist yet.
2. **Status is reported, never inferred.** A release reports the
   catalogue with per-row status: target, modelled (artifact exists,
   not complete), or proved (artifact passes in CI). The report is
   generated by CI, not written by hand.
3. **A failed proof is a design result.** If an artifact cannot pass,
   the property is not silently weakened. Either the mechanism changes
   until the statement holds, or the property ID is retired with a
   public note and the affected feature is marked in the documents. The
   DENY-2 gate above is the standing example: the fallback is a
   documented profile choice, not a quiet downgrade.
4. **Composites over rows.** Artifacts are expected to state their
   properties against M1-M4 where the statement permits, because a
   property that holds only against a single honest intermediary is
   weaker than the protocol claims to be.
5. **External review is a separate gate.** This program produces
   evidence; independent cryptographic review of the design and the
   models is a launch-readiness gate of the project, not a row here.

# What a proof does and does not mean

A symbolic proof shows the protocol logic is sound under perfect
cryptography: it rules out design flaws such as missing binding,
replay, or a confused deputy. It does not show that ML-KEM-1024 or
AES-256-GCM are secure. The computational proofs cover the combiner and
the AEAD chain, not the primitives. The property catalogue, any
comparison with other systems, and every public claim MUST keep this
distinction.

# Security considerations

This section follows {{RFC3552}}.

This document defines claims; it does not weaken them. The security
considerations of the architecture document apply in full, and every
other document of the set carries its own. The one consideration
specific to this document is misreporting: a property MUST NOT be
cited with a status it does not have, and a review that finds a
statement here stronger than its artifact SHOULD treat that as a
defect in this document.

# Privacy considerations

This section follows {{RFC6973}}.

The privacy adversary classes (A1, A3, A5, A9, A11) and the metadata
properties (META-1 through META-4, SEARCH-1) carry the privacy
considerations of the set; see the architecture document and the
shaping document. This document adds no processing of personal data.

# IANA considerations

This document requires no IANA actions. Property identifiers are
internal to the PAMP document set and are not registered.

# Implementation status

This section follows RFC 7942 {{RFC7942}}.

The proof artifacts live in the proof tree of the protocol repository.
At the time of this draft, seventeen Tamarin theories and two ProVerif
models exist as early sketches. They are small, use trace lemmas where
some statements here need observational equivalence, and their lemma
names and scope do not yet match the artifacts named in this document.
None of them establishes a statement here, so every row is "target".
The EasyCrypt deniability games, the key-transparency log model, the
CryptoVerif combiner proof and the state-machine models of the
hostile-middle properties do not exist yet. The reference implementations of the
protocol, the client library and the relay are described in the core,
architecture and relay documents of this set.
