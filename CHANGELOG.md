# Changelog

## Unreleased

- Capability 1 is renamed `ACCOUNT_SYNC` (was `NOTE_TO_SELF_SYNC`), and §8
  is titled "Account sync". The slot holds the account's encrypted backup
  container and is what every device of an account reads and writes; the
  old name suggested it only carried letters to yourself. The code (1),
  the operations and the wire are unchanged.

- SPT/1.1 pre-freeze audit corrections to `SPECIFICATION-1.1.md`: §11.1
  no longer calls operations 9/10 unassigned (they are `PROFILE_PUBLISH`
  and `PROFILE_AVATAR`) and states the frozen retirements correctly
  (content types 3/4, operation 8, `REGISTER` labels 6/7); §11.2
  cross-references fixed and prekey-record label 6 added; §9.4 splits on
  the first `@` like §9.1; §7 now decides last-resort at `LOOKUP` (no
  `SEND` flag), registers `LOOKUP` device-entry label 6, counts offers
  not letters, and makes the receiver's notice depend on its own prekey
  rather than the sender's label 12; capability 2 covers §5–§7; §6.4
  refuses empty/lapsed/over-30-day sets; §5.1 lets `DEVICE_ADD` proceed
  past a revoked device and requires `MANIFEST_UPDATE`/`DEVICE_ADD` to be
  serial; §13.2 step 3 requires the identity domain's forward record.
- §7.2: last-resort offers are counted per requesting account (repeat lookups by one account count once within the hour).
- §8.2: `SYNC_PUT` generation bounded (≤ 2^32 − 1 and ≤ 16 above the stored highest), so one write cannot make the slot unwritable.
- Core: `open_peer` reports `opened_last_resort` and ORs it into
  `last_resort` (§7.3); a flagged prekey is never consumed.

- 0.3.1: crate renamed `stillpost` (was `stillpost-core`; that 0.3.0
  upload is yanked). Protocol edition constants: `SPT_PROTOCOL`,
  `SPT_ERRATA` (3), `SPT_MINOR` (1).
- 0.3.2: features `spt1` and `spt1_1` (default on, implies `spt1`)
  gate the 1.1 additions; a strict-1.0 build opts out.

- SPT/1.1 §10 metadata padding: the bucket ladder (1024 then ×1.4, exact
  integer arithmetic), letter content label 13 (zero-octet padding,
  always on, every content type), and attachment manifest label 19
  (`padded_size`) with last-chunk padding. Receivers ignore both labels;
  the relay never decrypts peer content, so this is a client feature
  with no capability code.
- §9 Primary relay draft (`SPECIFICATION-1.1.md`): the `relay.primary`
  profile key registered (Appendix A.8), capability 3 semantics —
  spec text only, no code yet.

## 0.3.0 — 2026-12-09

SPT/1.1 (Boletus) through Slice 3, as a crate tag. The specification
side of this window is tagged separately: SPT/1 is the frozen SPT/1
specification and SPT/1+errata1..3 its errata releases — specification
tags, not crate releases.

- SPT/1.1 §8 Note-to-Self sync: `SYNC_PUT` (op 23) and `SYNC_GET`
  (op 24), statuses `SYNC_CONFLICT` (29) and `SYNC_NOT_FOUND` (30),
  one sync slot per account with a 16-generation window, blob cap
  524288 octets; `QUOTA_GET` renumbered to 25. The defined slot format
  is the §4.2 backup container (seed profile).
- §5–§7 device revocation: `MANIFEST_UPDATE` (op 22), `MANIFEST_EXPIRED`
  (28), last-resort prekeys, the epoch tombstone; manifest sets must
  cover active devices and carry revoked/expired devices forward.
- §4 SPT-012 backup container: SPBC envelope, 24-word recovery phrase
  (BIP-39, vendored under `src/wordlist/`), dual KDF profiles.
- §1–§2 capability framework: descriptor capability codes and
  conformance vectors (relay advertises; client matches) in both Go
  and Rust.
- State-version ladder: a vault written by a newer minor is refused
  loudly, not silently reinterpreted; an older minor migrates silently.
- Errata to the frozen 1.0 specification (all align prose with the
  reference implementation; nothing parses differently):
  - Appendix C.5 identifier lengths (conversation and account IDs are
    48 octets) and the C.4 content-type 66 name (`GROUP_TEXT`).
  - §25.1/§26/§26.1: revocation wording split between 1.0 structures
    and deferred §17.2 flows; backup-restore tests marked SPT/1.1.
  - §25.3: federation operations are not an interoperability
    requirement; §32: extension 1 (Groups) is Registered; Appendix C:
    the registries, not decoders, are normative; abstract scope now
    matches the freeze statement.
- Hardening: group-member control-character and bidi validation;
  delete-log redaction; IPv6 /64 rate-limit keying; security headers.
- `manifest_info` exposes signing/encryption fingerprints and
  `created_at`; `manifest()` accepts an epoch override for recovery
  re-registration; `decode_response` surfaces the REGISTER min-epoch
  body on `AUTHORIZATION_FAILED`.

## 0.2.1 — 2026-12-03

- `new_message_id` op and shared message IDs: one letter, one ID across
  every device seal, so mirrors dedupe correctly.
- Replies (`reply_to`) surfaced end to end.

## 0.2.0

The complete first implementation of SPT/1.

- Post-quantum end-to-end encrypted letters (ML-KEM-1024, ML-DSA-87, CMS)
- Chosen handles and private addresses; profiles; groups (sender keys)
- Attachments of any size: 1 MiB AES-256-GCM chunks bound to file, position
  and manifest; resumable; streaming playback
- One-to-one and group calls (mesh of up to 8), SFrame-encrypted media
- Conformance vectors verified in both Go and Rust

## 0.1.0

The SPT/1 core in Rust, with cross-implementation conformance against
the Go reference (descriptor, control-framing and handle-probe
vectors) — the Phase 0 exit gate.
