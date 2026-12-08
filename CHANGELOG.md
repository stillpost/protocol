# Changelog

## Unreleased

- SPT/1.1 groundwork (the Boletus continuation, drafted in
  `SPECIFICATION-1.1.md`):
  - State-version ladder: a vault written by a newer minor is refused
    loudly, not silently reinterpreted; an older minor migrates silently.
  - Capability-code conformance vectors (relay advertises; client
    matches) in both Go and Rust.
  - SPT-012 backup container: SPBC envelope, 24-word recovery phrase
    (BIP-39, vendored under `src/wordlist/`), dual KDF profiles, and
    cross-implementation conformance vectors.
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

## 0.2.1

- `new_message_id` op and shared message IDs: one letter, one ID across
  every device seal, so mirrors dedupe correctly.
- Replies (`reply_to`) surfaced end to end.

## 0.1.0

First public reference implementation of SPT/1.

- Post-quantum end-to-end encrypted letters (ML-KEM-1024, ML-DSA-87, CMS)
- Chosen handles and private addresses; profiles; groups (sender keys)
- Attachments of any size: 1 MiB AES-256-GCM chunks bound to file, position
  and manifest; resumable; streaming playback
- One-to-one and group calls (mesh of up to 8), SFrame-encrypted media
- Conformance vectors verified in both Go and Rust
