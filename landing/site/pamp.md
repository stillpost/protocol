---
section: "PAMP"
title: "The Private Asynchronous Messaging Protocol"
---

PAMP is the next Stillpost protocol. It is a clean break from Stillpost
Protocol 1.0 and 1.1: it has its own wire, its own names, and it does not
interoperate with the older line.

The protocol is built around a few rules:

- The relay holds sealed envelopes, never plaintext.
- A message can arrive over more than one bearer.
- Rooms reveal their members only to their members.
- The specification is written as an RFC from the first line.
- Every security claim points to a machine-checked model.

## Documents

- [The specification](/spec/pamp/spec/) — the Internet-Drafts, CDDL, and
  golden vectors.
- [The security models](/spec/pamp/proofs/) — the Tamarin and ProVerif
  models.

## Code

- [`pamp`](https://crates.io/crates/pamp) — the pure protocol crate:
  types, key schedule, and ratchet. No I/O.
- [`stillpost-client`](https://crates.io/crates/stillpost-client) — the
  Rust client library and the first non-GUI client.

The source is in the
[protocol repository](https://github.com/stillpost/protocol).
