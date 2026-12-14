---
section: "PAMP"
title: "The Private Asynchronous Messaging Protocol"
---

PAMP is the next Stillpost protocol. It is a clean break from Stillpost
Protocol 1.0 and 1.1: it has its own wire, its own names, and it does not
interoperate with the older line.

The protocol is built around a few rules:

- Every intermediary is assumed exposed and hostile. A relay, a group
  delivery service, the transparency log and the push provider are all
  treated as able to leak their whole state and deviate at will; no
  property depends on any of them being honest.
- The relay holds sealed envelopes and opaque mailbox tokens, never
  accounts or plaintext. The specification lists exactly what a seized
  relay holds and what that proves.
- Keys are hybrid post-quantum everywhere: ML-KEM-1024 with X448, and
  ML-DSA-87 with Ed448. The account root key is derived from a recovery
  phrase and is never stored on a device.
- A message can arrive over more than one bearer: HTTPS, a native
  two-message channel, envelope files, Bluetooth LE and LoRa.
- Rooms reveal their members only to their members.
- The specification is written as Internet-Drafts from the first line,
  and every security property has a precise statement and a named
  target artifact.

## What the specification covers

- **The hostile middle**: a seizure inventory, a signed canary that makes
  compelled disclosure visible, probes that let a client check its relay,
  and signed delivery receipts that make loss and delay attributable.
- **Native transport**: a two-message channel authenticated by a pinned
  key, with no names and no certificates. TLS remains as a camouflage
  profile.
- **Onion deposits**: stateless layered wraps that also work over bearers
  with no network.
- **The epoch tree**: group key agreement with hybrid post-quantum node
  keys and signed, deniable or bounded commits. MLS remains as an interop
  profile.
- **Threshold custody**: the recovery phrase and a relay's signing key
  can be split so no single person or operator can restore an account or
  forge a relay's statements.
- **Performance**: a cost inventory and mechanisms that are not allowed
  to weaken any security property.

## Status

The specification is revision 00 of twenty Internet-Drafts, posted to
the IETF Datatracker on 14 December 2026. They expire on 16 June 2027
unless a revision renews them. Forty-five properties are defined, all at target
status: the statement exists and no artifact establishes it yet.
Seventeen Tamarin and two ProVerif models exist as early sketches. See
the [security models](/pamp/proofs/).

## Documents

- [The specification](/pamp/spec/): the twenty Internet-Drafts, CDDL,
  and golden vectors, each linked to its Datatracker page.
- [All twenty on the Datatracker](https://datatracker.ietf.org/doc/search?name=pamp&sort=&activedrafts=on):
  the whole set in one list, on the tracker itself.
- [Security properties](/pamp/drafts/properties/): the formal statement
  of every property and the verification program.
- [The security models](/pamp/proofs/): the Tamarin and ProVerif
  models.

## Code

- [`pamp`](https://crates.io/crates/pamp): a complete implementation of
  the protocol with no I/O: types, keys, key schedule and ratchet. Usable
  by clients and relays alike.
- [`stillpost`](https://crates.io/crates/stillpost): the Stillpost
  protocol family: SPT/1 and SPT/1.1, and PAMP through `pamp`.
- [`stillpost-client`](https://crates.io/crates/stillpost-client): the
  Rust client library built on `pamp`, and the first non-GUI client.
- [`pamp-relay`](https://github.com/stillpost/relay/tree/main/pamp-relay):
  the Rust reference relay.

Most of the mechanisms added in December 2026 are specified but not yet
implemented; each draft's implementation status section says which.

## Licences

Code is Apache-2.0. The specification text (drafts, CDDL, registries and
vectors) is CC-BY-4.0. The Rust relay is MPL-2.0.

The source is in the
[protocol repository](https://github.com/stillpost/protocol).
