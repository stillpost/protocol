---
title: "Stillpost: the private messenger that proves it in public"
section: "Stillpost"
---

# The private messenger that proves it in public

Stillpost is an encrypted messaging system built around a fully specified wire
protocol, reference clients, and relays that carry sealed correspondence and can
never read it. Accounts are cryptographic keys, not phone numbers; relays are
infrastructure anyone can operate.

[Read the specification](/spec/) · [Open the web client](https://web.stillpost.dev) · [Source code](https://github.com/stillpost)

## The protocol

The Stillpost Protocol is published as a complete normative specification:
cryptographic profile, envelope formats, relay behaviour, and conformance vectors
that independent implementations are held to. The text on this site is rendered
from the [protocol repository](https://github.com/stillpost/protocol), which is the
single source of truth.

- **Current version:** Stillpost Protocol 1.1, Boletus, frozen. [Read it](/spec/v1.1/).
- **Predecessor:** Stillpost Protocol 1.0, Amanita, frozen. [Read it](/spec/v1/).
- **Next generation:** [PAMP](/pamp/), the draft revision 00.

**Versioning.** Major versions are separate protocols on separate endpoint
namespaces; minor versions are strictly additive and negotiated through relay
capabilities.

**Interoperability.** Independent implementations exchange sealed letters
through independent relays, and conformance fixtures are generated and
cross-checked between them.

**Cryptographic profile.** Post-quantum signatures and KEMs; account root keys
sign device manifests, profiles, and envelopes; sealed attachments;
SFrame-protected calls (RFC 9605).

## Security model

**Identity is a key.** An account is its root key, and devices are signed
manifests under it. Nothing depends on a phone number, an email address, or a
platform account.

**Relays stay blind.** A relay verifies transport, routes sealed envelopes, and
holds them in queues. It cannot decrypt peer content. It does see who talks to
which mailbox, and when; shaping bounds that, not removes it.

**The user holds the means.** The recovery phrase is the only way back from a
lost device, and it is never stored for you. A relay can be compelled: that is
why homes publish canaries, and why a stale one tells clients to migrate.

## Clients

- The **terminal client**: [stillpost-tui](https://github.com/stillpost/client-tui), this repository's sibling.
- The **web client**: [web.stillpost.dev](https://web.stillpost.dev).
- The **Android client** is built on the same [client library](https://github.com/stillpost/client).

## Relays

Anyone can run a home. The reference implementation is [stillpost-relay](https://github.com/stillpost/relay)
(Rust, for PAMP) beside the legacy Go relay (SPT/1, SPT/1.1, TURN). There is no
default home in any client: you choose yours, or use none.

## Clients and relays, in the docs

The [Stillpost documentation](https://docs.stillpost.dev) goes further: using the apps, and
implementing relays and clients, with or without the libraries.
