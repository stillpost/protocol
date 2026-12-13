---
section: "Protocol specification"
title: "Stillpost: published protocol specifications"
---

Every version of the Stillpost wire protocol, as published from the
[protocol repository](https://github.com/stillpost/protocol): the single
source of truth. Rendered copies live here; the repository is normative.

The current protocol version is **Stillpost Protocol 1.1 (Boletus)**: the complete
continuation of the frozen 1.0 text, now frozen itself. The
wire and endpoints are unchanged: minor versions are strictly additive,
and a 1.0 client interoperates with everything here.

| Version | Codename | Status | Document |
|---|---|---|---|
| 1.0 | Amanita | Frozen 1.0 | [Read the specification](/spec/v1/) |
| **1.1** | **Boletus** | **Current, Frozen 1.1** | [Read the specification](/spec/v1.1/) |
| PAMP | Candida | Draft, revision 00 | [Read the specification](/pamp/) |

Versions carry a codename in the A–Z series of mushroom genera; the codename
is a lane label, never a wire value: the descriptor and endpoints speak in
numbers only.

Later versions will be listed here as they are published: minor versions
extend the current document set, major versions begin a new one.

## PAMP

The **Private Asynchronous Messaging Protocol** (PAMP) is a clean break from
SPT/1. It has its own wire, its own specification, and its own implementation.
It treats every relay and intermediary as exposed and hostile, uses hybrid
post-quantum keys throughout, and is specified as twenty Internet-Drafts.

- [What PAMP is](/pamp/)
- [The specification](/pamp/spec/)
- [Security properties](/pamp/drafts/properties/)
- [The security models](/pamp/proofs/)

The reference implementation is the [`pamp`](https://crates.io/crates/pamp)
crate. [`stillpost`](https://crates.io/crates/stillpost) covers the whole
protocol family, and the first non-GUI client is
[`stillpost-client`](https://crates.io/crates/stillpost-client).
