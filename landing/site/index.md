---
section: "Protocol specification"
title: "Stillpost — published protocol specifications"
---

Every version of the Stillpost wire protocol, as published from the
[protocol repository](https://github.com/stillpost/protocol) — the single
source of truth. Rendered copies live here; the repository is normative.

The current protocol version is **SPT/1.1 (Boletus)** — the complete
continuation of the frozen 1.0 text, now frozen itself. The
wire and endpoints remain `SPT/1`: minor versions are strictly additive,
and a 1.0 client interoperates with everything here.

| Version | Identifier | Codename | Status | Document |
|---|---|---|---|---|
| 1.0 | `SPT/1` | Amanita | Frozen 1.0 | [Read the specification](/spec/v1/) |
| **1.1** | `SPT/1` (minor) | **Boletus** | **Current — Frozen 1.1** | [Read the specification](/spec/v1.1/) |
| ? | ? | Candida | Being written | Not yet |

Versions carry a codename in the A–Z series of mushroom genera; the codename
is a lane label, never a wire value — the descriptor and endpoints speak in
numbers only.

Later versions will be listed here as they are published: minor versions
extend the current document set, major versions begin a new one.

## What comes after

Something else is being written. It is not an update to this protocol but a
clean break: the **Private Asynchronous Messaging Protocol**, with its own name,
its own wire, and nothing in common with `SPT/1` except the people who will use
it.

For now we will say only this. A relay that holds nothing it could be made to
hand over. Messages that do not need the internet to arrive. Rooms whose members
are known only to their members. A specification written as an RFC from the
first line, with the reasoning in public and the claims meant to be checked by
machines instead of taken on trust. And a few answers to questions nobody has
quite dared to ask a messenger yet.

No dates. Watch the [repository](https://github.com/stillpost/protocol).
