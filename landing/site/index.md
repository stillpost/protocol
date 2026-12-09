---
section: "Protocol specification"
title: "Stillpost — published protocol specifications"
---

Every version of the Stillpost wire protocol, as published from the
[protocol repository](https://github.com/stillpost/protocol) — the single
source of truth. Rendered copies live here; the repository is normative.

The current protocol version is **SPT/1.1 (Boletus)** — the complete
continuation of the frozen 1.0 text, in review ahead of its freeze. The
wire and endpoints remain `SPT/1`: minor versions are strictly additive,
and a 1.0 client interoperates with everything here.

| Version | Identifier | Codename | Status | Document |
|---|---|---|---|---|
| 1.0 | `SPT/1` | Amanita | Frozen 1.0 | [Read the specification](/spec/v1/) |
| **1.1** | `SPT/1` (minor) | **Boletus** | **Current — Draft, in review** | [Read the specification](/spec/v1.1/) |

Versions carry a codename in the A–Z series of mushroom genera; the codename
is a lane label, never a wire value — the descriptor and endpoints speak in
numbers only.

Later versions will be listed here as they are published: minor versions
extend the current document set, major versions begin a new one.
