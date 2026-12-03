# Security

## Status

Stillpost and the SPT/1 protocol have **not** had an independent
cryptographic or security review. Treat this implementation as an early
reference implementation for evaluation, not as something to stake your
safety on. Do not rely on it for protection against a state-level
adversary until that review exists.

The specification is equally candid about this: its security depends on
uncompromised endpoints, secure private-key handling, correct
implementations, sound randomness, and the assumptions of the underlying
algorithms. It does not claim universal or absolute safety.

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's **private vulnerability
reporting** on this repository (Security tab → Report a vulnerability),
which reaches the maintainers directly and privately.

Include a description, the version or commit you tested against, and steps
to reproduce. You will get an acknowledgement within 7 days. We ask for 90
days before public disclosure and will credit you unless you prefer not to
be named.

## What is in scope

- The SPT/1 specification (`SPECIFICATION.md`) — protocol-level flaws,
  ambiguities that permit downgrade or replay, and underspecified
  behaviour an attacker could exploit.
- This crate: CBOR/COSE/CMS parsing, envelope sealing and opening,
  prekey and group ratchets, call keying, pairing, profile and
  certificate verification, and the conformance vectors.
- The [relay](https://github.com/stillpost/relay) and the
  [web client](https://github.com/stillpost/client-web) have their own
  security policies in their repositories; cross-component issues can be
  reported in any of the three.

## Out of scope

- Compromised endpoints. If the device is theirs, no protocol helps.
- Side channels against specific hardware or browsers.
- Volume-based traffic analysis. The protocol is designed to minimise
  what the relay learns, not to hide the existence of communication.
