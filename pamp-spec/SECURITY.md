# Security

## Status

The Private Asynchronous Messaging Protocol (PAMP) and the `pamp-spec`
reference material have **not** had an independent cryptographic or
security review. The drafts describe a protocol design that is not yet
implemented. Treat the contents as an early specification for evaluation,
not as a basis for production safety.

The specification depends on uncompromised endpoints, secure private-key
handling, correct implementations, sound randomness, and the assumptions
of the underlying algorithms. It does not claim universal or absolute
safety. Property claims in the drafts are marked "target" unless a proof
artifact is cited by ID.

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's **private vulnerability
reporting** on this repository (Security tab → Report a vulnerability),
which reaches the maintainers directly and privately.

Include a description, the draft or CDDL module you tested against, the
version or commit, and steps to reproduce. You will get an
acknowledgement within 7 days. We ask for 90 days before public
disclosure and will credit you unless you prefer not to be named.

Cross-component issues (relay, client) may be reported in any of the
relevant repositories.

## What is in scope

- The Internet-Drafts under `drafts/` — protocol-level flaws, ambiguities
  that permit downgrade or replay, and underspecified behaviour an
  attacker could exploit.
- The normative CDDL under `cddl/` — schemas that disagree with the
  prose or admit ambiguous encodings.
- The test vectors under `testvectors/` — wrong expected values.

## Out of scope

- Compromised endpoints. If the device is theirs, no protocol helps.
- Side channels against specific hardware or browsers.
- Volume-based traffic analysis. The protocol is designed to bound what
  the relay learns, not to hide the existence of communication.
- Issues in implementations that do not yet exist. Report those against
  the implementation repository once it exists.
