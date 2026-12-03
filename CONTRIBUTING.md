# Contributing to the Stillpost Protocol

Thank you for looking at SPT/1. This repository holds the reference
implementation of the protocol and the conformance vectors that keep every
implementation honest.

## Ground rules

- **The specification is the contract.** `SPECIFICATION.md` is normative.
  If the code and the specification disagree, one of them is wrong: either
  fix the code, or propose a specification change in the same pull request.
  Never silently let them drift.
- **Conformance vectors are part of the protocol.** If your change alters
  any sealed byte, regenerate the fixtures with
  `scripts/conformance.sh` and include the regenerated `testvectors/` in
  the same commit. A change that breaks the vectors without regenerating
  them will not be merged.
- **Backwards compatibility is a hard rule.** New content types, new
  operations, and new labels take the next free codes. Codes are never
  reused (operation 8 is retired and stays reserved). Unknown labels and
  unknown content types must be tolerated by every version of every
  implementation, so never repurpose an existing code.

## Pull requests

1. Fork, branch, make the change.
2. `cargo test` must pass, including the conformance tests.
3. If you touched anything that seals or parses, regenerate the vectors
   and commit them atomically with the change.
4. Describe what changed, why, and which section of the specification it
   affects.

Keep pull requests atomic: one behavioural change per PR, so a revert or a
security bisect is ever possible.

## Reporting vulnerabilities

Do not open a public issue for a security problem. Use GitHub's private
vulnerability reporting on this repository (Security tab → Report a
vulnerability). See SECURITY.md.
