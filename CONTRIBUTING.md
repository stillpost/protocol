# Contributing to Stillpost

Thanks for looking at Stillpost. This document is the working agreement
for every repository in the fleet: `protocol`, `relay`, `client-core`,
`client-web`, `client-macos`. It is deliberately short; the point is
that nobody has to ask how something is done.

## Repositories

| Repo | Language | Role |
|---|---|---|
| `protocol` | Rust | The wire protocol: the SPT/1 specifications and the reference crate (`stillpost`) that seals and opens letters |
| `relay` | Go | The server that holds sealed letters until their recipients collect them |
| `client-core` | Rust | The media core shared by native clients: SFrame, the call engine, QR codes |
| `client-web` | Svelte | The browser client (wasm core) |
| `client-macos` | Swift | The native macOS client |

Client features ship to **both** `client-web` and `client-macos`, in the
same slice, with the same user-visible behaviour. One client never gets
a feature the other lacks.

## Branching

- `main` is always shippable. CI runs on every push; deploys happen from
  green `main`.
- Non-trivial work happens on a branch: `feat/<topic>`, `fix/<topic>`,
  `spec/<topic>`. Merge to `main` when CI is green. Trivial fixes
  (typos, changelog, CI plumbing) may land directly on `main`.
- Force pushes to `main` are disabled; branches are never deleted.
- Release maintenance (a fix that must ship for a released version)
  branches off the release tag as `maint/vX.Y` and is re-tagged
  `vX.Y+1`.

## Versioning

Every repo uses semantic versioning on `vX.Y.Z` tags, with one deliberate
exception:

- **`protocol` carries two tag families.** Crate tags (`v0.1.0`,
  `v0.2.0`, …) track the Rust reference core. Specification tags track
  the SPT/1 specification itself, in the spec's own naming: the frozen
  SPT/1 specification is tagged `SPT/1`, and each errata batch is
  `SPT/1+errataN`. A specification version is only tagged when it
  freezes — drafts get no tag (SPT/1.1 is reserved for its freeze).
  The specification is frozen; it changes only through errata. The next
  protocol generation (SPT/2) is a rewrite, not an errata.
- **The 1.x line starts with SPT/2.** Work on SPT/1.x (the 1.1 minor
  versions) never produces a `v1` tag anywhere. Clients and the relay
  stay on `0.x` for the whole SPT/1 era; the `protocol` repo's only
  `SPT/*` tags are the specification ones above. When SPT/2 ships,
  every repo starts its `v1.0.0`.
- Minor versions mark a completed feature slice deployed to production;
  patch versions mark fixes.

## Releases

- A release is a tag: push `vX.Y.Z` and CI builds and attaches the
  artifacts (protocol: wasm bundle; relay: Linux binaries; client-web:
  browser bundle; client-macos: `.zip` and `.dmg`; client-core: headers
  and libs summary).
- **The protocol repo's releases are spec releases only** (`SPT/1`,
  `SPT/1+errataN`, later `SPT/1.1`). A crate version is a tag plus a
  `cargo publish`: the crate lives on crates.io (`stillpost`),
  never as a GitHub release object.

## Crate map (crates.io naming, and what is coming)

- `stillpost` — this repo: the wire and crypto. CBOR, COSE, CMS,
  envelopes, prekeys, conformance. It knows nothing about queues or UI.
- `stillpost-client-core` — the [client-core](https://github.com/stillpost/client-core)
  repo: media/SFrame helpers, QR, the C FFI surface. Transitional
  scaffolding: when Candida arrives, its contents move into
  `stillpost-client` and the crate is deprecated.
- `stillpost-client` — reserved for Candida: the programmatic client
  framework. A normal library to interact and work with the Stillpost
  protocol against any relay — sessions, queues, sync, prekey upkeep,
  sending and receiving — with no UI and no hosting. Hosting is not its
  job (a relay speaks the protocol, it does not run a client), though a
  relay itself may embed it: to act as a client, for self-tests, or for
  handshakes and exchanges.
- Release notes are **changelog-style**: they mirror the `vX.Y.Z`
  section of `CHANGELOG.md`, not GitHub's auto-generated commit list.
- `CHANGELOG.md` in every repo follows the same shape: `## Unreleased`,
  then one `## X.Y.Z — date` section per release, newest first. Write
  entries when the work lands, cut the section when the tag is pushed.
- Production deploys: `client-web` deploys automatically on green
  `main` (Vercel prebuilt); the relay deploys via CI (`fly deploy`); the
  macOS app is built and installed locally. A version that has shipped
  to production gets its tag.

## Commits

- Conventional format: `feat(1.1): …`, `fix: …`, `spec(1.1): …`,
  `ci: …`, `docs: …`, `chore: …`. Sign with `git commit -s`.
- Generated artifacts (wasm bundles, rendered landing output, build
  products, screenshots) are never committed. Screenshots and other
  working artifacts live outside the repository trees.

## Specification work

The frozen `SPECIFICATION.md` (SPT/1) changes **only through errata**,
and errata align prose with the reference implementations — they never
change what parses. New protocol work goes into `SPECIFICATION-1.1.md`
as Draft sections and lands in the reference implementations only after
the text is reviewed. The Appendix registries are normative; new codes,
keys, and statuses register there first.

## Commit message lint

Every commit is checked: a Conventional Commits subject (`type(scope): description`, at most
100 characters), a `Signed-off-by` trailer (`git commit -s`) and no `Co-authored-by` trailer.
Enable the local hook once per clone with `git config core.hooksPath .githooks`; CI runs the same
rules through `scripts/lint-commits.sh` on every push and pull request.
