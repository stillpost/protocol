#!/usr/bin/env sh
# Regenerates both SPT/1 fixture files, then has each implementation verify
# both (product plan §10 Phase 0 exit gate). Expects the relay repository
# checked out beside this one; the Go fixtures regenerate into the relay's
# own testvectors, the Rust fixtures into this one.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
(cd "$root/../relay" && go run ./cmd/spt-fixturegen -out "$root/../relay/testvectors/go_vectors.json")
cargo run -q --bin spt-vectors "$root/testvectors/rust_vectors.json"
(cd "$root/../relay" && go test -count=1 ./internal/conformance)
cargo test -q --test conformance
echo "SPT/1 cross-implementation conformance: PASS"
