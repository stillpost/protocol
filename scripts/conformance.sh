#!/usr/bin/env sh
# Regenerates both SPT/1 fixture files, then has each implementation verify
# both (product plan §10 Phase 0 exit gate).
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
(cd "$root/../relay" && go run ./cmd/spt-fixturegen -out ../testvectors/go_vectors.json)
(cd "$root/core" && cargo run -q --bin spt-vectors ../testvectors/rust_vectors.json)
(cd "$root/../relay" && go test -count=1 ./internal/conformance)
(cd "$root/core" && cargo test -q --test conformance)
echo "SPT/1 cross-implementation conformance: PASS"
