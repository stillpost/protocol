#!/bin/bash
# Verifies the committed wire vectors against the crate: the
# `wire_vectors` example regenerates every vector deterministically, and
# each stored file's hex values must match its output byte for byte.
# POSIX sh: no mapfile, no associative arrays (macOS's bash is 3.2).
set -u
cd "$(dirname "$0")/.."
tmp=$(mktemp)
cargo run -q --example wire_vectors -p pamp 2>/dev/null > "$tmp"
status=0
for f in pamp-spec/testvectors/*.txt; do
    base=$(basename "$f" .txt)
    while IFS= read -r line; do
        line="${line%"${line##*[![:space:]]}"}"
        [ -z "$line" ] && continue
        case "$line" in \#*) continue;; esac
        key="${line%%=*}"
        value="${line#*=}"
        case "$key" in *_HEX) ;; *) continue;; esac
        gen=$(grep -m1 "^${key}=" "$tmp" | cut -d= -f2-)
        if [ -z "$gen" ]; then
            echo "  no vector    $base: $key (regenerate the example or drop the line)"
            status=1
            continue
        fi
        if [ "$gen" != "$value" ]; then
            echo "  MISMATCH     $base: $key"
            status=1
        else
            echo "  ok           $base: $key"
        fi
    done < "$f"
done
rm -f "$tmp"
exit $status
