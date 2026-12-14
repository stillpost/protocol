#!/bin/bash
# Runs the CryptoVerif models. Every model must prove all its queries;
# every file under a mutants/ directory must NOT prove (it guards the
# model against becoming vacuous). The library is chosen by file name
# (lib_for below): the post-quantum half and its mutant use the
# post-quantum-sound library (pq.ocvl), everything else the default.
set -u
cv=$(command -v cryptoverif) || { echo "cryptoverif not installed"; exit 1; }
bin=$(dirname "$cv")
default_lib="${CRYPTOVERIF_DEFAULT_LIB:-$bin/default}"
pq_lib="${CRYPTOVERIF_PQ_LIB:-$bin/../doc/cryptoverif/pq}"
[ -f "$default_lib.ocvl" ] || { echo "no default library at $default_lib.ocvl"; exit 1; }
[ -f "$pq_lib.ocvl" ] || { echo "no pq library at $pq_lib.ocvl"; exit 1; }

lib_for() {
  case "$(basename "$1")" in
    pq-half.ocv|m2-no-exclusion-pq.ocv) echo "$pq_lib" ;;
    *) echo "$default_lib" ;;
  esac
}

status=0
cd "$(dirname "$0")/.."
for f in $(find cryptoverif -name '*.ocv' -not -path '*/mutants/*' | sort); do
  out=$(cryptoverif -lib "$(lib_for "$f")" "$f" 2>&1)
  if grep -q "All queries proved" <<<"$out"; then
    echo "  proved      $f"
    grep "^RESULT Proved" <<<"$out" | sed 's/^/                /'
  else
    echo "  NOT PROVED  $f"; status=1
    grep -E "Error|RESULT" <<<"$out" | sed 's/^/                /'
  fi
done
for f in $(find cryptoverif -path '*/mutants/*' -name '*.ocv' | sort); do
  out=$(cryptoverif -lib "$(lib_for "$f")" "$f" 2>&1)
  if grep -q "Could not prove" <<<"$out"; then
    echo "  refuted     $f"
  else
    echo "  MUTANT HELD $f (the model may be vacuous)"; status=1
  fi
done
exit $status
