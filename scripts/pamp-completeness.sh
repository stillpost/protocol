#!/bin/bash
# Measures how much of draft-00 the `pamp` crate implements.
#
# - Structures: every top-level rule of every pamp-spec/cddl/*.cddl module
#   must be named in pamp/src by an annotation of the form
#       <module>.cddl `<rule>`
#   placed on the type, constant or function that implements it. An
#   annotation is a claim that the code matches the CDDL exactly; it is
#   added only after checking that, never to make this script pass.
# - Labels: every domain label in the core draft's domain-separation table
#   (the complete list for all PAMP documents) must appear in pamp/src.
#
# Prints what is missing and a summary; exits non-zero until both are
# complete. `--quiet` prints only the summary.
set -u
cd "$(dirname "$0")/.."
quiet=${1:-}
src=pamp/src
core=pamp-spec/drafts/draft-malakar-pamp-core-00.md

rules_total=0; rules_done=0
for f in pamp-spec/cddl/*.cddl; do
  m=$(basename "$f" .cddl)
  for r in $(grep -oE '^[a-z][a-z0-9-]+ *=' "$f" | awk '{print $1}' | sort -u); do
    rules_total=$((rules_total + 1))
    if grep -rqF "$m.cddl \`$r\`" "$src"; then
      rules_done=$((rules_done + 1))
    elif [ "$quiet" != "--quiet" ]; then
      echo "structure  $m.cddl $r"
    fi
  done
done

labels_total=0; labels_done=0
start=$(grep -n '^| Label | Use' "$core" | cut -d: -f1)
while IFS= read -r label; do
  labels_total=$((labels_total + 1))
  if grep -rqF "$label" "$src"; then
    labels_done=$((labels_done + 1))
  elif [ "$quiet" != "--quiet" ]; then
    echo "label      $label"
  fi
done < <(tail -n +"$start" "$core" | awk '/^\| `/{print} /^$/{if (seen) exit} /^\|/{seen=1}' \
          | awk -F'|' '{print $2}' | tr -d '` ' )

echo "structures $rules_done/$rules_total, labels $labels_done/$labels_total"
[ "$rules_done" -eq "$rules_total" ] && [ "$labels_done" -eq "$labels_total" ]
