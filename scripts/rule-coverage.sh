#!/usr/bin/env bash
# List SPEC.md rule IDs that have no test named after them (`fn <id>_…`).
# Exit 1 when any is missing. Usage: scripts/rule-coverage.sh [--except 'H1 H2 …']
set -euo pipefail
cd "$(dirname "$0")/.."
except=" ${2:-} "
ids=$( { grep -oE '^- [A-Z][0-9]+ —' SPEC.md | awk '{print $2}'
         grep -oE '^\| [A-Z][0-9]+ \|' SPEC.md | awk '{print $2}'
         grep -oE 'M[0-9]+:' SPEC.md | tr -d ':'; } | sort -u -V)
tested=$(grep -rhoE 'fn [a-z][0-9]+_' src tests | sed -E 's/fn ([a-z][0-9]+)_/\1/' | tr '[:lower:]' '[:upper:]' | sort -u)
missing=()
for id in $ids; do
  [[ "$except" == *" $id "* ]] && continue
  grep -qx "$id" <<<"$tested" || missing+=("$id")
done
total=$(wc -w <<<"$ids")
if ((${#missing[@]})); then
  echo "rule IDs without a test (${#missing[@]} of $total): ${missing[*]}"
  exit 1
fi
echo "every rule ID has a test ($total IDs)"
