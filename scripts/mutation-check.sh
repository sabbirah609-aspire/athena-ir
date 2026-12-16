#!/usr/bin/env bash
# Semantic mutation check: the verification suite must kill every mutant
# of the trusted core. Run in CI; locally requires the dev deps.
set -euo pipefail
cd "$(dirname "$0")/.."

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

mutate() {  # mutate <file> <python-sed-expression>
  cp "$1" "$TMP/$(basename "$1")"
  python3 -c "
import sys
path = '$1'
src = open(path).read()
open('$TMP/$(basename "$1").orig', 'w').write(src)
open(path, 'w').write($2)
"
}

restore() {
  cp "$TMP/$(basename "$1").orig" "$1"
}

run_suite() { python3 -m pytest tests/ -q --no-header >/dev/null 2>&1; }

fail=0

echo "M1: flip blast-radius comparison"
mutate src/athena_ir/core/state.py "src.replace('contained >= self.blast_radius_limit', 'contained > self.blast_radius_limit')"
if run_suite; then echo "  SURVIVED (bad)"; fail=1; else echo "  killed"; fi
restore src/athena_ir/core/state.py

echo "M2: drop rollback-plan requirement"
mutate src/athena_ir/core/policy.py "src.replace('and not req.rollback_plan', '')"
if run_suite; then echo "  SURVIVED (bad)"; fail=1; else echo "  killed"; fi
restore src/athena_ir/core/policy.py

echo "M3: allow all actions"
mutate src/athena_ir/core/policy.py "src.replace('if req.action_type not in p[\"allowed_actions\"]:', 'if False:')"
if run_suite; then echo "  SURVIVED (bad)"; fail=1; else echo "  killed"; fi
restore src/athena_ir/core/policy.py

echo "M4: remove evidence hashing"
mutate src/athena_ir/ir/evidence.py "src.replace('self.hash = _hash(payload)', 'self.hash = \"0\"')"
if run_suite; then echo "  SURVIVED (bad)"; fail=1; else echo "  killed"; fi
restore src/athena_ir/ir/evidence.py

if [ "$fail" -eq 1 ]; then
  echo "MUTATION CHECK FAILED: suite did not kill all mutants"
  exit 1
fi
echo "All mutants killed — verification suite is effective."
