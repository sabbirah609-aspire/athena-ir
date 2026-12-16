#!/usr/bin/env bash
# Re-run all formal verification artifacts.
# Requires: Java (TLC), Dafny, Python dev deps.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== TLC: sentinel.tla =="
if [ -n "${TLA2TOOLS_JAR:-}" ]; then
  java -cp "$TLA2TOOLS_JAR" tlc2.TLC -config formal/cfg/sentinel.cfg formal/sentinel.tla
else
  echo "TLA2TOOLS_JAR not set; skipping TLC (see docs/formal-verification.md)"
fi

echo "== Dafny: Quarantine.dfy =="
if command -v dafny >/dev/null 2>&1; then
  dafny verify formal/dafny/Quarantine.dfy
else
  echo "dafny not on PATH; skipping Dafny verification"
fi

echo "== Property-based verification suite =="
pytest tests/ -q

echo "== All verification layers done =="
