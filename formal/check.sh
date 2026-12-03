#!/bin/sh
# Build the Lean models, then fail on any theorem that depends on sorry or on an
# axiom outside the allowlist (Lean's three standard axioms and bv_decide's
# per-theorem native certificate check).
set -eu
cd "$(dirname "$0")/lean"
lake build
out=$(lake env lean AxiomAudit.lean)
printf '%s\n' "$out"
bad=$(printf '%s\n' "$out" | tr ',[]' '\n\n\n' | sed 's/^ *//; s/ *$//' \
  | grep -v -e '^$' -e 'depends on axioms' -e '^propext$' -e '^Classical.choice$' \
            -e '^Quot.sound$' -e '\._native\.bv_decide\.ax_[0-9_]*$' || true)
if [ -n "$bad" ]; then
  printf 'FAIL: disallowed axioms:\n%s\n' "$bad" >&2
  exit 1
fi
n=$(printf '%s\n' "$out" | grep -c 'depends on axioms')
echo "OK: $n theorems, axioms within allowlist"
