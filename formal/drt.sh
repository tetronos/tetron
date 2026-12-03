#!/bin/sh
# Differential test: build the Lean model's tetron_drt executable, then run the
# ignored Rust test that compares it with the real addressing functions.
# Environment: TETRON_DRT_CASES (default 1000000), TETRON_DRT_SEED (default 1).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
(cd "$here/lean" && lake build tetron_drt)
cd "$here/.."
TETRON_DRT_LEAN="$here/lean/.lake/build/bin/tetron_drt" \
  cargo -q test --release --test formal_drt_addressing -- --ignored --nocapture
