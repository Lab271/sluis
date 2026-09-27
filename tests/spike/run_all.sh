#!/usr/bin/env bash
# Run the offline checks of every spike: `make test` where a spike has one,
# otherwise `make analyze` (spikes that analyse committed evidence).
# Nothing here talks to a registry; the demos and probes stay per spike.
set -uo pipefail
cd "$(dirname "$0")"
failed=()
for dir in */; do
  dir=${dir%/}
  [ -f "$dir/Makefile" ] || continue
  if make -C "$dir" -n test >/dev/null 2>&1; then target=test
  elif make -C "$dir" -n analyze >/dev/null 2>&1; then target=analyze
  else echo "== $dir: no test or analyze target, skipped"; continue
  fi
  echo "== $dir: make $target"
  if make -s -C "$dir" "$target"; then echo "   ok"; else echo "   FAILED"; failed+=("$dir"); fi
done
if [ ${#failed[@]} -gt 0 ]; then echo "failed: ${failed[*]}"; exit 1; fi
echo "all spikes ok"
