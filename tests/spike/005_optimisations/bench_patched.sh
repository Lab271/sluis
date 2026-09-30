#!/usr/bin/env bash
# Spike 005: the A/B experiments. Each experiments/*.patch changes one thing in
# sluis; this copies the repository's tracked files (minus the spikes) to a
# scratch directory, applies ONE patch there, builds it into its own target
# directory, and appends the affected scenarios to data/sluis_scenarios.jsonl
# with variants prefixed by the experiment's name. Nothing in the repository is
# modified.
#   skip_unchanged_metadata.patch  Store::put_metadata rewrites nothing when the
#                                  metadata body is unchanged (no fsync)
#   no_store_fsync.patch           Store writes without fsync (an upper bound on
#                                  what a relaxed fsync policy could save)
set -euo pipefail
cd "$(dirname "$0")"
HERE=$PWD
REPO=$(cd ../../.. && pwd)
for patch in experiments/*.patch; do
  name=$(basename "$patch" .patch | tr '_' '-')
  WORK=$(mktemp -d)
  TARGET=${PATCHED_TARGET:-$WORK/target}-$name
  echo "== experiment $name"
  (cd "$REPO" && git ls-files | grep -v '^tests/spike' | while read -r f; do [ -f "$f" ] && echo "$f"; done | tar -cf - -T -) | tar -xf - -C "$WORK"
  (cd "$WORK" && patch -s -p1 < "$HERE/$patch")
  (cd "$WORK" && CARGO_TARGET_DIR="$TARGET" cargo build --release --locked -p sluis 2>&1 | tail -2)
  python3 harness.py "$TARGET/release/sluis" data/sluis_scenarios.jsonl --patched "$name"
  rm -rf "$WORK"
done
