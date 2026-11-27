#!/usr/bin/env bash
# Documentation-only checks, no build: every ADR is listed in the ADR index,
# and every relative markdown link in the docs points at a file that exists.
set -euo pipefail
cd "$(dirname "$0")/.."
fail=0

for f in .openspec/adr/[0-9]*.md; do
  b=$(basename "$f")
  grep -q "($b)" .openspec/adr/index.md || { echo "not in ADR index: $b"; fail=1; }
done

while IFS= read -r f; do
  dir=$(dirname "$f")
  while IFS= read -r link; do
    t=${link%%#*}
    [ -z "$t" ] && continue
    [ -e "$dir/$t" ] || { echo "$f: broken link $link"; fail=1; }
  done < <(grep -oE '\]\([^)#:][^)]*\)' "$f" | sed -E 's/^\]\(//; s/\)$//' | grep -vE '^(https?|mailto):' || true)
done < <(git ls-files '*.md')

exit $fail
