#!/usr/bin/env bash
# Spike 003 (issue #4): fetch the raw evidence about publish times for crates.
# Read-only GET/HEAD requests to crates.io, identified by a User-Agent with a
# contact URL, as the crates.io data access policy asks. Everything is saved
# under data/ for analyze.py; nothing is interpreted here.
set -euo pipefail
cd "$(dirname "$0")"
UA="sluis-spike-003 (https://github.com/iheitlager/sluis)"
mkdir -p data
# 1. Sparse index files: does an entry carry a timestamp?
curl -sS -A "$UA" -D data/index_itoa.headers -o data/index_itoa.jsonl https://index.crates.io/it/oa/itoa
curl -sS -A "$UA" -D data/index_cfg-if.headers -o data/index_cfg-if.jsonl https://index.crates.io/cf/g-/cfg-if
# 2. The web API: created_at per version (one request per crate).
curl -sS -A "$UA" -D data/api_itoa.headers -o data/api_itoa.json "https://crates.io/api/v1/crates/itoa/versions"
sleep 1
curl -sS -A "$UA" -D data/api_cfg-if.headers -o data/api_cfg-if.json "https://crates.io/api/v1/crates/cfg-if/versions"
# 3. The database dump: size and freshness only (HEAD, following the redirect, no download).
curl -sS -A "$UA" -I -L -o data/dump.headers https://static.crates.io/db-dump.tar.gz
# The data access policy (https://crates.io/data-access) is a JavaScript page and
# can't be fetched as text; FINDINGS.md cites it instead.
echo "saved: $(ls data | tr '\n' ' ')"
