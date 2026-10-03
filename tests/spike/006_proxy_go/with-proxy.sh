#!/usr/bin/env bash
# Start the spike proxy, run a command against it, and stop the proxy again,
# so the demo targets start and terminate on their own: no second terminal.
# The proxy answers `/sumdb/sum.golang.org/supported` itself, so readiness is
# checked without talking to the network. Its log ends up in .sandbox/proxy.log.
set -uo pipefail
cd "$(dirname "$0")"
PORT=${PORT:-7276}
BIN=target/release/spike-006-go-proxy
[ -x "$BIN" ] || { echo "run 'make install' first"; exit 1; }
if curl -s --max-time 1 -o /dev/null "http://127.0.0.1:$PORT/"; then
  echo "something already listens on 127.0.0.1:$PORT (a 'make serve' still running?); stop it, or use PORT=<n>"
  exit 1
fi
mkdir -p .sandbox
: > .sandbox/sums.txt
"$BIN" --port "$PORT" --sums "$PWD/.sandbox/sums.txt" ${VERBOSE:+--verbose} > .sandbox/proxy.log 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null' EXIT
for _ in $(seq 50); do
  curl -sf --max-time 1 -o /dev/null "http://127.0.0.1:$PORT/mod/sumdb/sum.golang.org/supported" && break
  kill -0 "$pid" 2>/dev/null || { echo "proxy did not start:"; cat .sandbox/proxy.log; exit 1; }
  sleep 0.1
done
kill -0 "$pid" 2>/dev/null || { echo "proxy exited:"; cat .sandbox/proxy.log; exit 1; }
status=0
"$@" || status=$?
echo "proxy stopped; its log is in .sandbox/proxy.log"
exit "$status"
