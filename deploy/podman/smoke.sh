#!/bin/sh
# Smoke check for the local stack (#243), run by `make stack-smoke` against a
# running `make up`, or `make stack-test` for both. Needs curl. Touches no keychain or hosts file.
set -eu
cd "$(dirname "$0")"
conf=state/config/sluis
fail=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }

# Caddy's root appears when it first serves sluis.local; give it a moment.
root=state/caddy-root.crt
for _ in 1 2 3 4 5 6 7 8 9 10; do
	${CONTAINER_ENGINE:-podman} exec sluis-caddy cat /data/caddy/pki/authorities/local/root.crt >"$root" 2>/dev/null && [ -s "$root" ] && break
	sleep 1
done

# sluis may still be starting after `make up` (it is recreated once Garage is up).
for _ in $(seq 1 30); do
	curl -fsS --max-time 2 --cacert "$root" --resolve sluis.local:8443:127.0.0.1 https://sluis.local:8443/stats.json >/dev/null 2>&1 && break
	sleep 1
done

# 1. The stats page, over HTTPS, through Caddy, verified against Caddy's CA.
if curl -fsS --max-time 10 --cacert "$root" --resolve sluis.local:8443:127.0.0.1 \
	https://sluis.local:8443/stats.json | grep -q '"'; then ok "stats page over HTTPS (Caddy local CA)"; else bad "stats page over HTTPS"; fi

# 2. The redirect from 8081 lands on 8443, path kept.
loc=$(curl -s -o /dev/null -w '%{redirect_url}' --max-time 10 --resolve sluis.local:8081:127.0.0.1 "http://sluis.local:8081/x?y=1" || true)
[ "$loc" = "https://sluis.local:8443/x?y=1" ] && ok "8081 redirects to $loc" || bad "8081 redirect (got '$loc')"

# 3. The data plane refuses a client without a certificate...
if curl -sS --max-time 10 --cacert "$conf/tls/ca.pem" https://localhost:7272/ >/dev/null 2>&1; then
	bad "data plane answered without a client certificate"
else ok "data plane refuses a client without a certificate"; fi

# 4. ...and a client from another CA...
if curl -sS --max-time 10 --cacert "$conf/tls/ca.pem" --cert "$conf/tls/stranger.pem" --key "$conf/tls/stranger.key" \
	https://localhost:7272/ >/dev/null 2>&1; then
	bad "data plane answered a certificate from another CA"
else ok "data plane refuses a certificate from another CA"; fi

# 5. ...and takes one from sluis's CA (any HTTP status: the handshake is the check).
if curl -sS --max-time 10 --cacert "$conf/tls/ca.pem" --cert "$conf/tls/client.pem" --key "$conf/tls/client.key" \
	-o /dev/null https://localhost:7272/ 2>/dev/null; then ok "data plane takes a client certificate from sluis's CA"
else bad "data plane refused a valid client certificate"; fi

# 6. With S3 (the default), Garage holds both artifact buckets (ADR-0021) and the log bucket (ADR-0023).
if ${CONTAINER_ENGINE:-podman} ps --format '{{.Names}}' | grep -qx sluis-garage; then
	for bucket in sluis-quarantine sluis-released sluis-logs; do
		if ${CONTAINER_ENGINE:-podman} exec sluis-garage /garage bucket info "$bucket" >/dev/null 2>&1; then ok "Garage bucket $bucket"
		else bad "Garage bucket $bucket"; fi
	done
fi

exit $fail
