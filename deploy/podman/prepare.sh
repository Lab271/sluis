#!/bin/sh
# Make deploy/podman/state, once: the mTLS files from sluis's own CA
# (tools/mtls-fixtures.sh, docs/mtls.md) and the server.toml that uses them.
# Already there: nothing is touched, so `make up` keeps its CA.
set -eu
cd "$(dirname "$0")"
conf=state/config/sluis
if [ -f "$conf/server.toml" ]; then exit 0; fi
mkdir -p "$conf/tls" "$conf/client"
DAYS=365 SAN="DNS:localhost, DNS:sluis.local, IP:127.0.0.1" \
	../../tools/mtls-fixtures.sh "$conf/tls" >/dev/null
# The container's user is not the file's owner on the host. These keys belong
# to a laptop-only CA in a git-ignored directory: readable, not secret.
chmod 0644 "$conf"/tls/*.key
# What `sluis proxy` needs, named as docs/mtls.md names them.
cp "$conf/tls/ca.pem" "$conf/client/server-ca.pem"
cp "$conf/tls/client.pem" "$conf/tls/client.key" "$conf/client/"
cat >"$conf/server.toml" <<'TOML'
tls-cert = "tls/server.pem"
tls-key = "tls/server.key"
client-ca = "tls/ca.pem"
client-crl = "tls/empty.crl"
TOML
echo "wrote deploy/podman/state/config/sluis (CA, server and client certificates, server.toml)"
