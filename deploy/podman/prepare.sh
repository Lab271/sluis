#!/bin/sh
# Make deploy/podman/state: the mTLS files from sluis's own CA
# (tools/mtls-fixtures.sh, docs/mtls.md), once, and server.toml, every time,
# because it depends on S (`prepare.sh 0` keeps the artifacts on the
# filesystem). Garage's secrets are made once too. An existing CA is kept.
set -eu
cd "$(dirname "$0")"
s3=${1:-1}
conf=state/config/sluis
mkdir -p "$conf/tls" "$conf/client" state/policy
# The container's user (65532) must write here; laptop-only, git-ignored.
chmod 0777 state/policy
# An explicit --policy must exist; an empty file is the default policy.
[ -f state/policy/sluis-policy.toml ] || : >state/policy/sluis-policy.toml
chmod 0666 state/policy/sluis-policy.toml
if [ ! -f "$conf/tls/ca.pem" ]; then
KEEP_CA_KEY=1 DAYS=365 SAN="DNS:localhost, DNS:sluis.local, IP:127.0.0.1" \
	../../tools/mtls-fixtures.sh "$conf/tls" >/dev/null
# The container's user is not the file's owner on the host. These keys belong
# to a laptop-only CA in a git-ignored directory: readable, not secret.
chmod 0644 "$conf"/tls/*.key
# What `sluis proxy` needs, named as docs/mtls.md names them.
cp "$conf/tls/ca.pem" "$conf/client/server-ca.pem"
cp "$conf/tls/client.pem" "$conf/tls/client.key" "$conf/client/"
echo "wrote deploy/podman/state/config/sluis (CA, server and client certificates)"
fi

# Enrollment (ADR-0029): an intermediate CA signed by the stack's root, so the
# web's Invitations and Clients screens work. Made once, kept like the CA.
if [ ! -f "$conf/tls/enroll-ca.pem" ]; then
	[ -f "$conf/tls/ca.key" ] || {
		echo "prepare: this stack's CA predates enrollment (no ca.key); run make stack-reset, then make up" >&2
		exit 1
	}
	cargo run -q -- server init-enroll --root-ca "$conf/tls/ca.pem" \
		--root-key "$conf/tls/ca.key" --dir "$conf/tls" >/dev/null
	chmod 0644 "$conf/tls/enroll-ca.key"
	echo "wrote the enrollment CA in deploy/podman/state/config/sluis/tls"
fi

# Garage's secrets, and sluis's key to it, kept for the life of the volumes.
if [ ! -f state/garage.env ]; then
	hex() { openssl rand -hex "$1"; }
	printf 'GARAGE_RPC_SECRET=%s\nGARAGE_ADMIN_TOKEN=%s\n' "$(hex 32)" "$(hex 16)" >state/garage.env
	printf 'AWS_ACCESS_KEY_ID=GK%s\nAWS_SECRET_ACCESS_KEY=%s\n' "$(hex 12)" "$(hex 32)" >state/s3.env
fi

cat >"$conf/server.toml" <<'TOML'
tls-cert = "tls/server.pem"
tls-key = "tls/server.key"
client-ca = "tls/ca.pem"
client-crl = "tls/empty.crl"
enroll-ca = "tls/enroll-ca.pem"
enroll-ca-key = "tls/enroll-ca.key"
TOML
if [ "$s3" != 0 ]; then
	cat >>"$conf/server.toml" <<'TOML'
# Garage in the stack: the quarantine and the released bucket (ADR-0021), and
# a bucket of their own for the log tables (ADR-0023).
# Its key is in the environment (state/s3.env), never in this file.
blob-store = "s3://sluis-quarantine?endpoint=http://127.0.0.1:3900&region=garage"
released-blob-store = "s3://sluis-released?endpoint=http://127.0.0.1:3900&region=garage"
log-store = "s3://sluis-logs/logs?endpoint=http://127.0.0.1:3900&region=garage"
TOML
fi
