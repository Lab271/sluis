#!/bin/sh
# Regenerate the mTLS test fixtures in tests/fixtures/mtls (E8-S1, #141): a
# sluis CA, a server certificate for 127.0.0.1 and localhost, two client
# certificates of which one is revoked, the CRL that revokes it, an empty
# CRL, and a client certificate from another CA. ECDSA P-256 throughout
# (the key type the Secure Enclave supports, #209). Valid for 100 years:
# test fixtures, never a deployment's certificates.
#
# This is also the by-hand procedure the runbook describes
# (docs/mtls.md), in miniature. Needs OpenSSL 3.
#
# DAYS and SAN override the lifetime and the server certificate's names; the
# local stack (deploy/podman, #243) sets both. KEEP_CA_KEY=1 also writes the
# root's key as ca.key, which the stack needs to make its enrollment CA
# (ADR-0029); the test fixtures never keep it.
set -eu

out="${1:-tests/fixtures/mtls}"
days="${DAYS:-36500}"
san="${SAN:-DNS:localhost, IP:127.0.0.1}"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$out"

key() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1"; }

# A CA: `openssl ca` keeps its database in $work/$1.
ca() {
	name=$1
	mkdir -p "$work/$name"
	: >"$work/$name/index.txt"
	echo 1000 >"$work/$name/serial"
	echo 1000 >"$work/$name/crlnumber"
	cat >"$work/$name/ca.cnf" <<EOF
[ca]
default_ca = local
[local]
dir = $work/$name
database = \$dir/index.txt
serial = \$dir/serial
crlnumber = \$dir/crlnumber
new_certs_dir = \$dir
certificate = $out/$name.pem
private_key = $work/$name/ca.key
default_md = sha256
default_crl_days = $days
policy = any
copy_extensions = none
[any]
commonName = supplied
[ca_ext]
basicConstraints = critical, CA:true
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
[server_ext]
basicConstraints = critical, CA:false
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = $san
authorityKeyIdentifier = keyid
[client_ext]
basicConstraints = critical, CA:false
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
authorityKeyIdentifier = keyid
EOF
	key "$work/$name/ca.key"
	openssl req -new -x509 -key "$work/$name/ca.key" -subj "/CN=$name" -days $days \
		-config "$work/$name/ca.cnf" -extensions ca_ext -out "$out/$name.pem"
}

# issue CA NAME EXTENSIONS: a key and a certificate for CN=NAME.
issue() {
	key "$out/$2.key"
	openssl req -new -key "$out/$2.key" -subj "/CN=$2" -out "$work/$2.csr"
	openssl ca -batch -notext -config "$work/$1/ca.cnf" -extensions "$3" -days $days \
		-in "$work/$2.csr" -out "$out/$2.pem" 2>/dev/null
}

ca ca
issue ca server server_ext
issue ca client client_ext
issue ca revoked client_ext
openssl ca -config "$work/ca/ca.cnf" -gencrl -out "$out/empty.crl" 2>/dev/null
openssl ca -config "$work/ca/ca.cnf" -revoke "$out/revoked.pem" 2>/dev/null
openssl ca -config "$work/ca/ca.cnf" -gencrl -out "$out/ca.crl" 2>/dev/null

[ -z "${KEEP_CA_KEY:-}" ] || install -m 0600 "$work/ca/ca.key" "$out/ca.key"

ca other-ca
issue other-ca stranger client_ext

echo "mTLS fixtures written to $out"
