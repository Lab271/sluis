# mTLS between sluis proxy and sluis server

A `sluis server` that other machines use takes connections only over mTLS
(ADR-0007, E8-S1): both ends present a certificate from **sluis's own CA**.
A client without one, with one from another CA, or with a revoked one fails
the TLS handshake before the server reads any HTTP. This covers the gate and
the control plane. Over mTLS the certificate is the credential, so the
per-user token stays on each machine.

For now you issue the certificates by hand. Enrollment by one-time code
(#139) and through Okta (E9) will issue the same certificates later.
Nothing about the server or proxy changes when they do.

## 1. The CA (once, kept offline)

Use **ECDSA P-256** for the CA and every certificate. It's the only key
type the Secure Enclave supports (#209), so moving a key there later
doesn't mean a new CA.

```sh
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ca.key
openssl req -new -x509 -key ca.key -subj "/CN=sluis CA" -days 1825 \
  -addext "basicConstraints=critical,CA:true" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" -out ca.pem
```

`ca.key` signs every certificate and every CRL. Keep it off the server, on
an offline machine or in a vault. `ca.pem` is public: the server and every
proxy get a copy.

`openssl ca` keeps track of what it issued and revoked, which it needs to
write a CRL. `tools/mtls-fixtures.sh` shows a minimal `ca.cnf` for it (the
test fixtures are made the same way). The commands below assume that setup.

## 2. The server

A certificate whose names cover how proxies reach the server. For
`sluis server reload` on the server itself, also include `127.0.0.1`:

```sh
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out server.key
openssl req -new -key server.key -subj "/CN=sluis.example.org" -out server.csr
openssl ca -config ca.cnf -extensions server_ext -days 365 -in server.csr -out server.pem
openssl ca -config ca.cnf -gencrl -out ca.crl     # empty until something is revoked
```

`server.toml` (next to the policy, in `~/.config/sluis`). A relative path is
taken from the directory `server.toml` is in. All four keys go together:

```toml
tls-cert = "tls/server.pem"
tls-key = "tls/server.key"
client-ca = "tls/ca.pem"
client-crl = "tls/ca.crl"
```

```sh
sluis server check                      # loads the files: "tls: ok, …"
sluis server --listen 0.0.0.0:7272 --control 0.0.0.0:7273
```

Without these four keys the server stays on loopback and refuses any other
`--listen`.

## 3. Each machine

Issue one certificate per machine, named after the person or runner it's
for. That name is what the server's logs will show.

```sh
# on the machine: the key never leaves it
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out client.key
openssl req -new -key client.key -subj "/CN=alice-laptop" -out client.csr
# at the CA
openssl ca -config ca.cnf -extensions client_ext -days 30 -in client.csr -out client.pem
```

**Keep lifetimes short: 30 days at most, fewer for CI runners.** A copied
key is only worth something until its certificate expires. sluis doesn't
enforce a maximum yet (#210), so it's up to whoever runs `openssl ca`.

Put `ca.pem` (as `server-ca.pem`), `client.pem` and `client.key` in
`~/.local/share/sluis`, mode 0600, next to the token. Then:

```sh
sluis proxy --server https://sluis.example.org:7272
sluis audit --server https://sluis.example.org:7272
```

`--server-ca`, `--client-cert` and `--client-key` override the default
places. The control plane is assumed one port up from `--server`; give
`--control https://…` if it isn't.

## 4. Revoking

```sh
openssl ca -config ca.cnf -revoke alice-laptop.pem
openssl ca -config ca.cnf -gencrl -out ca.crl
scp ca.crl server:~/.config/sluis/tls/ca.crl
```

The server notices the new CRL at its next connection and refuses the
certificate from then on, without a restart. It prints `TLS: a certificate,
key or CRL changed; now in force`. A CRL that doesn't load is refused, and
the one already in force stays (`TLS: CHANGE REFUSED …`). A revoked machine
keeps building from its own cache, but gets nothing new.

Connections that are already open finish normally. `openssl ca -gencrl`
writes a `nextUpdate` date, but sluis doesn't refuse a CRL that has passed
it, so an operator who is late regenerating doesn't cut everyone off.

## Renewing

Issue a new certificate from a new CSR before the old one expires, and
replace `client.pem` (and `client.key`, if the key is new). Restart
`sluis proxy` to pick it up. The server's certificate is renewed the same
way, and the server picks it up at the next connection.
