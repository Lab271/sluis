# mTLS between sluis proxy and sluis server

A `sluis server` that other machines use takes connections only over mTLS
(ADR-0007, E8-S1): both ends present a certificate from **sluis's own CA**.
A client without one, with one from another CA, or with a revoked one fails
the TLS handshake before the server reads any HTTP. This covers the gate and
the control plane. Over mTLS the certificate is the credential, so the
per-user token stays on each machine.

Client certificates can be issued by hand (below) or by **enrollment**: an
admin mints a one-time invitation and the machine trades it for a 7-day
certificate that its proxy renews itself (see Enrollment). Enrollment through
Okta (E9) will issue the same certificates later.

## Enrollment by invitation

The steps for a machine, and how to clean up, are in [enrollment.md](enrollment.md); the server serves them at `/help` with no sign-in. This section is the CA side.

Once, on a machine that holds the root CA's key (it stays offline):

```sh
sluis server init-enroll --root-ca ca.pem --root-key ca.key --dir ./tls
```

It writes an intermediate CA, `enroll-ca.pem` and `enroll-ca.key`, and prints
the two `server.toml` lines to add (`enroll-ca`, `enroll-ca-key`). Then, per
machine, on the server:

```sh
sluis admin enroll --for build-agent-7 --url https://sluis.example.org:7273
# sluis-invite:https://sluis.example.org:7273#<fingerprint>:<secret>
```

The invitation is single-use and valid for 6 hours (`--ttl`, at most 24h).
On the machine:

```sh
sluis login --code 'sluis-invite:...'   # or --code - from stdin, or $SLUIS_INVITE
```

It checks the server's CA against the fingerprint in the invitation before
sending the secret, then stores the client key and certificate, `server-ca.pem`
and the server's snapshot key in `~/.local/share/sluis`. `sluis proxy` renews
the certificate half way through its 7 days. `sluis status` shows when it
expires and how the last renewal went, and warns when under a quarter of its
life remains. `sluis renew` renews it now instead of waiting: a running proxy
reads its certificate at start, so restart it afterwards (`sluis-bar` does that
for you). A certificate that has already expired cannot renew itself: ask the
operator for a new invitation and run `sluis login` again. `sluis admin revoke NAME` shuts a
machine out at its next connection.

`sluis admin enroll --list` shows every invitation on record (pending, used,
expired) by id, never its secret, and `sluis admin enroll --withdraw ID` takes
back an unused one, so its secret no longer redeems. `sluis admin clients`
lists the enrolled clients with when their certificate expires, when one was
last issued to them (their renewal, about every half life: the server sees a
client only then, so this is not a per-request "last seen") and who enrolled
them.

A proxy can enroll itself in one step, with no separate login:

```sh
sluis proxy --server https://sluis.example.org:7272 --enroll-token -   # token on stdin
sluis proxy --server https://sluis.example.org:7272 --enroll-token env # from $SLUIS_INVITE
```

`--enroll-token` redeems the invitation, then starts with the certificate it
got. With `--no-cache` ([build-image.md](build-image.md)) the key, certificate,
CA and the server's snapshot key stay in memory, renewal included, and nothing
is written. Prefer `-` or `env` to the token itself on the command line, where `ps`
shows it. On a machine that already has a certificate the token is ignored,
so a restart with the same, now spent, token still starts. The token is
single-use, short-lived (`--ttl`), bound to the name it was minted for, stored
hashed, and the key never leaves the machine. The redeem endpoint needs no
certificate, answers identically for an unknown, used or expired token, and
allows ten tries per address per 15 minutes; each redemption goes to the
operational log with the name, the minter and the peer address.

## Quick start: `sluis server init-tls`

```sh
sluis server init-tls ./tls --name sluis.example.org --name 10.1.2.3
```

It writes a new CA and everything a server needs to listen beyond loopback:

| File | What | Where |
|---|---|---|
| `ca.pem` | the CA certificate, public: every proxy gets a copy | `./tls` |
| `server.pem`, `server.key` | the server certificate for the given names (DNS names and IP addresses; the first is also the common name), and its key | `./tls` |
| `ca.crl` | an empty CRL, until something is revoked | `./tls` |
| `ca.key` | the CA's private key | `./ca-private/` (or `--ca-key FILE`) |

`./tls` is the directory to mount into a container. **`ca.key` is written
apart from it, on purpose: it signs every certificate and CRL, so move it
off this machine, to a vault or an offline disk, and never mount it into the
server.** The command refuses to run if any of the five files exists, so it
can't replace a key a server is running with. It prints the four
`server.toml` lines to paste (step 2 below).

The keys are ECDSA P-256, as in steps 1 and 2. The CA certificate is valid
for 5 years. **The server certificate is valid for 365 days** and the
command takes no other lifetime. It's the longest sluis issues for a
server: renew it before it expires (see Renewing). Names the proxies and
`sluis server reload` use must be among the `--name`s: add `--name
127.0.0.1` if `reload` runs on the server itself.

The command issues no client certificate; see step 3, or Enrollment.
Everything it writes is user-only (0700 and 0600), so a container that runs
as another user needs the files `chown`ed to it.

The rest of this page is the same thing by hand, with `openssl`, which
stays valid beside it as long as the certificates come from the same CA.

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
places. The gate logs each artifact it hands out in its `downloads` table,
with the certificate's common name as `who` (docs/logs.md).

## 4. Revoking

```sh
openssl ca -config ca.cnf -revoke alice-laptop.pem
openssl ca -config ca.cnf -gencrl -out ca.crl
scp ca.crl server:~/.config/sluis/tls/ca.crl
```

The server notices the new CRL at its next connection and refuses the
certificate from then on, without a restart. It prints `TLS: a certificate,
key or CRL changed; now in force`. A CRL that doesn't load is refused, and
the one already in force stays. `TLS: CHANGE REFUSED …` is printed again
every minute, at the next connection, until the file is fixed. A revoked
machine keeps building from its own cache, but gets nothing new.

Every refused handshake is logged with the client's address and the reason:
`TLS: refused 192.0.2.7:51234: revoked`, or `unknown CA`, `no certificate`,
`expired`, `timeout`. That's one line per address per minute. The next line
says how many were left out, so a client retrying in a loop or a flood can't
fill the log.

Connections that are already open finish normally. `openssl ca -gencrl`
writes a `nextUpdate` date, but sluis doesn't refuse a CRL that has passed
it, so an operator who is late regenerating doesn't cut everyone off.

## Renewing

Issue a new certificate from a new CSR before the old one expires, and
replace `client.pem` (and `client.key`, if the key is new). Restart
`sluis proxy` to pick it up. The server's certificate is renewed the same
way, and the server picks it up at the next connection.

`init-tls` doesn't renew: it won't reuse an existing CA, and running it
again makes a new CA that no proxy trusts. For a server certificate it made,
fetch the CA key back from where you keep it and sign a new certificate
with `openssl x509 -req`:

```sh
openssl req -new -key server.key -subj "/CN=sluis.example.org" -out server.csr
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -days 365 \
  -extfile <(printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:sluis.example.org') \
  -out server.pem
```

A renewal inside sluis comes with key management (#140).

## Dogfooding: one box and a few laptops

Before a server is shared across the organization, run it for a small
group on one Linux machine (#178). It finds what breaks on a real host,
with real latency and a server that keeps running, and gives a first
measure of what the shared mirror saves.

**The box.** Build sluis there (`cargo install --locked --path .`), make
the CA and the server certificate as in steps 1 and 2, with the box's DNS
name in the certificate. Let only the group's network reach ports 7272 and
7273. mTLS keeps everyone else out, but there's no reason to offer them a
handshake. Then run the server under the service manager:

```ini
# /etc/systemd/system/sluis.service
[Service]
User=sluis
ExecStart=/usr/local/bin/sluis server --listen 0.0.0.0:7272 --control 0.0.0.0:7273
# reload asks the control plane, with a client certificate of the sluis user's own
ExecReload=/usr/local/bin/sluis server reload --control https://127.0.0.1:7273
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

Issue the `sluis` user its own client certificate (step 3) for
`ExecReload`. Then `sluis server check` should print `tls: ok`.

**Each laptop.** Issue it a certificate, then follow
[onboarding](onboarding.md#2-point-cargo-npm-uv-pip-and-go-at-sluis) with
`--server https://BOX:7272`.

**What to look at, for about a week:**

- A package the second person resolves costs the registry nothing: it has
  no new `fetch` row in the box's `upstream` table.
- `sluis server recall PACKAGE_URL --reason …` on the box reaches every
  laptop through the snapshot, cached copies included (`SNAPSHOT:` and
  `RETRO-CHECK:` lines in the proxy's output).
- After a restart, the book, mirror, Go index table and keys are all still
  there. Proxies ride out a server restart, and a revoked laptop is refused
  at the next connection.
- Disk growth of the mirror and of `~/.local/state/sluis/log`, and the
  server's startup time as the book grows.
- Latency for cargo, npm, uv/pip and go, compared with direct access.

File what breaks as issues.

**The value signal**, measured once at the end: how many artifacts the
proxies got from the server, against how many the server had to fetch.
Run this with DuckDB on the box, in `~/.local/state/sluis/log`:

```sql
-- artifacts the gate handed to the proxies
SELECT count(*) FROM read_parquet('downloads/**/*.parquet', hive_partitioning = false);
-- artifacts the server fetched from a registry
SELECT count(*) FROM read_parquet('upstream/**/*.parquet', hive_partitioning = false)
WHERE event = 'fetch' AND json_extract_string(fields, '$.sha256') IS NOT NULL
  AND regexp_matches(json_extract_string(fields, '$.url'), '\.(crate|tgz|whl|tar\.gz|zip)$');
```

The difference is what the shared mirror saved the registries. The tables
keep `log-retention-days`; the current hour shows up in the Parquet files
once it has closed.
