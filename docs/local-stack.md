# The local stack

A laptop copy of the server deployment: `sluis server` behind mTLS and Caddy in
front of the statistics page, in containers (podman, or docker compose). It
gives you somewhere to reproduce a problem seen on the VM and to try the proxy
against a real server. Needs `podman` (or `docker`) with compose, `openssl` 3
and `curl`.

```sh
make up        # builds the image, makes the CA and certificates, starts it (S3=0: no Garage)
make trust     # once (sudo): Caddy's local CA into the macOS keychain, and a hosts entry for sluis.local
open https://localhost:8443   # or https://sluis.local:8443
make down      # stops it, keeps the volumes
```

`make untrust` reverses `make trust`; `make stack-reset` stops the stack and
deletes its state, the signing keys and the mirror included. Without `make
trust` the page still answers, from `curl --cacert deploy/podman/state/caddy-root.crt
--resolve sluis.local:8443:127.0.0.1 https://sluis.local:8443/`.

## What runs

| Port (on 127.0.0.1) | What | Access |
|---|---|---|
| 7272 | the gate, the data plane | mTLS |
| 7273 | the control plane | mTLS |
| 8443 | the statistics page, through Caddy (`tls internal`), as `localhost` and `sluis.local` | HTTPS only: `http://` here answers "Client sent an HTTP request to an HTTPS server" |
| 8081 | redirects to 8443, path kept | HTTP |

Caddy stays in this stack on purpose: it is the SSL termination for the page,
the job the load balancer does on the VM. sluis binds its page to loopback
here (ADR-0022), so Caddy joins the sluis container's network instead of having
its own. 8443 and 8081 stand in for 443
and 80, which a laptop shouldn't need root for; 8081, not 8080, because 8080 is
usually taken.

## mTLS from the host

`make up` runs `tools/mtls-fixtures.sh` once (365 days) into
`deploy/podman/state/config/sluis`: the CA, a server certificate for
`localhost`, `sluis.local` and `127.0.0.1`, and a client certificate. The
files `sluis proxy` needs are in `state/config/sluis/client` (see
[mtls.md](mtls.md)):

```sh
c=deploy/podman/state/config/sluis/client
sluis proxy --server https://localhost:7272 \
  --server-ca $c/server-ca.pem --client-cert $c/client.pem --client-key $c/client.key
```

`make stack-proxy` runs that with its own keys and cache under `state/proxy`
(so it pins this stack's server key, not one from another server);
`ARGS='--port 7281'` for flags. `make stack-proxy DIRECT=1` builds the binary
with its own cargo home, straight from crates.io, for when `sluis setup` has
pointed cargo at this proxy and it isn't running yet.

`state/` is git-ignored. Its keys are readable by every local user, because the
container's user isn't the file's owner on the host; it is a laptop-only CA.
`make stack-reset` makes a new one.

## Where state lives

| What | Where |
|---|---|
| mirror, records, signing keys, token, logs | the `sluis-state` volume (`/state` in the container) |
| `server.toml`, certificates | `deploy/podman/state/config/sluis`, mounted read-only. Edit `server.toml` there, then `make down up` |
| policy | `deploy/podman/state/policy/sluis-policy.toml`, mounted writable so the web admin can save it. Edit it by hand or from `/admin`; no restart needed |
| Caddy's local CA | the `caddy-data` volume |

By default the artifacts are in Garage, an S3 store in the stack, in the two
buckets of ADR-0021: `sluis-quarantine` and `sluis-released`
(`blob-store` and `released-blob-store` in the generated `server.toml`). The log
tables (ADR-0023) go to a third bucket, `sluis-logs`, under `logs/<table>/`
(`log-store`); only their write-ahead log stays on the `sluis-state` volume. Garage's
data is in the `garage-data` and `garage-meta` volumes; its key is in
`deploy/podman/state/s3.env`, which sluis reads from its environment, never from
`server.toml`. `make up S3=0` keeps the artifacts on the `sluis-state` volume and
starts no Garage. The same key opens all three buckets here; scoping a key per bucket
(data plane read-only on released) is for a real deployment.

Garage shares sluis's network, as Caddy does, because sluis takes plain
`http://` to loopback only: it is at `127.0.0.1:3900` for sluis, and not
published. sluis starts before Garage is ready on a first `make up` and comes
back by itself until the buckets answer. Garage and Caddy live in sluis's network,
so recreate the three together (`make down`, `make up`), never sluis alone: a
lone new sluis container cannot reach Garage and exits with "Connection refused".

## The image

`deploy/podman/Containerfile`: a static musl binary on `FROM scratch`, built by
`cargo auditable` (the dependency list is inside the binary), both base images
pinned by digest. `make image` passes the commit's time as `SOURCE_DATE_EPOCH`,
so the same commit gives the same image. `make sbom` writes a CycloneDX SBOM of
it with syft (`deploy/podman/state/sluis.cdx.json`), reading the image as a
archive so it works with podman as well as docker. `tools/sbom_validate.py` (Python 3.9, standard
library) then checks it against the repo: every crate in the image is pinned in
`Cargo.lock` at that version, and every crate under `[dependencies]`, `sluis`
itself included, is in the image. `make sbom` fails if not; it is not part of CI.

`make stack-smoke` checks the page over HTTPS, the redirect, and the mTLS
refusals and acceptance on the gate, and that the Garage buckets exist. `make stack-test` starts the stack and runs it; it is a local check, not part of CI.
