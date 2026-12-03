# Container builds through sluis

A container build that runs `cargo build`, `go build`, `uv sync` or `npm ci`
reaches the public registries from inside a fresh container. Put sluis in
the way: the build resolves through your sluis server, and sees the same
checks as everyone else.

The `sluis-build` image is the sluis binary and nothing else (static musl, on
`scratch`). Inside it, `sluis proxy --no-cache` is the proxy of
[onboarding](onboarding.md#2-point-cargo-npm-uv-pip-and-go-at-sluis), for a
container that is thrown away:

- **no store**: artifacts come from the server each time, verified again.
  The server is the cache, shared by every build;
- **no `served` table** (nothing is served offline, so there is nothing to
  check afterwards);
- **no snapshot or pinned key on disk**: the proxy still polls the server's
  snapshot, and still refuses what it withdraws, but keeps it in memory.

`--no-cache` doesn't go with `--offline`. The one file the proxy still writes
is the per-user token, under `$XDG_DATA_HOME/sluis` (`/state/data/sluis` in the
image): the proxy's own guard on its loopback port, which `sluis setup` reads
to configure the package managers. It is made at start and is gone with the
container.
A proxy that enrolls with `--enroll-token` keeps its certificate, key and CA in
memory as well, and renews them there: they are in no layer.

Build the image from a checkout you trust (`make image-build`, which gives
`sluis-build:local`). There is no published image yet.

## Credentials

The proxy reaches the server over mTLS ([mtls.md](mtls.md)). The client
certificate and key, and the server's CA, are **build secrets**, never `COPY`
or `ARG` (those stay in the image's layers and history):

```sh
podman build \
  --secret id=sluis-ca,src=server-ca.pem \
  --secret id=sluis-cert,src=client.pem \
  --secret id=sluis-key,src=client.key \
  --build-arg SLUIS_SERVER_KEY=<the server's key, hex> \
  -t myapp .
```

**Issue the client certificate for the build, and keep it short: 30 days at
most** (ADR-0008), a day or less for a one-off or CI build that you can mint at
the start of the job. A key copied out of a build log or a cache is worth
only as long as the certificate is.

A new container has no pinned server key. Without `--server-key` the proxy
trusts the key it sees first, every build. Pass the key ([onboarding](onboarding.md#2-point-cargo-npm-uv-pip-and-go-at-sluis)
says where to find it), a public value, as the build argument above, so a build
that reaches the wrong server fails instead. A proxy that enrolled with an
invitation (`--enroll-token`, [mtls.md](mtls.md)) needs no `--server-key`: the
server hands over its key with the certificate, and the proxy pins that one.
`--no-cache` reads a `server.pub` that is already in the state directory the
same way, and writes none.

## 1. `COPY --from`: sluis in your build

Copy the binary into the build stage and run the proxy in the same `RUN` as
the build. It starts, the build resolves through it, and it ends with the
`RUN`:

```dockerfile
FROM sluis-build:local AS sluis

FROM docker.io/library/rust:alpine AS build
ARG SLUIS_SERVER=https://sluis.example.org:7272
ARG SLUIS_SERVER_KEY
COPY --from=sluis /sluis /usr/local/bin/sluis
WORKDIR /app
COPY . .
RUN --mount=type=secret,id=sluis-ca,target=/run/secrets/sluis-ca \
    --mount=type=secret,id=sluis-cert,target=/run/secrets/sluis-cert \
    --mount=type=secret,id=sluis-key,target=/run/secrets/sluis-key \
    sluis proxy --no-cache --server "$SLUIS_SERVER" --server-key "$SLUIS_SERVER_KEY" \
      --server-ca /run/secrets/sluis-ca --client-cert /run/secrets/sluis-cert \
      --client-key /run/secrets/sluis-key >/tmp/proxy.log 2>&1 & \
    until grep -q 'proxy:' /tmp/proxy.log; do sleep 0.2; done; \
    sluis setup && BUILD COMMAND || { cat /tmp/proxy.log; exit 1; }
```

`sluis setup` points cargo, npm, uv, pip and go at the proxy, in the
container's home. Replace `BUILD COMMAND` (and the base image) for your
language:

| | Base image | `BUILD COMMAND` |
|---|---|---|
| Rust | `rust:alpine` (needs `musl-dev`) | `cargo build --release --locked` |
| Go | `golang` | `go build ./...` (commit `go.sum`) |
| Python | `python` (with `uv`) | `uv sync --frozen` |
| npm | `node` | `npm ci` |

Keep the proxy on its default port, 7271: a `uv.lock` names it
([onboarding](onboarding.md#2-point-cargo-npm-uv-pip-and-go-at-sluis)). Use
the lockfile commands in the table. They fetch exactly what the lockfile
records, which is what sluis and your CI checked.

The result image is yours: it has `/usr/local/bin/sluis` in the build stage
only, if you take the final image from another stage (`FROM scratch`,
`distroless`) and copy only the build's output into it. The secrets were
mounted, not copied, and are in no layer.

## 2. Sidecar: sluis beside your build

Keep your build image as it is and run the proxy next to it, in a pod (or
`docker run --network container:NAME`), so both see the same `127.0.0.1`.
The proxy's home is a volume the build shares: `sluis setup` writes the
package managers' config there, and reads the proxy's token from it.

```sh
podman volume create sluis-home
podman pod create --name build

podman run -d --pod build --name sluis-proxy -v sluis-home:/state \
  -v ./secrets:/secrets:ro,Z \
  sluis-build:local proxy --no-cache \
    --server https://sluis.example.org:7272 --server-key "$SLUIS_SERVER_KEY" \
    --server-ca /secrets/server-ca.pem --client-cert /secrets/client.pem \
    --client-key /secrets/client.key

# once the proxy says "layers: 3 on", write the package managers' config
podman run --rm --pod build -v sluis-home:/state sluis-build:local setup

# the build, as it was: HOME (and cargo's own CARGO_HOME) is the shared volume
podman run --rm --pod build -v sluis-home:/state -e HOME=/state \
  -e CARGO_HOME=/state/.cargo -v .:/app:Z -w /app rust:alpine \
  cargo build --release --locked
```

The last command is the only line that changes by language (`go build ./...`
with `golang`, `uv sync --frozen` with a Python image, `npm ci` with
`node`), as the table above. Only cargo has a variable of its own that the
official image sets (`CARGO_HOME`, which `-e` overrides); go, npm, uv and pip
read their configuration from `HOME`. Stop it all with `podman pod rm -f build` and `podman volume rm
sluis-home`; the token and the configuration go with them.

Use the secrets of your CI instead of `./secrets` (`podman run --secret`, or
the runner's own mechanism). They are files in the proxy container only: the
build container never sees them.

## Checking it

`make build-smoke` builds a small Rust project in a container through a sluis
server on `127.0.0.1:7272`, with the image above (`scripts/build-smoke.sh`);
the `image` workflow runs it. It needs the network: the server fetches OSV's
data and the crate comes from crates.io. Over plain HTTP the proxy sends its
token, which has to be the server's: the script hands it to the build as a
secret. Set `SLUIS_SMOKE_PORT` when something else, such as `make up`, holds
7272. It builds a Rust project with the `COPY --from` pattern; the sidecar
pattern was run by hand for Rust the same way. The Go, Python and npm builds
use the same `sluis setup` and are not exercised by it.
