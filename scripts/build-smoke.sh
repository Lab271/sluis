#!/bin/sh
# Smoke test for the sluis-build image (#266), run by `make build-smoke` and by
# the image workflow. It starts a sluis server on 127.0.0.1:7272, then builds a
# small Rust project in a container whose only way to crates.io is a
# `sluis proxy --no-cache` copied from the sluis-build image. The build and the
# server share the host's network (`--network host`: on macOS, the podman
# machine's), so the server stays on loopback and needs no mTLS.
#
# Needs the sluis:local and sluis-build:local images (`make image image-build`)
# and the network: the server fetches OSV's advisory data and the crate comes
# from crates.io. CONTAINER_ENGINE picks podman (default) or docker.
set -eu
cd "$(dirname "$0")/.."

engine=${CONTAINER_ENGINE:-podman}
# 7272 unless something else (the local stack, `make up`) holds it; the control
# plane takes the next port.
port=${SLUIS_SMOKE_PORT:-7272}
server=sluis-build-smoke-server
work=$(mktemp -d)
cleanup() {
	$engine rm -f "$server" >/dev/null 2>&1 || true
	rm -rf "$work"
}
trap cleanup EXIT

# 1. The server. Until it has OSV's data it holds every artifact, so wait for
#    the advisory lines in its log before building.
$engine rm -f "$server" >/dev/null 2>&1 || true
$engine run -d --name "$server" --network host sluis:local server \
	--listen "127.0.0.1:$port" --control "127.0.0.1:$((port + 1))" >/dev/null
for _ in $(seq 1 120); do
	$engine logs "$server" 2>&1 | grep -q 'registry=cargo advisories=' && break
	sleep 1
done
$engine logs "$server" 2>&1 | grep -q 'registry=cargo advisories=' || {
	echo "build-smoke: the server did not start" >&2
	$engine logs "$server" >&2
	exit 1
}

# Over plain HTTP the proxy sends its token, which must be the server's (on one
# machine they share it; over mTLS the certificate is the credential instead).
# The build gets it as a secret, in the place the proxy reads it from.
$engine cp "$server:/state/data/sluis/token" "$work/token"

# 2. The project: one old crate, locked.
mkdir -p "$work/project/src"
cat >"$work/project/Cargo.toml" <<'EOF'
[package]
name = "smoke"
version = "0.1.0"
edition = "2021"

[dependencies]
cfg-if = "=1.0.0"
EOF
echo 'fn main() { cfg_if::cfg_if! { if #[cfg(unix)] { println!("built through sluis"); } else { println!("built through sluis"); } } }' \
	>"$work/project/src/main.rs"

# 3. The build image: sluis from the sluis-build image, as docs/build-image.md
#    shows. The proxy lives and dies inside the one RUN that needs it, and
#    keeps nothing: no cache, no log, no snapshot on disk.
cat >"$work/Containerfile" <<'EOF'
FROM sluis-build:local AS sluis
FROM docker.io/library/rust:alpine
RUN apk add --no-cache musl-dev gcc
COPY --from=sluis /sluis /usr/local/bin/sluis
WORKDIR /app
COPY project/ .
RUN --mount=type=secret,id=sluis-token,target=/root/.local/share/sluis/token \
    sluis proxy --no-cache --server http://127.0.0.1:PORT >/tmp/proxy.log 2>&1 & \
    for _ in $(seq 1 50); do grep -q 'proxy:' /tmp/proxy.log && break; sleep 0.2; done; \
    sluis setup && cargo build --release \
    || { cat /tmp/proxy.log; exit 1; }
RUN /app/target/release/smoke
EOF
sed -i.bak "s/127.0.0.1:PORT/127.0.0.1:$port/" "$work/Containerfile"

# The first build resolves through the server, so a crate that sluis holds
# (OSV data still arriving) fails here: retry for a while before giving up.
for try in 1 2 3 4 5 6; do
	if $engine build --network host --secret id=sluis-token,src=$work/token -t sluis-build-smoke:local -f "$work/Containerfile" "$work"; then
		echo "build-smoke: ok, the project built through sluis"
		exit 0
	fi
	echo "build-smoke: attempt $try failed; retrying in 20 s" >&2
	sleep 20
done
echo "build-smoke: FAILED" >&2
$engine logs "$server" | tail -40 >&2
exit 1
