#!/bin/sh
# Spike 009: how does a container build get a client certificate? (#266, ADR-0028)
#
# Starts a throwaway mTLS server with enrollment on (its own CA, its own ports,
# never the `make up` stack), then builds a small Rust project through
# `sluis proxy --no-cache` copied from the sluis-build image, with the
# invitation as the only secret. Checks, one `check:` line each:
#
#   A  the build works over mTLS, enrolling in the RUN that needs it
#   B  the key and certificate stay out of the image's layers (A as the docs
#      would have it, then with a tmpfs over the data directory)
#   C  a spent invitation is worthless: the same secret fails a second build
#   D  the build reaches the server by host.containers.internal, not --network host
#   E  the lifetime of the certificate a build gets
#
# Needs podman (or docker) and openssl, and the images:
#   podman build -f deploy/podman/Containerfile -t sluis-spike:local .
#   podman build -f deploy/podman/Containerfile --target sluis-build -t sluis-build-spike:local .
# KEEP=1 keeps the work directory (it holds a throwaway CA, nothing else).
set -u
cd "$(dirname "$0")/../../.."

engine=${CONTAINER_ENGINE:-podman}
server_img=${SERVER_IMAGE:-sluis-spike:local}
build_img=${BUILD_IMAGE:-sluis-build-spike:local}
port=${SPIKE_PORT:-7372}
ctl=$((port + 1))
name=spike-009-server
work=$(mktemp -d)
mkdir -p "$work/config/tls" "$work/home" "$work/state"

cleanup() {
	$engine rm -fv "$name" >/dev/null 2>&1
	$engine rmi -f spike-009-a spike-009-b spike-009-c spike-009-d >/dev/null 2>&1
	if [ "${KEEP:-0}" = 1 ]; then echo "kept $work"; else rm -rf "$work"; fi
}
trap cleanup EXIT

say() { printf 'check: %s\n' "$*"; }

# --- the server: its own CA, enrollment on, names for both ways in ---------
KEEP_CA_KEY=1 DAYS=30 SAN="DNS:localhost, DNS:host.containers.internal, IP:127.0.0.1" \
	tools/mtls-fixtures.sh "$work/config/tls" >/dev/null || exit 1
$engine run --rm --user 0 -v "$work/config/tls:/tls" --entrypoint /sluis "$server_img" \
	server init-enroll --root-ca /tls/ca.pem --root-key /tls/ca.key --dir /tls >/dev/null || exit 1
chmod 0644 "$work"/config/tls/*.key
cat >"$work/config/server.toml" <<'EOF'
tls-cert = "tls/server.pem"
tls-key = "tls/server.key"
client-ca = "tls/ca.pem"
client-crl = "tls/empty.crl"
enroll-ca = "tls/enroll-ca.pem"
enroll-ca-key = "tls/enroll-ca.key"
EOF
$engine rm -fv "$name" >/dev/null 2>&1
# SERVER_DNS=1.1.1.1 works around a podman machine whose resolver answers A but
# not AAAA: the server's getaddrinfo then fails ("Try again") and it never loads
# OSV's advisory data.
$engine run -d --name "$name" ${SERVER_DNS:+--dns "$SERVER_DNS"} \
	-p "127.0.0.1:$port:7272" -p "127.0.0.1:$ctl:7273" \
	-v "$work/config:/config/sluis:ro" "$server_img" server \
	--listen 0.0.0.0:7272 --control 0.0.0.0:7273 >/dev/null || exit 1
for _ in $(seq 1 120); do
	$engine logs "$name" 2>&1 | grep -q 'registry=cargo advisories=' && break
	sleep 1
done
$engine logs "$name" 2>&1 | grep -q 'registry=cargo advisories=' || {
	echo "the server did not start" >&2
	$engine logs "$name" >&2
	exit 1
}

# A fresh invitation for FOR, naming the server at HOST (the control plane's
# port is the one the invitation carries). Prints the one line.
mint() {
	$engine exec "$name" /sluis admin enroll --for "$1" --url "https://$2:$ctl" 2>&1 |
		grep -o 'sluis-invite:[^ ]*' | head -1
}

# --- the project -----------------------------------------------------------
mkdir -p "$work/project/src"
cat >"$work/project/Cargo.toml" <<'EOF'
[package]
name = "smoke"
version = "0.1.0"
edition = "2021"

[dependencies]
cfg-if = "=1.0.0"
EOF
echo 'fn main() { println!("built through sluis over mtls"); }' >"$work/project/src/main.rs"

# The build image. TMPFS is the whole difference between A and B.
containerfile() { # HOST TMPFS
	mount=""
	[ "$2" = tmpfs ] && mount="--mount=type=tmpfs,target=/root/.local/share/sluis"
	cat >"$work/Containerfile" <<EOF
FROM $build_img AS sluis
FROM docker.io/library/rust:alpine
RUN apk add --no-cache musl-dev gcc
COPY --from=sluis /sluis /usr/local/bin/sluis
WORKDIR /app
COPY project/ .
RUN --mount=type=secret,id=sluis-invite $mount \\
    sluis proxy --no-cache --server https://$1:$port --enroll-token - </run/secrets/sluis-invite >/tmp/proxy.log 2>&1 & \\
    for _ in \$(seq 1 50); do grep -q 'proxy:' /tmp/proxy.log && break; sleep 0.2; done; \\
    sluis setup && cargo build --release; rc=\$?; cat /tmp/proxy.log; exit \$rc
RUN /app/target/release/smoke && uname -m
EOF
}

# build TAG NETWORK-FLAGS INVITATION-FILE
build() {
	$engine build --no-cache $2 --secret "id=sluis-invite,src=$3" -t "$1" \
		-f "$work/Containerfile" "$work" >"$work/build-$1.log" 2>&1
}

# What is left of the client's files in an image: the merged filesystem, then
# every layer of the saved image.
leaks() { # TAG
	$engine run --rm --entrypoint sh "$1" -c \
		'ls /root/.local/share/sluis 2>/dev/null; grep -rl "PRIVATE KEY" /root 2>/dev/null' || true
	rm -rf "$work/save" && mkdir -p "$work/save"
	$engine save -o "$work/save.tar" "$1" && tar -xf "$work/save.tar" -C "$work/save"
	find "$work/save" -type f | while read -r f; do
		tar -tf "$f" 2>/dev/null | grep -E 'local/share/sluis/.+' | sed "s|^|layer: |"
	done | sort -u
}

# Is the invitation's secret anywhere in the layers `leaks` just saved?
invite_in_layers() { # INVITATION-FILE
	secret=$(sed 's/.*://' "$1")
	find "$work/save" -type f | while read -r f; do
		(tar -xOf "$f" 2>/dev/null || cat "$f") | grep -a -q -F "$secret" && echo "$f"
	done | head -1
}

# --- A: the way docs/build-image.md has it, over mTLS ----------------------
containerfile 127.0.0.1 plain
ok=0
for try in 1 2 3; do
	mint build-spike-a 127.0.0.1 >"$work/invite-a"
	if build spike-009-a "--network host" "$work/invite-a"; then ok=1; break; fi
	echo "A: attempt $try failed; the invitation may be spent" >&2
	sleep 15
done
if [ $ok = 1 ]; then
	say "A: build over mTLS with --enroll-token: ok ($(grep -x 'aarch64\|x86_64' "$work/build-spike-009-a.log" | tail -1))"
	grep -E 'pinned|trust|server key|enrolled|certificate' "$work/build-spike-009-a.log" | sed 's/^/    A proxy: /' | head -5
else
	say "A: build over mTLS with --enroll-token: FAIL"
	tail -25 "$work/build-spike-009-a.log" >&2
fi

# --- B: what A leaves in the image, and the tmpfs fix ----------------------
if [ $ok = 1 ]; then
	left=$(leaks spike-009-a)
	if [ -n "$(invite_in_layers "$work/invite-a")" ]; then say "B: image A holds the invitation's secret: LEAK"; else say "B: image A holds no invitation secret: ok"; fi
	if [ -n "$left" ]; then
		say "B: image A holds the client's files: LEAK"
		echo "$left" | sed 's/^/    /'
	else
		say "B: image A holds no client files: ok"
	fi
fi
containerfile 127.0.0.1 tmpfs
mint build-spike-b 127.0.0.1 >"$work/invite-b"
if build spike-009-b "--network host" "$work/invite-b"; then
	left=$(leaks spike-009-b)
	if [ -z "$left" ]; then say "B: with a tmpfs over the data directory, no client files in the image: ok"; else
		say "B: with a tmpfs, still files in the image: LEAK"
		echo "$left" | sed 's/^/    /'
	fi
else
	say "B: build with a tmpfs: FAIL"
	tail -25 "$work/build-spike-009-b.log" >&2
fi

# --- C: the spent invitation ----------------------------------------------
if build spike-009-c "--network host" "$work/invite-b"; then
	say "C: a second build with the spent invitation: FAIL (it built)"
else
	why=$(grep -v -E '^\[|^Error: building|^-->' "$work/build-spike-009-c.log" | grep -i -E 'invit|redeem|refus|expired|not valid|spent' | head -2)
	if [ -n "$why" ]; then say "C: a second build with the spent invitation is refused: ok"; else
		say "C: the second build failed, but not visibly for the invitation: INCONCLUSIVE"
	fi
	grep -v -E '^\[|^Error: building|^-->' "$work/build-spike-009-c.log" | tail -4 | sed 's/^/    C: /'
fi

# --- D: by name, on the default network ------------------------------------
containerfile host.containers.internal tmpfs
mint build-spike-d host.containers.internal >"$work/invite-d"
if build spike-009-d "" "$work/invite-d"; then
	say "D: build by host.containers.internal on the default network: ok"
else
	say "D: build by host.containers.internal on the default network: FAIL"
	grep -i -E 'error|refus|resolve|connect|tls|certificate' "$work/build-spike-009-d.log" | tail -6 | sed 's/^/    D: /'
fi

# --- E: the certificate's lifetime -----------------------------------------
mint build-spike-e 127.0.0.1 >"$work/invite-e"
$engine run --rm --user 0 --network host -e SLUIS_INVITE="$(cat "$work/invite-e")" \
	-e XDG_STATE_HOME=/state/state -v "$work/home:/state/data" -v "$work/state:/state/state" \
	--entrypoint /sluis "$build_img" login >"$work/login.log" 2>&1
cert=$(find "$work/home" -name '*.pem' | grep -v server-ca | head -1)
if [ -n "$cert" ]; then
	say "E: certificate a build gets: $(openssl x509 -in "$cert" -noout -subject -dates | tr '\n' ' ')"
	ls "$work/home"/* | sed 's/^/    E file: /'
else
	say "E: sluis login in the sluis-build image: FAIL"
	cat "$work/login.log" >&2
fi

if [ -s "$work/state/sluis/server.pub" ]; then
	say "E: enrollment wrote the server's snapshot key to state/sluis/server.pub: ok"
else
	say "E: enrollment wrote no server.pub: FAIL"
fi

# --- F: does the proxy use that pinned key? ---------------------------------
# A bogus key in server.pub: a proxy that reads it refuses the server's snapshot;
# one that ignores it follows the server anyway (trust on first use).
probe() { # LABEL EXTRA-FLAGS KEYFILE-CONTENT
	rm -rf "$work/pstate" "$work/pdata" && mkdir -p "$work/pstate/sluis" "$work/pdata"
	cp -R "$work/home/sluis" "$work/pdata/sluis"
	printf '%s' "$3" >"$work/pstate/sluis/server.pub"
	$engine rm -f spike-009-probe >/dev/null 2>&1
	$engine run -d --name spike-009-probe --user 0 --network host \
		-e XDG_STATE_HOME=/state/state -v "$work/pdata:/state/data" -v "$work/pstate:/state/state" \
		--entrypoint /sluis "$build_img" proxy --server "https://127.0.0.1:$port" --port 7391 $2 >/dev/null
	sleep 8
	$engine logs spike-009-probe 2>&1 | grep -i -E 'snapshot|pinned|key' | head -3 | sed "s/^/    F $1: /"
	$engine logs spike-009-probe 2>&1 | grep -q -i -E 'REJECTED|not the pinned' && echo refused || echo followed
	$engine rm -f spike-009-probe >/dev/null 2>&1
}
good=$(cat "$work/state/sluis/server.pub")
bogus=0000000000000000000000000000000000000000000000000000000000000000
r1=$(probe "cache, good key" "" "$good" | tee /dev/stderr | tail -1)
r2=$(probe "cache, bogus key" "" "$bogus" | tee /dev/stderr | tail -1)
r3=$(probe "no-cache, bogus key" "--no-cache" "$bogus" | tee /dev/stderr | tail -1)
say "F: cache mode, good server.pub: $r1 (want followed)"
say "F: cache mode, bogus server.pub: $r2 (want refused)"
say "F: --no-cache, bogus server.pub: $r3 (refused = uses the enrolled key; followed = trust on first use)"
