#!/bin/sh
# Make a running single-node Garage usable by sluis: one layout, one access key
# the two artifact buckets (ADR-0021) and the log bucket (ADR-0023). Safe to run again.
#
#   init.sh CONTAINER ACCESS_KEY_ID SECRET_ACCESS_KEY
#
# Shared by `make e2e-container` and the local stack (deploy/podman, #243).
# CONTAINER_ENGINE is podman unless set.
set -eu
name=$1 access=$2 secret=$3
engine=${CONTAINER_ENGINE:-podman}
garage() { $engine exec -e RUST_LOG=warn "$name" /garage "$@"; }

for _ in $(seq 1 60); do garage status >/dev/null 2>&1 && break; sleep 1; done
garage status >/dev/null 2>&1 || { echo "garage init: Garage did not start" >&2; exit 1; }

# Layout only on a fresh node: an applied layout has no node left unassigned.
if garage status | grep -q 'NO ROLE ASSIGNED'; then
	id=$(garage status | awk '/127.0.0.1:3901/{print $1}')
	garage layout assign -z dc1 -c 1G "$id" >/dev/null
	garage layout apply --version 1 >/dev/null
fi
# By id, not name: a volume that outlived state/s3.env holds a sluis-key whose
# id no longer matches the one sluis presents (#415).
if ! garage key info "$access" >/dev/null 2>&1; then
	garage key delete --yes sluis-key >/dev/null 2>&1 || true
	garage key import --yes -n sluis-key "$access" "$secret" >/dev/null
fi
for bucket in sluis-quarantine sluis-released sluis-logs; do
	garage bucket info "$bucket" >/dev/null 2>&1 || garage bucket create "$bucket" >/dev/null
	garage bucket allow --read --write --owner "$bucket" --key sluis-key >/dev/null
done
