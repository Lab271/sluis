#!/usr/bin/env bash
# `make e2e-container`: the integration suite with the mirror's blobs in a
# throwaway Garage (S3) in podman: a quarantine and a released bucket
# (ADR-0021). The test sandboxes read SLUIS_TEST_STORAGE=s3 (tests/integration/dev.rs).
#
#   KEEP=1   leave the container running afterwards
#   PORT=N   the host port for the S3 API (default 13900)
#   TESTS=…  a filter passed to cargo test
set -euo pipefail
cd "$(dirname "$0")/.."

NAME=sluis-e2e-garage-$$
PORT=${PORT:-13900}
IMAGE=${GARAGE_IMAGE:-docker.io/dxflrs/garage:v2.1.0}
SECRET=$(openssl rand -hex 32)
ACCESS=GK$(openssl rand -hex 12)
SECRET_KEY=$(openssl rand -hex 32)

cleanup() { [ "${KEEP:-0}" = 1 ] || podman rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT

podman run -d --name "$NAME" -p "127.0.0.1:$PORT:3900" \
  -v "$PWD/deploy/garage/garage.toml:/etc/garage.toml:ro,Z" \
  -e GARAGE_RPC_SECRET="$SECRET" -e GARAGE_ADMIN_TOKEN="$(openssl rand -hex 16)" \
  "$IMAGE" >/dev/null

deploy/garage/init.sh "$NAME" "$ACCESS" "$SECRET_KEY"
echo "e2e-container: Garage ready on 127.0.0.1:$PORT"

export AWS_ACCESS_KEY_ID=$ACCESS AWS_SECRET_ACCESS_KEY=$SECRET_KEY
export SLUIS_TEST_STORAGE=s3 SLUIS_TEST_S3_ENDPOINT="http://127.0.0.1:$PORT"
cargo test --locked --test integration ${TESTS:-}
SLUIS_TOPOLOGY=split cargo test --locked --test integration ${TESTS:-}
