#!/bin/sh
# `cargo-mvl-mcdc harvest` shells out to a bare `cargo test` with no filter
# of its own (ADR-0011): left alone, that reruns the entire suite, including
# real-network integration tests, every time `make test-mcdc` runs. All 9
# multi-leaf obligations' tagged tests live in the `mcdc` module, so a name
# filter of "mcdc" selects exactly them and nothing else.
#
# `harvest` only ever calls `cargo test` (never `cargo build`, `cargo run`,
# ...), so a `cargo` shim ahead of the real one on PATH, active only for the
# command given as this script's arguments, injects that filter without
# touching harvest itself or moving the tagged tests into their own crate.
#
# Usage: tools/cargo-test-mcdc-only.sh <command to run with cargo shimmed>
set -eu

real_cargo=$(command -v cargo)
shim_dir=$(mktemp -d)
trap 'rm -rf "$shim_dir"' EXIT

cat >"$shim_dir/cargo" <<SHIM
#!/bin/sh
if [ "\$1" = "test" ]; then
	shift
	exec "$real_cargo" test mcdc "\$@"
else
	exec "$real_cargo" "\$@"
fi
SHIM
chmod +x "$shim_dir/cargo"

PATH="$shim_dir:$PATH" "$@"
