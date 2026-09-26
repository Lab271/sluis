# sluis

.DEFAULT_GOAL := help

.PHONY: help spike-001-guard spike-001-install spike-001-run spike-001-demo spike-001-clear

# == spike 001: cargo pass-through proxy ======================================
# A throwaway proof that cargo can be pointed at a local proxy that forwards to
# the regular crates.io sources. Everything stays inside the spike directory:
# the proxy binary, a sandbox CARGO_HOME (so ~/.cargo is never touched) and the
# demo project's download cache.

SPIKE001     := tests/spike/001_proxy
SPIKE001_BIN := $(SPIKE001)/target/release/spike-001-proxy
SANDBOX      := $(SPIKE001)/.sandbox
PORT         ?= 7271

spike-001-guard:
	@test -f $(SPIKE001)/Cargo.toml || { echo "spike 001 is not implemented yet ($(SPIKE001)/Cargo.toml missing); see issue #1"; exit 1; }

spike-001-install: spike-001-guard ## Build the spike proxy and write a sandbox cargo config that uses it
	cargo build --release --manifest-path $(SPIKE001)/Cargo.toml
	@mkdir -p $(SANDBOX)
	@printf '[source.crates-io]\nreplace-with = "sluis"\n\n[source.sluis]\nregistry = "sparse+http://127.0.0.1:$(PORT)/index/"\n' > $(SANDBOX)/config.toml
	@echo "installed: proxy $(SPIKE001_BIN), cargo config $(SANDBOX)/config.toml (port $(PORT))"

spike-001-run: spike-001-guard ## Run the spike proxy in the foreground (Ctrl-C to stop)
	@test -x $(SPIKE001_BIN) || { echo "run 'make spike-001-install' first"; exit 1; }
	$(SPIKE001_BIN) --port $(PORT)

spike-001-demo: spike-001-guard ## With the proxy running: fetch the demo project's dependencies through it
	@test -f $(SANDBOX)/config.toml || { echo "run 'make spike-001-install' first"; exit 1; }
	CARGO_HOME=$(abspath $(SANDBOX)) cargo fetch --manifest-path $(SPIKE001)/demo/Cargo.toml

spike-001-clear: ## Remove the sandbox config, download cache and build output
	rm -rf $(SANDBOX) $(SPIKE001)/target $(SPIKE001)/demo/target $(SPIKE001)/demo/Cargo.lock
	@echo "cleared spike 001"

# == help ======================================================================

help: ## Show this help
	@grep -E '^[a-zA-Z0-9_-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*## "}; {printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}'
