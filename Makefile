# sluis

.DEFAULT_GOAL := help

.PHONY: help spike-001-guard spike-001-test spike-001-install spike-001-run spike-001-demo spike-001-clear

# == spike 001: cargo pass-through proxy (issue #1) ===========================
# A throwaway proof that cargo can be pointed at a local proxy that forwards to
# the regular crates.io sources.
#   install  builds the proxy and writes cargo's settings for the demo project
#            (demo/.cargo/config.toml: crates-io replaced by the proxy)
#   run      runs the proxy in the foreground
#   demo     fetches the demo's dependencies; a sandbox CARGO_HOME keeps the
#            download cache empty and ~/.cargo untouched, so every request
#            shows up in the proxy log
#   clear    removes the cargo settings, the sandbox and all build output

SPIKE001      := tests/spike/001_proxy
SPIKE001_BIN  := $(SPIKE001)/target/release/spike-001-proxy
SPIKE001_CFG  := $(SPIKE001)/demo/.cargo/config.toml
SANDBOX       := $(SPIKE001)/.sandbox
PORT          ?= 7271

spike-001-guard:
	@test -f $(SPIKE001)/Cargo.toml || { echo "spike 001 is not implemented yet ($(SPIKE001)/Cargo.toml missing); see issue #1"; exit 1; }

spike-001-test: spike-001-guard ## Run the spike's unit tests
	cargo test --manifest-path $(SPIKE001)/Cargo.toml

spike-001-install: spike-001-guard ## Build the proxy and configure cargo (demo project) to use it
	cargo build --release --manifest-path $(SPIKE001)/Cargo.toml
	@mkdir -p $(dir $(SPIKE001_CFG))
	@printf '# Written by make spike-001-install; removed by make spike-001-clear.\n[source.crates-io]\nreplace-with = "sluis"\n\n[source.sluis]\nregistry = "sparse+http://127.0.0.1:$(PORT)/index/"\n' > $(SPIKE001_CFG)
	@echo "installed proxy:  $(SPIKE001_BIN)"
	@echo "cargo settings:   $(SPIKE001_CFG)"
	@sed 's/^/                  /' $(SPIKE001_CFG)

spike-001-run: spike-001-guard ## Run the proxy in the foreground (Ctrl-C to stop; VERBOSE=1 logs headers)
	@test -x $(SPIKE001_BIN) || { echo "run 'make spike-001-install' first"; exit 1; }
	$(SPIKE001_BIN) --port $(PORT) $(if $(VERBOSE),--verbose,)

spike-001-demo: spike-001-guard ## With the proxy running: fetch the demo's dependencies through it
	@test -f $(SPIKE001_CFG) || { echo "cargo is not configured for the proxy; run 'make spike-001-install' first"; exit 1; }
	@mkdir -p $(SANDBOX)
	cd $(SPIKE001)/demo && CARGO_HOME=$(abspath $(SANDBOX)) cargo fetch

spike-001-clear: ## Remove the cargo settings, the sandbox and all build output
	rm -rf $(dir $(SPIKE001_CFG)) $(SANDBOX) $(SPIKE001)/target $(SPIKE001)/demo/target $(SPIKE001)/demo/Cargo.lock
	@echo "cleared spike 001: cargo settings removed, sandbox and build output deleted"

# == help ======================================================================

help: ## Show this help
	@grep -E '^[a-zA-Z0-9_-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*## "}; {printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}'
