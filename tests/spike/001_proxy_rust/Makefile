# spike 001: cargo pass-through proxy (issue #1)
#
# A throwaway proof that cargo can be pointed at a local proxy that forwards to
# the regular crates.io sources.
#   install  builds the proxy and writes cargo's settings for the demo project
#            (demo/.cargo/config.toml: crates-io replaced by the proxy)
#   run      runs the proxy in the foreground
#   demo     fetches the demo's dependencies; a sandbox CARGO_HOME keeps the
#            download cache empty and ~/.cargo untouched, so every request
#            shows up in the proxy log
#   clear    removes the cargo settings, the sandbox and all build output

.DEFAULT_GOAL := help

.PHONY: help test install run demo clear

BIN     := target/release/spike-001-proxy
CFG     := demo/.cargo/config.toml
SANDBOX := .sandbox
PORT    ?= 7271

test: ## Run the unit tests
	cargo test

install: ## Build the proxy and configure cargo (demo project) to use it
	cargo build --release
	@mkdir -p $(dir $(CFG))
	@printf '# Written by make install; removed by make clear.\n[source.crates-io]\nreplace-with = "sluis"\n\n[source.sluis]\nregistry = "sparse+http://127.0.0.1:$(PORT)/index/"\n' > $(CFG)
	@echo "installed proxy:  $(BIN)"
	@echo "cargo settings:   $(CFG)"
	@sed 's/^/                  /' $(CFG)

run: ## Run the proxy in the foreground (Ctrl-C to stop; VERBOSE=1 logs headers)
	@test -x $(BIN) || { echo "run 'make install' first"; exit 1; }
	$(BIN) --port $(PORT) $(if $(VERBOSE),--verbose,)

demo: ## With the proxy running: fetch the demo's dependencies through it
	@test -f $(CFG) || { echo "cargo is not configured for the proxy; run 'make install' first"; exit 1; }
	@curl -sf --max-time 2 -o /dev/null http://127.0.0.1:$(PORT)/index/config.json || { echo "proxy not responding on 127.0.0.1:$(PORT): start it with 'make run' in another terminal (suspended with Ctrl-Z? use 'fg' then Ctrl-C, or 'bg')"; exit 1; }
	@mkdir -p $(SANDBOX)
	cd demo && CARGO_HOME=$(abspath $(SANDBOX)) cargo fetch

clear: ## Remove the cargo settings, the sandbox and all build output
	rm -rf $(dir $(CFG)) $(SANDBOX) target demo/target demo/Cargo.lock
	@echo "cleared spike 001: cargo settings removed, sandbox and build output deleted"

help: ## Show this help
	@grep -E '^[a-zA-Z0-9_-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*## "}; {printf "  \033[36m%-10s\033[0m %s\n", $$1, $$2}'
