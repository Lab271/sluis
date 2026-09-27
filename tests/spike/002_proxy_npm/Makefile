# spike 002: npm pass-through proxy (issue #16)
#
# A throwaway proof that npm can be pointed at a local proxy that forwards to
# registry.npmjs.org, with the tarball URLs in the metadata rewritten.
#   install  builds the proxy and writes npm's settings for the demo project
#            (demo/.npmrc: registry = the proxy)
#   run      runs the proxy in the foreground
#   demo     installs the demo's dependencies through it; a sandboxed npm cache
#            and user config keep ~/.npm and ~/.npmrc out of it, so every
#            request shows up in the proxy log
#   clear    removes the npm settings, the sandbox and all build output

.DEFAULT_GOAL := help

.PHONY: help test install run demo clear

BIN     := target/release/spike-002-npm-proxy
CFG     := demo/.npmrc
SANDBOX := .sandbox
PORT    ?= 7272
NPM_ENV := npm_config_userconfig=$(abspath $(SANDBOX))/npmrc npm_config_cache=$(abspath $(SANDBOX))/npm-cache npm_config_fund=false npm_config_update_notifier=false

test: ## Run the unit tests
	cargo test

install: ## Build the proxy and configure npm (demo project) to use it
	cargo build --release
	@printf '# Written by make install; removed by make clear.\nregistry=http://127.0.0.1:$(PORT)/\n' > $(CFG)
	@echo "installed proxy:  $(BIN)"
	@echo "npm settings:     $(CFG)"
	@sed 's/^/                  /' $(CFG)

run: ## Run the proxy in the foreground (Ctrl-C to stop; VERBOSE=1 logs headers; NO_REWRITE=1 leaves tarball URLs alone)
	@test -x $(BIN) || { echo "run 'make install' first"; exit 1; }
	$(BIN) --port $(PORT) $(if $(VERBOSE),--verbose,) $(if $(NO_REWRITE),--no-rewrite,)

demo: ## With the proxy running: install the demo's dependencies through it (npm install once, then npm ci)
	@test -f $(CFG) || { echo "npm is not configured for the proxy; run 'make install' first"; exit 1; }
	@curl -sf --max-time 2 -o /dev/null http://127.0.0.1:$(PORT)/ms || { echo "proxy not responding on 127.0.0.1:$(PORT): start it with 'make run' in another terminal (suspended with Ctrl-Z? use 'fg' then Ctrl-C, or 'bg')"; exit 1; }
	@mkdir -p $(SANDBOX) && touch $(SANDBOX)/npmrc
	cd demo && if [ ! -f package-lock.json ]; then $(NPM_ENV) npm install; fi
	cd demo && $(NPM_ENV) npm ci

clear: ## Remove the npm settings, the sandbox and all build output
	rm -rf $(CFG) $(SANDBOX) target demo/node_modules demo/package-lock.json
	@echo "cleared spike 002: npm settings removed, sandbox and build output deleted"

help: ## Show this help
	@grep -E '^[a-zA-Z0-9_-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*## "}; {printf "  \033[36m%-10s\033[0m %s\n", $$1, $$2}'
