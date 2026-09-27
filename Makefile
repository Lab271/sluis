# sluis

.DEFAULT_GOAL := help

.PHONY: help spike-001-test spike-001-install spike-001-run spike-001-demo spike-001-clear spike-002-test spike-002-install spike-002-run spike-002-demo spike-002-clear spike-003-probe spike-003-analyze

# == spike 001: cargo pass-through proxy (issue #1) ===========================
# The spike has its own Makefile; these targets delegate to it.

SPIKE001 := tests/spike/001_proxy_rust

spike-001-test: ## Spike 001: run the unit tests
	$(MAKE) -C $(SPIKE001) test

spike-001-install: ## Spike 001: build the proxy and configure cargo (demo) to use it
	$(MAKE) -C $(SPIKE001) install

spike-001-run: ## Spike 001: run the proxy in the foreground (VERBOSE=1 logs headers)
	$(MAKE) -C $(SPIKE001) run

spike-001-demo: ## Spike 001: fetch the demo's dependencies through the running proxy
	$(MAKE) -C $(SPIKE001) demo

spike-001-clear: ## Spike 001: remove the cargo settings, sandbox and build output
	$(MAKE) -C $(SPIKE001) clear

# == spike 002: npm pass-through proxy (issue #16) ============================
# The spike has its own Makefile; these targets delegate to it.

SPIKE002 := tests/spike/002_proxy_npm

spike-002-test: ## Spike 002: run the unit tests
	$(MAKE) -C $(SPIKE002) test

spike-002-install: ## Spike 002: build the proxy and configure npm (demo) to use it
	$(MAKE) -C $(SPIKE002) install

spike-002-run: ## Spike 002: run the proxy in the foreground (VERBOSE=1 logs headers)
	$(MAKE) -C $(SPIKE002) run

spike-002-demo: ## Spike 002: install the demo's dependencies through the running proxy
	$(MAKE) -C $(SPIKE002) demo

spike-002-clear: ## Spike 002: remove the npm settings, sandbox and build output
	$(MAKE) -C $(SPIKE002) clear

# == spike 003: publish time for the cargo delay rule (issue #4) =============

SPIKE003 := tests/spike/003_publish_time

spike-003-probe: ## Spike 003: fetch the evidence from crates.io
	$(MAKE) -C $(SPIKE003) probe

spike-003-analyze: ## Spike 003: analyse the saved evidence
	$(MAKE) -C $(SPIKE003) analyze

# == help ======================================================================

help: ## Show this help
	@grep -E '^[a-zA-Z0-9_-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*## "}; {printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}'
