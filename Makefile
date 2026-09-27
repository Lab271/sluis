# sluis
#
# Spikes live in tests/spike/<NNN_name>/, each with its own Makefile; step into
# the folder to run one, or run tests/spike/run_all.sh for all of their checks.

.DEFAULT_GOAL := help

.PHONY: help

help: ## Show this help
	@grep -E '^[a-zA-Z0-9_-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*## "}; {printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}'
