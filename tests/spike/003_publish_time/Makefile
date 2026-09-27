# spike 003: publish time for the cargo delay rule (issue #4)
#
#   probe    fetch the raw evidence from crates.io into data/ (read-only GET/HEAD,
#            User-Agent with a contact URL, 1 request/second to the API)
#   analyze  print what the evidence shows (reads data/ only)
#   clear    remove data/

.DEFAULT_GOAL := help

.PHONY: help probe analyze clear

probe: ## Fetch index files, API versions and the dump's headers from crates.io into data/
	./probe.sh

analyze: ## Analyse the saved evidence
	@test -f data/index_itoa.jsonl || { echo "run 'make probe' first"; exit 1; }
	python3 analyze.py

clear: ## Remove the saved evidence
	rm -rf data
	@echo "cleared spike 003"

help: ## Show this help
	@grep -E '^[a-zA-Z0-9_-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*## "}; {printf "  \033[36m%-10s\033[0m %s\n", $$1, $$2}'
