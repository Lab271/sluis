# spike 005: optimisation inventory for npm and cargo through a proxy (issue #17)
#
#   bench    run everything and write data/ and results.txt: bench_net.sh
#            (curl and openssl against the real registries, polite: a
#            User-Agent that says who we are, about one request per second),
#            idle_probe.py (how long the origins keep an idle connection),
#            harness.py (the issue's scenarios through sluis server + proxy
#            and the real cargo and npm), bench_client.py (client settings
#            through a warm sluis), bench_patched.sh (the one A/B
#            experiment, on a patched copy in a temp dir) and bench_fs.py
#            (local fsync, link, sendfile and hash costs). Needs curl,
#            openssl, npm, cargo, python3, brotli, zstd.
#   analyze  print the results table from the committed data/ (offline)
#   clear    remove data/ and results.txt
#
# bench builds sluis into its own target directory, so it doesn't disturb a
# build in progress in the repository's ./target.

.DEFAULT_GOAL := help

REPO   := $(abspath ../../..)
TARGET ?= $(REPO)/target/spike-005
SLUIS  ?= $(TARGET)/release/sluis

.PHONY: help bench analyze clear sluis

sluis:
	cd $(REPO) && CARGO_TARGET_DIR=$(TARGET) cargo build --release --locked -p sluis

bench: sluis ## Run the scenarios, write results.txt
	SCRATCH=$$(mktemp -d) ./bench_net.sh
	python3 idle_probe.py data/net_idle.tsv
	python3 harness.py $(SLUIS) data/sluis_scenarios.jsonl
	python3 bench_client.py $(SLUIS) data/client_config.jsonl
	PATCHED_TARGET=$(TARGET)-patched ./bench_patched.sh
	python3 bench_fs.py
	python3 analyze.py > results.txt
	@cat results.txt

analyze: ## Print the results from committed data
	@test -f data/net_conn.tsv || { echo "no data/: run 'make bench' first"; exit 1; }
	python3 analyze.py

clear: ## Remove the saved results
	rm -rf data results.txt
	@echo "cleared spike 005"

help: ## Show this help
	@grep -E '^[a-zA-Z0-9_-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*## "}; {printf "  \033[36m%-10s\033[0m %s\n", $$1, $$2}'
