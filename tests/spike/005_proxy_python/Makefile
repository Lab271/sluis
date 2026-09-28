# spike 005: PyPI pass-through proxy for uv and pip (issue #43)
#
# A throwaway proof that uv and pip can be pointed at a local proxy that
# forwards to pypi.org and files.pythonhosted.org, with the file URLs in the
# project pages rewritten to go through it.
#   install  builds the proxy
#   run      runs the proxy in the foreground
#   demo     resolves and installs the demo project through it, with uv
#            (uv lock, uv sync) and with pip (hash-pinned requirements in a
#            fresh venv); sandboxed caches and no user config, so every
#            request shows up in the proxy log. HTTPS_PROXY also points at the
#            proxy, so any attempt to go around it is logged and refused.
#   clear    removes the sandbox, the generated lock files and all build output
#   probe    what the JSON Simple API carries per file (talks to pypi.org)

.DEFAULT_GOAL := help

.PHONY: help test install run demo clear probe

BIN     := target/release/spike-005-python-proxy
SANDBOX := .sandbox
PORT    ?= 7275
PYTHON  ?= python3
INDEX   := http://127.0.0.1:$(PORT)/simple
SB      := $(abspath $(SANDBOX))
# Anything that isn't plain HTTP to loopback (the index) goes to the proxy as a
# CONNECT, which it refuses and logs: that is how the demo shows nothing escapes.
NET_ENV := HTTPS_PROXY=http://127.0.0.1:$(PORT) NO_PROXY=127.0.0.1,localhost
UV_ENV  := $(NET_ENV) UV_NO_CONFIG=1 UV_CACHE_DIR=$(SB)/uv-cache UV_PYTHON_DOWNLOADS=never UV_PROJECT_ENVIRONMENT=$(SB)/uv-venv UV_DEFAULT_INDEX=$(INDEX)
PIP_ENV := $(NET_ENV) PIP_CONFIG_FILE=/dev/null PIP_CACHE_DIR=$(SB)/pip-cache PIP_INDEX_URL=$(INDEX) PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_INPUT=1

test: ## Run the unit tests
	cargo test

install: ## Build the proxy (uv and pip are configured per run, through the environment only)
	cargo build --release
	@echo "installed proxy:  $(BIN)"
	@echo "index for uv/pip: $(INDEX)/"

run: ## Run the proxy in the foreground (Ctrl-C to stop; VERBOSE=1 logs headers; NO_REWRITE=1 leaves file URLs alone)
	@test -x $(BIN) || { echo "run 'make install' first"; exit 1; }
	$(BIN) --port $(PORT) $(if $(VERBOSE),--verbose,) $(if $(NO_REWRITE),--no-rewrite,)

demo: ## With the proxy running: uv lock + uv sync, then pip install --require-hashes, all through it
	@curl -sf --max-time 2 -o /dev/null $(INDEX)/iniconfig/ || { echo "proxy not responding on 127.0.0.1:$(PORT): start it with 'make run' in another terminal (suspended with Ctrl-Z? use 'fg' then Ctrl-C, or 'bg')"; exit 1; }
	@rm -rf $(SANDBOX)/uv-cache $(SANDBOX)/uv-venv $(SANDBOX)/pip-cache $(SANDBOX)/pip-venv && mkdir -p $(SANDBOX)
	cd demo && $(UV_ENV) uv lock
	cd demo && $(UV_ENV) uv sync --locked
	cd demo && $(UV_ENV) uv export --format requirements-txt --no-header --no-emit-project --quiet -o requirements.txt
	$(PYTHON) -m venv $(SANDBOX)/pip-venv
	$(PIP_ENV) $(SANDBOX)/pip-venv/bin/pip install -r demo/requirements.txt --require-hashes
	@echo "demo lock file records the index as: $$(grep -m1 'source = { registry' demo/uv.lock)"

clear: ## Remove the sandbox, the generated lock files and all build output
	rm -rf $(SANDBOX) target demo/uv.lock demo/requirements.txt demo/.venv
	@echo "cleared spike 005: sandbox, generated lock files and build output deleted"

probe: ## Survey upload-time, yanked, provenance and project-status on PyPI (PROJECTS="a b" to choose)
	$(PYTHON) probe.py $(PROJECTS)

help: ## Show this help
	@grep -E '^[a-zA-Z0-9_-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*## "}; {printf "  \033[36m%-10s\033[0m %s\n", $$1, $$2}'
