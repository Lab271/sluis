# spike 006: Go module proxy pass-through for the go command (issue #168)
#
# A throwaway proof that the go command can be pointed at a local proxy that
# forwards to proxy.golang.org, the checksum database included, and that the
# proxy can compute go.sum's `h1:` hashes itself.
#   install   builds the proxy
#   run       the whole spike in one go: demo, direct and bypass, each
#             starting and stopping the proxy, then exits
#   serve     runs the proxy in the foreground until Ctrl-C, for watching it
#             by hand; it appends go.sum lines to .sandbox/sums.txt
#   demo      starts the proxy, resolves, verifies and builds the demo module
#             through it, and stops it again (with-proxy.sh); then
#             checks every go.sum line against the proxy's own hashes;
#             sandboxed caches and no user config, so every request shows up
#             in the proxy log. HTTPS_PROXY also points at the proxy, so any
#             attempt to go around it (VCS, sum.golang.org) is logged and refused.
#   direct    the same resolve straight from proxy.golang.org, no proxy, and a
#             diff of the two go.sum files: is go.sum portable?
#   bypass    the ways around a GOPROXY: `,direct`, GOPRIVATE, GONOSUMDB
#   toolchain a toolchain download (GOTOOLCHAIN), through the proxy
# run, demo, bypass and toolchain start and stop the proxy themselves; only
# `serve` keeps it running. `test` stays offline, for run_all.sh and CI.
#   clear     removes the sandbox, the generated go.sum and all build output
#   probe     .info Time against index.golang.org's first-seen time

.DEFAULT_GOAL := help

.PHONY: help test install run serve demo demo-steps direct bypass bypass-steps toolchain toolchain-steps clear probe

BIN     := target/release/spike-006-go-proxy
SANDBOX := .sandbox
PORT    ?= 7276
PROXY   := http://127.0.0.1:$(PORT)/mod
SB      := $(abspath $(SANDBOX))
# Nothing from the user's environment: no go env file, no git config, a
# sandboxed module cache, build cache and GOPATH, and the local toolchain.
CLEAN_ENV := GOENV=off GOFLAGS=-modcacherw GOMODCACHE=$(SB)/modcache GOCACHE=$(SB)/gocache GOPATH=$(SB)/gopath \
             GOTOOLCHAIN=local GONOSUMDB= GONOPROXY= GOPRIVATE= GOINSECURE= \
             GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0
# Anything that isn't plain HTTP to loopback goes to the proxy as a CONNECT,
# which it refuses and logs: that is how the demo shows nothing escapes.
NET_ENV := HTTPS_PROXY=http://127.0.0.1:$(PORT) HTTP_PROXY=http://127.0.0.1:$(PORT) NO_PROXY=127.0.0.1,localhost
GO_ENV  := $(CLEAN_ENV) $(NET_ENV) GOPROXY=$(PROXY) GOSUMDB=sum.golang.org

test: ## Run the unit tests
	cargo test

install: ## Build the proxy
	cargo build --release
	@echo "installed proxy: $(BIN)"
	@echo "GOPROXY:         $(PROXY)"

run: install ## Run demo, direct and bypass, then exit
	@$(MAKE) --no-print-directory demo
	@$(MAKE) --no-print-directory direct
	@$(MAKE) --no-print-directory bypass
	@echo "spike 006 done: proxy stopped, logs in $(SANDBOX)/"

# The proxy in the foreground, for watching it while running go by hand.
serve: ## Run the proxy until Ctrl-C
	@test -x $(BIN) || { echo "run 'make install' first"; exit 1; }
	@mkdir -p $(SANDBOX)
	$(BIN) --port $(PORT) --sums $(SB)/sums.txt $(if $(VERBOSE),--verbose,)

demo: install ## Resolve and build through the proxy
	@PORT=$(PORT) ./with-proxy.sh $(MAKE) --no-print-directory demo-steps

demo-steps:
	@chmod -R u+w $(SANDBOX)/modcache 2>/dev/null; rm -rf $(SANDBOX)/modcache $(SANDBOX)/gocache $(SANDBOX)/gopath demo/go.sum
	cd demo && $(GO_ENV) go mod tidy
	cd demo && $(GO_ENV) go mod verify
	cd demo && $(GO_ENV) go build -o $(SB)/demo . && $(SB)/demo
	@missing=$$(grep -vxF -f $(SANDBOX)/sums.txt demo/go.sum); \
	  if [ -n "$$missing" ]; then echo "go.sum lines the proxy did not hash the same:"; echo "$$missing"; exit 1; fi; \
	  echo "all $$(wc -l < demo/go.sum | tr -d ' ') go.sum lines match the proxy's own h1: hashes"

direct: ## Resolve without the proxy, diff go.sum
	@test -f demo/go.sum || { echo "run 'make demo' first"; exit 1; }
	@rm -rf $(SANDBOX)/direct && mkdir -p $(SANDBOX)/direct && cp demo/go.mod demo/main.go $(SANDBOX)/direct/
	cd $(SANDBOX)/direct && $(CLEAN_ENV) GOMODCACHE=$(SB)/direct-modcache GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org go mod tidy
	diff demo/go.sum $(SANDBOX)/direct/go.sum && echo "go.sum is byte-identical with and without the proxy"
	diff demo/go.mod $(SANDBOX)/direct/go.mod && echo "go.mod is byte-identical with and without the proxy"

# Each case runs with a fresh module cache, and expects to fail or to show a
# CONNECT in the proxy log: the point is what the go command tries.
bypass: install ## Try what goes around GOPROXY
	@PORT=$(PORT) ./with-proxy.sh $(MAKE) --no-print-directory bypass-steps

bypass-steps:
	@chmod -R u+w $(SANDBOX)/bp-cache* 2>/dev/null; rm -rf $(SANDBOX)/bp-cache*
	@echo "== 1. GOPROXY=<proxy>,direct and a module the proxy has never seen (404): falls back to VCS?"
	-cd $(SANDBOX) && rm -rf bp && mkdir bp && cd bp && $(GO_ENV) GOMODCACHE=$(SB)/bp-cache GOPROXY=$(PROXY),direct go mod download -json github.com/sluis-spike/does-not-exist@v1.0.0
	@echo "== 2. GOPRIVATE=github.com/google: skips the proxy and the sumdb for that prefix?"
	-cd $(SANDBOX)/bp && $(GO_ENV) GOMODCACHE=$(SB)/bp-cache GOPRIVATE=github.com/google go mod download -json github.com/google/uuid@v1.6.0
	@echo "== 3. GONOSUMDB=github.com/google: through the proxy, but no sumdb lookup?"
	-cd $(SANDBOX)/bp && $(GO_ENV) GOMODCACHE=$(SB)/bp-cache2 GONOSUMDB=github.com/google go mod download -json github.com/google/uuid@v1.6.0
	@echo "== 4. GOSUMDB=off: no checksum database at all"
	-cd $(SANDBOX)/bp && $(GO_ENV) GOMODCACHE=$(SB)/bp-cache3 GOSUMDB=off go mod download -json github.com/google/uuid@v1.6.0
	@echo "== 5. GOFLAGS=-insecure and GOINSECURE are not tried: they only apply to direct VCS fetches"
	@echo "== what the proxy saw:"
	@grep -E '^(CONNECT|GET /mod/(github.com/sluis-spike|github.com/google|sumdb/sum.golang.org/lookup/github.com/google))' $(SANDBOX)/proxy.log | cut -c1-120

toolchain: install ## Download a toolchain through the proxy
	@PORT=$(PORT) ./with-proxy.sh $(MAKE) --no-print-directory toolchain-steps

toolchain-steps:
	cd $(SANDBOX) && $(GO_ENV) GOMODCACHE=$(SB)/tc-cache GOTOOLCHAIN=go1.26.0 go version

clear: ## Remove sandbox and build output
	chmod -R u+w $(SANDBOX) 2>/dev/null || true
	rm -rf $(SANDBOX) target demo/go.sum
	@echo "cleared spike 006: sandbox, generated go.sum and build output deleted"

probe: ## Compare .info Time with the index
	python3 probe.py $(SINCE)

help: ## Show this help
	@grep -E '^[a-zA-Z0-9_-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*## "}; {printf "  \033[36m%-10s\033[0m %s\n", $$1, $$2}'
