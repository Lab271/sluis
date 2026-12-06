# sluis
#
# `make` lists the targets by group. `make check` runs every gate CI runs.
# Spikes live in tests/spike/<NNN_name>/, each with its own Makefile; step into
# the folder to run one, or run tests/spike/run_all.sh for all of their checks.

.DEFAULT_GOAL := help

.PHONY: help build bar-build bar-test serve check test test-unit test-integration test-split test-slow lint fmt version stop clean deny vet mvl-check tools mcdc-obligations check-mcdc-fresh test-mcdc e2e-container coverage popular-names check-docs site check-state-model assurance check-assurance quality quality-baseline image image-build build-smoke up down trust untrust stack-smoke stack-test stack-proxy stack-reset sbom sbom-source

# The listener flood test holds more than 256 sockets, in the test process and
# in the server it spawns; macOS allows 256 open files per process by default.
RAISE_FDS := ulimit -n 4096 2>/dev/null || true;

# mvl-rust tools are not on crates.io: installed from the commit Cargo.toml pins.
MVL_RUST_REV := $(shell sed -n 's/.*mvl-rust", rev = "\([0-9a-f]*\)".*/\1/p' Cargo.toml)
MVL_TOOLS    := cargo-mvl rust-limit rust-total rust-refine rust-effect rust-ifc rust-mcdc
# The same versions CI installs (.github/workflows/ci.yml).
CARGO_DENY_VERSION := 0.20.2
CARGO_VET_VERSION  := 0.10.2
CARGO_LLVM_COV_VERSION := 0.8.7
# Every product source file goes through the mvl-rust gate (spikes are exempt).
MVL_FILES    := $(shell find src crates -name '*.rs' | LC_ALL=C sort)
# Floor for `make check-assurance` (ADR-0024): the share of spec scenarios with a
# resolving test link (222/250 = 88.8% across six specs; the rest are `(planned)`
# or untested). Raise it as
# tests land; never lower it to pass.
ASSURANCE_MIN ?= 0.88
# The macOS menu bar app (Swift).
BAR_DIR := packaging/macos/SluisBar

##@ Everyday

build: ## Build the release binary
	cargo build --locked --release
# All three layers in one process (`sluis dev`) on 127.0.0.1:7271, which is
# where `sluis setup` points cargo, npm, uv, pip and go. Pass flags with ARGS, e.g.
# ARGS=--offline or ARGS='--port 7281'.
serve: build ## Run sluis dev
	./target/release/sluis dev $(ARGS)
check: lint deny vet mvl-check check-mcdc-fresh check-state-model check-assurance test ## Run all CI gates
fmt: ## Format the code
	cargo fmt
version: ## Print the workspace version
	@sed -n 's/^version *= *"\([^"]*\)".*/\1/p' Cargo.toml | head -1
# `sluis-bar`, the macOS menu bar app and service installer (a SwiftPM package,
# not part of the Cargo workspace). It needs Xcode's Swift toolchain, so these
# two targets run on macOS only; CI runs `bar-test` on a macOS runner.
bar-build: ## Build the menu bar app
	@test "$$(uname)" = Darwin || { echo "the menu bar app builds on macOS only"; exit 1; }
	swift build --configuration release --package-path $(BAR_DIR)
bar-test: ## Test the menu bar app
	@test "$$(uname)" = Darwin || { echo "the menu bar app tests run on macOS only"; exit 1; }
	swift test --package-path $(BAR_DIR)

##@ Tests

test: test-unit test-integration test-split test-mcdc ## Unit + integration tests, MC/DC discharge
test-unit: ## Unit tests (offline)
	cargo test --locked --test unit
test-integration: ## Integration tests
	$(RAISE_FDS) cargo test --locked --test integration
# The E1 and E2 integration suites again, with sluis run as `sluis server` and
# `sluis proxy` instead of `sluis dev` (tests/integration/dev.rs, Topology).
test-split: ## Integration tests, split server and proxy
	$(RAISE_FDS) SLUIS_TOPOLOGY=split cargo test --locked --test integration
# The same suites with the blobs in a throwaway Garage (S3) in podman, dev and
# split topology; not part of `make test`, which needs no container. KEEP=1
# leaves Garage running, TESTS=name filters. See scripts/e2e-container.sh.
e2e-container: ## Integration tests against Garage
	scripts/e2e-container.sh
test-slow: ## Slow adversarial tests (macOS only, ~60s each)
	$(RAISE_FDS) cargo test --locked --test integration -- --ignored
test-mcdc: ## MC/DC discharge report (VERBOSE=1 for detail)
	@command -v cargo-mvl-mcdc >/dev/null 2>&1 || { \
		echo "cargo-mvl-mcdc not found — install with: make tools"; \
		exit 1; \
	}
	@mkdir -p target/assurance
	tools/cargo-test-mcdc-only.sh cargo-mvl-mcdc harvest --obligations=tests/mcdc/obligations.json --run-dir=. 2>/dev/null \
		> target/assurance/mcdc.json.tmp && mv target/assurance/mcdc.json.tmp target/assurance/mcdc.json
	@python3 scripts/mcdc_metrics.py target/assurance/mcdc.json $(if $(filter 1,$(VERBOSE)),-v,)
coverage: ## Unit + integration test coverage report
	@command -v cargo-llvm-cov >/dev/null 2>&1 || { \
		echo "cargo-llvm-cov not found — install with: make tools"; \
		exit 1; \
	}
	$(RAISE_FDS) cargo llvm-cov --locked --workspace --test unit --test integration
	@mkdir -p target/assurance
	@cargo llvm-cov report --json --summary-only --output-path target/assurance/coverage.json

##@ Code quality

lint: ## clippy, fmt check, no mod.rs
	@found=$$(git ls-files --cached --others --exclude-standard | grep -E '(^|/)mod\.rs$$' | sort); \
	if [ -n "$$found" ]; then echo "mod.rs is not allowed (ADR-0010); use name.rs next to name/:"; echo "$$found"; exit 1; fi
	cargo clippy --locked --workspace --all-targets -- -D warnings
	cargo fmt -- --check
# Five checks (ADR-0004): rust-limit (qualified subset), rust-total (every
# parser errors, never panics), rust-refine (precondition proofs),
# rust-effect (no network/fs/clock in policy code), rust-ifc (Tainted ->
# Verified -> Released, checked at compile time).
mvl-check: ## mvl-rust gate (limit, total, refine, effect, ifc)
	cargo mvl check $(MVL_FILES)

##@ MC/DC coverage

# Every product source file, same set mvl-check gates (ADR-0011). These are
# prep jobs (regenerate, freshness check); the discharge report itself
# (test-mcdc) lives in the Tests section and runs as part of make test.
mcdc-obligations: ## Regenerate the MC/DC obligations snapshot
	@command -v cargo-mvl-mcdc >/dev/null 2>&1 || { \
		echo "cargo-mvl-mcdc not found — install with: make tools"; \
		exit 1; \
	}
	@mkdir -p tests/mcdc
	@cargo-mvl-mcdc scan -o tests/mcdc/obligations.json $(MVL_FILES)
	@echo "wrote tests/mcdc/obligations.json — commit it alongside the source change that added or edited a decision"

check-mcdc-fresh: ## Obligations snapshot matches a fresh scan
	@cargo-mvl-mcdc scan -o target/obligations.fresh.json $(MVL_FILES) \
		&& cmp -s target/obligations.fresh.json tests/mcdc/obligations.json \
		&& echo "check-mcdc-fresh: snapshot is current" \
		|| { echo "check-mcdc-fresh: tests/mcdc/obligations.json is stale — run make mcdc-obligations and commit it"; exit 1; }

##@ Supply chain

check-docs: ## Docs checks, no build
	./scripts/check-docs.sh
# Needs mdbook (`cargo install --locked mdbook@0.5.4`); the pages workflow publishes the same.
site: ## Build the docs site
	python3 scripts/build_site.py && mdbook build

# The artifact state model (.openspec/state-model.md, #261): Z3 proves the
# invariants for the target design, shows the pre-#260 behaviour failing three
# of them, and shows each broken rule being caught. Run by uv, which fetches
# the pinned z3-solver; nothing lands in the Rust build.
check-state-model: ## Prove state-model invariants
	uv run tools/state_model.py

# Spec traceability (ADR-0024, from FRANK's ADR-021): every **Implementation:**
# and **Tests:** link in .openspec/specs must resolve, and every relative
# Markdown link in the docs. V=1 lists each requirement, with its dead links.
assurance: ## Spec traceability dashboard
	@python3 scripts/assurance.py $(if $(filter 1,$(V)),-v,)

# Coverage and code quality (ADR-0024): measured on their own into target/assurance/,
# read by assurance and check-assurance. COVERAGE_MIN (lines, 0.0-1.0) and MCDC_MIN
# turn them into gates; unset, they are shown and never fail. CCN_MAX is set below.
LIZARD ?= uvx lizard==1.25.1
# The gate on complexity (#283): no function over CCN_MAX, except those in
# CCN_BASELINE, each at most at its recorded CCN, until they are fixed. A fixed
# one must come off the baseline (make quality-baseline), so it only shrinks.
CCN_MAX ?= 15
CCN_BASELINE ?= .openspec/quality-baseline.csv
# The gate: no dead spec or doc links, tested scenarios >= ASSURANCE_MIN, and
# COVERAGE_MIN / CCN_MAX / MCDC_MIN when set. Runs the checker's own tests first,
# quietly unless they fail, so the dashboard comes first. Needs `quality` for
# the CCN gate, so it depends on it.
check-assurance: quality ## Gate spec traceability
	@out=$$(python3 -m unittest discover -q -s scripts -p 'test_*.py' 2>&1) || { echo "$$out"; exit 1; }
	@python3 scripts/assurance.py --min $(ASSURANCE_MIN) $(if $(COVERAGE_MIN),--coverage-min $(COVERAGE_MIN),) $(if $(CCN_MAX),--ccn-max $(CCN_MAX) --ccn-baseline $(CCN_BASELINE),) $(if $(MCDC_MIN),--mcdc-min $(MCDC_MIN),)

# lizard: CCN, function and file length.
quality: ## Code quality metrics
	@mkdir -p target/assurance
	$(LIZARD) -l rust --csv src crates/*/src > target/assurance/lizard.csv.tmp
	@mv target/assurance/lizard.csv.tmp target/assurance/lizard.csv

# Every function over CCN_MAX (default 15), worst first.
quality-baseline: quality ## Rewrite the CCN baseline
	python3 scripts/quality_metrics.py target/assurance/lizard.csv --ccn-max $(CCN_MAX) > $(CCN_BASELINE)

deny: ## cargo-deny checks
	cargo deny check
vet: ## cargo-vet audits
	cargo vet --locked

##@ Local stack

# sluis server and Caddy on a laptop (deploy/podman, README). COMPOSE is podman
# compose if there is one, else docker compose; set it to force one. The image
# is built with the commit's time (SOURCE_DATE_EPOCH) so it is the same each
# time; that is why `up` builds through `image`, not through compose.
COMPOSE ?= $(shell podman compose version >/dev/null 2>&1 && echo podman compose || echo docker compose)
CONTAINER_ENGINE ?= $(firstword $(COMPOSE))
SOURCE_DATE_EPOCH ?= $(shell git log -1 --format=%ct)
STACK = cd deploy/podman && SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) $(COMPOSE)
CADDY_ROOT = deploy/podman/state/caddy-root.crt

image: ## Build the server image
	$(CONTAINER_ENGINE) build --source-date-epoch $(SOURCE_DATE_EPOCH) \
		-f deploy/podman/Containerfile -t sluis:local .
image-build: ## Build the sluis-build image
	$(CONTAINER_ENGINE) build --source-date-epoch $(SOURCE_DATE_EPOCH) \
		-f deploy/podman/Containerfile --target sluis-build -t sluis-build:local .
# Builds a small project in a container through a server on 127.0.0.1:7272,
# with the sluis-build image (#266, scripts/build-smoke.sh). Needs the network.
build-smoke: image image-build ## Build a project through sluis
	CONTAINER_ENGINE=$(CONTAINER_ENGINE) scripts/build-smoke.sh
# S3=0 keeps the artifacts on the filesystem volume and starts no Garage.
S3 ?= 1
up: image ## Start the local stack
	deploy/podman/prepare.sh $(S3)
	$(STACK) --profile s3 down
# Down first: containers that share sluis's namespace can't be replaced in place.
# sluis exits if it starts before Garage answers. Garage and Caddy share its
# network namespace, so a failed sluis means taking all three down and up again.
ifneq ($(S3),0)
	for try in 1 2 3; do \
		( $(STACK) --profile s3 up -d --no-build ) && \
		. deploy/podman/state/s3.env && CONTAINER_ENGINE=$(CONTAINER_ENGINE) deploy/garage/init.sh sluis-garage "$$AWS_ACCESS_KEY_ID" "$$AWS_SECRET_ACCESS_KEY" && \
		sleep 5 && \
		[ "$$($(CONTAINER_ENGINE) inspect -f '{{.State.Running}}' sluis-server)" = true ] && exit 0; \
		( $(STACK) --profile s3 down ); \
	done; echo "up: sluis did not stay up" >&2; exit 1
else
	$(STACK) up -d --no-build
endif
	@echo "stats page: https://localhost:8443 or https://sluis.local:8443 (after make trust); data plane: https://localhost:7272 (mTLS)"
down: ## Stop the stack, keep volumes
	$(STACK) --profile s3 down
stack-reset: ## Stop the stack, delete its state
	$(STACK) --profile s3 down --volumes
	rm -rf deploy/podman/state
trust: ## Trust Caddy's local CA (sudo)
	@mkdir -p deploy/podman/state
	@$(CONTAINER_ENGINE) exec sluis-caddy cat /data/caddy/pki/authorities/local/root.crt > $(CADDY_ROOT) \
		|| { echo "no Caddy root yet: run make up first"; exit 1; }
	sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain $(CADDY_ROOT)
	grep -q 'sluis\.local' /etc/hosts || echo '127.0.0.1 sluis.local' | sudo tee -a /etc/hosts >/dev/null
untrust: ## Remove Caddy's CA and hosts entry
	-sudo security remove-trusted-cert -d $(CADDY_ROOT)
	sudo sed -i '' '/sluis\.local/d' /etc/hosts
# Needs the stack up. Checks the page through Caddy's CA and the mTLS refusal
# and acceptance on the data plane; it does not touch the keychain.
stack-smoke: ## Check the running local stack
	deploy/podman/smoke.sh
# The proxy runs on the host (it listens on 127.0.0.1 only), with the stack's
# client certificate, and keeps its own keys and cache under state/proxy so it
# trusts this stack's server key, not one pinned from another server. Pass flags
# with ARGS, e.g. ARGS='--port 7281'.
# DIRECT=1 builds with its own cargo home (state/proxy/cargo, no sluis setup
# config), straight from crates.io: for when `sluis setup` points cargo at this
# proxy and the proxy isn't running yet, so its own build can't depend on it.
ifeq ($(DIRECT),1)
PROXY_BUILD = CARGO_HOME=$(CURDIR)/deploy/podman/state/proxy/cargo cargo build --locked --release
else
PROXY_BUILD = cargo build --locked --release
endif
stack-proxy: ## Run the proxy against the stack
	$(PROXY_BUILD)
	XDG_DATA_HOME=$(CURDIR)/deploy/podman/state/proxy/data XDG_CACHE_HOME=$(CURDIR)/deploy/podman/state/proxy/cache XDG_STATE_HOME=$(CURDIR)/deploy/podman/state/proxy/state \
		./target/release/sluis proxy --server https://localhost:7272 \
		--server-ca deploy/podman/state/config/sluis/client/server-ca.pem \
		--client-cert deploy/podman/state/config/sluis/client/client.pem \
		--client-key deploy/podman/state/config/sluis/client/client.key $(ARGS)
# Launch and test in one go; leaves the stack running.
stack-test: up stack-smoke ## Start stack, run smoke check
# syft reads a Docker daemon, not podman's store, so it gets the image as an
# archive, which works with either engine.
sbom: ## SBOM of the server image (syft)
	@mkdir -p deploy/podman/state
	$(CONTAINER_ENGINE) save --format docker-archive -o deploy/podman/state/sluis-image.tar sluis:local
	syft docker-archive:deploy/podman/state/sluis-image.tar -o cyclonedx-json=deploy/podman/state/sluis.cdx.json
	@rm -f deploy/podman/state/sluis-image.tar
	python3 tools/sbom_validate.py deploy/podman/state/sluis.cdx.json

# The source side of `sbom`: the Rust dependency graph from Cargo.lock, no image
# needed. cargo-cyclonedx writes next to each Cargo.toml, so the files are moved
# into target/sbom/. Not checked by sbom_validate.py, which compares against the
# image.
sbom-source: ## SBOM of the Cargo workspace
	@mkdir -p target/sbom
	cargo cyclonedx --format json --spec-version 1.5
	@find . -path ./target -prune -o -name '*.cdx.json' -print | while read -r f; do mv "$$f" target/sbom/; done
	@ls target/sbom

##@ Support

# The typosquat score's lists (E4-S6): the 5000 most downloaded crates
# (crates.io API), npm packages (npm-high-impact, integrity-checked) and
# PyPI projects, as crates/sluis-core/src/typosquat/{cargo,npm,pypi}.rs.
# Needs the network; review the diff before committing it.
popular-names: ## Refresh the popular-names lists
	python3 tools/popular_names.py

tools: ## Install the pinned dev tools
	cargo install --locked --git https://github.com/mvl-lang/mvl-rust --rev $(MVL_RUST_REV) $(MVL_TOOLS)
	cargo install --locked cargo-deny@$(CARGO_DENY_VERSION) cargo-vet@$(CARGO_VET_VERSION) cargo-llvm-cov@$(CARGO_LLVM_COV_VERSION)
stop: ## Stop any running `sluis dev` processes
	@pkill -f 'sluis dev' 2>/dev/null && echo "stopped sluis dev" || echo "no sluis dev process running"
clean: stop ## Remove build artifacts (target/, .sandbox/)
	rm -rf target .sandbox
help: ## Show this help
	@awk 'BEGIN {FS = ":.*## "; printf "Usage: make \033[36m<target>\033[0m\n"} \
		/^##@/ {printf "\n\033[1m%s\033[0m\n", substr($$0, 5); next} \
		/^[a-zA-Z0-9_-]+:.*## / {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)
