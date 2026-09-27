# sluis
#
# Spikes live in tests/spike/<NNN_name>/, each with its own Makefile; step into
# the folder to run one, or run tests/spike/run_all.sh for all of their checks.

.DEFAULT_GOAL := help

.PHONY: help check test test-unit test-integration lint fmt check-no-mod-rs deny vet mvl-check tools

# mvl-rust tools are not on crates.io: installed from the commit Cargo.toml pins.
MVL_RUST_REV := $(shell sed -n 's/.*mvl-rust", rev = "\([0-9a-f]*\)".*/\1/p' Cargo.toml)
MVL_TOOLS    := cargo-mvl rust-limit rust-total rust-refine rust-effect rust-ifc rust-mcdc
# Every product source file goes through the mvl-rust gate (spikes are exempt).
MVL_FILES    := $(shell find src crates -name '*.rs' | LC_ALL=C sort)

check: lint deny vet mvl-check test ## Run every gate CI runs

test: test-unit test-integration ## Run unit and integration tests

test-unit: ## Unit tests: fast and offline (tests/unit/)
	cargo test --locked --test unit

test-integration: ## Integration tests: the real binary, later real package managers (tests/integration/)
	cargo test --locked --test integration

lint: check-no-mod-rs ## clippy (strict, no mod.rs) and formatting
	cargo clippy --locked --workspace --all-targets -- -D warnings
	cargo fmt -- --check

check-no-mod-rs: ## Rust 2018 module style: fail on any mod.rs (backup for clippy::mod_module_files)
	@found=$$(git ls-files --cached --others --exclude-standard | grep -E '(^|/)mod\.rs$$' | sort); \
	if [ -n "$$found" ]; then echo "mod.rs is not allowed (ADR-0010); use name.rs next to name/:"; echo "$$found"; exit 1; fi; \
	echo "check-no-mod-rs: no mod.rs files"

fmt: ## Format the code
	cargo fmt

deny: ## Supply-chain gate: advisories, licences, bans, sources (deny.toml)
	cargo deny check

vet: ## Supply-chain audits (supply-chain/)
	cargo vet --locked

mvl-check: ## mvl-rust gate (limit, total, refine, effect, ifc) on every product source file
	cargo mvl check $(MVL_FILES)

tools: ## Install the mvl-rust tools at the pinned commit, plus cargo-deny and cargo-vet
	cargo install --locked --git https://github.com/mvl-lang/mvl-rust --rev $(MVL_RUST_REV) $(MVL_TOOLS)
	cargo install --locked cargo-deny cargo-vet

help: ## Show this help
	@grep -E '^[a-zA-Z0-9_-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*## "}; {printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}'
