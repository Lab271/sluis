# 0011: MC/DC obligations, discharged by tagged tests, the report gates `make test`

**Status:** Accepted · **Date:** 2026-09-27

## Context

ADR-0005 lists unit tests, the e2e/adversarial suite, and (later) mutation testing and fuzzing, but has no answer to "does every multi-condition decision in the code actually get exercised both ways?" Line coverage doesn't answer that either: a line inside `if a && b` can be fully covered by tests that only ever exercise `a && b == true`.

`rust-mcdc` (`cargo-mvl-mcdc`, part of [mvl-rust](https://github.com/mvl-lang/mvl-rust)) is already a pinned tool in sluis's `MVL_TOOLS` list (unused until now). It computes Modified Condition/Decision Coverage obligations mechanically from the source and reports which are discharged by matching tagged test names, rather than asking a human to judge "is this branch tested enough." `t-rust-db/db-core` already runs this pattern in production.

## Decision

**The tool determines the obligations; tests discharge them; a report calculates the result.** Regenerating the obligations is prep work, separate from running the tests; the discharge report itself is a test-suite result:

1. `make mcdc-obligations` (prep, manual) runs `cargo-mvl-mcdc scan` over every `.rs` file under `crates/*/src`, writing `tests/mcdc/obligations.json`, committed like any other generated-but-reviewed artifact (the same pattern as a lockfile).
2. `make check-mcdc-fresh` (prep, CI gate) reruns the scan to a scratch file and diffs it byte-for-byte against the committed snapshot, failing if a source change added or edited a decision without regenerating it.
3. Tests that discharge an obligation are ordinary `#[test]` functions under `tests/unit/`, named `mcdc__<obligation-id>__v<N>`. Nothing about how they're written is special; the tag is just how `harvest` finds them.
4. `make test-mcdc` reads the committed `tests/mcdc/obligations.json` as-is (it does not regenerate it) and runs `cargo-mvl-mcdc harvest`, writing its output to `target/assurance/mcdc.json`; `scripts/mcdc_metrics.py` (FRANK's ADR-025) reads it and fails if any **multi-leaf** obligation (a real `&&`/`||` decision, `vectors_required >= 3`) is undischarged. Single-leaf branches and compiler-void `match` arms are reported but not gated — they're plain branch coverage, not what MC/DC is for.

**`test-mcdc` is part of `make test`** (grouped with `test-unit`/`test-integration`/`test-slow`, not the prep steps above). `harvest` shells out to a bare `cargo test` with no filter of its own; run unmodified, that reruns the entire suite (including real-network integration tests) every time. `tools/cargo-test-mcdc-only.sh` puts a `cargo` shim ahead of the real one on `PATH` for that one invocation, turning `cargo test` into `cargo test mcdc` — a name filter that selects exactly the tagged tests (all under the `mcdc` module) and nothing else. This is scoping by test-name filter, the same mechanism `make test-slow` uses in reverse (`-- --ignored`); it doesn't touch `harvest` itself or require moving the tagged tests into their own crate. `check-mcdc-fresh` stays out of `test`/`check`: it's a snapshot-freshness gate, not a test result, and runs as its own CI step instead.

## Consequences

- `tests/mcdc/obligations.json` needs regenerating (and the regeneration committed) whenever a decision is added, removed, or restructured; `check-mcdc-fresh` in CI catches a missed regeneration, not a missed test.
- Every multi-leaf decision in MVP 1 code needs its tagged vectors before `make test`/`test-mcdc` passes; net-new decisions after MVP 1 add to that obligation set incrementally.
- `cargo-mvl-mcdc` is git-only (not on crates.io), same as the rest of `MVL_TOOLS`; CI's `test` job installs it directly (cached by the pinned rev) rather than depending on the `mvl` job.
- The name filter depends on every tagged test living under the `mcdc` module; a tagged test added elsewhere (or the module renamed) silently drops out of `test-mcdc`'s run. Low risk in practice — the tag convention already requires `mcdc__<id>__v<N>` in the name, and the module groups them by design — but worth knowing if `test-mcdc` ever reports fewer discharged tests than expected without a source change.
