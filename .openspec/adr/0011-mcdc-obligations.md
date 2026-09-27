# 0011: MC/DC obligations, discharged by tagged tests, checked separately from `make test`

**Status:** Accepted · **Date:** 2026-09-27

## Context

ADR-0005 lists unit tests, the e2e/adversarial suite, and (later) mutation testing and fuzzing, but has no answer to "does every multi-condition decision in the code actually get exercised both ways?" Line coverage doesn't answer that either: a line inside `if a && b` can be fully covered by tests that only ever exercise `a && b == true`.

`rust-mcdc` (`cargo-mvl-mcdc`, part of [mvl-rust](https://github.com/mvl-lang/mvl-rust)) is already a pinned tool in sluis's `MVL_TOOLS` list (unused until now). It computes Modified Condition/Decision Coverage obligations mechanically from the source and reports which are discharged by matching tagged test names, rather than asking a human to judge "is this branch tested enough." `t-rust-db/db-core` already runs this pattern in production.

## Decision

**The tool determines the obligations; tests discharge them; a report calculates the result — three separate steps, none of which trusts the others' judgment:**

1. `make mcdc-obligations` runs `cargo-mvl-mcdc scan` over every `.rs` file under `crates/*/src`, writing `tests/mcdc/obligations.json`, committed like any other generated-but-reviewed artifact (the same pattern as a lockfile).
2. `make check-mcdc-fresh` reruns the scan to a scratch file and diffs it byte-for-byte against the committed snapshot, failing if a source change added or edited a decision without regenerating it. Not wired into `check` or `test` (see below), but run in CI as its own gate.
3. Tests that discharge an obligation are ordinary `#[test]` functions under `tests/unit/`, named `mcdc__<obligation-id>__v<N>`. Nothing about how they're written is special; the tag is just how `harvest` finds them.
4. `make test-mcdc` runs `cargo-mvl-mcdc harvest` (which reruns `cargo test` itself) and pipes its output through `tools/mcdc_report.py`, which fails if any **multi-leaf** obligation (a real `&&`/`||` decision, `vectors_required >= 3`) is undischarged. Single-leaf branches and compiler-void `match` arms are reported but not gated — they're plain branch coverage, not what MC/DC is for.

**`test-mcdc` is a coverage *view* on top of the unit tests, not a separate test run and not part of `make test`.** It re-executes the same `#[test]` functions `make test` already runs; the only thing it adds is the obligation/vector accounting. Keeping it out of `test` and `check` means a red `test-mcdc` never blocks a build — it's a visibility tool for closing coverage gaps, brought in as its own CI job.

## Consequences

- `tests/mcdc/obligations.json` needs regenerating (and the regeneration committed) whenever a decision is added, removed, or restructured; `check-mcdc-fresh` in CI catches a missed regeneration, not a missed test.
- Every multi-leaf decision in MVP 1 code needs its tagged vectors before `make test-mcdc` passes; net-new decisions after MVP 1 add to that obligation set incrementally.
- `cargo-mvl-mcdc` is git-only (not on crates.io), same as the rest of `MVL_TOOLS`; already covered by `make tools`.
