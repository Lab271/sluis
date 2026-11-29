# 0024: Spec assurance, taken from FRANK: links to code and tests, checked by `make check-assurance`

**Status:** Accepted · **Date:** 2026-11-28

## Context

The specs (`.openspec/specs/*/spec.md`) ran behind the code: the plan still listed epics whose issues had closed, and the README status line said v0.6.0 against v0.31.0 on main. The code cites the spec informally (`spec 002, Req 17`, in about 90 places) and nothing checks it, so a renumbered or deleted requirement leaves a silent dead reference.

FRANK already solved this: ADR-021 (spec links, checked in CI), ADR-023 (coverage and code quality next to them) and ADR-025 (MC/DC with tagged tests), implemented in `scripts/assurance.py` and its metric modules. A first version of this ADR described a checker written from scratch for sluis. It was a second dialect of the same system, so it was replaced.

## Decision

**Use FRANK's approach as it is. The format, the scoring, the CLI and the report are FRANK's; read its ADRs for the reasoning.**

1. **Format and scoring (FRANK ADR-021).** A `### Requirement N: Title [MUST]` carries an `**Implementation:**` line before its first scenario; a `#### Scenario:` carries a `**Tests:**` line. A link is `` `path` `` or `` `path::symbol` ``; for a `.rs` file the symbol must be a `fn` (a **Tests:** link must be a `#[test]` or `#[tokio::test]` one), for other files a substring. `(planned)` skips a line. A spec whose `**Status:**` starts with `Outdated` is skipped. A dead link subtracts one tested scenario, and relative Markdown links in `.openspec/`, `docs/`, `README.md` and `CONTRIBUTING.md` must resolve.
2. **Coverage and code quality (FRANK ADR-023).** `make coverage` writes `target/assurance/coverage.json` (llvm-cov) and `make quality` writes `target/assurance/lizard.csv`. The dashboard shows a box for each, or "not measured". `COVERAGE_MIN` turns coverage into a gate; unset, it never fails. `CCN_MAX` (15) is a gate on complexity with `CCN_BASELINE` (`.openspec/quality-baseline.csv`, #283): the functions over it when the gate was set, each allowed at most its recorded CCN. A new offender or a grown one fails; so does a listed function now fixed, until it comes off the baseline (`make quality-baseline`), so the list only shrinks. `make check-assurance` runs `make quality` first.
3. **MC/DC (FRANK ADR-025, here ADR-0011).** `make test-mcdc` writes the harvest to `target/assurance/mcdc.json` and `scripts/mcdc_metrics.py` reads it, gating every decision of two or more conditions. `MCDC_MIN` gates the dashboard box.
4. **The gate.** `make check-assurance` runs the checker's tests, then `scripts/assurance.py --min $(ASSURANCE_MIN)`. `ASSURANCE_MIN` is a fraction (0.88: 222 of 250 scenarios tested across six specs when it was set; 0.73 for the first two) and is raised as tests land. It is part of `make check` and runs in the `docs` workflow, which also triggers on `.rs` changes, since a renamed test function is what breaks a link.

## What differs from FRANK

The scripts are copies (`assurance.py`, `coverage_metrics.py`, `mcdc_metrics.py`, `quality_metrics.py`, and their tests), changed only where sluis differs:

- the box titles say `sluis`, from `PROJECT` in `assurance.py`;
- the version row and `version.drift()` are gone: sluis has no `scripts/version.py`;
- `make quality` runs lizard over `src` and `crates/*/src`.

Follow-up #271 moves the scripts into one shared package, so the copies stop being copies.

## What the checker proves, and what it doesn't

It proves that **the link resolves**: the file exists, the function is in it and a test link names a test. It does not prove that **the test checks what the scenario says**; only review finds that, and the `**Tests:**` line is what makes the review possible. It does not prove either that the tests pass: `make test` does.

## Consequences

- Renaming or deleting a test function, a source file or a requirement's code fails `make check-assurance` until the spec is updated; the failure names the requirement and the link.
- The first run found 49 dead links in the 34 requirements: code that had moved, tests under other names, and code never built (team rules, `sluis ci`, break glass, key rotation, backup, SSO and enrollment). The planned ones are now `(planned)`; they are the drift audit.
- `scripts/check-docs.sh` still checks relative links in every tracked Markdown file; the checker repeats the check for its score.
