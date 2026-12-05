# Project conventions

## Makefile target descriptions

The `## ...` comment after a target is what `make help` prints; keep it to
3-6 words, imperative or noun-phrase, no parenthetical asides. Put detail
(what it depends on, why it's separate from another target, caveats) in a
`#` comment on the line(s) above the target instead.

Applies to the MC/DC section (ADR-0011): `mcdc-obligations`,
`check-mcdc-fresh`, `test-mcdc` all keep their help text short; the "prep
vs. test-suite result" distinction lives in the comment above them and in
the ADR, not in the help line.

## Worktrees and main

Work happens in worktrees, so never commit or push straight to `main`, not
even for a one-line tweak. Branch (`docs/xxx`, `fix/xxx`, ...), then `/pr` and
`/merge`.

## Python

Use `uv` for Python, never bare `pip` or an ad-hoc venv: `uv run python ...`
for scripts, `uv run --with <pkg> python ...` for a one-off dependency.
