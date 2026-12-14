# 0034: Artifacts list by package, with paging, sort and search

**Status:** Accepted · **Date:** 2026-12-10 · **Amends:** 0022

## Context

The dashboard counted one row per package/version record, and `/artifacts` listed one row per record, cut off at 200 with no way to reach the rest (#441). A package with many versions filled the list and inflated the counts.

## Decision

- **Counts are per package.** The dashboard's "by state" and "by ecosystem" count each package once, under its worst state: blocked, then recalled, then quarantined, then released. The dashboard says so. The numbers sum to the package total.
- **The list is per package** unless it shows versions. A package row shows its version count, worst state and latest state change, and links to `?eco=&package=`.
- **Versions are listed** where a package is named (`?package=`) and in the quarantined view, which releases one version at a time (#427, ADR-0027). Each row there links to its artifact page and keeps its Release form.
- **Paging, sort and search** are plain GET parameters: `page`, `per_page` (default 50, at most 200), `sort` (package, eco, versions, state, changed) with `dir`, and `q` (a case-insensitive substring of the package name). Search runs first, then sort, then paging. Unknown values fall back to the default; an out-of-range page is clamped to the last page.

## Consequences

- A state link on the dashboard (`?state=blocked`) lists packages under their worst state, so it matches the dashboard count. The quarantined view lists versions, so its row count differs from the dashboard's package count.
- The stats JSON keys do not change; their values now count packages.

## State filter (#466)

- **The list filters by state.** `state` is `released`, `quarantined`, `recalled` or `blocked`; a missing `state` means released, and `state=` (empty) means every state. The search form has a state select.
- **The state is always written** in generated links (list headers, pager, package rows, "all records"), so a bare URL never changes meaning. The overview's ecosystem links pass `state=` so their counts match their lists.
- **A package counts under its worst state**, so `state=released` lists packages with no version in another state. This matches the overview's "by state" counts; a package with one quarantined version does not appear in the released list.
