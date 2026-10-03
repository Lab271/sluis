# 0016: Go: the publish time comes from index.golang.org, which sluis follows

**Status:** Accepted · **Date:** 2026-10-03 · **Issue:** #162 · **Amends:** ADR-0015, decision 8

## Context

ADR-0015 planned to read each version's publish time from its `.info` document. Spike 006 (#168, finding 5) measured it: `.info` `Time` is the **commit time**, which the author's git sets. Of 256 tagged versions, 89 % were first served by proxy.golang.org more than 3 days after their `.info` `Time`, so a delay rule on `.info` `Time` releases a version tagged today on an old commit at once.

index.golang.org lists every version in the order proxy.golang.org first served it, with that moment as `Timestamp`. An author can't move it. It is a feed only: `GET /index?since=<RFC 3339>&limit=<n>` (at most 2000 lines of `{"Path","Version","Timestamp"}`), with no query per module. It grew by 230,000 to 780,000 entries a day when measured.

## Decision

1. **The publish time of a Go version is the index's `Timestamp`.** Layer 1 follows the feed and keeps, for the last `delay_days + 1` days, when each version was first served. (With `delay_days = 0` it follows nothing.)
2. **A version not in the table is older than the table, once the table is known to be complete.** After the first backfill reaches the present, the table covers `[covered_since, now]`. A listed version that is absent is older than `covered_since`, which is at least the delay ago; layer 1 reports it as published at `covered_since`. A miss first brings the table up to date (`since` the last entry read), because a version first served a moment ago may not be in the table yet.
3. **Until the table is complete, a version's age is unknown, and unknown is held.** Layer 1 gives no publish time; the gate then times the version from when it first saw it, as for any registry that publishes none. Nothing is released early for lack of data.
4. **The table is kept on disk** (the state directory, 16 bytes a version, appended to, trimmed on load), so a restart doesn't read days of feed again. The first start backfills in a background thread.
5. **Layer 1 tells layer 2 the time, layer 2 judges it.** Layer 1 returns the `list` with a unix time after each version (a document only the gate reads, which strips it), and `Sluis-Published: <unix>` on a `.info` and `@latest` answer; the gate asks for a `.info` before it judges an artifact whose time it doesn't know. The `.info` itself is passed on unchanged.
6. **The delay is applied where Go resolves.** A version younger than the delay is left out of `list`, and a held `@latest` becomes the highest release (else pre-release) that is not held, so Go resolves the version before. A held version's `.info`, `.mod` and `.zip` are refused when asked for directly.

## Rejected

- **A lookup on first ask** (scan forward from the version's `.info` `Time`): unbounded for old versions.
- **sluis's own first sight** (the fallback of 3, and no more): holds every first resolve of an old, pinned version for the whole delay.
- **`.info` `Time`**: backdatable (Context).

## Consequences

- **A background feed of 30 to 90 MB a day** while `delay_days > 0`, and 16 bytes per version on disk, a few million in the window. `sluis dev` on a laptop pays it; `--upstream go=…` points it at a test server.
- **One residual gap:** the index records a version a moment after proxy.golang.org first serves it. A version first served within that lag, and asked for by a resolve in the same moment, is absent after the catch-up and is taken as old. The window is seconds, the author must request the version themselves in it, and the next `list` corrects it; a later ADR can add a floor from `.info`.
- **The feed doubles as a source for rescans** (new versions of known modules) later.
