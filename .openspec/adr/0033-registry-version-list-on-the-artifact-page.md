# 0033: Registry version list on the artifact page

**Status:** Accepted · **Date:** 2026-12-09 · **Amends:** 0027

## Context

The artifact page (#302, #421) shows the versions sluis has seen. It cannot show which versions the source registry lists, so it cannot say which of them sluis has not fetched (#422). Only layer 1 talks to a registry; the dashboard is read-only on the book and the logs and has no HTTP client.

## Decision

- **Option chosen: ask layer 1, on demand.** The dashboard holds a `Lister` that calls `Upstream::handle` in process, as a layer 2 would. TLS, the allow-list, the mirror and the metadata revalidation apply as for any fetch. The alternative (reusing the mirror's kept metadata) is stale or empty for packages nobody has asked about, and the book keeps no version list.
- **No egress for the dashboard.** The dashboard gets no HTTP client and no URL of its own. It can ask for one fixed kind of document, a package's metadata, through layer 1.
- **Only known packages.** The page asks only for a package the book already has a record of, so the screen cannot probe the registry for arbitrary names. The name is also checked against a strict character set before it is put in a path.
- **Explicit and bounded.** The page stays a pure read; the list appears when the user follows "check the registry" (`&registry=1`). The answer, or the failure, is kept for 60 seconds per package, and at most 500 versions are parsed and 200 shown. The fetch is logged in the `upstream` table like any other.
- **Failure never breaks the page.** An unreachable registry shows a notice in place of the table.
- **Flags.** cargo `yanked`, PyPI yanked (all files) and npm `deprecated` (with its message) are shown. Go lists versions only: retractions are not parsed.
- **Where it is on.** Wherever the artifact page is and layer 1 runs in the process (`sluis server`, `sluis dev`).

## Consequences

- A blocked version can be compared with its neighbours, including those sluis has not fetched.
- A page view can cost one conditional request to a registry; the 60 s cache and the layer 1 metadata TTL bound it.
- Go retractions remain unshown.
