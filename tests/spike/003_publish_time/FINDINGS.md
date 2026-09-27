# Spike 003: findings

Issue #4 · run on 2026-09-27 · crates.io sparse index, web API and database dump · `make probe` then `make analyze`

## Result

**The premise of this spike was wrong: the crates.io sparse index does carry a publish time.** Every index entry has a `pubtime` field. It was present in all 54 entries sampled (37 versions of `itoa`, 17 of `cfg-if`), including versions from 2015 and 2016, and it equals the web API's `created_at` to the second in all 54 cases.

**Recommendation:** the delay rule for cargo reads `pubtime` from the index file the gate fetches anyway. No extra source, no extra request, no rate limit. Where `pubtime` is missing (it's optional in the format), the gate falls back to the time it first saw the version.

## Findings

1. **`pubtime` is in the index.** Fields per entry: `cksum`, `deps`, `features`, `name`, `pubtime`, `rust_version`, `vers`, `yanked` (and `links`, `v`, `features2` where they apply). The Cargo book's registry index format documents it:

   > "The publish time of this package version (optional). […] `yyyy-mm-ddThh:mm:ssZ`, no fractional seconds, always `Z` for UTC […] This should be the original publish time and not changed on any status changes, like `yanked`."

   ([Cargo book: Registry Index](https://doc.rust-lang.org/cargo/reference/registry-index.html))

2. **It's complete and correct for crates.io.** 54 of 54 sampled entries have it, old versions included, and every value matches the API's `created_at` truncated to seconds, e.g. `itoa 0.1.0`: `2016-06-25T21:50:33Z` against `2016-06-25T21:50:33.832Z`. That old versions carry it means crates.io backfilled the field rather than only adding it to new publishes.

3. **It's optional in the format.** Other registries implementing the sparse protocol (an internal upstream, E4) may leave it out. The gate must handle a missing `pubtime`.

4. **The web API isn't needed, and would hurt.** `created_at` is available per version, but the [data access policy](https://crates.io/data-access) limits API use to **1 request per second**, with a User-Agent that identifies the application and gives contact information. A cold resolve of ~200 crates would take over three minutes in API calls alone. The API is served by Heroku behind Varnish.

5. **The database dump isn't needed either.** It's **1.91 GB**, refreshed daily (the copy seen was last modified 2026-09-27 02:08 UTC), with no rate limit on `static.crates.io`, which redirects to **Amazon S3 through CloudFront**. A day behind, it can't date a version published an hour ago, which is exactly the case the delay rule is for.

6. **First-seen time as the fallback.** The time the gate first sees a version is always at or after its publish time, so a delay counted from first-seen is at least as strict. For a brand-new version, it's effectively the same. For an old version seen for the first time (an old release added as a new dependency), it would impose a delay that `pubtime` doesn't: acceptable as a fallback, too strict as the rule. Recording first-seen stays useful anyway: the artifact record keeps it (E3), and "was it known to be bad when we cached it" needs it.

7. **Infrastructure, for the sovereignty picture:** index files come from S3 behind Fastly (spike 001), the API from Heroku behind Varnish, the dump from S3 through CloudFront. Every crates.io surface sampled runs on US infrastructure.

## Recommendation for the plan and specs

- **Plan, M2:** spike 003 no longer blocks E4. The cargo delay rule uses `pubtime` from the index, like npm uses `time` from the full packument (spike 002).
- **Spec 002, Req 4:** the publish time comes from the registry's metadata (cargo `pubtime`, npm `time`), falling back to the time the gate first saw the version when a registry doesn't provide it. The crates.io API and the database dump aren't used.
- **The artifact record (E3):** keep both the upstream publish time and the first-seen time per version.

## How to reproduce

```bash
make probe     # read-only requests to index.crates.io, crates.io/api (1 request/second) and static.crates.io
make analyze   # reads data/ only
```

`data/` holds the evidence from the run above (120 KB).
