# Spike 006: findings

Issue #168 · run on 2026-10-02 · go 1.27.1, macOS (darwin/arm64) · rustls 0.23 (ring), webpki-roots 1, sluis-core's zip reader and SHA-256

## Result

The go command works through a local pass-through proxy. The proxy serves the GOPROXY protocol from proxy.golang.org and the checksum database from sum.golang.org, and computes `h1:` itself for every `.zip` and `.mod` it passes on. `make demo` runs `go mod tidy`, `go mod verify` and `go build` for a module with six direct dependencies (BurntSushi's upper-case path, `golang.org/x/text`, `gopkg.in/yaml.v3`, a deprecated module). Every module request and every checksum-database lookup shows up in the log, and **all 18 `go.sum` lines match the proxy's own `h1:` hashes**. Nothing goes around the proxy: the demo points `HTTPS_PROXY` at the spike too, so any other HTTPS connection is logged and refused. With the proxy stopped, the go command fails with "connection refused" and doesn't fall back.

**The most important results:**
- **`go.sum` is portable**, like npm's lockfile (spike 002) and unlike `uv.lock` (spike 004). It records no URLs: the same resolve with and without the proxy gives byte-identical `go.sum` and `go.mod` (finding 1).
- **The delay rule can't use `.info`'s `Time`.** It's the commit time, which the author sets, not the publish time (finding 5).

## Findings

1. **Lockfile portability comes for free.** `go.sum` has a module path, a version and an `h1:` per line, and `go.mod` has no index at all. `make direct` resolves the demo straight from proxy.golang.org with a fresh cache, and `diff` finds both files byte-identical to the ones written through the proxy. The proxy setting lives in the environment (`GOPROXY`), never in a file in the repository. No ADR is needed for Go portability.

2. **The protocol is plain `GET` over a fixed path scheme, and simpler than PyPI's.** What the go command asked for:
   - `go mod tidy` with pinned requirements: `@v/<version>.zip` first, then `.mod` for the module graph, then `.info` last. There was no `@v/list` request.
   - `go list -m -u` and `-versions`: `@v/list`, then the latest version's `.mod`.
   - `go list -m <module>@master`: `@v/master.info`. proxy.golang.org resolves the branch to a pseudo-version (`v0.0.0-20260908205506-85c1c2202aba`), which took 1.3 s because it fetches from the VCS.

   Module paths are **case-encoded** (`!b` for `B`), and the go command also **percent-encodes the `!`**. So the request is `/github.com/%21burnt%21sushi/toml/@v/v1.4.0.zip`. The spike decodes exactly `%21` and refuses any other `%`. Its first run refused every BurntSushi request until it did.

3. **`h1:` is computed over a zip's contents, and sluis-core's zip reader is enough.** The hash is dirhash `Hash1`: SHA-256 over the sorted lines `<hex sha256 of the file>  <name>\n`, base64-encoded. File names come from the zip as `<module>@<version>/<path>`, and every entry carries that prefix. A `go.mod` hash is the same function over the single file `go.mod`. The in-tree `sluis_core::zip::Archive` and `Sha256` reproduced every hash, from 22 files (`xerrors`) to 793 (`toml`), the 9.2 MB `golang.org/x/text` zip (540 files), and the 69.6 MB toolchain zip (11,488 files). There is no other native hash: the zip's own bytes have no checksum anywhere in the protocol.

4. **The checksum database has to be proxied from sum.golang.org itself.**
   - The go command asks `$GOPROXY/sumdb/sum.golang.org/supported` first. **proxy.golang.org answers 404**, and on a 404 the go command goes to `https://sum.golang.org` directly. The demo caught this as a `CONNECT sum.golang.org:443`.
   - `/supported` is the proxy's own answer, not an endpoint of the database (sum.golang.org also 404s on it). The spike answers 200 itself and forwards `lookup/` and `tile/` to sum.golang.org. After that, every lookup and tile went through the proxy.
   - **sluis can't forge entries.** A `lookup` returns the record (both `h1:` lines) plus a tree head signed by `sum.golang.org`. The go command keeps the latest tree head in `$GOPATH/pkg/sumdb/sum.golang.org/latest` and checks the tiles against it.
   - It is chatty: about 25 tiles of up to 8 KB for nine lookups, every one a separate request. Full tiles are immutable and cacheable; partial tiles (`.p/<width>`) and `latest` are not.

5. **`.info` `Time` is the commit time, not the publish time.** The probe (`make probe`) took the first 400 versions that index.golang.org listed after 2026-09-25 and compared each one's `.info` `Time` with the moment proxy.golang.org first saw it:

   | | versions | first seen minus `.info` `Time` | first seen > 3 days after `.info` `Time` |
   |---|---|---|---|
   | tagged | 256 | median 34,110 h (3.9 years), up to 5,787 days | 227 (89 %) |
   | pseudo-versions | 144 | median 0.5 h, p90 2.9 days | 14 (10 %) |

   `.info` `Time` was never later than first seen. Commit and tag dates are whatever the author's git says, so **a version tagged today on a commit dated last year passes a 3-day delay on `.info` `Time` at once**. The sample overstates normal ages, since a window of the index includes old versions that someone fetched for the first time. But the conclusion is about what the field means, not about its typical value.

   **index.golang.org's `Timestamp`** is when proxy.golang.org first served a version, which the author can't backdate. It is the usable publish time. But the index is a feed only (`?since=<time>&limit=<n>`), with no query per module. It grew by 230,000 to 780,000 entries a day in the windows measured, at about 120 bytes each: 30 to 90 MB a day to follow. That choice is the open question for E6 (see the suggested changes).

6. **What goes around GOPROXY** (`make bypass`; each case with a fresh module cache):

   | Setting | Through the proxy? | Checksum database? |
   |---|---|---|
   | `GOPROXY=<proxy>,direct` and a module the proxy returns 404 for | the 404 was; then **`git ls-remote https://github.com/…`**, seen as a `CONNECT github.com:443` | – |
   | `GOPRIVATE=github.com/google` | **no: no request at all**, straight to git | no |
   | `GONOSUMDB=github.com/google` | yes | **no lookup** |
   | `GOSUMDB=off` | yes | **no lookup** |

   - `sluis setup` must set `GOPROXY` without `,direct`, and the audit should flag a `,direct` and a `GOPRIVATE` or `GONOPROXY` it finds in `go env`.
   - With the checksum database off, the go command takes the proxy's `h1:` on trust into `go.sum`. Then sluis's own `h1:` check (finding 3) is the only one.
   - By the Go documentation (not tested): `|` instead of `,` falls back on any error, a connection refused included.
   - `replace` directives to a local path or a fork bypass every registry, like cargo git dependencies, and belong in the audit.

7. **Toolchains come through the proxy as modules.** `GOTOOLCHAIN=go1.26.0 go version` fetched `golang.org/toolchain/@v/v0.0.1-go1.26.0.darwin-arm64.zip` (69.6 MB, 11,488 files) through GOPROXY, with a checksum-database lookup, and ran it. So sluis covers Go toolchains as it covers modules, delay rule and kill switch included. The demo sets `GOTOOLCHAIN=local`.

8. **Redirects: proxy.golang.org sent one, for the toolchain zip.** `302` to `storage.googleapis.com`. The spike follows redirects server-side, only to proxy.golang.org, sum.golang.org and storage.googleapis.com. Module zips up to 9 MB were served directly. The go command never sees another host.

9. **Retractions and deprecations come from the latest version's `go.mod`**, which the proxy already serves as `.mod`. `go list -m -u` on `github.com/golang/protobuf` reported `Deprecated: Use the "google.golang.org/protobuf" module instead.` from the `// Deprecated:` comment, after `@v/list` and the latest `.mod`. No module tried had a `retract` directive (klauspost/compress, gin, chi, pgx, cobra), so retraction itself wasn't observed. Both are facts sluis can read from bytes it verifies anyway, but they apply to *other* versions than the one whose bytes carry them.

10. **`.info` carries the origin:** `{"VCS": "git", "URL": "https://github.com/google/uuid", "Hash": "0f11ee69…", "Ref": "refs/tags/v1.6.0"}` in 393 of 400 probed versions. It's a fact for E10: the repository and the exact commit. In the demo, `gopkg.in/yaml.v3` had none.

11. **Caching and compression.**
    - proxy.golang.org answers `Cache-Control: public, max-age=10800` for versions and lists, and `max-age=60` for `@latest`. It sends `ETag` on `.zip` and `.mod`, and `Accept-Ranges: bytes` on everything.
    - The go command sends `Accept-Encoding: gzip` and **never sends `If-None-Match`**: its cache is content-addressed and a version is immutable. Conditional requests only matter between sluis's own layers.
    - The spike asks upstream for `identity`, and the go command took uncompressed answers.

12. **What calls home.** With `HTTPS_PROXY` pointed at the spike, the only `CONNECT`s were to `sum.golang.org` (before finding 4 was fixed) and `github.com` (the bypass cases). `GOTELEMETRY` defaults to `local` (collect, never upload). The go command's `User-Agent` is `GoCommand/1 (+https://go.dev/cmd/go)`, which reveals nothing.

## What the spike doesn't do (by design)

- No cache, no policy. Its `h1:` is logged and compared after the fact, not enforced.
- No keep-alive, no `Range`, and no CONNECT: tunnels are refused, only so they show up in the log.
- No private modules, no `go work`, no vendoring (`-mod=vendor`), no `GOFLAGS=-mod=mod` cases.
- Retraction (finding 9) and the `|` fallback (finding 6) were not observed.

## Suggested changes

- **Spec 001, Req 1 and Req 14:** Go is served at a fixed `GOPROXY` path with the case encoding, `%21` included. `h1:` is the native hash, computed by sluis over the zip's entries and over `go.mod`.
- **ADR (new), before E6-S3 (delay rule):** where the publish time comes from, since `.info` `Time` is backdatable (finding 5). The options are:
  - **(a)** Follow index.golang.org's feed in layer 1, 30 to 90 MB a day, and keep each version's first-seen time.
  - **(b)** Look up a version in the index when it is first asked for, scanning forward from its `.info` `Time`. That is unbounded for old versions.
  - **(c)** Use sluis's own first sight, which holds every first resolve of an old version for the whole delay.

  I recommend (a). It is the only option an author can't move, and it also gives a feed for rescans.
- **E6 stories:**
  - The checksum database answered by sluis: `/supported` itself, `lookup` and `tile` read-through, and full tiles cached for offline use.
  - Redirects followed server-side to an allowlist.
  - `sluis setup` for go: `GOPROXY` without `,direct`, `GOSUMDB=sum.golang.org` through sluis, `GOTOOLCHAIN` left at `auto` because toolchains come through sluis too, and `GOFLAGS` untouched.
  - The audit flags `,direct`, `|`, `GOPRIVATE`, `GONOPROXY`, `GONOSUMDB`, `GOSUMDB=off` and `replace` to a path or fork.
  - Deprecation and retraction as facts from the latest `go.mod`.
- **Spec 002 / E4 gates:** Go has no install-time code at download time. `go generate` and cgo run only on explicit build steps, and cgo is a fact worth recording (a `.c` or `import "C"` in the zip), not a block.
- **sluis-core:** building it with `default-features = false` fails (`record.rs` uses `book`, which only exists under the `gate` feature). The spike uses the default features. The slim downstream build (E11) will need this fixed.
