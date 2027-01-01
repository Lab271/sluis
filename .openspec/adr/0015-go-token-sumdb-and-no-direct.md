# 0015: Go: the token in the GOPROXY path; the checksum database through sluis and verified by sluis; no `direct`

**Status:** Accepted · **Date:** 2026-10-02 · **Issue:** #158 · **Amended:** 2027-01-01 (no token in Go's path, #496)

## Context

E6 puts Go modules through the gate. A probe with the real `go` (1.27, run through a recording forwarder in front of proxy.golang.org) showed what the protocol allows and what it forces:

- **`go.sum` is portable by construction.** Its lines are `<module> <version> h1:…` (a hash of the module's *contents*) and `<module> <version>/go.mod h1:…`. No URL is recorded, so nothing is rewritten and no address ends up in a lockfile. This is the opposite of Python (ADR-0014).
- **Go will not send credentials to a plain-HTTP URL.** `GOPROXY=http://user:pass@127.0.0.1:…` fails with `refusing to pass credentials to insecure URL`. `GOINSECURE` does not lift it, and `GOAUTH` commands attach headers to HTTPS requests only. sluis's loopback port is plain HTTP (spec 001, Req 5: a token on every request). Go does send the proxy URL's *path*.
- **The checksum database goes through the proxy, if the proxy supports it.** Go asks `/sumdb/sum.golang.org/supported`, then `lookup/<module>@<version>` and Merkle-tree `tile/…`. A proxy that answers `supported` with 404 makes Go contact sum.golang.org directly, silently around the proxy.
- **The default `GOPROXY` ends in `,direct`**: a 404 or 410 from the proxy makes Go fall back to the module's VCS host, around sluis.
- **Go fetches its own toolchain as a module.** With `GOTOOLCHAIN=auto`, a `go.mod` that needs a newer Go makes `go` request `golang.org/toolchain/@v/v0.0.1-go<version>.<os>-<arch>.zip` from `GOPROXY`.
- **`go` probes parent paths** while "finding module for package" (`github.com/@v/list`, `github.com/pkg/@v/list`) and takes 404 and 410 as "not here", not as errors.
- **`go env -w` writes a flat `KEY=value` file** (`go env GOENV`: `~/Library/Application Support/go/env` on macOS, `$XDG_CONFIG_HOME/go/env` elsewhere), which `sluis setup` already knows how to edit.
- Read from Go's module-proxy documentation, not probed: the `.info` document is `{"Version","Time"}`, `@v/list` is plain text with no times, and uppercase letters in module paths and versions are escaped as `!` and the lowercase letter.

## Decision

**Go goes through `GOPROXY=http://127.0.0.1:7271/go/<token>`, with the checksum database proxied and verified by sluis, and no `direct`.**

### Amendment: no token in Go's path (#496)

Decision 1 and the token in the URL of decision 5 are withdrawn, and the first rejected option below is adopted. The proxy asks no program on the machine for a token (#496), so `sluis setup` writes `GOPROXY=http://127.0.0.1:<port>/go` and the go env file holds no secret. The guard reads no path token: a token left in the path by settings written before #496 is replaced with a placeholder before the request is logged or forwarded, so the never-logged invariant of this record holds, and the request is answered 404. The reason the rejected option gave still holds, and the risk is accepted for every registry alike (ADR-0008, amendment #496): any local process can use the proxy. The rest of this record stands: the checksum database is proxied and verified by sluis, and there is no `direct`.

1. **The per-user token is the first path segment under `/go`.** The guard accepts `/go/<token>/…`, compares the token in constant time, strips it, and routes the rest. Every other path form is refused with an explanation. The token is never written to a log, a refusal body or an error message. It does appear in `go env GOPROXY` and in Go's own error output (Go prints the URL), so the go env file is written user-only, as the npm, uv and pip files are, and the docs say so.
2. **sluis answers `/sumdb/sum.golang.org/supported` with 200** and serves `lookup` and `tile/…` from the checksum database. Tiles are immutable, so they are cached. Go then never needs sum.golang.org, and an offline sluis can still serve what it has seen. Any other `GOSUMDB` (a private checksum database, or `off`) is not proxied: `sluis setup` and the audit warn when it is set.
3. **sluis verifies what it stores against the checksum database itself** (002 Req 1: "verified against the upstream-published hash … the Go checksum database"). A lookup response is `<record id>`, the record lines (`<module> <version> h1:…`, `<module> <version>/go.mod h1:…`), a blank line, and a signed tree head. **The signature covers only the tree head, not the record**, so a signature check alone would authenticate nothing beyond TLS. sluis does what Go's own client does (`sumdb.Client.Lookup`): it verifies the tree head's signature with the key Go embeds (`sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8`), proves the record's **inclusion in that tree** through the tiles (RFC 6962 hashing, height-8 tiles), remembers the latest tree head it has accepted and refuses a smaller or inconsistent one (a rollback), and compares the record's `h1:` with the one it computes. A mismatch is never stored.
4. **`h1:` is computed, not copied.** `NativeHash::Go` holds the digest that `go.sum` records: SHA-256 over the sorted lines `sha256(file)  path`, over the zip's file contents (not over the zip's bytes), and separately the `go.mod` hash. The zip is read with the in-tree reader under the existing size and decompression limits.
5. **`GOPROXY` is the sluis URL alone.** `sluis setup` writes `GOPROXY=http://127.0.0.1:<port>/go/<token>` with no `,direct` and no second proxy, so no 404 can send Go around the gate. It warns when `GOPRIVATE`, `GONOPROXY` or `GONOSUMDB` are set (modules matching them bypass sluis and the checksum database), and when `--port` differs from the default.
6. **404 and 410 are protocol.** sluis answers them as Go expects (with an explaining body), and never as a 502, so Go's parent-path probing works.
7. **`golang.org/toolchain` is a module like any other.** It passes through the gate: verified against the checksum database, kept in the mirror, and held by the delay rule if brand new. No special case, and nothing bypasses the gate.
8. **The delay rule reads `.info`.** `@v/list` has no times, so the gate reads each version's `.info` (in parallel, cached with the record's facts) to leave young versions out of `list` and `@latest` (E6-S4).

### Rejected: no token on `/go`

It would keep the URL plain, but any local process could then use the proxy, including to read internal modules from an internal registry: Req 5 would be weaker for Go than for every other registry.

### Rejected: HTTPS on loopback with a local CA

It would let Go send credentials as headers, but it needs a certificate authority whose key can impersonate any site for any tool that trusts it, and a trust-store change `sluis setup` would have to make and `--undo` revert: the objection of ADR-0014, which holds here too.

### Rejected: checking the tree head's signature only

It reads as verification and authenticates nothing the TLS connection to sum.golang.org does not (see decision 3). Inclusion in the signed tree is what ties the record to the log.

## Consequences

- **Spec 001 Req 1** gets the Go notes: the token in the path, `GOPROXY` without `direct`, and 404/410. Req 2 names the go env file.
- **`NativeHash::Go`** (E6-S2) prints as `h1:<base64>`, as `go.sum` does. Store keys keep using sluis's own SHA-256 (001 Req 14).
- **The audit** (E6-S6) judges `go.sum` lines by module, version and hash; both the zip's and the `go.mod` hash are checked.
- **The policy** names the registry `go`; module paths are compared case-sensitively, and an internal namespace is a module path prefix (`corp.example/`), which overlaps `GOPRIVATE`.
- **The token's reach is the same as for the other tools**: a per-user random value valid only on loopback behind the Host check. Showing in Go's error output matters when CI logs are public; CI jobs run their own sluis on loopback with their own token (spec 001 Req 11).
- **A later hardening** is a persisted `latest` tree head across restarts, which decision 3 starts with in memory.
