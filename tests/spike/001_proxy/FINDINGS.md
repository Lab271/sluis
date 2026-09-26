# Spike 001: findings

Issue #1 · run on 2026-09-26 · cargo 1.98.1 (Homebrew), macOS · rustls 0.23.45 (ring), webpki-roots 1.0.9

## Result

cargo works through a local pass-through proxy with nothing more than a project-level `.cargo/config.toml`. The demo (`itoa`, `ryu`, `cfg-if`) resolved and downloaded entirely through the proxy: 1 local `config.json`, 3 index lookups and 3 downloads, all visible in the log. With the proxy stopped, `cargo fetch` fails ("Couldn't connect to server"), so cargo doesn't go around it. `clear` followed by `install`, `run` and `demo` works again from scratch.

## Findings

1. **`sparse+http://` is accepted for a replaced crates-io source.** No TLS is needed between cargo and a loopback proxy. (Checked before writing code, with a plain file server.)

2. **Protocol flow.** cargo first requests `GET /index/config.json`, then one index file per crate, then the downloads. Index paths follow the crates.io layout: `1/a`, `2/ab`, `3/r/ryu`, `it/oa/itoa`, `cf/g-/cfg-if`. When `dl` has no `{crate}`/`{version}` markers, cargo appends `/{crate}/{version}/download`.

3. **What cargo sends:**
   - `User-Agent: cargo/1.98.1 …`, `cargo-protocol: version=1`, `accept: text/plain`
   - `Accept-Encoding: deflate, gzip`
   - `Connection: Upgrade, HTTP2-Settings` and `Upgrade: h2c`: cargo tries an HTTP/2 cleartext upgrade. The proxy ignores it and answers HTTP/1.1; cargo falls back without complaint.
   - `If-None-Match` on every index request once its cache is warm.

4. **Conditional requests pass through cleanly.** On a warm cache, all three index lookups came back `304 Not Modified` (0 bytes) and nothing was downloaded. Forwarding `If-None-Match`/`If-Modified-Since` upstream and `ETag`/`Last-Modified` back is enough.

5. **What crates.io returns:**
   - With `Accept-Encoding: identity` the index responds with `Content-Length`, not chunked. The chunked decoder is implemented and unit-tested, but wasn't exercised against crates.io.
   - Index files: `Cache-Control: public,max-age=600`, `ETag`, `Last-Modified`, `Content-Type: text/plain`.
   - Crate files: `Cache-Control: public,max-age=31536000,immutable`, `Content-Type: application/gzip`.

6. **crates.io is AWS S3 behind Fastly.** Both `index.crates.io` and `static.crates.io` respond with `Server: AmazonS3` and `x-amz-*` headers, through a Varnish/Fastly cache (`X-Served-By: cache-rtm-…`, the Rotterdam point of presence). This is the same distribution pattern as the NixOS binary cache: open source, but distributed on US infrastructure. It's a concrete case for the retention and kill-switch requirements (spec 002, Req 7 and 8).

7. **cargo checks crate integrity itself, against the index.** The index entry carries a `cksum` (SHA-256) for each version, and cargo verifies the downloaded `.crate` against it. A tampered download is caught by cargo, but a proxy that tampers with both index and crate isn't. For sluis: integrity is anchored in the index, so central must verify each crate against the **upstream** index checksum before storing it, and must never serve an index it didn't get from upstream (or from its own verified store).

8. **`api` in `config.json` still points at crates.io.** Fetching goes through the proxy, but `cargo publish`, `cargo search` and `cargo login` would talk to crates.io directly. For sluis the `api` field should be omitted or point at the proxy, depending on whether publishing is in scope.

9. **Cost of `Connection: close`.** Every upstream request is a new TCP and TLS handshake: 27 to 70 ms per index file, up to 140 ms per crate from the Rotterdam cache. Fine for a spike. The real proxy needs upstream keep-alive (or HTTP/2) on the central side; on the loopback side HTTP/1.1 per request is cheap.

10. **Dependency footprint.** Two direct dependencies (`rustls`, `webpki-roots`) give 27 packages in `Cargo.lock`. That count includes platform crates (`windows-*`, `wasi`) that aren't compiled on macOS or Linux, and build-time crates for ring's C and assembly code (`cc`, `shlex`, `find-msvc-tools`). So ring brings a **build-time** supply chain with a C compiler. That still beats aws-lc-rs (which needs CMake), but it belongs in the dependency ADR's audit scope.

## What the spike doesn't do (by design)

- No cache: the sandbox `CARGO_HOME` keeps cargo's own cache empty per run, which is why every download is visible.
- No `Host` header check and no token: any local process can use it (spec 001, Req 5).
- No verification of its own: it relies on cargo's `cksum` check (finding 7).
- No keep-alive and no HTTP/2 upgrade.

## Suggested next steps

- Spec 002, Req 1: make central's "verify against the upstream published hash" concrete for cargo, meaning the index `cksum`, per finding 7.
- Spec 001, Req 1: decide what the local `config.json` puts in `api` (finding 8).
- Spike 002: the same pass-through for PyPI (uv, pip) and npm, which need URL rewriting in the metadata. cargo didn't, thanks to `dl`.
