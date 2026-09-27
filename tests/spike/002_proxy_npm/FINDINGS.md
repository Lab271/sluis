# Spike 002: findings

Issue #16 · run on 2026-09-27 · npm 11.19.1, node 26.9.0, macOS · rustls 0.23.45 (ring), webpki-roots 1.0.9

## Result

npm works through a local pass-through proxy with nothing more than a project-level `.npmrc` (`registry=http://127.0.0.1:7272/`). The demo (`ms`, and the scoped `@isaacs/string-locale-compare`) installed entirely through the proxy: 2 metadata requests and 2 tarballs, all visible in the log, both with `npm install` (which writes the lockfile) and with `npm ci`. Without the proxy running, `make demo` stops at its probe.

**The most important result is a design change: sluis must not rewrite the tarball URLs in npm's metadata** (finding 3).

## Findings

1. **Plain `http://` on loopback is accepted** as a registry.

2. **Scoped packages arrive as `/@scope%2fname`** for metadata and as `/@scope/name/-/<file>.tgz` for tarballs. The registry expects the same forms upstream.

3. **Rewriting tarball URLs breaks lockfile portability, and isn't needed.** With rewriting, npm writes the proxy's address into `package-lock.json` (`"resolved": "http://127.0.0.1:7272/..."`). That lockfile then only works where that address answers:

   | Lockfile `resolved` | npm configuration | Result |
   |---|---|---|
   | `http://127.0.0.1:7272/...` | default registry, proxy running | fetched through the proxy anyway |
   | `http://127.0.0.1:7299/...` (nothing there) | default registry | **`ECONNREFUSED`**, the install fails |
   | same | `replace-registry-host=always` | works |
   | `https://registry.npmjs.org/...` | `registry` = proxy | fetched **through the proxy** |

   And **without any rewriting** (`--no-rewrite`), with `registry` pointing at the proxy, npm still fetches every tarball through the proxy, and the lockfile it writes stays canonical (`"resolved": "https://registry.npmjs.org/..."`). The reason is npm's default `replace-registry-host=npmjs`: npm replaces the `registry.npmjs.org` host in tarball URLs with the configured registry. **So sluis serves npm metadata unchanged for `registry.npmjs.org` tarballs.** Lockfiles stay portable with and without sluis, exactly what the developer-first model needs (pin with sluis, install anywhere). Tarball URLs on other hosts would need rewriting or a policy decision.

4. **npm asks for the full packument, not abbreviated metadata.** npm 11 sent `accept: application/json` for installs, never `application/vnd.npm.install-v1+json`. Other clients (pnpm, yarn, bun) weren't tested and may use the abbreviated form.

5. **Abbreviated metadata carries no publish times.** Only the full packument has the `time` map (`"2.1.3": "2020-12-08T13:54:35.223Z"`); the abbreviated form has just `modified` for the package as a whole. For the delay rule, the gate must fetch the full packument upstream and can derive the abbreviated form itself. Like cargo, whose sparse index carries a `pubtime` per version (spike 003), npm has publish times; they're just not in every variant.

6. **`integrity` (SHA-512) is in both variants** and ends up in the lockfile. It's the native hash for spec 001, Req 14.

7. **Conditional requests pass through:** `If-None-Match` with the upstream `ETag` gets `304`. When sluis ever changes a metadata body (filtering for the delay rule), it must compute its own `ETag`, because the upstream one describes other bytes.

8. **`npm audit` talks to the registry.** Every `npm install` and `npm ci` POSTs to `/-/npm/v1/security/advisories/bulk`. The spike refuses non-`GET` requests: during install npm carries on silently, while `npm audit` itself fails with "audit endpoint returned an error". sluis must decide explicitly: pass it through (npm's advisories, but it tells npmjs the full dependency list, which ADR-0007 keeps private), block it, or **answer it from sluis's own OSV data**. That's a clean fit for the gate.

9. **The npm registry sits behind Cloudflare** (`Server: cloudflare`, `CF-Ray: …-AMS`, `CF-Cache-Status: HIT`), and it sets Cloudflare cookies (`__cf_bm`, `_cfuvid`) that the proxy doesn't pass on. Next to crates.io on AWS S3 behind Fastly, the second ecosystem on non-EU infrastructure.

10. **What npm sends:** `user-agent: npm/11.19.1 …`, `pacote-req-type: packument`, `pacote-pkg-id: registry:@isaacs/string-locale-compare`, `npm-command: install` (or `ci`), `npm-auth-type: web`, `Accept-Encoding: gzip,deflate`, `connection: keep-alive`. The `pacote-*` and `npm-command` headers tell the proxy what npm is doing, which is useful for the audit log.

11. **Size:** the full packument of a small, old package (`ms`) is 92 KB for 40 versions; popular packages are far larger. The proxy asks upstream for `identity`, so this is uncompressed on the upstream leg (compare spike 001, finding 14).

## What the spike doesn't do (by design)

- No cache, no policy, no verification of its own: npm checks `integrity` itself.
- No `Host` header check and no token.
- No keep-alive; one TLS handshake per upstream request.
- pnpm, yarn and bun weren't tested.

## Suggested changes

- **Spec 001, Req 1:** replace "any URL in metadata that points at a layer above SHALL be rewritten" with: npm metadata is served unchanged for `registry.npmjs.org` tarballs (npm's `replace-registry-host` routes them to the configured registry, keeping lockfiles portable); `sluis setup` must leave `replace-registry-host` at its default or set it to `npmjs`.
- **E1-S5 (#10):** drop the `dist.tarball` rewriting from the acceptance criteria; add lockfile portability (a lockfile written through sluis installs without sluis) as an integration test.
- **Spec 002, Req 4 and E4:** the delay rule for npm reads the full packument's `time` map; the gate serves the abbreviated form itself if clients ask for it.
- **E4:** answer `npm audit` from the gate's OSV data instead of passing it upstream.
