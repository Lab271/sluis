# Spike 005: findings

Issue #17. Every optimisation technique found for npm and cargo through a proxy, at ten levels, is in [INVENTORY.md](INVENTORY.md) with a decision, a security check and evidence. This file ranks what was adopted and proposes the stories. No GitHub issues were created; `P1` to `P16` stand in for issue numbers until they are.

## Result

**The biggest costs in sluis today are not the network. They are two fsyncs and one copy.** On this machine, with sluis and both registries on a fast link, a metadata request through layers 3 and 2 took 34 ms against 8.6 ms for layer 2 alone, and the difference is layer 3 rewriting an unchanged offline copy of the metadata with two `F_FULLFSYNC` writes (about 21 ms measured in isolation). Removing that rewrite brought the request to 7.5 ms. Relaxing the fsync on layer 3's artifact store, which is a cache that re-hashes on every read, took `npm ci` through a warm server from 634 to 471 ms and `cargo fetch --locked` from 550 to 245 ms.

The pass-through techniques the issue listed first (keep-alive, `TCP_NODELAY`, single-flight, conditional requests, stale-if-error, serving what upstream removed) are already in E3 and measure as expected: a reused connection saves 27 to 40 ms per request against the registries, one upstream fetch serves 16 concurrent clients, a `304` costs 5.5 ms where the body costs 99.6 ms.

Of the exotic techniques, most are rejected on evidence or on a binding constraint: HTTP/2 upstream buys about 8 % over parallel HTTP/1.1 and needs a dependency; neither registry advertises HTTP/3; 0-RTT is a replay risk for one round trip the pool already saves; zero-copy serving would skip the hash re-check that every read must do; streaming an artifact to a client before it is verified is what ADR-0004 forbids.

## Method and limits

Scripts in this directory, all run by `make bench` (about ten minutes; on the order of 100 MB downloaded from the registries per full run, an estimate; a User-Agent naming the spike, one request per second to the same host in the curl measurements):

| Script | What it measures |
|---|---|
| `bench_net.sh` | Cold against warm connection, TLS 1.3 against 1.2, HTTP/2 against HTTP/1.1, resumption, certificates, response headers, transfer size by content coding, conditional requests, fan-out of six index files, negative answers (data/net_*). |
| `idle_probe.py` | How long each origin keeps an idle connection (data/net_idle.tsv). |
| `harness.py` | The issue's six scenarios through a real `sluis server` and `sluis proxy` on loopback, plus per-request overhead, response headers and what layer 1 asks a registry when an artifact is fetched (data/sluis_*). |
| `bench_client.py` | npm and cargo settings and a restored store, through a warm sluis (data/client_config.jsonl). |
| `bench_patched.sh` | Two A/B experiments on a scratch copy of the repository with one patch each (`experiments/*.patch`). Nothing in the repository is changed. |
| `bench_fs.py` | Local fsync, links, `sendfile` and hashing costs (data/fs.jsonl). |

`make analyze` prints the table (`results.txt`) from the committed data without a network, so `tests/spike/run_all.sh` can run it. The data was collected on 2026-09-30 in one session; `bench_client.py` and the artifact revalidation probe were run once more on their own after edits to those scripts.

The issue's scenarios and where they are: cold resolve and warm resolve with a lockfile (real `npm` and `cargo` through sluis, against the same commands direct; results.txt: cold and warm resolve), many concurrent downstreams for one new version (16 clients, results.txt: concurrent), a large packument (typescript, 15.7 MB), a large crate (librocksdb-sys 0.17.1, 6.9 MB), upstream unreachable (connection refused and silent). The baseline is the same request straight to the registry, and the pass-through spikes' numbers where they measured the same thing.

**Limits, stated once.**

- One macOS machine. Linux fsync, `sendfile` and BBR are not measured, and the fsync numbers (10 ms per `F_FULLFSYNC`) are macOS-specific: on Linux `sync_all` is `fsync`, which measured 1.6 ms for a small file here, so the P1 and P2 gains will be smaller there but not zero. Measure again on Linux before quoting them.
- Few runs (2 to 30 per cell, four for the client settings and the experiments). The direct cold `npm install` had a 5 s stall in one of two runs, which is why its median is not used as a baseline. Ranges are in `results.txt`. Where the ranges overlap the text says there is no clear effect (cargo `http.multiplexing`, npm `maxsockets`).
- No remote layer 2. Nothing between layers crosses a network, so keep-alive under mTLS, compression on a network leg and bulk fetch on a distant runner are sourced or reasoned, not measured.
- The local cost of a big metadata document (about 190 to 220 ms for typescript) is measured but not profiled: the split between parse, copy, hash and transfer is unknown. P7 starts with a profile.
- ring's SHA throughput was not measured (no build outside this directory). Python's hashlib is given as a reference only.

## Adopted techniques, ranked by gain against effort

Effort: XS under an hour of code and a test, S a day, M a few days, L a week or more. Gain is the measured difference in this spike unless it says otherwise.

| Rank | Story | Technique (inventory) | Measured gain | Effort | Epic |
|---|---|---|---|---|---|
| 1 | P1 | Do not rewrite an unchanged metadata copy in layer 3 (5.17) | Small metadata request through layers 3 and 2: 34.0 to 7.5 ms (-78 %); tokio index (833 KB) 72 to 48 ms; typescript packument 351 to 318 ms (A/B on a patched build) | XS | E3 |
| 2 | P2 | Layer 3's store writes without fsync; layer 2 keeps its fsyncs (5.16, 6.8) | `npm ci` through a warm server 634 to 471 ms (-26 %); `cargo fetch --locked` 550 to 245 ms (-55 %, wide spread); cold `npm install` 1851 to 1071 ms (two runs each, noisy) | S | E3 |
| 3 | P6 | Pool idle lifetime 20 s to 60 s (1.3) | 27 to 40 ms per request that arrives after 20 s idle (the handshake it avoids); both origins kept idle connections at least 95 s | XS | E3 |
| 4 | P4 | Health memory for a failing upstream (5.6, 3.12) | Silent upstream: 5.06 s per request even with a kept copy, twice in a row; a kept copy is served in 22 to 38 ms once the origin is known to be down | S | E3 (next to E4-S8) |
| 5 | P3 | Accept gzip for upstream metadata (3.5) | npm packument transfer 1063 to 312 ms (-71 %) and 15.7 to 2.0 MB on the wire; cold packument through sluis 1475 ms against 461 ms direct with gzip. crates.io ignores the header, so npm only | S | E3 |
| 6 | P5 | Metadata TTL and single-flight revalidation (4.5, 5.2) | 16 clients on one warm index file caused 16 upstream requests (360 ms wall); every metadata request and every artifact verification pays an upstream revalidation (6 to 24 ms each; `npm ci` of 6 packages made 6). Not A/B tested | M | E3 |
| 7 | P9, P10 | Guidance and cache in CI: `npm ci`, `cargo fetch --locked`, restore sluis's store keyed by the lockfile (4.11, 4.12, 8.9, 9.1) | Restored layer 3 store: `npm ci` 347 ms against 652 ms with a warm layer 2 only (-47 %); one large crate 12.7 ms from layer 3, 66 ms from layer 2, 646 ms cold | S (guidance), M (already planned, E11-S4) | E11 |
| 8 | P7 | Metadata view per policy with a derived `ETag`, and no body copies (5.12, 5.14, 7.2) | Up to about 190 ms per revalidation of a big packument: a client `If-None-Match` took 211 ms against 24 ms for the origin's own `304`. Upper bound, not profiled | M to L | E4 (E4-S2) |
| 9 | P8 | Explicit `Cache-Control: no-cache` on served metadata (3.10) | None; recall safety (a client must not keep a recalled version listed for minutes) | XS | E4 |

Deferred with a story (gain not measurable yet): P11 to P16 below.

## Proposed stories

Numbers are suggestions to place the stories, not issues. Each names the epic where it belongs and how it is checked.

| Story | Proposed title | Epic | What it does and how it is checked |
|---|---|---|---|
| P1 | fix: layer 3 does not rewrite an unchanged metadata copy | E3 (as E3-S9) | `put_metadata` skips the blob when it exists and the pointer when it is unchanged (`experiments/skip_unchanged_metadata.patch`). Test: a second identical metadata response causes no file write; `get_metadata` still re-hashes on read. |
| P2 | feat: relaxed fsync for layer 3's store | E3 (as E3-S10) | A durability setting on `Store`: layer 3's constructor uses "cache" (no fsync), layer 2's store and mirror, the records, keys and logs keep it (`experiments/no_store_fsync.patch` shows the upper bound). Test: a truncated blob in the store is deleted and refetched, never served (the read path already does this); recall and HV tests unchanged. Needs a sentence in ADR-0012: layer 3's store is a cache, layer 2's is retained data. |
| P3 | feat: gzip for upstream metadata | E3 (as E3-S11) | Layer 1 sends `Accept-Encoding: gzip` for metadata only and inflates with a size cap using `inflate.rs` plus the gzip header and trailer (CRC-32 is there). Never for artifacts. Test: a bomb over the cap is refused with a refusal, not a panic (`#[mvl::total]`); the mirror keeps identity bytes. No new dependency, so ADR-0001 is untouched. |
| P4 | feat: layer 1 remembers an upstream is down | E3 (as E3-S12), coordinated with E4-S8 | After a connect timeout or a run of failures, mark the origin down for about 30 s and answer from the mirror at once; a name never seen still gets a clear 502. Test with a non-routable address (TEST-NET-1) as in `harness.py`: second request is fast. Must not serve a recalled artifact (the gate checks first). The kill switch (E4-S8) is the deliberate form of the same state and should share it. |
| P5 | feat: metadata freshness TTL and single-flight revalidation | E3 (as E3-S13) | A short TTL (30 to 60 s, configurable in `server.toml`) on upstream metadata in layer 1, one revalidation shared by concurrent requests, and the gate's per-artifact metadata check served from it. Tests: 16 concurrent requests, one upstream request; a `304` refreshes the freshness clock (Verdaccio #6115); a recall takes effect on the next request regardless of the TTL. |
| P6 | chore: pool idle lifetime 60 s | E3 (as E3-S14) | `IDLE_TTL` from 20 s to 60 s in `client.rs`. Origins kept idle connections for at least 95 s. The retry on a fresh connection for a connection closed early already exists (`tests/unit/pool.rs`). |
| P7 | feat: metadata views per policy with a derived ETag | E4 (into E4-S2, the delay rule) | First a profile of the metadata path for a 15.7 MB packument (parse, clone, hash, transfer) and of layer 3's second parse. Then: filtered view cached by (package, origin validator, released-set version, policy version), `ETag` derived from those, a client conditional answered without reading the body, no body clones. Recall changes the released-set version, so every view is invalidated (RC). A binary cache format (bun, uv) only if the profile shows parsing dominates. |
| P8 | feat: explicit `Cache-Control: no-cache` on metadata | E4 (into E4-S7, rescans and recall) | So a header pass-through can never let a client cache keep a recalled version listed. No `immutable` or long `max-age` on artifacts. Test: served metadata carries `no-cache`. |
| P9 | docs: use `npm ci` and `cargo fetch --locked` in CI and onboarding | E11 (in E11-S2, `sluis ci`) and E4-S12 (onboarding) | `sluis ci` runs the lockfile-driven commands; the guide says why (no resolution, fewer requests). |
| P10 | (existing) cache handling keyed by the lockfile | E11-S4 | Already in the plan. This spike's number for it: a restored layer 3 store cut `npm ci` from 652 to 347 ms and served a large crate in 12.7 ms against 66 ms from layer 2. Add: trim the restored store to the lockfile's references before saving (uv's `cache prune --ci`). |
| P11 | feat: keep-alive and pipelining on the listeners | E8 (before or with E8-S1, mTLS) | Today every response is `Connection: close`. Needed once layers talk over mTLS (13 to 26 ms per handshake against the registries here) and because cargo's docs ask sparse-registry servers to support it. Keep the per-connection request count, header limits and timeouts (ADR-0001). Not measurable until there is a network between layers. |
| P12 | feat: compression on network legs, and precompressed metadata at rest | E8 (with E8-S5, S3 backend) | gzip for metadata between layer 2 and 3 and to clients that ask (index 833 KB to 22 KB, packument 15.7 MB to 2.0 MB). Needs a deflate encoder: write one in-tree (ratio a little worse than zlib) or admit a dependency, which is an ADR-0001 amendment; decide there. Artifacts are already compressed: no gain, do nothing. |
| P13 | feat: server TLS choices | E8 (in E8-S6, operations; stapling in E9-S2) | ECDSA P-256 certificate (sourced 9.5 times cheaper signatures than RSA-2048), a rotating session-ticket key, OCSP stapling for the browser surface. Also in E8-S6: BBR and the filesystem choice as operations notes. |
| P14 | feat: Happy Eyeballs for upstream connects | E8 (in E8-S3, hardening) | `connect()` tries addresses one after another with a 5 s timeout each; race them (RFC 8305: 250 ms attempt delay) or shorten the per-address timeout. |
| P15 | feat: negative cache for 404s and stale-while-revalidate | E4 (negative cache with E4-S4, stale-while-revalidate with E4-S2) | A short-lived "not found" that never stands in for an internal upstream's answer; serve the kept metadata and refresh in the background, applied under the gate's held set at serve time. Small measured gains (16 ms per unknown name, 6 to 24 ms per revalidation), so after P5 and P7. |
| P16 | feat: `Range` on the data plane | E5 (Python) | uv reads wheel metadata with range requests when PEP 658 metadata is missing. Reads a range from the verified blob after the hash check; `GET` and `HEAD` only. |

Existing plan stories that this spike confirms and does not change: E11-S3 (bulk fetch), E11-S7 (read-through layer 3, only if measured), E8-S5 (S3), E4-S8 (kill switch).

## Findings

1. **fsync dominates the small requests.** `F_FULLFSYNC` is 10.0 ms for a 9 KB file and 20.9 ms for the blob and pointer of one `put_metadata`; layer 3 does that on every metadata response. Removing it is the largest measured gain in the spike and it is one condition and a test.
2. **Layer 3's store is a cache and the code already says so.** `Store::get` re-hashes on every read and deletes what no longer matches, so a torn blob after a crash is refetched, never served. Layer 2's mirror, the records and the keys are retained data (ADR-0012) and keep their fsyncs. The experiment relaxed `Store` as a whole (the patch is under `experiments/`); the story limits it to layer 3.
3. **The gate revalidates metadata upstream for every artifact it verifies.** An artifact asked of a warm mirror by an empty layer 3 caused one upstream `304` for the package's index or packument (data/sluis_artifact_upstream_lines.txt). That is why `npm ci` of 6 packages made 6 upstream requests. A metadata TTL removes them.
4. **Metadata is not coalesced.** 16 concurrent clients on one warm index file made 16 upstream requests; artifacts do coalesce (16 clients, 1 fetch).
5. **A silent upstream costs 5 s per request even when a kept copy exists.** The connect timeout is 5 s and there is no memory of the failure. A refused connection is fast (0.8 ms for an unknown name, 22 to 38 ms for a kept index).
6. **Only npm honours `Accept-Encoding` for metadata.** crates.io returned identical bytes for identity, gzip, brotli and zstd on the index; npm returned gzip for the full packument (7.8 times smaller) and gzip or brotli for the abbreviated one. Yet the tokio index compresses 38 times (22 KB with gzip) locally, and RFC 2789 counted on servers doing that.
7. **Both origins keep idle connections at least 95 s; layer 1 drops them at 20 s.**
8. **HTTP/2 is worth about 8 % over parallel HTTP/1.1** for six index files (109 against 118 ms; 151 ms sequentially on one connection). Neither origin advertises HTTP/3.
9. **crates.io uses RSA 2048 and staples OCSP; npm's edge uses ECDSA P-256 and did not staple in this run.** crates.io advertises 8 KB of 0-RTT early data.
10. **Layer 3 sends no `Cache-Control` at all and every response is `Connection: close`** (data/sluis_response_headers.txt). No `Cache-Control` is the safe state for recall; making it explicit is P8.
11. **The client-side settings the issue listed do not move the numbers through sluis:** cargo `http.multiplexing`, npm `maxsockets`, `prefer-offline` (with a lockfile and a warm cache npm sent nothing), all within noise. `--no-audit --no-fund` saved about 16 ms and audit is the feature E4-S5 will answer, so it stays on.
12. **Warm through sluis was slower than direct on this machine before P1 and P2:** `npm ci` 634 against 548 ms direct, `cargo fetch --locked` 550 against 251 ms. With the store's fsyncs removed, `npm ci` was 471 ms and cargo 245 ms, at or below direct. The first thing a developer would notice about sluis, the second run being no faster than going direct, is these two fixes.
13. **Hashing is not the cost of HV.** Reference SHA-256 at 3.2 GiB/s puts the re-hash of a 6.9 MB crate at about 2 ms of a 12.7 ms warm serve. The reason to keep re-verifying on every read is unchanged, and so is the reason to reject zero-copy serving.
14. **Streaming is not an option and would not have paid.** A cold 6.9 MB crate through sluis took 646 ms against 654 ms direct: verified-before-served costs nothing measurable there. The cost is in identity metadata (P3) and the local metadata path (P7).

## What was not measured, and why

| Not measured | Reason |
|---|---|
| A remote layer 2: keep-alive, compression, bulk fetch, read-through layer 3, server location | No server that is not on loopback. Needs E8. |
| Linux: fsync, `sendfile`, BBR, filesystems | macOS only. |
| HTTP/3 upstream | This curl has no HTTP/3 and neither origin advertises it (0 of 5 responses had `Alt-Svc`). |
| TLS 1.3 resumption to registry.npmjs.org | A forced `openssl s_client -tls1_3` connection failed (no protocol negotiated); not diagnosed. TLS 1.2 resumption worked. |
| SHA-256 and SHA-512 throughput of ring | Needs a Rust benchmark; nothing could be built outside this directory. Python's hashlib is given as a reference. |
| Where the local time of the metadata path goes | Not profiled: P7 starts with that. |
| `fund` and `update-notifier` separately | Not isolated from `audit` in the run; no request from them was seen. |
| A like-for-like `npm install` against a warm mirror | Not run; the cold-versus-warm comparison in the table is labelled as such. |
| Dual-stack connect failure (Happy Eyeballs) | Cannot be reproduced politely from one machine. |

## Suggested next steps

1. Create the stories above (`/issue`), starting with P1, P2, P6, P4 and P3, which together are a small change to layers 1 and 3 and change the numbers a developer sees.
2. P2 needs one sentence in ADR-0012 (layer 3's store is a cache); P12 may need an amendment to ADR-0001 if the encoder is a dependency rather than in-tree.
3. Re-run `make bench` on Linux before quoting the fsync figures outside this repository.
