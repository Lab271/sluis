# Artifact state model

> Issue #261. Checked by `make check-state-model` (`tools/state_model.py`, Z3). The decisions stay in ADR-0003 (states, delay, break glass) and ADR-0013 (snapshots); this page is the one place the states, transitions and rules sit together, and the proof that they hold up.

One artifact (a package version, or one file of it), one server, one proxy. The model leaves out ecosystems, hashes and time of day; it keeps only what decides whether the proxy serves.

## State

**Server**, per artifact (`State` in `record.rs`, plus "never seen"):

| State | Meaning |
|---|---|
| `unknown` | The gate has never seen it, or a restore from an older backup lost it. |
| `quarantined` | Fetched and held: the delay rule or the baseline hasn't released it. Never served. |
| `released` | Cleared; served downward. |
| `recalled` | Withdrawn after release. Kept, never served. Reversible (`UNRECALL`). |
| `blocked` | Refused by policy. Permanent; the only way out is `EXCEPTION`. |

**Proxy**, per artifact: `absent` or `cached` (bytes in the store with a recorded hash). (A tampered entry is discarded by the hash check; that is a cache property, not a state transition, and stays covered by the existing tests.)

**Proxy knowledge of the server** (`have`, `age`, `L`, `W`): whether it holds an answer from the server, how many ticks old it is, and whether it says the artifact is released (`L`) or withdrawn (`W`). The answer is the snapshot's withdrawn set (`W`) and the per-package state query (`L`); see D2.

## Transitions

| Action | Effect | Guard |
|---|---|---|
| `FETCH_SERVER` | `unknown` → `quarantined` | first request on the data plane |
| `RELEASE_POLICY` | `quarantined` → `released` | integrity, advisories, delay all clear |
| `EARLY_RELEASE` | `quarantined` → `released` | integrity and advisories clear, approver; skips only the delay |
| `RECALL` | `released` → `recalled` | advisory or administrator |
| `UNRECALL` | `recalled` → `released` | `sluis server release`; integrity and advisories clear |
| `BLOCK` | `quarantined`, `released` or `recalled` → `blocked` | policy |
| `EXCEPTION` | `blocked` → `released` | break glass or breaking class: approver, log entry, integrity and advisories clear, and no policy exclusion still covers the version |
| `RESTORE` | any → `unknown` | the server's store was restored from an older copy |
| `RECEIVE` | proxy hears from the server (a snapshot, or a per-package answer): `age` = 0, `L`, `W` set from the server; the target deletes bytes the answer doesn't release | |
| `TICK` | `age` + 1 | time passes |
| `LOSE_SNAPSHOT` | proxy has no answer from the server | restart, rollback refused, key change, server unreachable |
| `PROXY_FETCH` | `absent` → `cached` | server `released` and the rules below permit it |
| `PLANT` | `absent` → `cached` | a restored CI cache, a direct registry fetch: not through sluis. Today it needs the bytes in the store *and* their hash in the references file (a restored CI cache carries both; so does a lockfile-derived reference in offline mode); the model doesn't separate them. |
| `ADMIN_RELEASE` (today only) | `quarantined` or `recalled` → `released` | `sluis server release` without an approver: needs only that the bytes were kept (`Book::set_state`); no integrity or advisory re-check. An administrator's block is refused (#260), so it is not in this move. In the target it is replaced by `UNRECALL` and `EXCEPTION`. |

## Rules

Two variants are modelled. `today` is the code as it stands, read from `downstream.rs` (withdrawn check before the cache, stale only refuses uncached), `store.rs` (bytes deleted only on a hash mismatch), `snapshot.rs` and `src/cli/records.rs`; `target` is what #260 asks for.

| Rule | today (ADR-0013) | target (#260) |
|---|---|---|
| What the proxy checks a cached artifact against | the snapshot's withdrawn set (deny-list) | the server's per-package answer: `released` or it goes (D2) |
| Cached artifact the server doesn't know | served | deleted, logged as an anomaly |
| No answer for more than *N* ticks | refuses uncached artifacts, still serves cached ones, without end | refuses uncached artifacts (*N*); serves cached ones up to *M* ticks, then nothing (D1) |
| On `RECEIVE` of a withdrawal | bytes stay on disk | bytes and aliases deleted |
| Leaving `blocked`, `quarantined` or `recalled` for `released` | `ADMIN_RELEASE` for quarantined or recalled, no approver, no re-check; a block leaves only by `EXCEPTION` (approver, log entry), which re-checks integrity, advisories and policy exclusions | `UNRECALL` (recalled only) or `EXCEPTION` (blocked; approver, log entry); integrity, advisories and exclusions re-checked |

`L` is the proxy's *knowledge* that the artifact is released, however it got it. The model doesn't care which mechanism; D2 below says which one the code uses.

## Invariants

Each is a claim about every run of up to `K` = 10 steps, with `N` = 2 ticks (new artifacts) and `M` = 4 ticks (cached ones) of staleness; only `M` > `N` matters, not the values. Bounded: a proof up to `K`, not for all lengths.

| ID | Claim | target | today |
|---|---|---|---|
| `INV-1` | A served artifact is `released`, or left `released` at most `M` ticks ago (the window until the proxy next hears from the server). | proved | **fails**: a `PLANT`ed artifact the server never saw is served; so is one blocked while the proxy has no snapshot |
| `INV-2` | `blocked` reaches `released` only by `EXCEPTION`, with an approver, integrity, advisories and exclusions checked. | proved | holds: `EXCEPTION` lifts a block only with an approver, a log entry, kept bytes that hash to the record's sha256, no advisory still affecting the version, and no exclusion covering it |
| `INV-3` | Nothing is served, cached or new, without an answer at most `M` ticks old. | proved | **fails**: the cache is served without end |
| `INV-7` | No new artifact is taken without an answer at most `N` ticks old. | proved | proved |
| `INV-4` | Every move into `released` passes integrity and advisories, including `EARLY_RELEASE`. | proved | **fails** today: `ADMIN_RELEASE` re-checks nothing (`EXCEPTION` does re-check integrity and advisories) |
| `INV-6` | Hearing that the artifact isn't released leaves no bytes. | proved | **fails**: the bytes stay |
| `SANITY` | Some run serves an artifact. | reachable | reachable |

"A tampered cache entry is never served" (numbered 5 in #261) is not here: serving is defined after the hash check in the model, so a proof would be vacuous. The existing tests cover it.

**The check is not vacuous.** Besides `target` and `today`, the script breaks one rule at a time (`deny-list`, `no-staleness`, `fetch-ignores-staleness`, `no-destroy`, `early-skips-checks`, `exception-no-approver`) and fails unless the invariants that rule protects are caught (and no others).

## Client × server matrix

What the proxy does with a request, by cache and by server state. Rows come from the design discussion on #259 and #260.

| # | Proxy | Server | target | Test |
|---|---|---|---|---|
| 1 | `absent` | `unknown` | fetch, `quarantined`; served only once released | `tests/integration/quarantine.rs` |
| 2 | `absent` | `released` | served, cached, hash checked | `tests/integration/cargo.rs`, `npm.rs`, `pypi.rs` |
| 3 | `cached` | `released` | served from the cache | `tests/integration/cache.rs` |
| 4 | `cached` | `recalled` or `blocked` | bytes deleted at the snapshot; not served | `snapshot.rs::a_recall_reaches_a_proxy_that_has_it_cached` checks the refusal, not the deletion (#260) |
| 5 | `absent` | `quarantined` | missing from metadata; an older version resolves | `quarantine.rs::a_held_version_is_missing_from_*` |
| 6 | `absent` | `recalled` or `blocked` | refused with the reason | `recall.rs::recalled_kept_never_served` |
| 7 | `cached` | `unknown` | anomaly: deleted, logged, refetched through the server | none (#260) |
| 8 | any | `blocked`, then restart or `sluis server release` | stays blocked; the command refuses and names the exception path | `integration/admin.rs::a_block_is_permanent_and_only_an_approved_exception_lifts_it` |
| 9 | any | `blocked`, `EXCEPTION` | released with an approver and a log entry | `unit/book.rs::a_block_is_permanent_except_through_the_exception_path` |
| 10 | `absent` | `recalled`, then `UNRECALL` | fetched fresh and verified as on a first fetch | none (#260) |
| 11 | `cached` | any, no answer for over *M* | refused, with the reason | `snapshot.rs::stale_fails_closed` checks uncached only; the *M* limit has none (#260) |
| 12 | `cached`, offline | any | served until *M*, then refused; retro-check on reconnect | `snapshot.rs::what_was_served_offline_is_checked_again_on_reconnect` |
| 13 | any | forged or rolled-back snapshot | rejected | `snapshot.rs::bad_signature_rejected`, `rollback_rejected` |

## Decisions

Both found while writing the model, both accepted on 2026-11-28 (#261) and recorded as an amendment to ADR-0013.

- **D1: the cache is served for a limited time.** ADR-0013 chose, on purpose, that a stale proxy keeps serving what it has cached ("a server that is merely slow must not stop builds that only need what they already have"). That stays, but it was unbounded, which left a recalled artifact servable without end when the server can't be reached. Now: new artifacts stop after *N* (10 minutes, as before); cached ones stop after a longer *M*. *M* is a setting, its default decided in #260. Without the bound `INV-3` and `INV-1`'s window don't hold.
- **D2: per package, not a list of the released set.** ADR-0013 rejected a snapshot of the released set (about 15 MB, changing on every first fetch), and that stays rejected. The snapshot remains the withdrawn set; for what a proxy holds, it asks the gate for the artifact's state (`GET /-/sluis/state/...`, the endpoint audit already uses) and deletes anything not answered `released`. That is how an artifact the server has never seen (a planted cache entry, a restored server) is caught. One request per artifact per *N* in use; a batch form that checks the whole cache at once is a separate feature (#263).
