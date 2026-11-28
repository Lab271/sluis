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

**Proxy**, per artifact: `absent` or `cached`. (A tampered entry is discarded by the hash check; that is a cache property, not a state transition, and stays covered by the existing tests.)

**Proxy knowledge of the server** (`have`, `age`, `L`, `W`): whether it holds a snapshot, how many ticks old, whether it says the artifact is released (`L`) or withdrawn (`W`).

## Transitions

| Action | Effect | Guard |
|---|---|---|
| `FETCH_SERVER` | `unknown` → `quarantined` | first request on the data plane |
| `RELEASE_POLICY` | `quarantined` → `released` | integrity, advisories, delay all clear |
| `EARLY_RELEASE` | `quarantined` → `released` | integrity and advisories clear, approver; skips only the delay |
| `RECALL` | `released` → `recalled` | advisory or administrator |
| `UNRECALL` | `recalled` → `released` | `sluis server release`; integrity and advisories clear |
| `BLOCK` | `quarantined`, `released` or `recalled` → `blocked` | policy |
| `EXCEPTION` | `blocked` → `released` | break glass or breaking class: approver, log entry, integrity and advisories clear |
| `RESTORE` | any → `unknown` | the server's store was restored from an older copy |
| `RECEIVE` | proxy takes a snapshot: `age` = 0, `L`, `W` set from the server | |
| `TICK` | `age` + 1 | time passes |
| `LOSE_SNAPSHOT` | proxy has no snapshot | restart, rollback refused, key change |
| `PROXY_FETCH` | `absent` → `cached` | server `released` and the rules below permit it |
| `PLANT` | `absent` → `cached` | a restored CI cache, a direct registry fetch: not through sluis |

## Rules

Two variants are modelled. `today` is the code as it stands (ADR-0013); `target` is what #260 asks for.

| Rule | today (ADR-0013) | target (#260) |
|---|---|---|
| What the snapshot says | what is **withdrawn** (deny-list) | what is **released** (allow-list) |
| Cached artifact the snapshot doesn't mention | served | deleted, logged as an anomaly |
| Snapshot older than N | refuses uncached artifacts, still serves cached ones | serves nothing |
| On `RECEIVE` of a withdrawal | bytes stay on disk | bytes and aliases deleted |
| `EXCEPTION` | not built | needs an approver and a log entry |

`L` is the proxy's *knowledge* that the artifact is released, however it got it: a listed snapshot, or a per-package state query (ADR-0013 already has one for audit). The model doesn't care which; see the open decisions below.

## Invariants

Each is a claim about every run of up to `K` = 9 steps with a staleness limit of `N` = 2 ticks. Bounded: a proof up to `K`, not for all lengths.

| ID | Claim | target | today |
|---|---|---|---|
| `INV-1` | A served artifact is `released`, or left `released` at most `N` ticks ago (the window until the next snapshot). | proved | **fails**: a `PLANT`ed artifact the server never saw is served; so is one blocked while the proxy has no snapshot |
| `INV-2` | `blocked` reaches `released` only by `EXCEPTION`, with an approver, integrity and advisories checked. | proved | proved (`EXCEPTION` doesn't exist yet) |
| `INV-3` | Nothing is served without a snapshot at most `N` ticks old. | proved | **fails**: the staleness rule serves the cache |
| `INV-4` | Every move into `released` passes integrity and advisories, including `EARLY_RELEASE`. | proved | proved |
| `INV-6` | A `RECEIVE` of a snapshot that doesn't list the artifact leaves no bytes. | proved | **fails**: the bytes stay |
| `SANITY` | Some run serves an artifact. | reachable | reachable |

"A tampered cache entry is never served" (numbered 5 in #261) is not here: serving is defined after the hash check in the model, so a proof would be vacuous. The existing tests cover it.

**The check is not vacuous.** Besides `target` and `today`, the script breaks one rule at a time (`deny-list`, `no-staleness`, `no-destroy`, `early-skips-checks`, `exception-no-approver`) and fails unless the invariants that rule protects are caught (and no others).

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
| 8 | any | `blocked`, then restart or `sluis server release` | stays blocked; the command names the exception path | none (#260) |
| 9 | any | `blocked`, `EXCEPTION` | released with an approver and a log entry | none (#260) |
| 10 | `absent` | `recalled`, then `UNRECALL` | fetched fresh and verified as on a first fetch | none (#260) |
| 11 | `cached` | any, no snapshot | fails closed after the staleness limit | `snapshot.rs::stale_fails_closed` checks uncached only (see D1) |
| 12 | `cached`, offline | any | served until the limit; retro-check on reconnect | `snapshot.rs::what_was_served_offline_is_checked_again_on_reconnect` |
| 13 | any | forged or rolled-back snapshot | rejected | `snapshot.rs::bad_signature_rejected`, `rollback_rejected` |

## Open decisions

Found while writing the model; they change what `target` means, so they are the owner's to settle. #260 should not be implemented until they are.

- **D1: staleness.** ADR-0013 chose, on purpose, that a stale proxy keeps serving what it has cached ("a server that is merely slow must not stop builds that only need what they already have"). `INV-3` as proved above reverses that. Options: keep ADR-0013 (`INV-3` becomes "no *new* artifact without a fresh snapshot" and the cache is served up to a second, longer limit `M`, with `INV-1`'s window widening to `M`), or amend it.
- **D2: allow-list mechanism.** ADR-0013 rejected a snapshot of the released set (about 15 MB, changing on every first fetch). The target can instead ask the server per package (`GET /-/sluis/state/...`, already used by audit), at the cost of one request per artifact and a dependency on the server being reachable. The model is the same either way; the code and the failure modes are not.
