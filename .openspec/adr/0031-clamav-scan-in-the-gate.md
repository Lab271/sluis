# 0031: Every fetched artifact is scanned by ClamAV's clamd in the gate; a detection blocks for good, no answer fails closed

**Status:** Accepted · **Date:** 2026-12-05

## Context

The gate holds an artifact until its hash matches what the registry publishes and the baseline lets it through. Neither looks at the bytes: a package whose hash is right and whose age is past the delay can still carry known malware. ClamAV has signatures for a lot of that (#373).

## Decision

- **One setting.** `clamd = "host:port"` in `server.toml`. Setting it turns the scan on; leaving it out leaves the gate as it was. There is no second switch, no size limit and no skip list in sluis. The admin rules page shows `av scanning` yes or no (read-only, as `server.toml` is read at start), and the server banner has an `av scan:` line.
- **Where it runs.** In `Gate::verified`, on bytes that match their published hash, before the baseline judges them, so the delay rule only ever counts for a clean artifact. The client (`clamd.rs`) is a blocking TCP client for `INSTREAM`; sluis spawns no process (mvl effect Net).
- **A detection is a block, not a quarantine.** The record is `blocked` with the reason `malware: ClamAV found <signature>`. The reason does not start with `policy: `, so the baseline never judges it again; only an administrator's release exception lifts it. An incident event names the artifact.
- **No answer fails closed.** An unreachable `clamd`, a timeout, a malformed answer and an `ERROR` answer (clamd's `StreamMaxLength`, 25 MB by default, among them) refuse the artifact as an incident and write no record, so the next request scans again. Operators who serve larger artifacts raise `StreamMaxLength` in `clamd.conf`.
- **A second ClamAV.** The `clamd` is a service of its own with its own `freshclam` and memory budget, apart from the host's nightly scan, so that scan cannot starve it. Its unit lives in the deployments repo.
- **sluis's own releases.** The release workflow scans the tarballs with `clamscan` before attaching them; a detection fails the job. The ghcr image is not built in this repository's release workflow.

## Consequences

- A clean scan costs one local round trip per artifact fetched from the registry, not per request: served artifacts come from the store.
- A down `clamd` stops new artifacts, as a down registry would; what is already released keeps being served.
- A signature false positive blocks until an administrator releases it. The reason names the signature.
- The scan finds known malware only; it adds to the delay and the advisory checks and does not replace them.
