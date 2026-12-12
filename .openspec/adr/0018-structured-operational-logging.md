# 0018: Structured operational logging with a request id across the layers

**Status:** Accepted · **Date:** 2026-11-27 · Item 10 and the shipping of the classes amended by ADR-0035

## Context

The binaries printed free text (`GET … -> 200`, `INTEGRITY INCIDENT`, `RECALLED`, …) with no timestamp, level or layer of their own, and nothing tied a layer 3 request to the gate's decision and layer 1's fetch behind it. An incident on a server could not be traced end to end. ADR-0012 keeps the durable account in the log tables (ADR-0023); this ADR covers the lines on stdout and stderr, and links the two.

## Decision

1. **One module, no dependency.** `sluis_core::oplog` formats and prints every operational event (ADR-0001: nothing new).
2. **Format: logfmt**, one line per event: `ts=<RFC 3339 UTC> level=<level> layer=<layer> event=<name> [req=<id>] key=value …`. A value with a space, quote, `=` or control character is double-quoted with `\"`, `\\`, `\n`, `\r` escapes, so one event is always one line and a value cannot forge another.
3. **Levels:** `info` (normal operation), `warn` (degraded, or something the operator should see: a recall, a refused peer, a 5xx served), `error` (an integrity incident or a failed job). `error` goes to stderr, the rest to stdout.
4. **Layer:** `1`, `2`, `3`, or `server` for background work (rescan, re-verification, advisory refresh, TLS reload).
5. **Event names** are lowercase and hyphenated (`request`, `decision`, `fetch`, `recalled`, `integrity-incident`); detail goes in fields, never in the event name.
6. **Request id.** Layer 3 mints 16 hex characters (8 random bytes) per request and sends it as `Sluis-Request-Id` on every call to another layer. Layers 2 and 1 adopt a valid id (alphanumerics, `-`, `_`, at most 64) and mint their own for a missing or malformed one, so a request is never untraceable and a peer cannot inject anything into a log. The id is held per serving thread (the layers are thread-per-connection, ADR-0001), so code below the handler needs no extra parameter.
7. **The log tables** (`decisions`, `downloads`, `served`, `upstream`, ADR-0023) carry a `request-id` member, and a `request_id` column, when an id is in scope: set for entries made while serving a request, absent for background work. Readers ignore unknown members (schema stays 1).
8. **Protocol:** the header is optional in both directions; an older peer neither sends nor needs it, so the protocol version is unchanged (spec 002 Req 18).
9. **Not operational events:** the startup banners (their `listening on` lines are how the tests find ports) and the output of admin commands (`sluis recall`, `sluis audit`, …) stay human-readable plain text.
10. **Security events (#324).** A line that records a sign-in, a sign-out, a refused sign-in, an admin change or an enrollment step carries a last field `class=security`. A log shipper sends those lines to the security stream and the rest to the application stream ([docs/logging.md](../../docs/logging.md)). Such a line holds who, what path and what status, never a query, a code, a state, a cookie, a token or a form body.

## Consequences

- One request is followed with `grep req=<id>` over the three layers' output and `WHERE request_id = '<id>'` over the log tables.
- Scripts that matched the old free-text lines must match `event=` and fields instead.
- The id is a correlation handle, not a credential: it is random, logged and sent in the clear between layers.
