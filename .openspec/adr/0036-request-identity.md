# 0036: Every request is identified by what it presented: certificate fingerprint and enrolment, or Okta subject and session; never by address

**Status:** Accepted · **Date:** 2026-12-17 · **Issue:** #472. Amends 0023.

## Context

ADR-0023 has the gate name who downloaded an artifact by `who`, the client certificate's common name, else the peer's IP address, with the address again as `peer`. Layer 2's git `decisions` rows carry `who` too, and the admin audit rows name the admin by `who`, the Okta `sub`.

After the cutover the data plane (7272) and the control plane (7273) sit behind a network load balancer that source-NATs and has no proxy protocol (deployments ADR-0002), so `peer` is always the balancer's address. That leaves the common name and the serial, and neither is unique over time: a name is reused when a machine is enrolled again, and a serial is only unique within its CA, so after a CA rotation two different certificates can carry the same one. A log row can no longer say which machine made a request.

The address is not needed in the app stream either. The edge keeps source addresses in its own security stream, and sluis's own `class=security` journal events (`enroll-*`, `tls-refused`, `sso-refused`, `admin-write`) keep the address they had (ADR-0035). Those are the places an investigation looks for addresses.

## Decision

**Who is asking.** Every row that names its caller says which kind it is, in `identity-kind`, and carries the same columns whatever the kind, null where they do not apply:

| `identity-kind` | When | Identified by |
|---|---|---|
| `machine` | a client certificate over mTLS (7272, 7273) | `cert-fingerprint` (SHA-256 of the certificate's DER), `issuer-fingerprint` (SHA-256 of the CA certificate that issued it), `enrolment-id` |
| `human` | a signed-in admin on the web page | `okta-sub`, `session-id` (the first 16 hex digits of the session's hash, never the token) |
| `local` | the developer's own `served` rows in `sluis dev` | the local user |
| `anonymous` | anything else (a plain listener) | nothing |

`name` (the certificate's common name, the `sub`, or the local user) and `cert-serial` are for display only: no query should group or join on them.

**No address in the app stream.** No row of a db-core table (`decisions`, `downloads`, `served`, `upstream`) holds a client address, under any key. `who` and `peer` are no longer written. The address stays on sluis's `class=security` events and in the edge's security stream; on `tls-refused` it is joined by the certificate's fingerprints and enrolment, when the client got as far as presenting one.

**The issuer.** The CA certificate is found in the chain the client presented and then among the CAs the server trusts: one whose subject is the certificate's issuer and whose key verifies the certificate's signature. Two CAs of the same name, as after a root rotation, are told apart by the key.

**The enrolment ID.** One per enrolment, a random UUID (v4) made when an invitation is claimed and kept in the client's record. It stays the same across renewals: with 7-day certificates every machine renews often, and the fingerprint changes each time while the enrolment does not. A name enrolled again after a revocation gets a new ID; the old record is kept in `retired/<enrolment-id>.json`. Each certificate held is recorded with its serial, expiry, fingerprint and issuer fingerprint, so the enrolment of a presented certificate is the one whose record holds its fingerprint. A record from before this change, with no ID, gets one derived from its invitation ID (a UUID from SHA-256 of `sluis-enrolment:<invitation>`), so it reads the same every time; its certificates, recorded without a fingerprint, are matched by serial.

**Revocation.** A revoked certificate fails the handshake and reaches no handler, so it makes no app row. Its `tls-refused` event says `reason=revoked` with its fingerprint, issuer fingerprint and enrolment. The client's record keeps the time it was revoked (`revoked`), and the revoked serials keep their fingerprint.

**Old rows.** Rows written before this change are not rewritten. A row with a `name` or `who` but no `identity-kind` is from before: the served screen marks it "before #472: name only" and says why under the table; it shows the name and never the address. `served_users` (the users count from `downloads`, in `sluis sbom check` and the statistics page) counts an enrolment once over its renewed certificates, a fingerprint without an enrolment once, and an old row by its `who`.

## Consequences

- One machine is one enrolment across its renewals; the same name enrolled again is a different machine. A recall query groups on `enrolment-id`, falling back to `cert-fingerprint`.
- A query that read `$.who` or `$.peer` finds them only in old rows: read `$.name` for display and `$.enrolment-id` or `$.cert-fingerprint` to count. No Grafana dashboard or MDR rule read them (checked in the deployments repo); its architecture README describes `who` and is updated there.
- On a plain listener (`sluis dev`, a loopback server) the gate's rows are `anonymous`: the address that named them before is gone, by design.
- The redeem rate limiter and the `tls-refused` report interval are still keyed by address, which behind the NLB is one address for everyone: #476.
- `tls.rs` verifies one signature per candidate CA when it names a certificate; for the CAs sluis issues (ECDSA P-256) that is microseconds a connection.
