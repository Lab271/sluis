# Logging

sluis keeps three kinds of record, each in its own place.

| Kind | What | Where |
|---|---|---|
| Transactions | decisions, downloads, upstream fetches, served artifacts | the log tables ([logs.md](logs.md)) |
| Application | operational lines of the three layers, Caddy, the OS and podman | the application log stream |
| Security | sign-in, sign-out, admin changes, enrollment, Caddy's access log, sudo/PAM/auditd | the security log stream |

## Operational lines

One line per event, logfmt (ADR-0018):

```
ts=2026-12-03T09:00:00Z level=info layer=3 event=sign-in class=security
```

`info` and `warn` go to stdout, `error` to stderr. `req=<id>` joins a line to
the other layers and to `request_id` in the log tables.

## Security events

A line with `class=security` is a security event. A shipper sends it to the
security stream, and the application stream too if you want the whole picture.

| Event | Level | Fields | When |
|---|---|---|---|
| `sign-in` | info | none | the SSO callback ended in the redirect home |
| `sign-out` | info | none | `POST /sso/logout` redirected |
| `sso-refused` | warn | `why` | a sign-in or a session was refused |
| `admin-write` | info | `who`, `path`, `status` | a signed-in admin posted a change under `/admin/` |
| `enroll-refused`, `enroll-throttled` | warn | see the line | a redemption failed or was throttled |
| `enroll-redeemed`, `enroll-renewed` | info | see the line | a client enrolled or renewed |

These lines never hold a query string, an authorization code, a state, a
cookie, a token or a form body. The reason an admin gave, and the hashes before
and after, are in the `decisions` log, not in the line.

## Shipping

Ship the two streams to two destinations, because retention is usually set per
destination: the application stream for operations, the security stream for
audit. A log shipper that reads the journal (Fluent Bit, Vector, or the like)
can split them on `class=security`.
