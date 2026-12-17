# The statistics page

A read-only page of aggregate numbers, so a first deployment has something to
look at and a health check. It shows packages by state and ecosystem,
artifacts served and refused in the last 24 hours, advisories per ecosystem,
the policy digest, the last snapshot time and what the kill switch cuts. It
never shows package names, users or IPs. A figure a mode cannot know is left
out, not shown as zero. The numbers are cached for 30 seconds.

`GET /` is HTML, `GET /stats.json` the same numbers as JSON. Both show the running sluis
version, so a deployment can be checked at a glance. Any other method
is refused. `sluis dev` and `sluis server` also have [the served screen](#the-served-screen) and [the query screen](#the-query-screen). Without the `sso-*` keys the page has no sign-in ([Okta sign-in](#okta-sign-in)).

| Command | Flag | Default | Access |
|---|---|---|---|
| `sluis server` | `--web ADDR` | `127.0.0.1:7274` | none: restrict it at the network (below) |
| `sluis dev` | `--web ADDR` | `127.0.0.1:7275` | none: loopback on your own machine |

On `sluis server`, `ADDR` is loopback or a private IPv4 address (10/8, 172.16/12, 192.168/16), so the edge's dashboard balancer can reach it on the private network (#451). On `sluis dev` it must be loopback. A public address is refused at startup (ADR-0022).
`--web-trusted-proxy CIDR` (repeatable, `sluis server` only) names the balancers whose `X-Forwarded-For` gives the client's address. From any other peer the header is ignored. The address is written to the security events (`sso-refused`, `admin-write`) as `ip`, never to the app log.
sluis never binds ports 80 or 443.

## Metrics for a scraper

`sluis server --metrics ADDR` and `sluis proxy --metrics ADDR` serve
`GET /metrics` in the Prometheus text format, for Grafana Alloy or Prometheus
running on the same machine (for example `--metrics 127.0.0.1:7276`). The flag is off unless given (a fixed default
port would collide between servers); `ADDR` must be loopback, like `--web`
(ADR-0022). It carries no token and no sign-in: it is not on the web listener
and never goes through a proxy, so only a process on the machine reaches it.

What it holds is what the logs cannot give cheaply. Verdicts, served blobs and
recalls are in the `decisions`, `served` and `upstream` logs; chart them from
the shipped logs ([logging.md](logging.md)).

| Series | Kind | Where |
|---|---|---|
| `sluis_requests_total{layer,registry}` | counter | server (layer 2), proxy (layer 3) |
| `sluis_cache_total{layer,registry,source}` | counter | proxy |
| `sluis_mirror_total{result}` | counter | server |
| `sluis_upstream_errors_total{registry}` | counter | server |
| `sluis_upstream_request_seconds{registry}` | histogram | server |
| `sluis_advisory_update_failures_total{registry}` | counter | server |
| `sluis_advisory_data_age_seconds{registry}` | gauge | server |
| `sluis_snapshot_age_seconds`, `sluis_snapshot_sequence` | gauge | server |
| `sluis_mirror_bytes` | gauge | server (local disk; 0 for an S3 mirror) |
| `sluis_store_bytes` | gauge | proxy |

Counters start at zero when the process restarts. The byte gauges walk the
disk at most every 30 seconds. An Alloy scrape of the server:

```
prometheus.scrape "sluis" {
  targets    = [{"__address__" = "127.0.0.1:7276"}]
  forward_to = [prometheus.remote_write.grafana.receiver]
}
```

Alert on these in Grafana, so the thresholds change without a redeploy. A
failed advisory update is retried after 10 minutes, doubling up to
`osv-refresh-secs`, so stale data means several failures in a row. Rules in
Prometheus form:

```yaml
- alert: SluisAdvisoryDataStale
  expr: sluis_advisory_data_age_seconds > 86400
  for: 30m
  labels: {severity: page}
  annotations:
    summary: "{{ $labels.registry }} advisory data is over 24 h old"
- alert: SluisAdvisoryUpdateFailing
  expr: increase(sluis_advisory_update_failures_total[1h]) > 0
  for: 30m
  labels: {severity: warn}
```

Add `sluis_snapshot_age_seconds` the same way, above the interval you expect.

## The menu, artifact lists and sign-out

Every page has a menu on top: Overview, Served and Query (where the mode has
them) and, behind sign-in, Sign out. Where the served screen is on, a state or
ecosystem on the overview links to `GET /artifacts?state=blocked` or
`?eco=npm`. The overview counts each package once, under its worst state
(blocked, then recalled, then quarantined, then released). The list has one
row per package with its version count, worst state and last change; a
package's row links to `?eco=&package=&state=`, which lists its versions, and
each version to `GET /artifact?eco=&package=&version=`, which shows its record
and its history in the `decisions` log.

The list filters by `state=released|quarantined|recalled|blocked`. With no
`state` it shows released; `state=` (empty) shows every state. The search form
has the state select. A package counts under its worst state, so the released
list holds only packages with no version in another state. The overview's
ecosystem links pass `state=` so their counts match their lists.

The list pages with `page` and `per_page` (50 by default, at most 200), sorts
with `sort=package|eco|versions|state|changed` and `dir=asc|desc`, and searches
package names with `q` (a case-insensitive substring). Search runs first, then
sort, then paging. Bad values fall back to the defaults; a page past the end
shows the last page. Sign-out posts to `/sso/logout` and lands on
`/signed-out`, which needs no session.

## The served screen

`GET /served` lists the newest artifacts handed out: time, ecosystem,
package, version, cache (`hit`, `miss`, `offline`) and state, newest first.
`GET /served.json` is the same rows. `?limit=` sets how many (default 50, at
most 200). It also shows who asked: the name (the certificate name, or the
local user) and the identity, for a machine the start of its certificate
fingerprint and enrolment ID (ADR-0036). It never shows an address; a column
nobody filled is left out. Rows logged before #472 named the caller only by
name; they are kept as they were and marked "before #472: name only".

`sluis dev` and `sluis server` both have it. On a server the page has no login of its own:
turn on [Okta sign-in](#okta-sign-in), or restrict it at the network and behind a proxy login (ADR-0022). The gate's `downloads` log does not record the cache
or state, so a server would show `-` there.

## The query screen

`GET /query` is a form: type one SQL `SELECT`, run it. The table is the one
the SQL reads `FROM`; `?table=` still names it. A query reads one table, as
db-core's column engine has no `JOIN` across tables. The tables are the ones
the mode logs: `upstream` and `decisions` always, and `downloads` on a server
or `served` in `sluis dev` ([docs/logs.md](logs.md)); a name that is not one
of them gets 400 and the list of the tables there are.

Under the form the page lists the tables: the columns every table has, with
their types, and for each table the members of its `fields` column that its
rows usually carry (`identity-kind`, `name`, `cache`, `status`, ...), with a link to its newest
rows. The list is open until a query has run. With no SQL the page also lists
example queries as links, for the tables the mode has: latest, most often,
oldest/newest/total and who asked on `served` and `downloads`, cache misses on
`served`; latest, events by kind, refusals and most changed on `decisions`;
latest, failed fetches and oldest/newest/total on `upstream`.
`GET /query.json?sql=...` answers the same as JSON. The engine is db-core's
column engine over the log tables (ADR-0023), which hold one event per row:
`at` (time), `event`, `request_id`, `purl` and `fields` (the event as JSON,
which has every field of the log, the identity fields too).

```sql
SELECT "purl", COUNT(*) AS n FROM served GROUP BY "purl" ORDER BY n DESC LIMIT 20
SELECT "event", COUNT(*) AS n FROM decisions GROUP BY "event" ORDER BY n DESC
```

Limits, because the engine has none of its own: the text is at most 2048
bytes and one statement starting with `SELECT` (INSERT, DROP, `;` and the
like get 400 and change nothing); at most 500 rows come back, marked
truncated; a query over 5 seconds gets 504; a second query while one runs
gets 429.

`sluis dev` and `sluis server` both have it. It shows the raw rows, so it
shows names, fingerprints and enrolments, and the addresses of rows logged
before #472. On a server, anyone
who can open the page can read them: keep the page behind a proxy login and
the network unless [Okta sign-in](#okta-sign-in) is on, and until a column policy exists.

## The admin pages

Where each admin action runs (dashboard, server host, `sluis dev`) is in
[admin-actions.md](admin-actions.md).

Signed-in admins get an **Admin** item in the menu (ADR-0027). It exists only
when sign-in is configured and `packages` is on; otherwise `/admin` is 404.

- `/admin` lists the rules in force: the baseline rules in order (ADR-0026)
  and what `sluis-policy.toml` adds (exclusions, allowed names, allowed
  sources, git owners). Each section has a one-line hint and an (i) panel that explains it,
  including how the kill switch is activated, and a link to the full guide.
- `/admin/help` is that guide: how a change reaches the server (policy file,
  `sluis server check`, `sluis server reload`, rollback with `git revert`),
  then one section per rules-page section with a worked example and what goes
  wrong. It shows the same explanations as the (i) panels, so the two agree,
  and is served under the same sign-in as the other admin pages.
- `/admin/explain?eco=...&package=...&version=...` runs the same judgement as
  the gate on a version the server has a record of and names the rule that
  decides. It writes nothing. A version never fetched has no record, and the
  page says so.

Each table has forms to add an entry (an exclusion, an allowed look-alike
name, an allowed source) and a button to remove one, and the explain page has
Release, Recall and Block for that version. The kill switch has a form to
cut a registry, a host or a jurisdiction, and each cut has a Lift button; both
also need a ticked confirmation, because a cut refuses every new version from
that upstream until it is lifted. Any signed-in admin may cut (roles are
tracked in #318). Every form needs a reason. A change:

- edits `sluis-policy.toml` in place with the edits `sluis admin` uses, and
  the server follows the file as for any edit; the page then says the file is
  ahead of git, and committing it stays your step;
- is refused (409) if the file, or the version's state, changed since the page
  was loaded: reload and try again;
- is written to the `decisions` log first, with your Okta `sub`, the action,
  the reason and the file's hash before and after (`SELECT ... FROM decisions`
  on the query screen); if that fails nothing is changed;
- lifts a block only as `sluis server release --exception-approved-by` does,
  with you as the approver.

If the server cannot write the policy file, the policy part of the pages is
read-only and `sluis admin` remains. A save writes a temp file next to the
policy and renames it over, so the policy's **directory** must be writable by
the server, not only the file: the page tries to make a file there, and a
`:ro` bind mount (`-v /etc/sluis:/config/sluis:ro`) reads as read-only. Mount
the directory read-write for the web to write the policy. A refused write
logs its reason: the `admin-write` line carries `why=`.

## The health check

`GET /health` answers `200` with `{"status":"ok"}`, for an external monitor
such as a Grafana synthetic check. It is unauthenticated on purpose: a monitor
cannot sign in, and with Okta on it would otherwise be redirected to Okta and
get a login page with a 200, a false "up". `/stats.json` needs a session, so
it cannot serve as the probe.

The answer is constant: no version, no cookie, no database or cache work, so
there is nothing to protect and a flood costs about what a 404 does. `HEAD`
returns the headers only; any other method is a 405. It says the process
answers, not that the data is current (`/stats.json` shows the snapshot time).

Access control, if you want it, belongs at the proxy, which should also do
rate limiting. Either use the security group to allow only the monitor's probe
addresses, or have the proxy require a shared header the monitor sends (the path
list covers [`/ready`](#the-readiness-check) too): match `/health` and `/ready`,
refuse requests without the header, and forward the rest to `127.0.0.1:7274`.

## The readiness check

`/health` says the process answers. `GET /ready` (#358) says it can do its
job: `200` with `{"status":"ready"}`, or `503` with
`{"status":"not_ready","failing":["store"]}` naming each check that fails. Point
the alert at `/ready` and keep `/health` for "is it up". Like `/health` it is
unauthenticated, has no version and no cookie, takes `GET` and `HEAD` only, and
its names are coarse words, never a path.

| Name | Fails when |
|---|---|
| `advisories` | the oldest registry's advisory data is older than twice `osv-refresh-secs` plus an hour, or is missing. Off when `osv-refresh-secs = 0`, as nothing then keeps the data current. |
| `snapshot` | the snapshot counter cannot be read. Not its age: the server reissues a snapshot only when the withdrawn set or the policy changes, so a quiet server has an old one on purpose (ADR-0013). |
| `store` | a file cannot be written beside the records and removed again (disk full, read-only, wrong owner). |
| `go_index` | Go is in use, the delay is on, and the Go index feed has not caught up for 15 minutes. |

The answer comes from the same 30-second reading as the statistics page, so a
flood of probes costs one read per half minute and a store that breaks shows up
within that time. A reading that could not be taken is not ready.

A `503` from `/ready` is the server speaking. Behind a proxy a stopped sluis
gives the proxy's own empty `502` or `503`, and the connection limit
answers a plain-text `503` too, so a monitor should match `"status":"not_ready"`
in the body to tell "sluis says it is not ready" from "nothing is answering".

## Putting the page behind a proxy

sluis does not terminate TLS or obtain certificates for the page. A load
balancer or reverse proxy in front takes 443, does the TLS, and forwards to
the web listener (`--web` on the server's private address, not `0.0.0.0` on a
public one). The security group should admit only the load balancer's subnet
to that port.

With Okta sign-in on, every screen needs a session, so 443 can be open to the
monitor ([the health check](#the-health-check)). Without it, let only the
administrator's address reach port 443. Ports 7272 (data plane, mTLS) and 7273 (control plane) are
sluis's own; see [mtls.md](mtls.md).

## Limits on the web listener

The page is for a handful of people behind a proxy, and it shares the
process's threads and file descriptors with the data plane, so its listener
runs with small limits (`Limits::web()`):

| Limit | Value |
|---|---|
| Request head | 16 KiB, per line as well as in all |
| Request body | 64 KiB (the forms are under 8 KiB) |
| A request, first byte to last | 10 s |
| One read | 5 s |
| Open connections | 32; further ones get a quick `503` |

The 10 s covers the head and the body together and starts at the request's
first byte. `io_timeout` alone does not do this: it bounds each read, so a peer
sending a byte every few seconds never trips it. A connection that sends
nothing is closed after 5 s without an answer, and an idle keep-alive
connection after its own, longer idle wait.

Measured on a laptop with the unit-test listener, before and after:

| A peer that | Before | After |
|---|---|---|
| sends one header line with no newline | 256 MiB buffered (RSS 7 to 265 MiB), no answer | `431` after 1 MiB |
| declares a 200 MB body | 150 MiB read (RSS 265 to 417 MiB) | `413` at once, no body read |
| sends one byte every 8 s | stays open | cut at 10 s |
| opens 300 idle connections | 44 refused, the rest held 10 s | 268 refused, the rest held 5 s |

The cap protects threads and file descriptors, not availability: 32 idle
connections still fill the listener for 5 s at a time, and the page, `/health`
and the sign-in all share those 32 slots. A monitor then sees a `503` from the
listener (plain text, "at its connection limit"), not from the check itself.
Rate limiting and per-address caps belong at the proxy, as for
[the health check](#the-health-check); a proxy with none leaves it to the
security group, so use a proxy that has them.

## When sign-in is off

Without the `sso-*` keys below, `sluis server --web` serves `/`, `/served` and
`/query` to anyone who can reach the port, and `/query` can read the decision
database. sluis cannot tell whether a proxy in front asks for a login, so it
says so itself: a warning line at startup beside the `web:` line (also in the
log, so it reaches journald), and a strip at the top of every screen: "Sign-in
is off". The strip goes away once SSO is on. `sluis dev --web` listens on
loopback only and stays quiet.

## Okta sign-in

With the `sso-*` keys in `server.toml`, `sluis server` signs people in with
Okta (ADR-0025), so the proxy needs no login of its own.

```toml
sso-issuer = "https://example.okta.com/oauth2/default"
sso-client-id = "0oa..."
sso-client-secret-file = "sso-client-secret"   # beside server.toml, 0600
sso-redirect-url = "https://sluis.example.com/sso/callback"
sso-admin-group = "sluis-admins"               # optional, this is the default
```

The first four go together or not at all; a missing or empty secret file stops
the start. Every screen needs a session: a browser is sent to Okta, comes back
to `/sso/callback`, and gets an 8 h cookie if its ID token carries the admin
group in `groups` (anything else is a 403). `POST /sso/logout` ends the session, and, when the provider publishes an
`end_session_endpoint` (Okta does), sends the browser there to end its session
too; register `<redirect origin>/signed-out` as a sign-out redirect URI with the
provider.
Without the keys the page is served as before, so remove any proxy-side login
in the same change that turns SSO on.

The sign-in sets two cookies, both `HttpOnly`, `SameSite=Lax` and `Path=/`: the
session and, for the ten minutes between `/sso/login` and the callback, one that
binds the browser to the sign-in it began. Over https (a `sso-redirect-url`
starting `https://`) they are `__Host-sluis_session` and
`__Host-sluis_sso_state`, with `Secure`; the prefix makes a browser refuse a
copy set from a sibling subdomain. Over the loopback http of `sluis dev` they
are `sluis_session` and `sluis_sso_state`. A callback whose state cookie does
not match, or that the provider refuses, clears the state cookie. Upgrading
from an older version signs everyone out once, because the session cookie has a
new name.

In Okta: an OIDC web app with the authorization-code grant, PKCE required, the
redirect URI above, assigned to the admin group; the authorization server's
`groups` claim must include that group.

## Enrollment screens

The menu has Clients (after Served) and Admin (last). Where the server has
enrollment off the screens say so and name the `server.toml` lines to add
([mtls.md](mtls.md)); where it is on, `/admin/clients` is where enrollment is run: a form to
mint an invitation, then one table with a row per unused token (with an Expire
button) and a row per enrolled client (Revoke). `/admin/invitations` is the full
history, never secrets. A minted invitation is shown once, with a link to download it as
`NAME.invite`. The steps are in [enrollment.md](enrollment.md). The local stack (`make up`) has
enrollment on but no sign-in, so use `sluis admin enroll` there. Every change
needs a reason and is recorded in the `decisions` log with the signed-in person.
