# 0022: The statistics page listens on loopback only, behind Caddy and an IP restriction

**Status:** Accepted · **Date:** 2026-11-27 · **Issue:** #240, amended by #290 and #291

## Context

The first deployment of `sluis server` needs something visible at a public hostname before Okta sign-in and the full web UI (ADR-0008, E9) exist. ADR-0007 says nothing is served without authentication. A statistics page (aggregate numbers: artifacts by state and ecosystem, requests served and refused in 24 h, advisory count, snapshot time, policy digest, kill switch) has no login.

## Decision

- The page is read-only (GET and HEAD, no cookies, no state change), carries no package names, users or IPs, and sets CSP, `X-Content-Type-Options` and `Referrer-Policy` on every response. The CSP is `default-src 'none'` plus `style-src` for one embedded stylesheet, allowed by its sha256 hash (no `unsafe-inline`, no scripts, no fonts, no images); the stylesheet follows the Lab271 design system with system fonts. A banner says it is a placeholder until Okta.
- `--web ADDR` accepts **loopback only**. sluis never binds 80 or 443 and has no ACME: Caddy terminates TLS on 443 and proxies to `127.0.0.1:7274`.
- **Access is restricted to the administrator's IP in the security group** until Okta exists. This is the recommended option of the issue, and **it needs no exception to ADR-0007**: the page is not offered to anyone the network does not already admit.
- `sluis dev --web` (default `127.0.0.1:7275`) is loopback too and needs no token (amended by #249: the developer's machine is already restrained, and the page is read-only aggregates). The accepted residual risk is that a local process or a browser page can read those aggregate numbers. It needs no exception to ADR-0007 either.
- A figure a mode cannot know is left out of that page, never shown as zero.
- **Amended by #290: package names on a second screen, in `sluis dev` only.** `GET /served` (and `/served.json`) lists the newest artifacts handed out: time, ecosystem, package, version, cache and state. (Later, behind the sign-in of ADR-0025, it also shows `who` and the peer address, as the query screen does.) A package name is not a secret, but the page has no login, so `sluis dev` shows it (the developer's own machine and packages, the same reasoning as the amendment above) and `sluis server` answers 404 and does not link to it until sign-in (E9) exists. Turning it on for the server is a one-line change when that day comes, and then needs the access level of spec 002 Req 15.

## Consequences

- A public, unrestricted page would need its own ADR amending ADR-0007; this one does not allow it.
- The control plane's port (7273) is unaffected: whether it stays on loopback or moves to the mTLS port is still open (ADR-0008) and decides the deployment's firewall, not this page's.
- **Amended by #291: a query screen, in `sluis dev` only.** `GET /query` runs one bounded SQL `SELECT` over the `served` or `decisions` table (text 2 KB, one statement, 500 rows, 5 s, one at a time). It shows raw rows, so `who` and addresses can appear: acceptable only because `sluis dev` is the developer's own machine and log. `sluis server` answers 404 until sign-in (E9) and the access level of spec 002 Req 15, and must then decide which columns a query may see.

- **Amended by #295: the served and query screens on `sluis server` too, by decision of the operator.** The server shows both screens, so the deployment can look at its own log. The page still has no login: it stays on loopback behind Caddy's basic auth (and, as this ADR says, the network), and the query screen can show `who` and addresses to anyone with that login. This is an exception to the E9 wait above, accepted for a single-operator deployment; Okta SSO is planned next and replaces the shared login; the exception ends with Okta sign-in, the access level of spec 002 Req 15 and a decision on which columns a query may see.
- **Amended by #236 (ADR-0025): Okta sign-in replaces the shared login.** With the `sso-*` keys set, `sluis server` signs people in with Okta and only the admin group sees the screens; the exception above ends for a deployment that turns it on and removes Caddy's basic auth.

- **Amended by #302: a menu, detail screens and sign-out.** Every HTML page opens with a menu (Overview, Served and Query where the mode has them, Sign out). Where the served screen is on, the dashboard's state and ecosystem rows link to `GET /artifacts?state=&eco=` (up to 200 records, newest change first) and each artifact to `GET /artifact?eco=&package=&version=`: its record (state, reason, advisories, licence, install code, upstream) and its history in the `decisions` log. They are reads of what the dashboard already reads, with the same access rule as the served screen. Sign-out is a `POST /sso/logout` form shown only to a browser with a session cookie, so `sluis dev` has none; the route checks `Origin` and redirects to `/signed-out`, a page that needs no session (a redirect to `/` would sign the browser straight back in through Okta). The CSP's `form-action` is now `'self'` for that form.

- **Amended by #203: a metrics listener, loopback, for a scraper.** `--metrics ADDR` on `sluis server` and `sluis proxy` serves `GET /metrics` (Prometheus text, read-only) on a loopback port of its own, off unless given. It is separate from the web listener on purpose: that one can sit behind Okta and Caddy, where a scraper would be handed a login page. It has no token: only a process on the machine reaches it, as with `sluis dev --web`. It carries counters and gauges (ages, sizes, latency), no package names, users or addresses. Exposing it beyond loopback would need its own ADR with a bearer token.
