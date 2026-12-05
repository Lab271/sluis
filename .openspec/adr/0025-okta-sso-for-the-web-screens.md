# 0025: Okta sign-in for the web screens, one admin group, no shared login

**Status:** Accepted · **Date:** 2026-11-30 · **Issue:** #236 · **Amends:** 0022, 0008

## Context

The server's web screens (`/`, `/served`, `/query`) sit behind Caddy's shared basic auth (ADR-0022, amended by #295). That login is one password for everyone, says nothing about who looked, and the query screen can show `who` and addresses. ADR-0022 says Okta replaces it. FRANK (lab271) already signs its operators in with Okta; this ADR takes its design.

## Decision

- **OIDC in sluis, not in Caddy.** Authorization code flow with PKCE (S256), sluis as a confidential client (`client_secret_basic`), scopes `openid email profile`. Hand-written on `ring` (RS256), as FRANK does; no OIDC crate.
- **Only the ID token is read.** Checked: RS256 signature against the issuer's keys (by `kid`, refetched at most once a minute), `iss`, `aud`, `azp`, `exp`, `nonce` and `sub`. Nothing else is trusted.
- **One admin group decides access, from the `groups` claim only, never from email** (an Okta tenant may send `email_verified=false`). Default group `sluis-admins`. A valid sign-in outside the group gets 403, and that same group will open every later web feature. Lookup problems fail closed.
- **Session:** an opaque random token in a cookie (`HttpOnly; Secure; SameSite=Lax; Path=/`, 8 h); the server keeps only its SHA-256. A second short cookie binds the browser to the login it started (state; `Path=/`, 10 min). Over https both carry the `__Host-` prefix (`__Host-sluis_session`, `__Host-sluis_sso_state`), so a browser refuses one set without `Secure` and `Path=/` or from a sibling subdomain (#300); over the loopback http a development server uses they keep the plain names `sluis_session` and `sluis_sso_state`, because a browser refuses a `__Host-` cookie without `Secure`. Over https only the prefixed name is read. The callback compares the state cookie with the `state` query value in constant time, and a refused callback clears the state cookie. Writes (`POST /sso/logout`) need an `Origin` equal to the redirect URL's origin.
- **Secret:** the client secret is read from a file (`sso-client-secret-file`, beside `server.toml`), never an env var or the config itself. The callback query string and cookies are never logged.
- **Config:** `sso-issuer`, `sso-client-id`, `sso-client-secret-file`, `sso-redirect-url` (all or none) and optional `sso-admin-group`, in `server.toml`. A bad or missing secret stops the start.
- **Without SSO configured, the page is served as before** (ADR-0022): unconfigured is not closed. The safety of that rests on the deployment: it puts SSO on and takes Caddy's basic auth off in one change. `sluis dev` never has SSO.
- Amends ADR-0022: its exception for the shared login ends with this ADR once a deployment turns SSO on. Amends ADR-0008: browser sign-in is done; the device flow for `sluis login` is a separate issue.

## Consequences

- The IdP is a dependency of the web screens only. The proxy path (7272, 7273) is untouched. If Okta is unreachable nobody can sign in; the screens fail closed, and the machine keeps serving packages.
- The query screen still shows raw `who` and addresses to every admin. A column policy per access level remains open (spec 002 Req 15).
- Sessions live in memory (cap 1000, 8 h) and die with a restart; people sign in again.
