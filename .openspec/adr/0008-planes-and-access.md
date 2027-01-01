# 0008: A one-way data plane, a control plane, and a cascade of human access

**Status:** Accepted · **Date:** 2026-09-26 · **Amended:** 2026-09-30 (layer 3 answers `npm audit`, #92); 2026-10-03 (reload by `sluis server reload`, not `SIGHUP`, #138); 2026-10-04 (client certificates by hand until enrollment exists, #141); 2026-12-01 (enrollment by invitation, ADR-0028, #139); 2026-12-05 (the admin web fetches through the gate in process, ADR-0027, #387); 2026-12-05 (a git fetch is a read that needs a `POST`, ADR-0032, #401); 2027-01-01 (the proxy asks no program for a token, #496)

## Context

The server (layers 1 and 2) serves machines and people. Machines, meaning sluis downstreams on laptops, in CI jobs and in team deployments, fetch content, and also enroll and exchange CI tokens. People, meaning the security team, team leads and auditors, manage quarantine, exclusions, the kill switch and incidents. Mixing all of this on one listener would put browser concerns next to the artifact path and let a hostile downstream reach state-changing endpoints.

Organizations differ in how they want people to reach a server: some only through the machine itself, some never over the public internet, some with local accounts, some through their identity provider. The first target organization uses **Okta**, a non-EU service, so management must keep working without it.

## Decision

### Two planes

The server has two listeners in one process, with separate limits and threads:

| | Data plane: proxy port (dedicated) | Control plane: management port (443) |
|---|---|---|
| Direction | **One way.** Content flows from upstream through the gate to downstreams | Both ways; every state change goes here |
| Serves | Artifacts, metadata and snapshots. **`GET` and `HEAD` only**; every other method is refused | **Machine calls:** enrollment, the OIDC exchange for CI jobs, policy reload. **Human access:** the admin API for the CLI and a thin web interface, depending on the access level below |
| Authentication | mTLS at the handshake, or a short-lived token from the OIDC exchange (ADR-0007) | Machine calls with a client certificate, an enrollment code or a CI job token; people according to the access level |
| Browser surface | None: no cookies, no HTML | For the web interface only: sessions, CSRF protection, strict security headers (CSP, HSTS). The CLI uses bearer tokens, never cookies |

A compromised or hostile downstream can only read on the data plane. Machine calls on the control plane are needed as soon as the server is shared, and don't depend on how people reach it.

### SBOM review is a read (amendment, #268)

Reviewing an SBOM changes no state, so it is on the data plane, not the control plane (#215 first put it there as `POST /control/v1/sbom`). `sluis sbom check` parses the CycloneDX or SPDX document itself and asks the gate per component with `GET /-/sluis/review?purls=a,b,…` (percent-encoded, at most 25 per request; at most 4 reviews are answered at once, with a `503` beyond, and the `downloads` table is read at most every 10 seconds, so a cheap `GET` can't cost a table scan). The gate answers each purl's state, advisories at fetch and now, first seen and user count from its book, advisory data and `downloads` table, and the client assembles the report and exit code. This is the same pattern as `npm audit` below: the document stays on the client, the server answers reads. The client takes mTLS only, with no plain `http://` and no default server, so the token never travels in the clear for it. The data plane stays `GET` and `HEAD` only, so any client the gate accepts can review an SBOM; the only caller left on the control plane is `sluis server reload`, which runs on the server itself, so that port can stay on loopback and unpublished until enrollment exists. "How many use it" still comes from the `downloads` table (#214 may replace the log scan).

### Layer 3's one exception: `npm audit`

Layer 3 (`sluis proxy`, or `sluis dev` on a laptop) holds the data plane's rule too: `GET` and `HEAD` only, towards package managers and towards the gate. It makes one exception. `npm audit` `POST`s the project's dependency list, often gzipped, to the registry's `/-/npm/v1/security/advisories/bulk`, and that registry is sluis. Refusing it would break `npm audit`; passing it through would send the dependency list to the public registry (spike 002, finding 8).

So layer 3 takes that one `POST` itself, on loopback, behind the Host check (spec 001, Req 5; the per-user token until #496). It asks the gate about each package with a `GET` (`/-/sluis/advisories/npm/<name>?versions=…`, answered from the gate's own advisory data), and answers npm in its format. What crosses to the gate is still a read. Nothing is stored, no state changes, and without advisory data the gate answers `503` and `npm audit` fails rather than report nothing.

The server's data plane is unchanged: it takes no `POST` of any kind.

### The proxy asks no program for a token (amendment, #496)

Until #496 layer 3 required the per-user token on every request, and `sluis setup` wrote that token into the settings of cargo, npm, uv, pip and Go. The proxy now answers any local program. It still listens on loopback only and still refuses a foreign `Host` (spec 001, Req 5). The token is unchanged as the credential toward the server: the proxy presents it to a server over plain HTTP on loopback, the server's listeners answer 401 to a request without it, and over mTLS the client certificate is the credential. The authentication of the server (ADR-0007) is as it was. What changes is the step from a program on the machine to the proxy, which is not authenticated any more.

The reasons: `cargo audit` reads the crate index with its own client and cannot send a token; and the token protected nothing where the packages are public and any program under the user's account could read it from the tools' settings. The residual risk is accepted as it was for the statistics page (ADR-0022): any local process can use the proxy, and a machine shared by several people is not a case sluis designs for. A CI job keeps its short-lived token as the credential its proxy presents to the server. A token an earlier setup left in a Go or git path is replaced before the request is logged or forwarded (ADR-0015, amended), so the token stays out of the logs; a request with more than one `Host` header is refused with 400 (RFC 9112).

### A git fetch is a read that needs a `POST` (amendment, #401)

Git's smart HTTP protocol fetches with `POST …/git-upload-pack`: the client sends the commits it wants and has, and the server answers with a pack. It changes nothing on the server, so it is a read, but it is a `POST` and the rule above refuses every `POST`. Refusing it would leave git dependencies (ADR-0032) outside sluis.

So the data plane takes exactly one more `POST`, and layer 3 passes it on: `POST /git/<host>/<owner>/<repo>/git-upload-pack`. Nothing else changes:

- It is only that path. Every other `POST`, and a `POST` to any other `/git/` path, is refused as before; so is `git-receive-pack` (a push has no route at all).
- The body is bounded by the data plane's body limit and must carry a `Content-Length`; chunked bodies are refused.
- The gate judges the repository (owner allow-list, deny-list, ADR-0032) before it reads the body, and a refused repository is never fetched from its host.
- The path is read only as three names that are normalised first, and never becomes a file path or a `git` argument as sent; `git upload-pack` runs on the server's own bare mirror, with no network access of its own.
- Layer 3 forwards the body unchanged to the gate, over the same mTLS or loopback token as any other request, and caches nothing.

The `GET …/info/refs?service=git-upload-pack` that opens a fetch is an ordinary read.

### A cascade of human access

Each deployment chooses a level. Every level includes the ones below it, and the lower levels stay available as fallbacks:

| Level | Human access | Typical use |
|---|---|---|
| **0. Configuration files** | Always present. The security baseline, exclusion list, kill switch, local accounts, CI trust configuration and identity-provider settings are files on the server, kept in git. `sluis admin` works on the server itself. The server reloads on `sluis server reload` or restart. | Every deployment; the emergency route |
| **1. No public web server** | Human access to the control plane is bound to loopback or a private network and reached over an SSH tunnel or VPN. Machine calls stay reachable. | Small or cautious organizations |
| **2. Username and password, with a one-time code** | Local accounts, stored hashed in the configuration files (PBKDF2-HMAC-SHA256 from ring, with a high iteration count). A time-based one-time code (TOTP, RFC 6238) is required for admin roles and optional for others. Rate limiting and lockout. | Organizations without SSO, or a fallback next to SSO |
| **3. SSO** | OIDC, **Okta first**: authorization code flow with PKCE in the browser, device authorization flow for the CLI. Other identity providers follow the same standard; SAML only if a customer requires it. | The target model |

**The configuration files are the single source of truth at every level.** The admin API writes to the same files, so the web interface and the CLI are editors, not a second store. Every reload is logged with a diff and produces a new signed snapshot, so downstreams pick up a change within their poll interval. Restarting is always safe: downstreams keep building from their caches, and only new artifacts wait.

**Reload is a control-plane call, not a signal.** `sluis server reload` asks the running server, on the management port, to read its configuration files again now; it answers with the diff, or with the line a broken file fails at. A signal handler needs `unsafe` (forbidden in this codebase) or a new runtime dependency (ADR-0001), and a reload is a state change, which belongs on the control plane anyway. A service manager's reload hook (systemd's `ExecReload`) runs the same command. The server also notices a changed file at its next request, so an edit pulled from git takes effect without either.

**Enrollment follows the level.** At levels 0 to 2, an admin issues a one-time enrollment code (`sluis admin enroll --for <name>`), which a machine exchanges with `sluis login --code` for a short-lived client certificate. At level 3, `sluis login` runs the device flow against Okta. Either way the certificate is valid for days, not years, and the audit log records the person or name it was issued for.

**Enrollment by invitation is built (ADR-0028, #139); until it is on, by hand.** mTLS (E8-S1) comes before enrollment (E7-S3), so that a shared server can run first. Until then, an operator issues certificates from sluis's CA with `openssl` (docs/mtls.md): ECDSA P-256, a lifetime of 30 days at most, and revocation by a CRL file that the server notices at the next connection. The server and the proxy don't change when enrollment arrives: it issues the same certificates, in code (#210).

**Roles** are assigned in the configuration files for local accounts, and derived from identity-provider groups under SSO:

| Role | May |
|---|---|
| Security admin | Change the baseline, exclusions and kill switch; approve break glass (with a second approver) |
| Security analyst | See quarantine, recalls and incidents; query the blast radius; search the audit log |
| Team lead | Manage the team's rules, still stricter-only |
| Auditor | Read the audit log, reports and evidence |
| Developer, CI | Enroll; fetch through the data plane |

**The management interface is API first.** `sluis admin` and a thin, server-rendered web interface sit on the same API. No JavaScript framework: a management UI that pulls in an npm dependency tree would contradict what sluis exists for.

OIDC and local accounts need JSON parsing, JWT validation, password hashing and HMAC. Signatures (RS256, ES256), PBKDF2 and HMAC come from ring; JSON gets a small in-tree, total parser (`#[mvl::total]`), which the npm and PyPI protocols need as well (ADR-0001).

## Consequences

- A compromised or hostile downstream can only read on the data plane; every write passes the control plane's authentication, limits and audit.
- Layer 3 reads request bodies (up to 16 MiB, decompressed with the in-tree `gunzip`) for `npm audit` alone. That parser is on loopback behind the Host check (#496), and belongs in the fuzz targets (#13) and the security review of the listeners (E8).
- The control plane exists from the moment writes do: it starts minimal, carrying only machine calls (a policy reload), when the layers first split (plan, E3), and becomes complete with management and access (E7, E9).
- Browser vulnerabilities can't reach the artifact path, and a flood on one port can't starve the other.
- A deployment exposes exactly the human surface it chose: at levels 0 and 1 there's no public login form at all.
- Okta is a dependency for SSO and SSO-based enrollment, never for builds, and every lower level is a tested way around it.
- The control plane is public for machine calls in any shared deployment, so it has its own hardening and its own place in the security review.
