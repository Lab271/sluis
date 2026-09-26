# 0008: Two listeners: a proxy port for machines, 443 for people with SSO

**Status:** Accepted · **Date:** 2026-09-26

## Context

The server (layers 1 and 2) serves two very different audiences. Machines, meaning sluis downstreams on laptops, in CI jobs and in team deployments, fetch artifacts, metadata and snapshots. People, meaning the security team, team leads and auditors, manage quarantine, exclusions, the kill switch and incidents, and developers enroll their laptops. Mixing both on one listener would put browser concerns (sessions, cookies, cross-site requests) next to the artifact path, and let load on one starve the other.

The organization's identity provider is **Okta**. Okta is a non-EU service, so management must keep working when it's unavailable.

## Decision

**The server has two listeners** in one process, with separate limits and threads:

| | Proxy port (dedicated) | Management port (443) |
|---|---|---|
| Serves | The sluis protocol: artifacts, metadata, snapshots, the OIDC exchange for CI jobs, audit-log upload | The admin API, a thin web interface, `sluis login` enrollment |
| Clients | sluis downstreams only | People, through a browser or `sluis admin` |
| Authentication | mTLS at the handshake, or a short-lived token from the OIDC exchange (ADR-0007) | **SSO through OIDC, Okta first**: authorization code flow with PKCE in the browser, device authorization flow for the CLI |
| Browser surface | None: no cookies, no HTML | Sessions, CSRF protection, strict security headers (CSP, HSTS) |
| Exposure | Public, for CI anywhere | Public or restricted, configured separately |

**SSO is standard OIDC**, so Okta comes first and other identity providers follow without redesign. SAML only if a customer requires it. OIDC discovery and JWT validation need JSON parsing and signature checks: signatures (RS256, ES256) come from ring; JSON gets a small in-tree, total parser (`#[mvl::total]`), which the npm and PyPI protocols need as well (ADR-0001).

**Enrollment goes through SSO.** `sluis login` runs the device flow against Okta on the management port and receives a **short-lived client certificate** (days, not years) for the proxy port. The audit log then records a person, not only a machine. Offboarding in Okta stops renewal; the certificate expires on its own.

**Roles come from Okta groups:**

| Role | May |
|---|---|
| Security admin | Change the baseline, exclusions and kill switch through the API; approve break glass (with a second approver) |
| Security analyst | See quarantine, recalls and incidents; query the blast radius; search the audit log |
| Team lead | Manage the team's rules, still stricter-only |
| Auditor | Read the audit log, reports and evidence |
| Developer, CI | Enroll with `sluis login`; fetch through the proxy port |

**The management interface is API first.** `sluis admin` and a thin, server-rendered web interface sit on the same API. No JavaScript framework: a management UI that pulls in an npm dependency tree would contradict what sluis exists for.

**Configuration files are the source of truth, and the emergency route.** The security baseline, the exclusion list and the kill switch are files on the server, kept in git like the baseline. The management API writes to the same files, so the web interface is a convenient editor, not a second store. When Okta is unavailable, an operator edits the files through the server's own SSH or console access, which has its own authentication, and reloads with `SIGHUP` or restarts the server. Restarting is safe: every downstream keeps building from its cache, and only new artifacts wait. Every reload is logged with a diff and produces a new signed snapshot, so downstreams pick the change up within their poll interval and it stays traceable.

**A username, password and one-time-code account** is available as an opt-in for organizations without shell access to their server, **off by default**: when enabled, it can operate only the kill switch and the exclusion list, is rate-limited, and alerts on every use. It isn't the default because it would keep a login form on the management port open permanently, a standing target for a case that almost never happens, and add a credential store to sluis.

Downstreams keep working through an Okta outage: their certificates stay valid until they expire.

## Consequences

- Browser vulnerabilities can't reach the artifact path, and a flood on one port can't starve the other.
- The management port is a second public surface with its own hardening and its own place in the security review.
- Okta is a dependency for management and enrollment, not for builds, and the configuration files are a tested way around it.
- Emergency access needs no extra authentication code in sluis by default; it reuses the operators' access to the machine.
