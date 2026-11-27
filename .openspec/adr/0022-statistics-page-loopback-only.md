# 0022: The statistics page listens on loopback only, behind Caddy and an IP restriction

**Status:** Accepted · **Date:** 2026-11-27 · **Issue:** #240

## Context

The first deployment of `sluis server` needs something visible at a public hostname before Okta sign-in and the full web UI (ADR-0008, E9) exist. ADR-0007 says nothing is served without authentication. A statistics page (aggregate numbers: artifacts by state and ecosystem, requests served and refused in 24 h, advisory count, snapshot time, policy digest, kill switch) has no login.

## Decision

- The page is read-only (GET and HEAD, no cookies, no state change), carries no package names, users or IPs, and sets CSP, `X-Content-Type-Options` and `Referrer-Policy` on every response. The CSP is `default-src 'none'` plus `style-src` for one embedded stylesheet, allowed by its sha256 hash (no `unsafe-inline`, no scripts, no fonts, no images); the stylesheet follows the Lab271 design system with system fonts. A banner says it is a placeholder until Okta.
- `--web ADDR` accepts **loopback only**. sluis never binds 80 or 443 and has no ACME: Caddy terminates TLS on 443 and proxies to `127.0.0.1:7274`.
- **Access is restricted to the administrator's IP in the security group** until Okta exists. This is the recommended option of the issue, and **it needs no exception to ADR-0007**: the page is not offered to anyone the network does not already admit.
- `sluis dev --web` (default `127.0.0.1:7275`) is loopback too and needs no token (amended by #249: the developer's machine is already restrained, and the page is read-only aggregates). The accepted residual risk is that a local process or a browser page can read those aggregate numbers. It needs no exception to ADR-0007 either.
- A figure a mode cannot know is left out of that page, never shown as zero.

## Consequences

- A public, unrestricted page would need its own ADR amending ADR-0007; this one does not allow it.
- The control plane's port (7273) is unaffected: whether it stays on loopback or moves to the mTLS port is still open (ADR-0008) and decides the deployment's firewall, not this page's.
