# 0028: Enrollment by invitation: an intermediate CA on the server, the root fetched and checked

**Status:** Accepted · **Date:** 2026-12-01 · **Issue:** #139 · **Amends:** 0008, 0013, 0020

## Context

Until now an operator issued every client certificate by hand with `openssl` (docs/mtls.md). #139 asks for a one-time code a machine trades for a short-lived client certificate. Two things follow: the server must sign certificates, so it holds a CA key; and a machine with no certificate and no trust yet must reach the server safely.

## Decision

- **An intermediate CA on the server, opt-in.** `sluis server init-enroll` makes an intermediate CA signed by the root, writing `enroll-ca.pem` and `enroll-ca.key`; the root's key is read once and stays offline. `server.toml` names them with `enroll-ca` and `enroll-ca-key`. Without both keys the enrollment routes do not exist (404). Compromise of the server then costs the intermediate, which is revoked through the root's CRL, not the root.
- **One invitation, `sluis-invite:<server-url>#<root-fingerprint>:<secret>`.** The secret is 256 bits, stored only as a hash, single-use, and valid 6 hours by default (at most 24; this replaces the 15 minutes the issue suggested). `sluis admin enroll --for NAME --url URL` prints it; `--reenroll` is needed to take a revoked name again.
- **The client holds its own key.** `sluis login --code` makes a P-256 key and a CSR; the server reads only the public key, and decides name, lifetime (7 days) and extensions itself (ADR-0020).
- **No trust needed first.** The client fetches the root from `GET /control/v1/enroll/ca` over a TLS connection it cannot verify (public data only), checks its fingerprint against the invitation, and only then sends the secret, over a connection pinned to that root. The secret never travels on the unverified connection; a forged server fails the fingerprint and the secret stays unspent.
- **Everything durable arrives together:** client certificate (with the intermediate), the root as `server-ca.pem`, and the server's snapshot key as `server.pub`. This replaces trust on first use for the snapshot key (ADR-0013).
- **The control listener takes optional client certificates** when enrollment is on; every route but the CA and redemption then needs the certificate's subject.
- **Renewal** is `POST /control/v1/renew` over mTLS. The proxy renews half way through the certificate's life and swaps the new one into its live connections without a restart.
- **Revocation** writes the root CRL and the intermediate's together to one file the listeners already watch, so it takes effect at the next handshake. The served serial appears in the `downloads` log.

## Consequences

- A name is enrolled once; offboarding is `sluis admin revoke NAME`, and a stolen certificate lives at most 7 days.
- Redemption is open to the internet, so it is rate-limited per address and every refusal reads the same.
- The server keeps a CA key online. This is the cost A1 accepted, bounded by the intermediate and the 7-day lifetime.
