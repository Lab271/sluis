# Spike 009: client certificates in a container build

Question (#266): can a container build get its client certificate from an
invitation, with `sluis proxy --no-cache` copied from the `sluis-build` image,
and leave nothing behind? Run `./run.sh` after building the two images (see its
header). Measured on an Apple Silicon Mac, podman 6.1.4 (buildah 1.42.2) with an
arm64 machine, sluis 0.47.1; a throwaway server with its own CA and enrollment
on, over mTLS. Not measured: docker/BuildKit, amd64, GitLab.

## Result

It works, and two things it should not do are wrong.

| | Check | Result |
|---|---|---|
| A | Rust build over mTLS, `--enroll-token` redeemed in the `RUN` that builds | works (aarch64) |
| B | client files in the image | **leak**: `client.key`, `client.pem`, `enrolled.json`, `server-ca.pem`, `token` are in the layer; none with a tmpfs over the data directory; the invitation's secret is in no layer |
| C | second build with the spent invitation | refused: `this invitation is not valid (403)` |
| D | build on the default network, server reached as `host.containers.internal` | works, with that name in the server certificate and in the invitation's `--url` |
| E | certificate a build gets | CN is the invited name, valid **7 days** (starts 5 minutes early) |
| F | does the proxy use the key enrollment pinned (`server.pub`)? | cache mode: yes. **`--no-cache`: no** |

## Findings

1. **`--no-cache` ignores the enrolled server key, so a build trusts the first
   key it sees.** Enrollment writes `server.pub` (ADR-0028: "replaces trust on
   first use"). With a wrong `server.pub`, the cache-mode proxy rejects the
   server's snapshot (`snapshot-failed ... BadSignature`); the `--no-cache`
   proxy follows it (`snapshot sequence=1`). The cause is
   `open_follower(.., in_memory = true)` in `src/cli/layers.rs`, which takes the
   key from `--server-key` only. The exposure is bounded: the connection is
   already pinned to the enrolled root over mTLS, so a server without that
   root's key cannot be reached by redirecting a build. What is lost is the
   independent check on the snapshot signing key, which the ADR promises. Fix:
   in memory mode read `server.pub` (reading writes nothing), and hand the key
   from `--enroll-token` straight to the follower.
2. **`--no-cache --enroll-token` writes the credentials to disk, and a `RUN`
   commits them.** The client key and certificate land in `$XDG_DATA_HOME/sluis`
   (`/root/.local/share/sluis` in a build image), so anyone who can pull the
   image has a key that is good for up to 7 days. #266 asked that a build leave
   nothing on disk. Workaround, verified: `RUN --mount=type=tmpfs,target=/root/.local/share/sluis ...`.
   Fix: with `--no-cache`, keep the enrolled credentials in memory (renewal
   already swaps the certificate into live connections).
3. **The certificate lifetime is fixed at 7 days** (`ENROLLED_DAYS` in
   `x509.rs`, passed to the issuer; the client cannot ask for less). A CI job
   that lives minutes should get an hour or less, so the OIDC exchange needs the
   lifetime as a property of the credential kind, set by the server, capped.
4. **An invitation works as a build secret, for builds that a trusted
   controller starts.** Single-use, hashed on the server, absent from the image,
   refused on the second try: a leaked log or layer is worthless once the build
   has used it. Minting one (`sluis admin enroll`) needs the server's admin
   access, so a hosted CI job cannot mint its own; that is the gap the OIDC
   exchange fills.
5. **podman's `RUN --mount=type=secret` has no `env=`** (buildah 1.42.2 lists
   `id,target,required,mode,uid,gid`). `--enroll-token env` cannot read the
   secret from the environment there. Use the file the mount provides:
   `sluis proxy --no-cache --server URL --enroll-token - </run/secrets/ID`. Keeps
   it off argv, too.
6. **Reaching the server by name works** on podman's default build network
   (`host.containers.internal`), so `--network host` is not required. The name has
   to be in the server certificate's SANs and in the invitation's `--url`.

## Environment note

Two runs failed before any check, because the podman machine's resolver
answered A but not AAAA lookups: the server's `getaddrinfo` returned "Try
again" and it never loaded OSV's data (the Mac itself resolved both). Not
investigated further. `SERVER_DNS=1.1.1.1 ./run.sh` points only the throwaway
server at another resolver.

## What follows

- fix: `--no-cache` pins the enrolled key (finding 1).
- fix: `--no-cache` keeps enrolled credentials in memory (finding 2);
  `docs/build-image.md` shows the tmpfs mount until then, and the file-secret
  form (finding 5).
- feat: OIDC exchange for CI jobs, with a per-credential lifetime (finding 3, 4).
- The image's publication (multi-arch, signed) is unaffected.
