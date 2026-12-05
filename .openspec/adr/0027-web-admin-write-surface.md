# 0027: Web admin: the first write path on the web screens

**Status:** Accepted · **Date:** 2026-12-01 · **Issue:** #309, #303 · **Amends:** 0025, 0008

## Context

The web screens are read-only (ADR-0022, -0025). Changing the vetting check needs a shell on the server: `sluis admin` edits `sluis-policy.toml`, and `sluis server recall|block|release` works on the local records. #309 lets a signed-in administrator do this from the web. ADR-0025 reserved this: "that same group will open every later web feature".

## Decision

- **The web edits the policy file in place**, through the same code as `sluis admin` (`policy::edit`): text edits that keep comments and order, the result parsed again before it is written, written atomically. The running server follows the file as it does for any edit (spec 004, Req 12). The file stays the one source of truth (ADR-0012); no second store. Committing the change to git stays the administrator's step, as with the CLI. A server whose policy file is not writable shows the admin pages read-only.
- **Who:** the ADR-0025 session and its admin group, nothing new. Every route under `/admin` needs a session; any other request gets 403, and with SSO unconfigured the section is not served at all (a write behind a shared login names nobody).
- **Writes are POST** with a session and an `Origin` equal to the redirect URL's origin (as `POST /sso/logout`), and a form token bound to the session. GET and HEAD never change anything.
- **No lost update:** each form carries a hash of the file as it was read, and a write whose hash no longer matches is refused with the current page. A change made on the server's machine in the meantime wins; the administrator retries.
- **Audit:** each change writes a `decisions` record with the signed-in `sub`, the action, its arguments, the reason and the policy file's hash before and after. A change that cannot be recorded is not made.
- **What can be changed:** the tables of ADR-0026 marked "through #309": `[[exclude]]`, `[[allow_name]]`, `[[allow_source]]`, and the release, recall and block of one version. A reason is required for each. Blocks are lifted only the way the CLI lifts them (an approver and a reason).
- **Explain** is read-only: it runs the baseline on a package's facts and writes no record.
- Amends ADR-0025: the web has write routes. Amends ADR-0008: the admin API in E7 stays unbuilt for this, because the web handler and the CLI share the code instead.

## Consequences

- The server process needs write access to the policy file, a new privilege for it. A deployment that mounts the policy read-only gets read-only admin pages and the CLI as before.
- A web edit changes a file that is also in git: the working copy is ahead of the repository until committed. The page says so after each change.
- Sessions are in memory (ADR-0025); a restart signs everyone out, and no edit is half-applied.
- A full CSRF-token story for the older routes remains #234; this ADR's token covers the admin forms only.

## Amendment (#303, #305, #304): enrollment screens and a real sign-out

- **Enrollment in the admin area:** `/admin/invitations` (list, a form to mint, a button to withdraw an unused one) and `/admin/clients` (the enrolled clients, last renewed, expiry, a button to revoke). Shown only where enrollment is on (ADR-0028). They follow every rule above: session, `Origin`, form token, a reason, and a `decisions` record with the `sub` written before the change (`mint-invitation`, `withdraw-invitation`, `revoke-client`). A change that cannot be recorded is undone (a minted invitation is withdrawn again).
- **The secret is shown once,** in the answer to the POST that minted it (`Cache-Control: no-store`). No page shows it again, and the `decisions` record names the invitation by its id, never its secret.
- **Who:** still the one admin group. Separate roles are #318.
- **Sign-out ends the provider's session too.** The session keeps the ID token it was opened with. `POST /sso/logout` removes the session on the server, clears the cookie, and, when discovery names an `end_session_endpoint`, redirects there with `id_token_hint` and `post_logout_redirect_uri=<site>/signed-out` (which must be registered with the provider). Without such an endpoint it goes to `/signed-out` as before.

## Amendment (#387): fetch and vet a version the server has not seen

- **The case:** the explain page for a version with no record said "it has not been asked for yet", and the only way to change that was a client install. An administrator who wants to know what the server would decide, ahead of an install, can now press **Fetch and vet** (`POST /admin/fetch`, with a reason).
- **It is a first fetch, not a new path.** The server asks its own gate for the artifact, as a package manager does: the same upstream fetch, integrity check, scan, policy judgment and record. Nothing is written by the web handler itself, so the version lands in whatever state the gate gives a first fetch (held, normally). It is not released by being fetched here; releasing stays the separate, reasoned action above. The fetch is not a download for any user, so the `downloads` table is not written.
- **Rules as above:** session, `Origin`, form token, a reason, and a `decisions` record (`fetch`, then `failed` if the gate kept no record) with the `sub` written before the fetch. A page that is stale because the version has a record by now gets a 409 and nothing is fetched.
- **Scope:** cargo and npm only, where the artifact path follows from name and version, and only plain names and versions (no `..`, no extra path segments). PyPI (which needs the project page to find a file) and Go (its own routes) are tracked in a follow-up issue.
- **Amends ADR-0008:** the data plane stays `GET`/`HEAD` only and gains no route. The admin handler calls the gate in process with a `GET`, a seam the server hands the admin (`Fetcher`); `sluis dev` has no admin and so no fetch button.
