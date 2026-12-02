# 0029: The Clients screen is where enrollment is run: open tokens, expiry and expire, next to Served

**Status:** Accepted · **Date:** 2026-12-02 · **Amends:** 0027, 0028

## Context

0.45.0 shipped the invitation and client screens, and an administrator still could not do the plain job: sign in, mint a token, hand it over, and see who holds it. Three gaps:

- The local stack (`deploy/podman`) never turned enrollment on, so both screens answered "enrollment is off".
- Who holds a token that is not yet redeemed, until when, and how to expire it was on a second screen (Invitations), apart from the enrolled clients; the Clients screen showed only machines already enrolled.
- Admin sat first among the admin items, with Invitations and Clients after it, away from Served, the screen they belong with (what was served, and to whom).

## Decision

- **One screen for the lifecycle.** `/admin/clients` carries the mint form, then one table: a row per unredeemed invitation (state `invited`, the name it is for, when the token expires, who minted it, an **Expire** button that withdraws it with a reason) followed by a row per enrolled client (live or revoked, expiry, renewal, **Revoke**). Expire is the existing withdraw; a withdrawn token stops working at once (ADR-0028).
- **Invitations is not a menu item.** `/admin/invitations` stays as the full history (used, expired, withdrawn), linked from Clients.
- **Menu order:** Overview, Served, Clients, Query, Admin; Admin is last. Clients, Admin and the write forms keep ADR-0027's conditions (signed-in admin group, session token, Origin, reason, `decisions`).
- **The local stack turns enrollment on.** `deploy/podman/prepare.sh` makes the enrollment CA with `sluis server init-enroll` from the stack's root once, and `server.toml` names it. Writes on the web still need Okta sign-in (ADR-0025); the stack has none, so it shows the screens without the forms, and `sluis admin enroll` mints there.

## Consequences

- The admin's path is: Clients, Mint, copy or download, hand over; the table then shows the token until it is redeemed (it becomes a client row) or expires.
- A token is not shown again after the mint answer; the table shows its id, never the secret.
