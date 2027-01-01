# 0030: `sluis mcp` is local, stdio and read-only

**Status:** Accepted · **Date:** 2026-12-05 · **Amends:** 0009 · **Amended:** 2027-01-01 (the local proxy asks for no token, #496)

## Context

ADR-0009 describes an advisor that tells a coding agent which dependencies to regenerate rather than keep. It does not say how the agent reaches sluis, and that decides the authentication, the attack surface and what leaves the machine. Epic E12 (#384) builds it.

## Decision

- **Local, over stdio.** The user's own MCP client starts `sluis mcp` as a child process. It listens on no port and nothing remote reaches it.
- **No authentication of its own.** Access is the OS user's access to sluis's local state. A machine that is not enrolled has no certificate, snapshot or audit log; the tool answers "run `sluis login`". A logged-in local proxy means the data is there.
- **Sources, in order:** the local files (lockfiles, the fact snapshot, the `served` and `decisions` logs), then the local proxy on 7271 for what the files lack.
- **No call to the server's control plane.** A revoked machine gets nothing new through MCP.
- **Read-only.** No tool recalls, allows or writes. The agent creates regeneration tickets with its own tools.
- **Structured output.** Upstream free text (descriptions, advisory summaries) is returned quoted or left out, so a package cannot instruct the agent.

## Consequences

- No new credential, port or TLS surface to run or review.
- The answer still goes to whichever model the client uses, and a dependency list reveals a technology stack. ADR-0009's data classification covers the tool outputs, and a project can switch MCP off.
- Nothing is shared between users: each answers from their own machine's view.

## Amendment (#423): the facts come from the server

The facts about a package (its state, the advisories that apply now, and the users it was served to) come from the server, not from the local advisory database. `sluis mcp` asks the local proxy on 7271 for the server's review (`/-/sluis/review`), and the proxy relays that route as it is. The local files still give the components; the advisory database is no longer read.

A fact that cannot be had (the proxy is not running, the answer is refused, or the server gives no review of a package) is unknown: `risk_score` is `null` and the reason is stated. It is never 0. Packages not from a public registry are not sent and are unknown.
