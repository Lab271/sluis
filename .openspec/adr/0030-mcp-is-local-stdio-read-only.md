# 0030: `sluis mcp` is local, stdio and read-only

**Status:** Accepted · **Date:** 2026-12-05 · **Amends:** 0009 · **Amended:** 2026-12-07 (the facts come from the server, through the local proxy)

## Context

ADR-0009 describes an advisor that tells a coding agent which dependencies to regenerate rather than keep. It does not say how the agent reaches sluis, and that decides the authentication, the attack surface and what leaves the machine. Epic E12 (#384) builds it.

## Decision

- **Local, over stdio.** The user's own MCP client starts `sluis mcp` as a child process. It listens on no port and nothing remote reaches it.
- **No authentication of its own.** Access is the OS user's access to sluis's local state. A machine that is not enrolled has no certificate, snapshot or audit log; the tool answers "run `sluis login`". A logged-in local proxy means the data is there.
- **Sources:** the project's lockfiles for the graph, and the sluis server for every fact, asked through the local proxy on 7271 with its per-user token (amendment below).
- **No call to the server's control plane.** A revoked machine gets nothing new through MCP.
- **Read-only.** No tool recalls, allows or writes. The agent creates regeneration tickets with its own tools.
- **Structured output.** Upstream free text (descriptions, advisory summaries) is returned quoted or left out, so a package cannot instruct the agent.

## Consequences

- No new credential, port or TLS surface to run or review.
- The answer still goes to whichever model the client uses, and a dependency list reveals a technology stack. ADR-0009's data classification covers the tool outputs, and a project can switch MCP off.
- Nothing is shared between users: each answers from their own machine's view.

## Amendment: the facts come from the server, through the local proxy (2026-12-07)

The first build answered from files on the laptop and read advisories from the standalone `sluis audit` database. A laptop holds neither the records nor the advisory data: the server holds the book of records (state, reason, advisories, first seen), its advisory data and the `downloads` table, and a client only holds the signed list of what is withdrawn (ADR-0013). So a blocked artifact showed risk 0 and "no advisory data on this machine".

- `sluis mcp` asks `GET /-/sluis/review` (ADR-0008, a read on the data plane) for the registry components of the lockfiles, 25 at a time, and reports per component the server's state, its reason (one quoted line, at most 160 characters), the advisories that apply now and how many users were served it.
- It asks the **local proxy** on loopback, behind the per-user token. The proxy relays the read to the gate over its own mTLS link, so `sluis mcp` holds no certificate, knows no server address and opens no connection off the machine. The proxy relays that one path and nothing else new.
- If the proxy is not running, or the server cannot be reached, the tool answers with an error naming that. It never turns missing facts into a score of 0.
- A revoked machine's proxy is refused by the server, so it gets nothing new: the property the "no control plane" rule was for still holds.
- The advisory database of `sluis audit --standalone` is no longer read.
