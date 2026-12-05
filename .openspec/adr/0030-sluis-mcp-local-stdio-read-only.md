# 0030: `sluis mcp` is local, stdio and read-only

**Status:** Accepted · **Date:** 2026-12-05

## Context

ADR-0009 decides that sluis advises coding agents which dependencies to regenerate, and how to classify what that exposes. This ADR fixes how the server is reached and what it may do (#384).

## Decision

- **Local, stdio.** The user's own MCP client spawns `sluis mcp` as a child process and speaks JSON-RPC over its stdin and stdout, one message per line. It listens on no port. Access is the OS user's access to sluis's local state.
- **No auth of its own.** A machine that is not enrolled has no certificate; every tool then answers "run `sluis login`".
- **Read-only, no network.** It reads the project's lockfiles and the local advisory data, and calls nothing: not the server's control plane (a revoked machine gets nothing new), not the proxy. Its code declares the `Fs` effect only, and every tool carries `readOnlyHint`. Regeneration tickets are returned as text; the agent creates them with its own tools.
- **Tools:** `dependency_graph`, `regeneration_candidates`, `regeneration_ticket`.
- **Output is structured.** Advisory ids and severities, counts and flags. Upstream free text (advisory summaries, descriptions) is dropped, and a name or version that is not a plain identifier is withheld, so a package cannot inject instructions into the agent.
- **Classification** (ADR-0009) comes from `sluis-mcp.toml` in the project: `classification = "off" | "public" | "internal" | "sensitive"`. `internal` is the default and omits components from outside the public registries; `off`, `sensitive` and an unreadable value switch the tools off, because sluis cannot tell which model asks.

## Consequences

- Facts E10 has not delivered (Scorecard, install-time code, size, release frequency, usage count) are listed per component as not yet available, and join the output when they land.
- Edges, and so transitive weight, come from `Cargo.lock` and `package-lock.json`; other lockfiles give a flat list and the output says so.
- The advisory history needs `sluis audit update-db` data on the machine; without it the output says "unavailable" instead of claiming none.
