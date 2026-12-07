# 0009: `sluis mcp`: a local, read-only regeneration advisor for coding agents

**Status:** Accepted · **Date:** 2026-09-26

## Context

Generating a small, owned implementation is often cheaper than trusting an external maintainer forever. sqlite-rs replaced a 50,000-line dependency with 180 vendored lines that cover the two system calls it actually used. Deciding *where* that pays off needs two kinds of knowledge that live in different places:

- **The risk side**, which sluis has: every dependency's advisory and malware history, project health, install-time code, size, release frequency, transitive weight, and how many projects and builds use it.
- **The code side**, which a coding agent (Claude Code, opencode) has: which functions of a dependency a project actually calls.

A dependency with a small used surface, a high risk and a large transitive tree is a candidate for regeneration. Neither side can see that alone.

A project's dependency list is also sensitive: it reveals the technology stack, including internal package names. ADR-0007 keeps exactly that list away from third parties.

## Decision

**`sluis mcp` is an MCP server in layer 3**, started by the coding agent over stdio on the developer's machine.

- **Local and read-only.** It reads the project's lockfiles and asks the server for the facts through the local proxy, a read on the data plane (amendment in ADR-0030, 2026-12-07). It changes nothing: no policy, no cache, no configuration.
- **What it offers:** the dependency graph of a project with transitive weight; per component the facts behind its risk score; which other projects and builds use it (where the downstream knows); and a ranked list of candidates with the reasons.
- **What it leaves to the agent:** reading the code to measure the used surface, proposing the replacement, and opening a **regeneration ticket with an AAE evidence requirement**: tests that show the generated code behaves like the part of the dependency it replaces, as the transition factory in the position paper requires.

**Data classification.** Whatever `sluis mcp` returns ends up in the agent's model context. The exposure follows the AI tiers of the position paper:

- for public and open-source projects, any model the organization allows;
- for internal projects, the dependency list may reach only models the organization's data rules allow for internal material;
- for sensitive projects, only a self-hosted model.

`sluis mcp` takes the project's classification from its configuration and, above the public tier, returns only what the classification permits (for example facts without internal package names).

## Consequences

- The risk score gets a decision it drives: which dependencies to regenerate.
- `sluis mcp` adds no new attack surface to the server and no write path anywhere.
- The regeneration advice is as current as the server's own data; it needs the local proxy and the server, and says so when it has neither.
