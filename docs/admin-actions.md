# Where each admin action runs

`sluis server release|recall|block|verify|rescan` act on the book of the
machine they run on. They do not reach a deployed server from a laptop: the
output of `release|recall|block` names the book it acted on (the state
directory, or the bucket when `blob-store` is set), and on a client machine
(enrolled with `sluis login`, no `server.toml`) they refuse.

| Action | Dashboard (`/admin`) | On the server host | In `sluis dev` |
|---|---|---|---|
| Release, recall, block a version | Yes: the normal path (ADR-0027) | `podman exec … /sluis server release\|recall\|block PURL`: break-glass, logged to the decisions spool (ADR-0023) | `sluis server release\|recall\|block PURL` |
| Change policy rules | Yes | Edit `sluis-policy.toml`, `sluis server check`, `sluis server reload` | Same |
| Fetch and vet a version the server has not seen | Yes, on its explain page: cargo and npm (ADR-0027) | Not applicable; `sluis preflight` shows what would block, read-only | Not applicable |
| Verify or rescan records | No | `sluis server verify\|rescan` | Same |
| From a client laptop | Yes | Not applicable | Not applicable |

The web writes the policy only where the server can create files in the
policy's directory (a `:ro` mount makes the Rules page read-only; see
`docs/web.md`).

A remote admin API for the CLI is not built on purpose; the web is the remote
write path (ADR-0027), and roles are tracked in #318.
