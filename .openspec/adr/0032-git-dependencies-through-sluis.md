# 0032: Git dependencies go through sluis: a bare mirror served over git smart-HTTP, an owner allow-list, commit pins only

**Status:** Accepted · **Date:** 2026-12-05 · **Amends:** 0009

## Context

A cargo `git+` dependency (db-core, the mvl crates) never touches a registry, so it bypasses sluis: no record, no quarantine, no log. Today only `[[allow_source]]` (the audit's name-and-source allowlist) acknowledges it, and the gate does not see it at all. The aim is to make these dependencies visible and controllable without breaking the lockfile.

## Decision

- **Mechanism.** The server serves git smart-HTTP from a bare mirror of each allowed repository. `sluis setup` writes the cargo `[source]` replacement that points `git+https://github.com/...` at it. The lockfile stays portable: it still names GitHub and the commit, so a machine without sluis builds as before.
- **Trust model.** A short owner allow-list (for example `mvl-lang`, `t-rust-db`, `Lab271`) is served without a prompt. An unknown repository goes to quarantine and needs a release. A deny-list covers exceptions. It is not default-allow.
- **Commit pins only.** Only a commit hash is accepted. A branch or tag is resolved once, the commit recorded, and the ref never trusted afterwards.
- **URL normalisation.** Case, a trailing `.git`, a trailing slash and redirects are normalised before the allow-list is consulted, so a variant spelling cannot bypass it.
- **Unknown and denied owners are not cloned.** The gate answers `403` before it contacts the host, so a repository that is not allowed is never fetched into the mirror; a quarantined repository is recorded as pending and released per repository by an `[[allow_git]]` entry that names it (#456).
- **The one `POST`.** A fetch needs `POST …/git-upload-pack`, which ADR-0008 now allows on that one path.
- **Malware scan.** After a sync that moves the head, the tree (`git archive`) goes to `clamd` as registry artifacts do: a detection blocks the repository for good, no answer holds the fetch back (#457).
- **Logging.** A denied or pending attempt is logged as `class=security`.
- **Known gaps, stated.** A git commit has no upload time, so the delay (cooldown) cannot apply. OSV covers few git sources, so advisory checks will mostly find nothing.
- **Scope of v1.** Public repositories and cargo only. Private repositories (token, scope, rotation, who may download) are a separate feature; npm and pip git URLs come later.

## Worked example

`sluis sbom check` on this repository's SBOM listed five failures. Three are git dependencies: `db-core` and the `mvl*` crates (owners `t-rust-db` and `mvl-lang`), which no registry serves. Under v1 they come through the mirror: both owners are on the allow-list, so they are served without a prompt, the lockfile keeps naming GitHub and the pinned commit, and they get records, logs and `class=security` events like any package. A repository from an unlisted owner would be quarantined until released. A fourth, `sluis-core`, is a workspace member: it needs no mirror, and #391 fixes it (`sbom check --lockfile`). Private repositories stay out of v1 and are not needed for these.

## Open question: egress

Whether the host's nftables rules restrict outbound traffic by destination is not in this repository (the rules live with the host and deployment configuration: the `stackit/` directory and the host-protection script, neither of which is in this checkout). It must be checked on the host before this ADR is accepted. If egress is not restricted by destination, the mirror is a visibility control, not an enforcement one: a build can still reach GitHub directly. The ADR's claim "controllable" holds only where egress is closed.

## Consequences

- Git dependencies appear in the same records, quarantine and logs as registry packages.
- Sluis stores and serves mirrors, with the disk and fetch-time cost that implies.
- The delay and advisory protections are weaker for git sources than for registry packages; the allow-list carries the trust.
