# 0026: The vetting checks, one catalogue

**Status:** Accepted · **Date:** 2026-12-01 · **Issue:** #309 · **See also:** spec 004, `docs/policy.md`

## Context

What sluis checks before it serves a version is spread over spec 004 (the rules and their order), `docs/policy.md` (the keys) and ADR-0003, -0004, -0015 and -0017. No one place lists every check with the key that controls it, where it runs and who can change it. The web admin (#309) needs that list: it says what an administrator can change, and what only a policy commit can.

## Decision

This table is the catalogue. A new check adds a row here in the same change that adds the rule.

The baseline judges in this order, and the first rule that does not release a version decides (spec 004, Req 2). **Gate** is layer 2, on release and on every version in served metadata; **Audit** is `sluis audit` on a lockfile; **Rescan** is the recall when advisory data changes (Req 6).

| Check | Rule id | Policy key | Verdict | Runs in | Admin can change | Spec 004 |
|---|---|---|---|---|---|---|
| Internal namespace comes from its internal registry only | `dependency-confusion` | `[[internal]]` | Block | Gate, Audit | policy file only | Req 10 |
| Exclusion list | `excluded` | `[[exclude]]` | Block | Gate, Audit | `sluis admin`, web (#309) | Req 13 |
| Malware advisory (`MAL-`) | `malware` | none: always on | Block | Gate, Audit, Rescan | no | Req 5, 6 |
| CVE at or above a threshold | `advisory`, `advisories` | `cve_threshold` | Block | Gate, Audit, Rescan | policy file only | Req 5, 6 |
| No advisory data | `advisories` | none | Hold | Gate | no | Req 5 |
| PyPI sdist builds on install | `install-code` | `sdists` | Block | Gate | policy file only | Req 8 |
| PyPI wheel `.pth` runs at start | `install-code` | `pth_files` | Block | Gate | policy file only | Req 8 |
| Look-alike of a popular name | `typosquat` | `typosquat_distance`, `[[allow_name]]` | Hold | Gate, Audit | `[[allow_name]]` through #309; the distance by policy file | Req 7 |
| Minimum age (delay) | `delay` | `delay_days` | Hold | Gate, Audit | policy file only | Req 4 |
| Fix released early | `security-fix` | `[security_fixes]` | Release, shortens the delay | Gate, Audit | policy file only | Req 4 |

Checks around the baseline, outside its rule list:

| Check | Policy key | Runs in | Admin can change | Spec |
|---|---|---|---|---|
| Kill switch: stop fetching from an upstream | `[[cut]]` | Gate | policy file, or `sluis server reload` | 004 Req 11, 12 |
| Source outside any registry (git, path) | `[[allow_source]]` | Audit | `[[allow_source]]` through #309 | 003 |
| Withdrawn (yanked) version in a lockfile | `on_yanked` | Audit | policy file only | 003 |
| Artifact hash against the record | none | Gate, `sluis server verify` | no | 002 |
| An administrator's recall, block or release of one version | none: a record state | Gate | `sluis server recall\|block\|release`, web (#309) | 002 |

"Policy file only" means a policy change that goes through git review. #309 does not add web controls for those: they change the risk of every package at once, not one named package. A web control for one is a later decision with its own ADR amendment.

## Consequences

- The rule ids and their order live in `policy/baseline.rs::RULES`; this table must follow it. A test that compares the two is worth adding when a rule is added next (not done here).
- The planned rules (#191 to #197, #204) get a row when they are built, with the facts they read.
- An administrator reading a refusal can find its rule id here and see which key or record action lifts it.
