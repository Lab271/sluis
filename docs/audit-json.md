# `sluis audit --format json`

One JSON object and a newline, on standard output. The exit code is the same
as for text output: 0 passed, 1 a finding fails the policy, 2 the audit
couldn't run (then nothing is printed to standard output, and the reason is on
standard error).

```json
{
  "schema": 1,
  "result": "fail",
  "packages": 214,
  "lockfiles": 2,
  "policy": { "delay_days": 3 },
  "findings": [
    {
      "rule": "delay",
      "registry": "cargo",
      "package": "cfg-if",
      "version": "1.0.0",
      "fails": true,
      "detail": "published 1h ago; the policy delay is 3d",
      "advice": "pin the previous version, or wait until the delay has passed"
    }
  ]
}
```

| Field | Meaning |
|---|---|
| `schema` | The schema version, `1`. A change that removes or renames a field raises it. |
| `result` | `"ok"` if no finding has `fails: true`, else `"fail"`. |
| `packages` | Distinct registry, name and version across all lockfiles. |
| `lockfiles` | How many lockfiles were read. |
| `policy.delay_days` | The delay in force. |
| `findings` | Every finding, failing or not, **sorted** by package, version, registry and rule, so two runs over the same input print the same bytes. |

## A finding

| Field | Meaning |
|---|---|
| `rule` | Which check: see below. |
| `registry` | `"cargo"` or `"npm"`. |
| `package`, `version` | What was locked. |
| `fails` | Whether it fails the audit under the policy. |
| `detail` | What was found, in one sentence. |
| `advice` | What to do about it. |

Rules:

| `rule` | Fails when |
|---|---|
| `source` | A package comes from outside the registry (cargo `git+` or path, npm git or `file:`) and the policy has no `[[allow_source]]` for it. |
| `excluded` | The package and version are on the policy's `[[exclude]]` list. |
| `malware` | OSV has a `MAL-` advisory for it. Always. |
| `advisory` | OSV has another advisory at or above `cve_threshold`; otherwise it is reported with `fails: false`. With a threshold set, an advisory of unknown severity fails; with none, it is reported. |
| `delay` | It was published less than `delay_days` ago. |
| `hash` | The lockfile's hash differs from the registry's. |
| `missing` | The registry has no package by that name. |
| `no-lock-hash` | A registry entry has no hash in the lockfile, so nothing can be cross-checked. |
| `yanked` | The registry yanked it, or no longer lists it, and the policy says `on_yanked = "fail"`. |
| `no-publish-time`, `no-registry-hash`, `not-checked` | Never: the registry gave no publish time or hash, or the package is from a registry the audit doesn't ask. Reported so nothing is skipped silently. |

Withdrawn OSV advisories are dropped, not reported.

## What each mode sends

Online (the default), the audit sends every locked registry name and version
to api.osv.dev, and asks the registries about each package. With `--offline`
it reads the bulk data fetched earlier by `sluis audit update-db`, and sends
nothing to OSV; it still asks the registries for publish times and hashes.
