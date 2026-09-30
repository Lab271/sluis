# 0014: Python: a fixed loopback index URL in `uv.lock`; no TLS interception

**Status:** Accepted · **Date:** 2026-09-30 · **Issue:** #106

## Context

For cargo and npm the lockfile stays canonical while the client goes through sluis (spec 001 Req 1): cargo's `config.json` points `dl` back at the downstream, and npm's `replace-registry-host` routes `registry.npmjs.org` tarball URLs to the configured registry. PyPI has no such mechanism. Spike 004 (finding 1) tried every uv and pip setting:

- File URLs are absolute and on a second host (`files.pythonhosted.org`), so without rewriting clients download straight from it and skip the gate.
- With rewriting, `uv.lock` records the proxy as registry and in every file URL. No index setting avoids that.
- `uv sync --frozen` ignores the index and downloads from the lockfile's URLs; a canonical lockfile therefore **bypasses sluis entirely** (0 proxy requests in the spike).
- `pylock.toml` (PEP 751) records absolute `files.pythonhosted.org` URLs that pip fetches directly.
- A hash-pinned `requirements.txt` records names, versions and hashes but no URLs, and goes through the index.

The two ways out are a fixed sluis URL in the lockfile, or `HTTPS_PROXY`-style interception that leaves URLs alone.

## Decision

**Python goes through a fixed, documented index URL, and the lockfile records it.** `sluis setup` configures uv and pip with `http://127.0.0.1:7271/pypi/simple` (the `sluis dev` and `sluis proxy` default port), and file URLs in the simple pages are rewritten to `http://127.0.0.1:7271/pypi/files/…`. No TLS interception.

1. **The URL is stable wherever sluis runs.** The downstream is on loopback on the same default port on a laptop, in `sluis dev`, and in every CI job (`sluis ci`) (spec 001). A `uv.lock` written on one of them installs on the others.
2. **Fail closed without sluis.** On a machine with no sluis, `uv sync` from such a lockfile fails with "connection refused". It never falls back to pypi.org, which is the behaviour sluis wants everywhere else.
3. **`--frozen` goes through the gate.** Because the lockfile's file URLs point at sluis, `uv sync --frozen` fetches through it. A canonical lockfile would not (see Context).
4. **The port is part of a Python project's lockfile.** `sluis setup` warns when `--port` is not the default and a `uv.lock` is committed.
5. **The audit judges by name, version and file hash, not by URL.** `sluis audit` (spec 001 Req 10, ADR-0007) reads a `uv.lock` with sluis URLs, a canonical one, and a hash-pinned `requirements.txt` the same way, so CI stays protected when a dependency bot (which runs without sluis) rewrites URLs back to pypi.org.
6. **The portable form is the hash-pinned `requirements.txt`** (`uv export --format requirements-txt`, `pip-compile --generate-hashes`), for builds that run outside sluis, such as a container build. It carries no URLs, so it needs no rewriting either way.
7. **`pylock.toml` can't be gated by pip.** pip fetches its absolute URLs directly. It is audited like the others, and `sluis setup` does not claim to gate it; pip users get the hash-pinned requirements route.

### Rejected: TLS interception (`HTTPS_PROXY` with a local CA)

It would keep canonical URLs, but sluis would terminate TLS for pypi.org and files.pythonhosted.org with its own CA, which must be trusted by uv and pip (untested: `SSL_CERT_FILE`, `--native-tls`, `PIP_CERT`). That needs certificate generation beyond ADR-0001's dependency set, a CA private key on every machine that can impersonate any site for any tool that trusts it, and a trust-store change `sluis setup` would have to make and `--undo` would have to revert. A fixed URL costs a documented limitation; the CA costs a larger attack surface in a tool whose job is to reduce it.

**Revisit if** a spike shows a per-process trust path (no system trust store) that uv and pip both honour, *and* a lockfile that must stay canonical becomes a blocker for adoption.

## Consequences

- **Spec 001 Req 1** gets an explicit Python exception to "no downstream address in lockfiles", with the reason and this ADR.
- **Lockfile churn is possible.** A project that mixes machines with and without sluis sees `uv.lock` URL diffs. The audit accepts both forms; the hash-pinned export avoids the churn.
- **E5 stories** stay as planned (PEP 503/691, PEP 658/714, file URL rewriting, `upload-time` delay, sdist and `.pth` detection, `sluis setup`), and gain: a documented fixed URL, the `--port` warning, audit of the three Python lockfile forms by name, version and hash, and a test that `uv sync --frozen` from a sluis-written lockfile goes through the gate.
- **E4 is unaffected.** The baseline, recall and snapshot work against the generic model (ADR-0010); Python adds an adapter and no format change. ADR-0013's snapshot lists what the gate knows per ecosystem, which covers it.
- `sluis setup` sets `UV_PYTHON_DOWNLOADS=never` and `PIP_DISABLE_PIP_VERSION_CHECK=1` (spike 004, finding 12), unchanged by this decision.
