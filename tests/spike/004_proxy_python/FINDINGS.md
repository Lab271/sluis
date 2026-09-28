# Spike 004: findings

Issue #43 · run on 2026-09-28 · uv 0.12.17, pip 26.2.1, CPython 3.14.7, macOS · rustls 0.23.45 (ring), webpki-roots 1.0.9

## Result

uv and pip both work through a local pass-through proxy. The proxy serves `/simple/<name>/` from pypi.org and `/files/packages/…` from files.pythonhosted.org, and it rewrites the absolute file URLs in the project pages to its own `/files/` route. `make demo` runs `uv lock`, `uv sync --locked`, `uv export` and then `pip install -r requirements.txt --require-hashes` in a fresh venv. Every index request, metadata file and wheel shows up in the log. Nothing goes around the proxy: the demo points `HTTPS_PROXY` at the spike too, so any other HTTPS connection would be logged and refused, and none was. With the proxy stopped, `make demo` stops at its probe, and the same uv and pip commands fail with "Connection refused" or "No matching distribution". Neither falls back to PyPI.

**The most important result is the opposite of spike 002: for Python, rewriting is required, and it puts the proxy's address into `uv.lock`. There is no index setting that avoids this** (finding 1). The portable forms are hash-pinned `requirements.txt`, or an `HTTPS_PROXY`-style interception that leaves URLs alone.

## Findings

1. **Lockfile portability: no uv or pip index setting keeps the lockfile canonical while going through the proxy.** File URLs are absolute and on a second host, so without rewriting clients download straight from files.pythonhosted.org. With rewriting, `uv.lock` records the proxy both as the registry and in every file URL:

   ```toml
   source = { registry = "http://127.0.0.1:7274/simple" }
   wheels = [{ url = "http://127.0.0.1:7274/files/packages/cb/b1/…/iniconfig-2.3.0-py3-none-any.whl", hash = "sha256:f631…", size = 7484, upload-time = "…" }]
   ```

   Each option, tried against a lockfile first written directly from pypi.org:

   | Option | Lockfile keeps pypi.org? | Goes through the proxy? |
   |---|---|---|
   | `UV_DEFAULT_INDEX` / `--default-index` = proxy (and the deprecated `UV_INDEX_URL`) | no, the proxy is recorded | yes |
   | `[[tool.uv.index]]` in `pyproject.toml` = proxy | no, same as above; `pyproject.toml` changes too | yes |
   | a mirror setting for package indexes | there isn't one; uv only has mirrors for Python downloads | – |
   | pypi.org lockfile + `uv sync --frozen`, default index = proxy | yes | **no: 0 proxy requests.** uv downloads from the lockfile's URLs and ignores the index |
   | pypi.org lockfile + `uv sync --locked`, default index = proxy | yes | no: "the lockfile needs to be updated" |
   | pypi.org lockfile + `HTTPS_PROXY` = proxy | yes | **yes, as CONNECT tunnels**: uv sent `CONNECT files.pythonhosted.org:443` and failed closed when refused |
   | hash-pinned `requirements.txt` (`uv export`, `pip-compile --generate-hashes`) + `PIP_INDEX_URL` = proxy | yes: names, versions and hashes, no URLs | yes |
   | `pylock.toml` (PEP 751, from `uv export`) + `pip install -r pylock.toml`, index = proxy | yes | **no**: it records absolute `files.pythonhosted.org` URLs, and pip goes straight to them (seen as a CONNECT through `HTTPS_PROXY`; without it, a direct download) |

   So the choice is between two options:
   - **(a)** Accept a proxy URL in `uv.lock`, and make it the same on every machine (for example a fixed `http://127.0.0.1:7271/pypi/simple`). It then only works where sluis runs.
   - **(b)** Serve Python through an `HTTPS_PROXY`/CONNECT mode. This keeps the canonical URLs, but sluis has to terminate TLS for pypi.org and files.pythonhosted.org with its own local CA. That CA must be trusted by uv and pip (untested here), and it needs certificate generation, which goes beyond ADR-0001's dependency set.

   Hash-pinned `requirements.txt` is portable today with either option.

2. **Both clients ask for JSON (PEP 691); sluis can serve JSON only.** pip sends `Accept: application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html; q=0.1, text/html; q=0.01`, and uv's requests were all served JSON. Only `curl` (no `Accept`) got HTML. One byte replacement of `https://files.pythonhosted.org/` works for both formats (unit tests for each). HTML support matters only for older pip versions and other tools.

3. **Project names arrive normalized, and PyPI redirects anything else.** `/simple/IniConfig/` and `/simple/iniconfig` (no slash) get a 301 from PyPI, which would send the client to an absolute pypi.org URL. The spike normalizes the name itself (PEP 503: lower case, runs of `-_.` become `-`), refuses anything that isn't a PEP 508 name, and never forwards a redirect.

4. **uv fetches PEP 658 `.metadata` files; pip does when it resolves without hashes.** uv requested `…/iniconfig-2.3.0-py3-none-any.whl.metadata` before any wheel. With `--require-hashes`, pip went straight to the wheels. Clients derive the metadata URL by appending `.metadata` to the file URL, so rewriting the file URL is enough; the page needs no separate rewrite. Each file lists `core-metadata: {sha256: …}` and, per PEP 714, the old `data-dist-info-metadata` key with the same value. The gate can verify the metadata file too, and must quarantine it with the distribution, because it reveals dependencies to the resolver. Whether uv itself checks that hash wasn't tested. Coverage is incomplete: 19 of 48 files for `six`, 580 of 1,530 for `setuptools`. For the rest, clients fall back to the whole wheel (the spike doesn't forward `Range`).

5. **`upload-time` is present on every file, including the oldest.** The probe (`make probe`) covered `six`, `setuptools`, `pytz`, `simplejson`, `django`, `requests`, `urllib3` and `numpy`: 9,638 files back to 2005-08-19, and none lacked `upload-time`. Unlike cargo's `pubtime` (spike 003), the delay rule needs no fallback for PyPI. uv also copies `upload-time` into `uv.lock`.

6. **Install-time code is visible in two places, and only one of them is metadata:**
   - **sdists** run their build backend on install. They're recognizable from the filename alone (`.tar.gz`/`.zip` versus `.whl`) on the project page. `uv sync --no-build` and `pip install --only-binary :all:` both refused `docopt==0.6.2`, which has only an sdist. So the gate can enforce "wheels only" by leaving sdists off the pages it serves, without any client setting.
   - **`.pth` files** in wheels run at every interpreter start. They are *not* in `METADATA`, so the PEP 658 file doesn't show them. They are visible in the wheel's zip central directory and in its `*.dist-info/RECORD`. The setuptools 80.9.0 wheel (fetched through the proxy) carries a top-level `distutils-precedence.pth` that starts `import os; …`. Note that vendored packages bring their own `RECORD`s, and only the top-level `<name>-<version>.dist-info/RECORD` counts. The gate has to read the wheel's zip directory, which is enough without unpacking.

7. **Provenance (PEP 740) is a usable gate input, but it's rare.** The `provenance` URL points to `pypi.org/integrity/<name>/<version>/<file>/provenance`, *not* files.pythonhosted.org, so the spike doesn't rewrite or route it. The record names the trusted publisher (`{"kind": "GitHub", "repository": "pytest-dev/iniconfig", "workflow": "test.yml", "environment": "pypi-upload"}`) and carries a Sigstore bundle (`envelope` with statement and signature, plus `verification_material` with certificate and transparency log entries). Without provenance the URL is missing from the page (or 404s). Coverage is low: 0 of 1,530 files for setuptools, 1,062 of 4,232 for numpy. It works as a positive signal ("published from the expected repository"), not a requirement.

8. **`project-status` (PEP 792)** was `{"status": "active"}` for every project probed. The PEP's other values (`archived`, `quarantined`, `deprecated`) didn't occur. `quarantined` is PyPI's own malware response, so the gate should treat it as a block. Whether a quarantined project still serves its files wasn't tested.

9. **Yanked files carry a reason**, for example `"yanked": "Yanked due to conflicts with CVE-2024-35195 mitigation"` (requests) and `"Backward compatibility bug"` (numpy: 72 of 4,232 files). `false` means not yanked. PEP 592 semantics (skipped unless pinned exactly) are the client's job. For the gate it's a useful fact, close to a recall signal.

10. **Conditional requests pass through, per representation.** `If-None-Match` with the upstream `ETag` gets 304 for JSON. The same tag with `Accept: text/html` gets a full 200, because PyPI sends `Vary: Accept` and the tag is per format. Once sluis changes page bytes (rewriting is already a change), it should compute its own `ETag` per format, as spike 002 finding 7 already says for npm.

11. **Compression:** PyPI gzips project pages (`packaging`: 58 KB, or 15 KB gzipped). Files are served as-is (`binary/octet-stream`, with `ETag` and `Last-Modified`, no `Content-Encoding`). The spike asks upstream for `identity`, and clients accept uncompressed answers. Big projects make this matter: `numpy`'s page lists 4,232 files.

12. **What calls home.** This was measured by pointing `HTTPS_PROXY` at the spike, which logs and refuses every `CONNECT`:
    - `uv lock`/`uv sync` made no other connections when a local Python was present.
    - `uv python list` made none.
    - `uv python install` went to **`releases.astral.sh`** and **`github.com`**, so `sluis setup` should set `UV_PYTHON_DOWNLOADS=never`, or sluis should mirror Python builds later.
    - pip's self-version check requests **`/simple/pip/` through the configured index**, not pypi.org directly. That's harmless, but visible in the log and in the gate. The demo turns it off with `PIP_DISABLE_PIP_VERSION_CHECK=1`.

13. **What pip sends:** a `User-Agent` with a JSON blob (`{"installer":{"name":"pip","version":"26.2.1"},"python":"3.14.7","ci":null,"cpu":"arm64","distro":…,"openssl_version":…}`). It's useful for the audit log, but it reports the platform and a `ci` flag to whoever runs the index. sluis shouldn't pass it upstream. The spike sends its own.

## What the spike doesn't do (by design)

- No cache, no policy, no verification of its own: uv and pip check `hashes.sha256` themselves.
- No `Range`, no keep-alive, and no CONNECT: tunnels are refused, only so they show up in the log.
- The Simple API root (`/simple/`, every project name on PyPI) isn't served, and neither is the legacy file layout (`packages/source/…`). Neither client asked for them.
- Provenance is fetched by hand here, not through the proxy.
- `uv pip`, poetry, pdm and hatch weren't tested, and neither were private or extra indexes.

## Suggested changes

- **Spec 001, Req 1:** for PyPI, file URLs on files.pythonhosted.org SHALL be rewritten to the downstream layer, because clients bypass the index otherwise. This is the opposite of npm (spike 002). Record the lockfile consequence explicitly.
- **ADR (new), before E5:** decide option (a) or (b) from finding 1. Option (a) needs a stable, documented sluis index URL for `uv.lock`. Option (b) needs a spike on TLS interception (a local CA, `SSL_CERT_FILE` or `--native-tls` for uv, `PIP_CERT` for pip) and a decision on the dependency it adds (ADR-0001).
- **E5 (Python, M3):** serve JSON only. Normalize names instead of redirecting. Rewrite file URLs. Route `.metadata` with its distribution and verify it against `core-metadata`. Set `UV_PYTHON_DOWNLOADS=never` and `PIP_DISABLE_PIP_VERSION_CHECK=1` in `sluis setup`. Compute our own `ETag` per format.
- **Spec 002, Req 4 and E4:** the Python delay rule reads `upload-time`, which is always present, so there is no fallback. `project-status: quarantined` blocks. `yanked` with a reason is a fact for the gate.
- **E4 gates:**
  - "no install-time code" becomes two rules: sdists are dropped from served pages, read from filenames, and `.pth` files are detected in the wheel's zip directory, read from the bytes, not from metadata.
  - Provenance is an optional positive fact: publisher repository and workflow.
