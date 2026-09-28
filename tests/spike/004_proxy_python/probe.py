#!/usr/bin/env python3
"""Spike 004 probe: what the PyPI JSON Simple API (PEP 691) carries per file.

Usage: python3 probe.py [project ...]   (standard library only; talks to pypi.org)

For each project: how many files, how many lack `upload-time` (the delay rule's
input), how many are yanked (and the first reason), how many link a PEP 740
provenance, the oldest upload, and the PEP 792 `project-status`.
"""

import json
import sys
import urllib.request

DEFAULT = ["six", "setuptools", "pytz", "simplejson", "django", "requests", "urllib3", "numpy"]
ACCEPT = "application/vnd.pypi.simple.v1+json"


def page(project: str) -> dict:
    req = urllib.request.Request(f"https://pypi.org/simple/{project}/", headers={"Accept": ACCEPT})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.load(resp)


def main(projects: list[str]) -> None:
    for project in projects:
        d = page(project)
        files = d["files"]
        missing = [f for f in files if not f.get("upload-time")]
        yanked = [f for f in files if f.get("yanked")]
        provenance = sum(1 for f in files if f.get("provenance"))
        metadata = sum(1 for f in files if f.get("core-metadata"))
        times = [f["upload-time"] for f in files if f.get("upload-time")]
        oldest = min(times)[:10] if times else "-"
        reason = f" first-yank={yanked[0]['yanked']!r}" if yanked else ""
        print(
            f"{d['name']:11} files={len(files):5} no-upload-time={len(missing):3} "
            f"yanked={len(yanked):3} provenance={provenance:4} core-metadata={metadata:5} "
            f"oldest={oldest} status={d.get('project-status')}{reason}"
        )


if __name__ == "__main__":
    main(sys.argv[1:] or DEFAULT)
