#!/usr/bin/env python3
"""Assemble the mdBook source for the GitHub Pages site into target/site-src.

The site is the README (home), docs/, and .openspec/ (vision, plan, ADRs,
specs), plus the changelog. Files stay where they are in the repo; this copies
them into one tree, renames .openspec to openspec (mdBook skips dot-directories),
and rewrites relative links: between site pages they stay relative, and
anything else (source files, scripts, packaging) becomes a link to GitHub.
Then `mdbook build` renders it (see `make site`).
"""
import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "target" / "site-src"
GH = "https://github.com/Lab271/sluis"

def new_path(rel: Path):
    """Where a repo file lands in the site tree, or None if it is not on the site."""
    s = rel.as_posix()
    if s == "README.md":
        return Path("index.md")
    if s == "CHANGELOG.md":
        return Path("changelog.md")
    if s.startswith("docs/") and rel.suffix in (".md", ".svg"):
        return rel
    if s.startswith(".openspec/") and rel.suffix == ".md":
        return Path("openspec") / rel.relative_to(".openspec")
    return None

LINK = re.compile(r"(\]\()([^)\s]+)(\))")

def rewrite(text: str, src_rel: Path) -> str:
    src_new = new_path(src_rel)
    def sub(m):
        target = m.group(2)
        if re.match(r"^([a-z]+:|#|/)", target):
            return m.group(0)
        path, _, frag = target.partition("#")
        if not path:
            return m.group(0)
        abs_t = (ROOT / src_rel.parent / path).resolve()
        try:
            rel_t = abs_t.relative_to(ROOT)
        except ValueError:
            return m.group(0)
        if not abs_t.exists():
            return m.group(0)
        dest = new_path(rel_t)
        if dest is not None:
            r = Path(__import__("os").path.relpath(dest, src_new.parent)).as_posix()
        else:
            kind = "tree" if abs_t.is_dir() else "blob"
            r = f"{GH}/{kind}/main/{rel_t.as_posix()}"
        return f"{m.group(1)}{r}{'#' + frag if frag else ''}{m.group(3)}"
    return LINK.sub(sub, text)

def title(p: Path) -> str:
    for line in p.read_text().splitlines():
        if line.startswith("# "):
            return line[2:].strip().replace("`", "")
    return p.stem

def main():
    if OUT.exists():
        shutil.rmtree(OUT)
    for f in sorted(ROOT.rglob("*")):
        if not f.is_file():
            continue
        rel = f.relative_to(ROOT)
        if rel.parts[0] in ("target", ".git") or (rel.parts[0] != ".openspec" and any(x.startswith(".") for x in rel.parts)):
            continue
        dest = new_path(rel)
        if dest is None:
            continue
        (OUT / dest).parent.mkdir(parents=True, exist_ok=True)
        if f.suffix == ".md":
            (OUT / dest).write_text(rewrite(f.read_text(), rel))
        else:
            shutil.copy(f, OUT / dest)

    docs = [
        ("Getting started", "onboarding"), ("Homebrew", "homebrew"),
        ("Enrolling a machine", "enrollment"), ("mTLS", "mtls"), ("Admin actions", "admin-actions"),
        ("The policy file", "policy"), ("The audit in CI", "ci"),
        ("The audit's JSON", "audit-json"), ("The statistics page", "web"),
        ("Logging", "logging"), ("Logs", "logs"),
        ("Container builds", "build-image"), ("The local stack", "local-stack"),
    ]
    missing = [d for _, d in docs if not (OUT / "docs" / f"{d}.md").exists()]
    listed = {d for _, d in docs}
    extra = [p.stem for p in (OUT / "docs").glob("*.md") if p.stem not in listed]
    if missing or extra:
        sys.exit(f"site nav out of step with docs/: missing {missing}, unlisted {extra}")

    s = ["# Summary", "", "[sluis](index.md)", "", "# Guides", ""]
    s += [f"- [{t}](docs/{d}.md)" for t, d in docs]
    s += ["", "# Design", "",
          "- [Vision](openspec/vision.md)", "- [Plan](openspec/plan.md)",
          "- [OpenSpec](openspec/README.md)", "- [State model](openspec/state-model.md)", "",
          "# Decisions (ADRs)", "", "- [Index](openspec/adr/index.md)"]
    for f in sorted((OUT / "openspec" / "adr").glob("[0-9]*.md")):
        s.append(f"  - [{title(f)}](openspec/adr/{f.name})")
    s += ["", "# Specifications", ""]
    for d in sorted((OUT / "openspec" / "specs").iterdir()):
        s.append(f"- [{title(d / 'spec.md')}](openspec/specs/{d.name}/spec.md)")
    s += ["", "# Project", "", "- [Changelog](changelog.md)", ""]
    (OUT / "SUMMARY.md").write_text("\n".join(s))
    print(f"site source in {OUT.relative_to(ROOT)}")

main()
