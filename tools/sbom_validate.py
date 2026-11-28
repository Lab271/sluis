#!/usr/bin/env python3
"""Check a CycloneDX SBOM of the sluis image against the repo (#243).

`make sbom` has syft read the dependency list `cargo auditable` put inside the
binary. This checks that list is what the repo says it should be:

  1. the SBOM has Rust crates at all (an empty list means the binary was not
     built with `cargo auditable`);
  2. every crate in it is in Cargo.lock at the same version (nothing was built
     that the lockfile does not pin);
  3. every crate the workspace declares under [dependencies] is in it, and
     `sluis` itself is there at the workspace version (nothing declared was
     left out).

Crates only in Cargo.lock (build scripts, dev dependencies, other platforms)
are expected to be absent and are only counted.

Usage: sbom_validate.py SBOM.json [--root DIR]
Exit 0 when all checks pass, 1 when one fails, 2 when it cannot run.
Python 3.9, standard library only.
"""
import json
import re
import sys
from pathlib import Path


def cargo_components(sbom):
    """(name, version) of every Rust crate in a CycloneDX document."""
    found = set()
    for component in sbom.get("components", []):
        purl = component.get("purl", "")
        if purl.startswith("pkg:cargo/") and component.get("version"):
            found.add((component["name"], component["version"]))
    return found


def locked_packages(lock_text):
    """(name, version) of every [[package]] in a Cargo.lock."""
    packages = set()
    for block in lock_text.split("[[package]]")[1:]:
        name = re.search(r'^name = "([^"]+)"', block, re.M)
        version = re.search(r'^version = "([^"]+)"', block, re.M)
        if name and version:
            packages.add((name.group(1), version.group(1)))
    return packages


def declared_dependencies(manifest_text):
    """Names under the [dependencies] table of a Cargo.toml."""
    names = []
    in_table = False
    for line in manifest_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("["):
            in_table = stripped == "[dependencies]"
            continue
        match = re.match(r"([A-Za-z0-9_-]+)\s*=", stripped)
        if in_table and match:
            names.append(match.group(1))
    return names


def workspace_version(manifest_text):
    match = re.search(r'^version\s*=\s*"([^"]+)"', manifest_text, re.M)
    return match.group(1) if match else None


def main(argv):
    args = argv[1:]
    root = Path(".")
    if "--root" in args:
        at = args.index("--root")
        if at + 1 >= len(args):
            print(__doc__.split("Usage:")[1].strip().splitlines()[0], file=sys.stderr)
            return 2
        root = Path(args[at + 1])
        del args[at : at + 2]
    if len(args) != 1:
        print("usage: sbom_validate.py SBOM.json [--root DIR]", file=sys.stderr)
        return 2
    try:
        sbom = json.loads(Path(args[0]).read_text())
        lock = locked_packages((root / "Cargo.lock").read_text())
        root_manifest = (root / "Cargo.toml").read_text()
    except (OSError, ValueError) as error:
        print("sbom-validate: cannot read input: {}".format(error), file=sys.stderr)
        return 2

    components = cargo_components(sbom)
    names_in_sbom = {name for name, _ in components}
    failures = []

    if not components:
        failures.append("no Rust crates in the SBOM: was the binary built with cargo auditable?")

    for name, version in sorted(components - lock):
        failures.append("{} {} is in the image but not pinned in Cargo.lock".format(name, version))

    declared = set(declared_dependencies(root_manifest))
    for manifest in sorted((root / "crates").glob("*/Cargo.toml")):
        declared.update(declared_dependencies(manifest.read_text()))
    declared.add("sluis")
    for name in sorted(declared - names_in_sbom):
        failures.append("{} is declared under [dependencies] but not in the image".format(name))

    version = workspace_version(root_manifest)
    if version and ("sluis", version) not in components:
        failures.append("sluis {} (the workspace version) is not in the image".format(version))

    absent = sorted(name for name, _ in lock if name not in names_in_sbom)
    print(
        "sbom-validate: {} crates in the image, {} pinned in Cargo.lock, {} declared; {} only in the lockfile (build or dev only)".format(
            len(components), len(lock), len(declared), len(absent)
        )
    )
    for failure in failures:
        print("FAIL {}".format(failure))
    if failures:
        return 1
    print("ok   the image holds what Cargo.lock and Cargo.toml say it should")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
