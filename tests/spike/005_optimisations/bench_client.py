#!/usr/bin/env python3
"""Spike 005 (issue #17): client-side settings, measured through a warm sluis
(level 8 of the inventory): what `npm` and `cargo` do with different settings
when they talk to sluis, in time and in requests reaching layer 3.

  bench_client.py SLUIS_BINARY OUTPUT.jsonl

Each variant runs several times, each time against a NEW layer 3 (empty store)
in front of ONE server whose mirror is warm, so the server does the same work
every run (variants marked "layer 3 store warm" reuse the layer 3 of the
previous run instead). `artifacts` is the number of lines in the proxy's
served.jsonl (layer 3 logs artifacts only); `upstream_fetches` is the number of
new lines in the server's upstream.jsonl, one per request layer 1 made to a
registry. Layer 1 revalidates metadata on every request, and the gate does so
for the package of every artifact it verifies
(data/sluis_artifact_upstream_lines.txt), so an artifact that layer 3 has to ask
layer 2 for costs one upstream revalidation even when the mirror is warm.
"""
import json
import os
import shutil
import sys
import tempfile

import harness as h

RUNS = 4


def served_count(st):
    log = st.proxy_sb.path("xdg-state", "sluis", "log", "served.jsonl")
    if not os.path.exists(log):
        return 0
    with open(log) as f:
        return sum(1 for line in f if line.strip())


def record(out, variant, ms, st, upstream_before, note="", served_before=0):
    served = served_count(st) - served_before
    upstream = len(st.upstream_requests()) - upstream_before
    out.write(json.dumps({"variant": variant, "ms": round(ms, 1), "artifacts": served, "upstream_fetches": upstream, "note": note}) + "\n")
    out.flush()
    print(f"  {variant:56} {ms:8.1f} ms  {served:3d} artifacts  {upstream:3d} upstream fetches  {note}", flush=True)


def main():
    binary, outpath = sys.argv[1], sys.argv[2]
    out = open(outpath, "w")
    h.OUT = open(os.devnull, "w")  # the harness helpers emit nothing here
    h.MUTE = True
    locks = tempfile.mkdtemp(prefix="sluis-spike005-locks-")
    h.SANDBOXES.append(locks)
    h.resolve_direct(locks)  # lockfiles only
    st = h.Stack(binary, h.Sandbox("srv"), h.Sandbox("prx"))
    try:
        h.resolve_via(st.port, "warm-up", locks, cold=True)  # warms the server's mirror
        h.MUTE = True

        def fresh():
            st.new_proxy(h.Sandbox("prx"))
            root, env = h.client_env(st.port)
            npm_dir = h.project(root, "npm", "package.json", h.NPM_PACKAGE_JSON)
            cargo_dir = h.project(root, "cargo", "Cargo.toml", h.CARGO_TOML)
            shutil.copy(os.path.join(locks, "package-lock.json"), os.path.join(npm_dir, "package-lock.json"))
            shutil.copy(os.path.join(locks, "Cargo.lock"), os.path.join(cargo_dir, "Cargo.lock"))
            return env, npm_dir, cargo_dir

        base = ["--ignore-scripts", "--loglevel=error"]
        npm_variants = {
            "npm ci, audit and fund on (npm default)": (["ci"] + base, {}),
            "npm ci, --no-audit --no-fund": (["ci", "--no-audit", "--no-fund"] + base, {}),
            "npm ci, --no-audit --no-fund, maxsockets=5": (["ci", "--no-audit", "--no-fund", "--maxsockets=5"] + base, {}),
            "npm ci, --no-audit --no-fund, maxsockets=50": (["ci", "--no-audit", "--no-fund", "--maxsockets=50"] + base, {}),
        }
        for name, (args, extra) in npm_variants.items():
            for _ in range(RUNS):
                env, npm_dir, _c = fresh()
                env.update(extra)
                ub = len(st.upstream_requests())
                ms, rc = h.run(["npm"] + args, npm_dir, env)
                record(out, name, ms, st, ub, f"rc {rc}")
                h.nap()
        # A restored sluis store (the CI cache of ADR-0007): the same layer 3 as
        # the previous run, a fresh client cache. Layer 3 answers artifacts
        # from its own store; metadata still goes to layer 2.
        for tool, label, args_ in (("npm", "npm ci, layer 3 store warm (restored CI cache)", ["ci", "--no-audit", "--no-fund"] + base),
                                   ("cargo", "cargo fetch --locked, layer 3 store warm (restored CI cache)", ["fetch", "--locked"])):
            for _ in range(RUNS):
                env, npm_dir, cargo_dir = fresh()
                cwd = npm_dir if tool == "npm" else cargo_dir
                h.run([tool] + args_, cwd, env)  # fills layer 3's store
                shutil.rmtree(os.path.join(cwd, "node_modules"), ignore_errors=True)
                shutil.rmtree(os.path.join(env["CARGO_HOME"], "registry"), ignore_errors=True)
                shutil.rmtree(env["NPM_CONFIG_CACHE"], ignore_errors=True)
                ub, sb = len(st.upstream_requests()), served_count(st)
                ms, rc = h.run([tool] + args_, cwd, env)
                record(out, label, ms, st, ub, f"rc {rc}", sb)
                h.nap()
        # A warm npm cache: install again with the lockfile after removing node_modules.
        for name, extra_args in (("npm install, warm npm cache, default", []),
                                 ("npm install, warm npm cache, --prefer-offline", ["--prefer-offline"])):
            for _ in range(RUNS):
                env, npm_dir, _c = fresh()
                h.run(["npm", "ci", "--no-audit", "--no-fund"] + base, npm_dir, env)  # fills the client cache
                shutil.rmtree(os.path.join(npm_dir, "node_modules"), ignore_errors=True)
                st.new_proxy(h.Sandbox("prx"))
                # the client config points at the old proxy's port: rewrite it
                rc_path = env["NPM_CONFIG_USERCONFIG"]
                with open(rc_path, "w") as f:
                    f.write(f"registry=http://127.0.0.1:{st.port}/npm/\n//127.0.0.1:{st.port}/npm/:_authToken={h.TOKEN}\n")
                ub = len(st.upstream_requests())
                ms, rc = h.run(["npm", "install", "--no-audit", "--no-fund"] + base + extra_args, npm_dir, env)
                record(out, name, ms, st, ub, f"rc {rc}")
                h.nap()
        # cargo: multiplexing on (default) and off
        for name, extra in (("cargo fetch --locked, multiplexing on (default)", {}),
                            ("cargo fetch --locked, http.multiplexing=false", {"CARGO_HTTP_MULTIPLEXING": "false"})):
            for _ in range(RUNS):
                env, _n, cargo_dir = fresh()
                env.update(extra)
                ub = len(st.upstream_requests())
                ms, rc = h.run(["cargo", "fetch", "--locked"], cargo_dir, env)
                record(out, name, ms, st, ub, f"rc {rc}")
                h.nap()
        for name, extra in (("cargo generate-lockfile, multiplexing on (default)", {}),
                            ("cargo generate-lockfile, http.multiplexing=false", {"CARGO_HTTP_MULTIPLEXING": "false"})):
            for _ in range(RUNS):
                env, _n, cargo_dir = fresh()
                os.remove(os.path.join(cargo_dir, "Cargo.lock"))
                env.update(extra)
                ub = len(st.upstream_requests())
                ms, rc = h.run(["cargo", "generate-lockfile"], cargo_dir, env)
                record(out, name, ms, st, ub, f"rc {rc}")
                h.nap()
    finally:
        st.stop()
        out.close()
        for d in h.SANDBOXES:
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    main()
