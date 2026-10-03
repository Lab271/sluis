#!/usr/bin/env python3
"""Spike 005 (issue #17): the scenarios of the issue, run against the real
registries, through a real `sluis server` + `sluis proxy` on loopback.

  harness.py SLUIS_BINARY OUTPUT.jsonl

Scenarios (each writes one JSON line per measurement to OUTPUT):
  1 cold resolve            npm install / cargo generate-lockfile+fetch, empty client cache
  2 warm resolve, lockfile  npm ci / cargo fetch, empty client cache, warm sluis
  3 concurrent downstreams  16 clients ask for the same new crate at once
  4 large packument         typescript (15.7 MB identity, 2.0 MB gzip)
  5 large crate             librocksdb-sys 0.17.1 (6.9 MB)
  6 upstream unreachable    warm mirror, then the server's upstreams cut

Polite: descriptive User-Agent on direct requests, a few requests per scenario,
each cold measurement repeated at most twice. The standard library only.
"""
import concurrent.futures
import http.client
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time

UA = "sluis-spike-005 (https://github.com/iheitlager/sluis)"
TOKEN = "0a5e11755e11755e11755e11755e11755e11755e11755e11755e11755e117550"  # 64 hex, the format sluis reads
BIG_CRATE = ("librocksdb-sys", "0.17.1+9.9.3", "li/br/librocksdb-sys")
MID_CRATE = ("regex", "1.11.1", "re/ge/regex")
CRATE_URL = "https://static.crates.io/crates/{n}/{n}-{v}.crate"
PACKUMENT_URL = "https://registry.npmjs.org/typescript"
INDEX_URL = "https://index.crates.io/to/ki/tokio"

OUT = None
SANDBOXES = []
MUTE = False  # True: measure but record nothing
PREFIX = ""  # put in front of every variant name (the patched-binary experiment)


def emit(scenario, variant, ms=None, note="", quiet=False, **extra):
    if MUTE:
        return
    variant = PREFIX + variant
    rec = {"scenario": scenario, "variant": variant, "note": note}
    if ms is not None:
        rec["ms"] = round(ms, 1)
    rec.update(extra)
    OUT.write(json.dumps(rec) + "\n")
    OUT.flush()
    if quiet:
        return
    shown = f"{ms:9.1f} ms" if ms is not None else "         - "
    print(f"  {scenario:30} {variant:30} {shown}  {note}", flush=True)


def timed(fn):
    t = time.perf_counter()
    result = fn()
    return (time.perf_counter() - t) * 1000, result


class Sandbox:
    def __init__(self, tag):
        self.root = tempfile.mkdtemp(prefix=f"sluis-spike005-{tag}-")
        SANDBOXES.append(self.root)
        for d in ("home", "xdg-config", "xdg-cache", "xdg-state", "xdg-data", "xdg-runtime"):
            os.makedirs(os.path.join(self.root, d), exist_ok=True)
        os.makedirs(os.path.join(self.root, "xdg-data", "sluis"), exist_ok=True)
        tok = os.path.join(self.root, "xdg-data", "sluis", "token")
        with open(tok, "w") as f:
            f.write(TOKEN)
        os.chmod(tok, 0o600)

    def env(self):
        e = dict(os.environ)
        e.update(HOME=os.path.join(self.root, "home"))
        for var, d in (("XDG_CONFIG_HOME", "xdg-config"), ("XDG_CACHE_HOME", "xdg-cache"),
                       ("XDG_STATE_HOME", "xdg-state"), ("XDG_DATA_HOME", "xdg-data"),
                       ("XDG_RUNTIME_DIR", "xdg-runtime")):
            e[var] = os.path.join(self.root, d)
        return e

    def path(self, *parts):
        return os.path.join(self.root, *parts)


class Proc:
    """One sluis process; waits for the line that announces its port."""

    def __init__(self, binary, args, sandbox, marker):
        self.p = subprocess.Popen([binary] + args, env=sandbox.env(), stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, text=True, bufsize=1)
        self.port = None
        self.lines = []
        ready = threading.Event()

        def pump():
            for line in self.p.stdout:
                self.lines.append(line)
                if self.port is None and marker in line:
                    tail = line.split(marker, 1)[1]
                    digits = ""
                    for c in tail:
                        if not c.isdigit():
                            break
                        digits += c
                    self.port = int(digits)
                    ready.set()
        threading.Thread(target=pump, daemon=True).start()
        if not ready.wait(20):
            self.stop()
            raise RuntimeError(f"sluis {args[0]} did not announce a port: {self.lines}")

    def stop(self):
        self.p.kill()
        self.p.wait()


class Stack:
    """A server (layers 1, 2) and a proxy (layer 3), each with its own XDG dirs."""

    def __init__(self, binary, server_sb, proxy_sb, upstream=()):
        self.binary = binary
        self.server_sb = server_sb
        self.proxy_sb = proxy_sb
        args = ["server", "--listen", "127.0.0.1:0", "--control", "127.0.0.1:0"]
        for u in upstream:
            args += ["--upstream", u]
        self.server = Proc(binary, args, server_sb, "gate:     http://127.0.0.1:")
        self.proxy = None
        self.new_proxy(proxy_sb)

    def new_proxy(self, sb):
        if self.proxy:
            self.proxy.stop()
        self.proxy_sb = sb
        self.proxy = Proc(self.binary, ["proxy", "--port", "0", "--server",
                                        f"http://127.0.0.1:{self.server.port}", "--control", "http://127.0.0.1:1"],
                          sb, "proxy:    http://127.0.0.1:")

    @property
    def port(self):
        return self.proxy.port

    def stop(self):
        if self.proxy:
            self.proxy.stop()
        self.server.stop()

    def upstream_requests(self):
        """Lines of the server's upstream log: one per fetch it made upstream."""
        log = self.server_sb.path("xdg-state", "sluis", "log", "upstream.jsonl")
        if not os.path.exists(log):
            return []
        with open(log) as f:
            return [json.loads(line) for line in f if line.strip()]


def get(port, path, headers=None):
    """One GET on a new connection; returns (status, bytes, headers). Carries the
    per-user token (layer 3) and the protocol version (layer 2 checks it)."""
    h = {"Authorization": TOKEN, "Sluis-Protocol": "1"}
    h.update(headers or {})
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=120)
    c.request("GET", path, headers=h)
    r = c.getresponse()
    body = r.read()
    hdrs = {k.lower(): v for k, v in r.getheaders()}
    c.close()
    return r.status, body, hdrs


def direct(url, accept=None, encoding="gzip"):
    """A GET straight to the registry through curl on a new connection. Returns
    (status, bytes on the wire). Time it with `timed`."""
    cmd = ["curl", "-sS", "-A", UA, "--raw", "-H", f"Accept-Encoding: {encoding}", "-o", "/dev/null",
           "-w", "%{response_code} %{size_download}"]
    if accept:
        cmd += ["-H", f"Accept: {accept}"]
    out = subprocess.run(cmd + [url], capture_output=True, text=True, check=True).stdout.split()
    return int(out[0]), int(out[1])


def nap():
    time.sleep(1)


def crate_paths(c):
    n, v, idx = c
    return f"/cargo/index/{idx}", f"/cargo/dl/{n}/{v}/download"


# ---------------------------------------------------------------- scenarios

def scenario_large(binary, round_no):
    """Scenarios 4 and 5, and the cold half of 1: a fresh server and proxy."""
    ssb, psb = Sandbox("srv"), Sandbox("prx")
    st = Stack(binary, ssb, psb)
    try:
        variant = "sluis-cold-mirror-miss"
        ms, (code, body, hd) = timed(lambda: get(st.port, "/npm/typescript", {"Accept": "application/json"}))
        emit("large-packument", variant, ms, f"status {code}, {len(body)} bytes, round {round_no}", bytes=len(body))
        etag = hd.get("etag")
        # Warm: the server revalidates upstream (a 304) and answers from its mirror.
        for _ in range(5):
            ms, (code, body, _) = timed(lambda: get(st.port, "/npm/typescript", {"Accept": "application/json"}))
            emit("large-packument", "sluis-warm-revalidated", ms, f"status {code}, {len(body)} bytes")
            nap()
        if etag:
            for _ in range(5):
                ms, (code, body, _) = timed(lambda: get(st.port, "/npm/typescript",
                                                        {"Accept": "application/json", "If-None-Match": etag}))
                emit("large-packument", "sluis-warm-client-conditional", ms, f"status {code}, {len(body)} bytes")
                nap()

        # Large crate: index first (the gate learns the published hash), then the file.
        idx_path, dl_path = crate_paths(BIG_CRATE)
        ms, (code, body, _) = timed(lambda: get(st.port, idx_path))
        emit("large-crate-index", "sluis-cold-mirror-miss", ms, f"status {code}, {len(body)} bytes")
        ms, (code, body, _) = timed(lambda: get(st.port, dl_path))
        emit("large-crate", "sluis-cold-mirror-miss", ms, f"status {code}, {len(body)} bytes, round {round_no}", bytes=len(body))
        # Served again by the same proxy: from layer 3's own store.
        for _ in range(5):
            ms, (code, body, _) = timed(lambda: get(st.port, dl_path))
            emit("large-crate", "sluis-warm-proxy-store", ms, f"status {code}, {len(body)} bytes; re-hashed on read")
        # Served by the server's mirror: a proxy with an empty store each time.
        for i in range(3):
            st.new_proxy(Sandbox("prx"))
            get(st.port, idx_path)
            ms, (code, body, _) = timed(lambda: get(st.port, dl_path))
            emit("large-crate", "sluis-warm-server-mirror", ms, f"status {code}, {len(body)} bytes; re-hashed on both layers")
        return st, ssb
    except Exception:
        st.stop()
        raise


def scenario_direct_baselines():
    for _ in range(3):
        ms, (code, n) = timed(lambda: direct(PACKUMENT_URL, "application/json", "gzip"))
        emit("large-packument", "direct-new-connection-gzip", ms, f"status {code}, {n} bytes on the wire")
        nap()
    for _ in range(2):
        ms, (code, n) = timed(lambda: direct(CRATE_URL.format(n=BIG_CRATE[0], v=BIG_CRATE[1]), None, "gzip"))
        emit("large-crate", "direct-new-connection", ms, f"status {code}, {n} bytes")
        nap()
    for _ in range(3):
        ms, (code, n) = timed(lambda: direct(INDEX_URL, "*/*", "gzip"))
        emit("index-tokio", "direct-new-connection", ms, f"status {code}, {n} bytes")
        nap()


def probe_headers(binary):
    """What layer 3 tells its clients about caching: the response headers of a
    small packument, an index file and an artifact, saved as evidence."""
    st = Stack(binary, Sandbox("srv"), Sandbox("prx"))
    try:
        out = []
        for path, hdr in (("/npm/ms", {"Accept": "application/json"}), ("/cargo/index/it/oa/itoa", None),
                          ("/cargo/dl/itoa/1.0.18/download", None), ("/npm/ms/-/ms-2.1.3.tgz", None)):
            code, body, hd = get(st.port, path, hdr)
            out.append(f"### GET {path} -> {code}, {len(body)} bytes")
            out.extend(f"{k}: {v}" for k, v in sorted(hd.items()))
            out.append("")
        with open(os.path.join(os.path.dirname(OUT.name), "sluis_response_headers.txt"), "w") as f:
            f.write("\n".join(out))
    finally:
        st.stop()


def probe_artifact_revalidation(binary):
    """What layer 1 asks a registry when an artifact is fetched through layers
    3 and 2 with a warm mirror: saved as evidence (one line per upstream fetch)."""
    st = Stack(binary, Sandbox("srv"), Sandbox("prx"))
    try:
        paths = ("/cargo/index/it/oa/itoa", "/cargo/dl/itoa/1.0.18/download")
        for p in paths:
            get(st.port, p)
        lines = ["# cold: index file, then the crate; then a NEW layer 3 (empty store) asks for the crate again"]
        for r in st.upstream_requests():
            lines.append(f"cold   {r['status']} {r['url']}")
        n = len(st.upstream_requests())
        st.new_proxy(Sandbox("prx"))
        get(st.port, paths[1])
        for r in st.upstream_requests()[n:]:
            lines.append(f"warm-mirror, empty layer 3 store: {r['status']} {r['url']}")
        n = len(st.upstream_requests())
        get(st.port, paths[1])
        lines.append(f"same layer 3 again (its store answers): {len(st.upstream_requests()) - n} upstream fetches")
        with open(os.path.join(os.path.dirname(OUT.name), "sluis_artifact_upstream_lines.txt"), "w") as f:
            f.write("\n".join(lines) + "\n")
    finally:
        st.stop()


def scenario_index_small(st):
    ms, (code, body, _) = timed(lambda: get(st.port, "/cargo/index/to/ki/tokio"))
    emit("index-tokio", "sluis-cold-mirror-miss", ms, f"status {code}, {len(body)} bytes")
    for _ in range(5):
        ms, (code, body, _) = timed(lambda: get(st.port, "/cargo/index/to/ki/tokio"))
        emit("index-tokio", "sluis-warm-revalidated", ms, f"status {code}, {len(body)} bytes")
        nap()


def scenario_concurrent(binary):
    ssb, psb = Sandbox("srv"), Sandbox("prx")
    st = Stack(binary, ssb, psb)
    try:
        idx_path, dl_path = crate_paths(MID_CRATE)
        get(st.port, idx_path)
        before = len(st.upstream_requests())
        n = 16
        # Sixteen downstreams, each its own connection, all at once.
        barrier = threading.Barrier(n)

        def one(_):
            barrier.wait()
            t = time.perf_counter()
            code, body, _ = get(st.port, dl_path)
            return (time.perf_counter() - t) * 1000, code, len(body)

        t0 = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(n) as ex:
            results = list(ex.map(one, range(n)))
        wall = (time.perf_counter() - t0) * 1000
        after = st.upstream_requests()
        fetched = [r for r in after[before:]]
        codes = sorted({r[1] for r in results})
        emit("concurrent-16-same-crate", "sluis-cold (wall, all 16)", wall,
             f"statuses {codes}, {len(fetched)} upstream log lines for {n} downstream requests", upstream_lines=len(fetched))
        emit("concurrent-16-same-crate", "sluis-cold (slowest client)", max(r[0] for r in results))
        emit("concurrent-16-same-crate", "sluis-cold (fastest client)", min(r[0] for r in results))
        with open(os.path.join(os.path.dirname(OUT.name), "sluis_upstream_log_concurrent.jsonl"), "w") as f:
            for r in fetched:
                f.write(json.dumps(r) + "\n")
        ms, (code, _, _) = timed(lambda: get(st.port, dl_path))
        emit("concurrent-16-same-crate", "sluis-warm (one client after)", ms, f"status {code}")
        # The same crowd asking for a metadata file the mirror already holds:
        # is one upstream revalidation shared, or does each ask?
        mpath = "/cargo/index/to/ki/tokio"
        get(st.port, mpath)
        before = len(st.upstream_requests())
        barrier2 = threading.Barrier(n)

        def one_meta(_):
            barrier2.wait()
            t = time.perf_counter()
            code, body, _ = get(st.port, mpath)
            return (time.perf_counter() - t) * 1000, code

        t0 = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(n) as ex:
            mres = list(ex.map(one_meta, range(n)))
        wall = (time.perf_counter() - t0) * 1000
        lines = len(st.upstream_requests()) - before
        emit("concurrent-16-same-metadata", "sluis-warm-revalidated (wall, all 16)", wall,
             f"statuses {sorted({r[1] for r in mres})}, {lines} upstream log lines for {n} downstream requests", upstream_lines=lines)
        # A name that doesn't exist, asked five times: is the 404 remembered?
        for _ in range(5):
            ms, (code, _, _) = timed(lambda: get(st.port, "/cargo/index/sl/ui/sluis-spike-005-does-not-exist"))
            emit("negative-answer", "unknown crate via sluis (404 from upstream each time)", ms, f"status {code}")
            nap()
        ms, (code, n_) = timed(lambda: direct(CRATE_URL.format(n=MID_CRATE[0], v=MID_CRATE[1])))
        emit("concurrent-16-same-crate", "direct (one client, new connection)", ms, f"status {code}, {n_} bytes")
    finally:
        st.stop()


def scenario_unreachable(binary, st, ssb):
    """The server's mirror is warm (from scenario_large). Restart the server on
    the same directories with every upstream pointed at a closed port."""
    st.stop()
    dead = ["cargo=http://127.0.0.1:1", "npm=http://127.0.0.1:1"]
    st2 = Stack(binary, ssb, Sandbox("prx"), upstream=dead)
    try:
        idx_path, dl_path = crate_paths(BIG_CRATE)
        for name, path, hdr in (("packument (kept)", "/npm/typescript", {"Accept": "application/json"}),
                                ("index tokio (kept)", "/cargo/index/to/ki/tokio", None),
                                ("index big crate (kept)", idx_path, None)):
            ms, (code, body, h) = timed(lambda: get(st2.port, path, hdr))
            emit("upstream-unreachable", f"stale-if-error {name}", ms, f"status {code}, {len(body)} bytes")
        ms, (code, body, _) = timed(lambda: get(st2.port, dl_path))
        emit("upstream-unreachable", "artifact from mirror (kept)", ms, f"status {code}, {len(body)} bytes")
        ms, (code, body, _) = timed(lambda: get(st2.port, "/npm/left-pad"))
        emit("upstream-unreachable", "unknown package (never seen)", ms, f"status {code}: {body[:80].decode(errors='replace').strip()}")
        ms, (code, body, _) = timed(lambda: get(st2.port, "/cargo/index/it/oa/itoa"))
        emit("upstream-unreachable", "unknown crate (never seen)", ms, f"status {code}: {body[:80].decode(errors='replace').strip()}")
    finally:
        st2.stop()
    # Not refused but silent: 192.0.2.1 is TEST-NET-1 (RFC 5737), never routed,
    # so a connect just waits for its timeout (layer 1's connect timeout is 5 s).
    silent = ["cargo=http://192.0.2.1:80", "npm=http://192.0.2.1:80"]
    st3 = Stack(binary, ssb, Sandbox("prx"), upstream=silent)
    try:
        for i in range(2):
            ms, (code, body, _) = timed(lambda: get(st3.port, "/cargo/index/to/ki/tokio"))
            emit("upstream-silent", f"stale-if-error index tokio, request {i + 1}", ms, f"status {code}, {len(body)} bytes")
        ms, (code, body, _) = timed(lambda: get(st3.port, "/npm/left-pad"))
        emit("upstream-silent", "unknown package (never seen)", ms, f"status {code}")
    finally:
        st3.stop()


def scenario_overhead(binary):
    """7: what one small request costs through each layer, sequentially, each on
    a new connection (the server answers `Connection: close`). Separates the
    per-request cost of layer 3 and layer 2 from the transfer of big bodies."""
    ssb, psb = Sandbox("srv"), Sandbox("prx")
    st = Stack(binary, ssb, psb)
    try:
        idx_path, dl_path = "/cargo/index/it/oa/itoa", "/cargo/dl/itoa/1.0.18/download"
        get(st.port, idx_path)
        get(st.port, dl_path)
        for path in (idx_path, dl_path):
            code = get(st.server.port, path)[0]
            if code != 200:
                raise RuntimeError(f"layer 2 answered {code} for {path}")
        n = 30
        for name, port, path in (("small crate (12 KB) via layer 3, its store", st.port, dl_path),
                                 ("small crate (12 KB) at layer 2 directly", st.server.port, dl_path),
                                 ("small index file (9 KB) via layers 3+2", st.port, idx_path),
                                 ("small index file (9 KB) at layer 2 directly", st.server.port, idx_path)):
            times = []
            for _ in range(n):
                ms, (code, body, _) = timed(lambda: get(port, path))
                times.append(ms)
            for t in times:
                emit("per-request-overhead", name, t, f"status {code}, {len(body)} bytes", quiet=True)
            print(f"  per-request-overhead           {PREFIX + name:60} median {sorted(times)[len(times) // 2]:7.1f} ms", flush=True)
    finally:
        st.stop()


# ------------------------------------------------- real clients (1 and 2)

CARGO_TOML = """[package]
name = "spike005"
version = "0.0.0"
edition = "2021"

[dependencies]
itoa = "1"
ryu = "1"
cfg-if = "1"
"""
NPM_PACKAGE_JSON = '{"name":"spike005","version":"0.0.0","private":true,"dependencies":{"chalk":"4.1.2"}}'


def run(cmd, cwd, env):
    t = time.perf_counter()
    r = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
    ms = (time.perf_counter() - t) * 1000
    if r.returncode != 0:
        print(f"    FAILED {' '.join(cmd)}\n{r.stderr[-600:]}", flush=True)
    return ms, r.returncode


def client_env(via_port=None):
    root = tempfile.mkdtemp(prefix="sluis-spike005-client-")
    SANDBOXES.append(root)
    env = dict(os.environ)
    ch = os.path.join(root, "cargo-home")
    os.makedirs(ch)
    env["CARGO_HOME"] = ch
    env["NPM_CONFIG_CACHE"] = os.path.join(root, "npm-cache")
    env["NPM_CONFIG_UPDATE_NOTIFIER"] = "false"
    rc = os.path.join(root, "npmrc")
    if via_port:
        with open(os.path.join(ch, "config.toml"), "w") as f:
            f.write(f'[source.crates-io]\nreplace-with = "sluis"\n[source.sluis]\n'
                    f'registry = "sparse+http://127.0.0.1:{via_port}/cargo/index/"\n'
                    f'[registries.sluis]\nindex = "sparse+http://127.0.0.1:{via_port}/cargo/index/"\n'
                    f'credential-provider = "cargo:token"\n')
        with open(os.path.join(ch, "credentials.toml"), "w") as f:
            f.write(f'[registries.sluis]\ntoken = "{TOKEN}"\n')
        with open(rc, "w") as f:
            f.write(f"registry=http://127.0.0.1:{via_port}/npm/\n//127.0.0.1:{via_port}/npm/:_authToken={TOKEN}\n")
    else:
        open(rc, "w").close()
    env["NPM_CONFIG_USERCONFIG"] = rc
    env["NPM_CONFIG_GLOBALCONFIG"] = os.path.join(root, "npmrc-global")
    return root, env


def project(root, name, filename, content):
    d = os.path.join(root, name)
    os.makedirs(d, exist_ok=True)
    if name == "cargo":
        os.makedirs(os.path.join(d, "src"), exist_ok=True)
        open(os.path.join(d, "src", "lib.rs"), "w").close()
    with open(os.path.join(d, filename), "w") as f:
        f.write(content)
    return d


NPM_FLAGS = ["--ignore-scripts", "--no-audit", "--no-fund", "--loglevel=error"]


def resolve_direct(lock_from):
    """cold resolve straight to the registries; keeps the lockfiles for scenario 2."""
    root, env = client_env(None)
    npm_dir = project(root, "npm", "package.json", NPM_PACKAGE_JSON)
    cargo_dir = project(root, "cargo", "Cargo.toml", CARGO_TOML)
    ms, rc = run(["npm", "install"] + NPM_FLAGS, npm_dir, env)
    emit("cold-resolve-npm", "direct", ms, f"npm install chalk@4.1.2, rc {rc}")
    ms, rc = run(["cargo", "generate-lockfile"], cargo_dir, env)
    ms2, rc2 = run(["cargo", "fetch"], cargo_dir, env)
    emit("cold-resolve-cargo", "direct", ms + ms2, f"generate-lockfile {ms:.0f} + fetch {ms2:.0f}, rc {rc}/{rc2}")
    if lock_from is not None:
        shutil.copy(os.path.join(npm_dir, "package-lock.json"), os.path.join(lock_from, "package-lock.json"))
        shutil.copy(os.path.join(cargo_dir, "Cargo.lock"), os.path.join(lock_from, "Cargo.lock"))


def resolve_via(port, variant, locks, cold):
    root, env = client_env(port)
    npm_dir = project(root, "npm", "package.json", NPM_PACKAGE_JSON)
    cargo_dir = project(root, "cargo", "Cargo.toml", CARGO_TOML)
    if cold:
        ms, rc = run(["npm", "install"] + NPM_FLAGS, npm_dir, env)
        emit("cold-resolve-npm", variant, ms, f"npm install chalk@4.1.2, rc {rc}")
        ms, rc = run(["cargo", "generate-lockfile"], cargo_dir, env)
        ms2, rc2 = run(["cargo", "fetch"], cargo_dir, env)
        emit("cold-resolve-cargo", variant, ms + ms2, f"generate-lockfile {ms:.0f} + fetch {ms2:.0f}, rc {rc}/{rc2}")
    else:
        shutil.copy(os.path.join(locks, "package-lock.json"), os.path.join(npm_dir, "package-lock.json"))
        shutil.copy(os.path.join(locks, "Cargo.lock"), os.path.join(cargo_dir, "Cargo.lock"))
        ms, rc = run(["npm", "ci"] + NPM_FLAGS, npm_dir, env)
        emit("warm-resolve-lockfile-npm", variant, ms, f"npm ci, empty client cache, rc {rc}")
        ms, rc = run(["cargo", "fetch", "--locked"], cargo_dir, env)
        emit("warm-resolve-lockfile-cargo", variant, ms, f"cargo fetch --locked, empty client cache, rc {rc}")


def scenario_resolve(binary):
    locks = tempfile.mkdtemp(prefix="sluis-spike005-locks-")
    SANDBOXES.append(locks)
    for _ in range(2):
        resolve_direct(locks)
        nap()
    # warm-resolve baseline: direct with a lockfile and an empty client cache
    for _ in range(2):
        root, env = client_env(None)
        npm_dir = project(root, "npm", "package.json", NPM_PACKAGE_JSON)
        cargo_dir = project(root, "cargo", "Cargo.toml", CARGO_TOML)
        shutil.copy(os.path.join(locks, "package-lock.json"), os.path.join(npm_dir, "package-lock.json"))
        shutil.copy(os.path.join(locks, "Cargo.lock"), os.path.join(cargo_dir, "Cargo.lock"))
        ms, rc = run(["npm", "ci"] + NPM_FLAGS, npm_dir, env)
        emit("warm-resolve-lockfile-npm", "direct", ms, f"npm ci, empty client cache, rc {rc}")
        ms, rc = run(["cargo", "fetch", "--locked"], cargo_dir, env)
        emit("warm-resolve-lockfile-cargo", "direct", ms, f"cargo fetch --locked, empty client cache, rc {rc}")
        nap()
    resolve_sluis(binary, locks)


def resolve_sluis(binary, locks):
    for round_no in range(2):
        ssb, psb = Sandbox("srv"), Sandbox("prx")
        st = Stack(binary, ssb, psb)
        try:
            resolve_via(st.port, "sluis-cold-mirror-miss", locks, cold=True)
            # the server's mirror is warm now; a new proxy has an empty store
            for _ in range(2):
                st.new_proxy(Sandbox("prx"))
                resolve_via(st.port, "sluis-warm-server-mirror", locks, cold=False)
                nap()
        finally:
            st.stop()


def scenario_metadata_warm(binary):
    """The warm metadata path of a fresh stack: the packument and the big index
    file, each fetched once cold and then five times warm."""
    st = Stack(binary, Sandbox("srv"), Sandbox("prx"))
    try:
        for name, path, hdr in (("large-packument", "/npm/typescript", {"Accept": "application/json"}),
                                ("index-tokio", "/cargo/index/to/ki/tokio", None)):
            ms, (code, body, _) = timed(lambda: get(st.port, path, hdr))
            emit(name, "sluis-cold-mirror-miss", ms, f"status {code}, {len(body)} bytes")
            for _ in range(5):
                ms, (code, body, _) = timed(lambda: get(st.port, path, hdr))
                emit(name, "sluis-warm-revalidated", ms, f"status {code}, {len(body)} bytes")
                nap()
    finally:
        st.stop()


def scenario_large_crate_warm(binary):
    """The large crate, cold once and then served by the server's mirror to a
    proxy with an empty store, three times."""
    ssb = Sandbox("srv")
    st = Stack(binary, ssb, Sandbox("prx"))
    try:
        idx_path, dl_path = crate_paths(BIG_CRATE)
        get(st.port, idx_path)
        ms, (code, body, _) = timed(lambda: get(st.port, dl_path))
        emit("large-crate", "sluis-cold-mirror-miss", ms, f"status {code}, {len(body)} bytes")
        for _ in range(3):
            st.new_proxy(Sandbox("prx"))
            get(st.port, idx_path)
            ms, (code, body, _) = timed(lambda: get(st.port, dl_path))
            emit("large-crate", "sluis-warm-server-mirror", ms, f"status {code}, {len(body)} bytes")
    finally:
        st.stop()


def main_patched():
    """harness.py BINARY OUTPUT --patched LABEL: the scenarios the experiment
    LABEL affects, appended to OUTPUT with variants prefixed 'LABEL: '."""
    global OUT, PREFIX, MUTE
    binary, out = sys.argv[1], sys.argv[2]
    label = sys.argv[sys.argv.index("--patched") + 1]
    OUT = open(out, "a")
    PREFIX = f"{label}: "
    try:
        if label == "skip-unchanged-metadata":
            scenario_overhead(binary)
            scenario_metadata_warm(binary)
        elif label == "no-store-fsync":
            locks = tempfile.mkdtemp(prefix="sluis-spike005-locks-")
            SANDBOXES.append(locks)
            MUTE = True
            resolve_direct(locks)  # only for its lockfiles: nothing recorded
            MUTE = False
            scenario_large_crate_warm(binary)
            resolve_sluis(binary, locks)
        else:
            raise SystemExit(f"unknown experiment {label}")
    finally:
        OUT.close()
        for d in SANDBOXES:
            shutil.rmtree(d, ignore_errors=True)


def main():
    global OUT
    if "--patched" in sys.argv:
        return main_patched()
    binary, out = sys.argv[1], sys.argv[2]
    OUT = open(out, "w")
    try:
        print("scenarios 4 and 5: large packument, large crate (fresh stack, then warm)")
        scenario_direct_baselines()
        first, _ = scenario_large(binary, 1)
        first.stop()
        st, ssb = scenario_large(binary, 2)
        scenario_index_small(st)
        print("scenario 6: upstream unreachable (warm mirror from above)")
        scenario_unreachable(binary, st, ssb)
        print("scenario 3: concurrent downstreams")
        scenario_concurrent(binary)
        probe_headers(binary)
        probe_artifact_revalidation(binary)
        print("scenario 7: per-request overhead")
        scenario_overhead(binary)
        print("scenarios 1 and 2: real cargo and npm")
        scenario_resolve(binary)
    finally:
        OUT.close()
        for d in SANDBOXES:
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    main()
