#!/usr/bin/env python3
"""Spike 005 (issue #17): what the local file system and the CPU cost, on this
machine. No network. Writes data/fs.jsonl (one JSON line per measurement).

  write    the store's write_atomic: temp file, fsync, rename, fsync the directory.
           Rust's File::sync_all is fcntl(F_FULLFSYNC) on macOS and fsync on
           Linux, so both are measured where they exist.
  install  materialising a stored file or a tree of small files elsewhere:
           copy, clonefile (cp -c, APFS only), hardlink.
  serve    sending a stored file down a loopback socket: read+send versus sendfile.
  hash     SHA-256 and SHA-512 throughput of Python's hashlib (OpenSSL), as a
           reference only: sluis uses ring, which was not measured in isolation.
"""
import fcntl
import hashlib
import json
import os
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "fs.jsonl")
F_FULLFSYNC = getattr(fcntl, "F_FULLFSYNC", None)
RUNS = 15


def emit(f, group, name, values, note=""):
    rec = {"group": group, "name": name, "runs": len(values), "median_ms": round(statistics.median(values), 3),
           "min_ms": round(min(values), 3), "max_ms": round(max(values), 3), "note": note}
    f.write(json.dumps(rec) + "\n")
    print(f"  {group:8} {name:52} {rec['median_ms']:9.3f} ms (min {rec['min_ms']}, max {rec['max_ms']})", flush=True)


def timeit(fn, runs=RUNS):
    out = []
    for _ in range(runs):
        t = time.perf_counter()
        fn()
        out.append((time.perf_counter() - t) * 1000)
    return out


def write_atomic(root, data, mode, n):
    """mode: full (F_FULLFSYNC), fsync, none."""
    tmp = os.path.join(root, f".tmp-{n}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.write(fd, data)
    if mode == "full" and F_FULLFSYNC is not None:
        fcntl.fcntl(fd, F_FULLFSYNC)
    elif mode in ("full", "fsync"):
        os.fsync(fd)
    os.close(fd)
    os.rename(tmp, os.path.join(root, f"blob-{n}"))
    if mode != "none":
        dfd = os.open(root, os.O_RDONLY)
        if mode == "full" and F_FULLFSYNC is not None:
            fcntl.fcntl(dfd, F_FULLFSYNC)
        else:
            os.fsync(dfd)
        os.close(dfd)


def main():
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    root = tempfile.mkdtemp(prefix="sluis-spike005-fs-")
    f = open(OUT, "w")
    f.write(json.dumps({"group": "env", "name": "platform", "note": f"{sys.platform}, F_FULLFSYNC {'yes' if F_FULLFSYNC is not None else 'no'}, tmp {root}"}) + "\n")
    try:
        # write: the sizes of what layer 3 rewrites on every metadata response
        for label, size in (("9 KB index file", 9473), ("833 KB index file (tokio)", 832837), ("15.7 MB packument (typescript)", 15731638)):
            data = os.urandom(size)
            for mode in (["full", "fsync", "none"] if F_FULLFSYNC is not None else ["fsync", "none"]):
                counter = [0]
                def one(mode=mode, data=data):
                    counter[0] += 1
                    write_atomic(root, data, mode, f"{label[:3]}{mode}{counter[0]}")
                emit(f, "write", f"{label}, {mode}", timeit(one, 8 if size > 1_000_000 else RUNS))
            # what one metadata response costs today: blob + pointer, both atomic
            def two(data=data):
                counter[0] += 1
                write_atomic(root, data, "full" if F_FULLFSYNC is not None else "fsync", f"b{counter[0]}")
                write_atomic(root, b"0" * 64, "full" if F_FULLFSYNC is not None else "fsync", f"p{counter[0]}")
            emit(f, "write", f"{label}, put_metadata shape (blob + 64-byte pointer, synced)", timeit(two, 8 if size > 1_000_000 else RUNS))
        # hash
        big = os.urandom(16 * 1024 * 1024)
        for algo in ("sha256", "sha512"):
            vals = timeit(lambda a=algo: hashlib.new(a, big).digest(), 8)
            emit(f, "hash", f"{algo} of 16 MiB (hashlib, reference)", vals, f"{16 / (statistics.median(vals) / 1000):.0f} MiB/s")
        # install: one big file, a tree of small files
        src = os.path.join(root, "src")
        os.makedirs(src)
        crate = os.path.join(src, "crate.bin")
        with open(crate, "wb") as fh:
            fh.write(os.urandom(6898368))
        tree = os.path.join(src, "tree")
        for d in range(50):
            os.makedirs(os.path.join(tree, f"pkg{d}", "lib"))
            for i in range(40):
                with open(os.path.join(tree, f"pkg{d}", "lib", f"f{i}.js"), "wb") as fh:
                    fh.write(os.urandom(2048))
        n = [0]
        def dst():
            n[0] += 1
            return os.path.join(root, f"dst{n[0]}")
        emit(f, "install", "6.9 MB file: copy (shutil.copyfile)", timeit(lambda: shutil.copyfile(crate, dst())))
        emit(f, "install", "6.9 MB file: hardlink (os.link)", timeit(lambda: os.link(crate, dst())))
        if sys.platform == "darwin":
            emit(f, "install", "6.9 MB file: clonefile (cp -c)", timeit(lambda: subprocess.run(["cp", "-c", crate, dst()], check=True)))
            emit(f, "install", "6.9 MB file: cp (process spawn baseline)", timeit(lambda: subprocess.run(["cp", crate, dst()], check=True)))
        emit(f, "install", "tree 2000 files x 2 KB: copy (cp -R)", timeit(lambda: subprocess.run(["cp", "-R", tree, dst()], check=True), 5))
        if sys.platform == "darwin":
            emit(f, "install", "tree 2000 files x 2 KB: clonefile (cp -cR)", timeit(lambda: subprocess.run(["cp", "-cR", tree, dst()], check=True), 5))
        def hardlink_tree():
            d = dst()
            for dirpath, _, files in os.walk(tree):
                target = os.path.join(d, os.path.relpath(dirpath, tree))
                os.makedirs(target, exist_ok=True)
                for name in files:
                    os.link(os.path.join(dirpath, name), os.path.join(target, name))
        emit(f, "install", "tree 2000 files x 2 KB: hardlink each file", timeit(hardlink_tree, 5))
        # serve: read+send versus sendfile over loopback TCP
        size = os.path.getsize(crate)
        def sink(srv):
            conn, _ = srv.accept()
            while conn.recv(1 << 20):
                pass
            conn.close()
        def send(kind):
            srv = socket.socket()
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            th = threading.Thread(target=sink, args=(srv,))
            th.start()
            c = socket.create_connection(srv.getsockname())
            c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            t = time.perf_counter()
            with open(crate, "rb") as fh:
                if kind == "sendfile":
                    c.sendfile(fh)
                else:
                    c.sendall(fh.read())
            c.close()
            th.join()
            srv.close()
            return (time.perf_counter() - t) * 1000
        for kind in ("read+sendall", "sendfile"):
            emit(f, "serve", f"6.9 MB file over loopback: {kind}", [send(kind) for _ in range(RUNS)])
    finally:
        f.close()
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    main()
