#!/usr/bin/env python3
"""Spike 005 (issue #17): how long do the registries keep an idle HTTPS
connection open? Layer 1 drops a pooled connection after 20 s idle
(client.rs IDLE_TTL); if the origins keep them longer, a longer TTL saves a
handshake per idle period. For each host and each idle time, one connection:
request, wait, request again on the same connection; the outcome says whether
the server still had it. Certificate checking is off: only the connection's
lifetime is measured. One connection per (host, idle time), a few requests.

  idle_probe.py OUTPUT.tsv
"""
import http.client
import ssl
import sys
import threading
import time

UA = "sluis-spike-005 (https://github.com/iheitlager/sluis)"
HOSTS = {"index.crates.io": "/config.json", "registry.npmjs.org": "/ms"}
IDLES = [10, 20, 40, 65, 95]
results = []
lock = threading.Lock()


def probe(host, path, idle):
    ctx = ssl._create_unverified_context()
    c = http.client.HTTPSConnection(host, timeout=20, context=ctx)
    hdr = {"User-Agent": UA, "Accept": "application/vnd.npm.install-v1+json"}
    try:
        c.request("GET", path, headers=hdr)
        c.getresponse().read()
        time.sleep(idle)
        t = time.perf_counter()
        c.request("GET", path, headers=hdr)
        r = c.getresponse()
        r.read()
        outcome = f"alive {r.status}"
    except Exception as e:
        outcome = f"closed {type(e).__name__}"
    with lock:
        results.append((host, idle, outcome))
    c.close()


def main():
    threads = []
    for host, path in HOSTS.items():
        for idle in IDLES:
            t = threading.Thread(target=probe, args=(host, path, idle))
            t.start()
            threads.append(t)
            time.sleep(1)
    for t in threads:
        t.join()
    with open(sys.argv[1], "w") as f:
        f.write("host idle_s outcome\n")
        for host, idle, outcome in sorted(results):
            f.write(f"{host} {idle} {outcome.replace(' ', '_')}\n")


if __name__ == "__main__":
    main()
