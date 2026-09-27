#!/usr/bin/env python3
"""Spike 003 (issue #4): analyse the evidence saved by probe.sh. Reads data/ only."""
import json, re, pathlib, html

D = pathlib.Path(__file__).parent / "data"

def headers(name):
    out = {}
    for line in (D / name).read_text(errors="replace").splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            out[k.strip().lower()] = v.strip()
    return out

print("== 1. Sparse index: fields per entry")
for crate in ("itoa", "cfg-if"):
    lines = [json.loads(l) for l in (D / f"index_{crate}.jsonl").read_text().splitlines() if l.strip()]
    keys = sorted(set().union(*(l.keys() for l in lines)))
    datey = [k for k in keys if re.search(r"time|date|created|publish|at$", k)]
    print(f"   {crate}: {len(lines)} versions, fields: {keys}")
    print(f"   {crate}: date-like fields: {datey or 'none'}")
    h = headers(f"index_{crate}.headers")
    print(f"   {crate}: last-modified={h.get('last-modified')} cache-control={h.get('cache-control')}")

print("== 2. Web API: created_at")
for crate in ("itoa", "cfg-if"):
    d = json.loads((D / f"api_{crate}.json").read_text())
    vs = d["versions"]
    print(f"   {crate}: {len(vs)} versions returned; meta={d.get('meta')}")
    for v in vs[:3]:
        print(f"      {v['num']:>8}  created_at={v['created_at']}  yanked={v['yanked']}  checksum={v['checksum'][:16]}...")
    h = headers(f"api_{crate}.headers")
    rl = {k: v for k, v in h.items() if "ratelimit" in k or k in ("retry-after", "cache-control", "server", "via")}
    print(f"   {crate}: response headers of interest: {rl}")

print("== 3. Database dump (HEAD only)")
h = headers("dump.headers")
size = int(h.get("content-length", "0"))
print(f"   content-length={size} bytes (~{size/1e9:.2f} GB), last-modified={h.get('last-modified')}, server={h.get('server')}, via={h.get('via')}")

print("== 4. Data access policy: https://crates.io/data-access (JavaScript page; see FINDINGS.md)")

print("== 5. pubtime coverage and agreement with the API")
for crate in ("itoa", "cfg-if"):
    idx = [json.loads(l) for l in (D / f"index_{crate}.jsonl").read_text().splitlines() if l.strip()]
    api = {v["num"]: v["created_at"] for v in json.loads((D / f"api_{crate}.json").read_text())["versions"]}
    with_pt = [e for e in idx if e.get("pubtime")]
    without = [e["vers"] for e in idx if not e.get("pubtime")]
    print(f"   {crate}: pubtime in {len(with_pt)}/{len(idx)} entries; missing for: {without or 'none'}")
    agree = sum(1 for e in with_pt if api.get(e["vers"], "")[:19] == e["pubtime"][:19])
    print(f"   {crate}: pubtime equals API created_at (to the second) for {agree}/{len(with_pt)}")
    for e in idx[:2] + idx[-2:]:
        print(f"      {e['vers']:>8}  pubtime={e.get('pubtime')}  api={api.get(e['vers'])}")
