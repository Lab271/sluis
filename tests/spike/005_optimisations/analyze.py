#!/usr/bin/env python3
"""Spike 005 (issue #17): the results table, from the committed data/ only.

  analyze.py                  print the results table (reads data/)
  analyze.py --breakdown F..  used by bench_net.sh: JSON breakdown of a packument,
                              a corgi document and a sparse index file
Nothing here talks to a network. Every number printed comes from a file in data/.
"""
import json
import os
import statistics
import sys

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")


def size(v):
    return len(json.dumps(v, separators=(",", ":"), ensure_ascii=False).encode())


def breakdown(packument, corgi, index):
    out = {}
    with open(packument, "rb") as f:
        raw = f.read()
    doc = json.loads(raw)
    out["packument_bytes"] = len(raw)
    out["packument_versions"] = len(doc.get("versions", {}))
    top = {k: size(v) for k, v in doc.items()}
    out["packument_top_level_bytes"] = dict(sorted(top.items(), key=lambda kv: -kv[1])[:8])
    fields = {}
    for v in doc.get("versions", {}).values():
        for k, val in v.items():
            fields[k] = fields.get(k, 0) + size(val)
    out["per_version_field_bytes_total"] = dict(sorted(fields.items(), key=lambda kv: -kv[1])[:12])
    # What a client that installs needs is what the abbreviated form carries;
    # the gate needs `time` for the delay rule. Candidate trims of the FULL
    # document, computed by dropping fields and re-serialising compactly:
    def trimmed(drop_top=(), drop_ver=()):
        d = {k: v for k, v in doc.items() if k not in drop_top}
        d["versions"] = {n: {k: x for k, x in v.items() if k not in drop_ver} for n, v in doc["versions"].items()}
        return len(json.dumps(d, separators=(",", ":"), ensure_ascii=False).encode())
    out["compact_full_bytes"] = trimmed()
    out["trim_readme_top"] = trimmed(drop_top=("readme", "readmeFilename"))
    out["trim_readme_and_per_version_noise"] = trimmed(
        drop_top=("readme", "readmeFilename", "users"),
        drop_ver=("readme", "_npmUser", "_npmVersion", "_nodeVersion", "_npmOperationalInternal",
                  "maintainers", "contributors", "gitHead", "_hasShrinkwrap", "_id", "_from",
                  "description", "keywords", "bugs", "homepage", "author", "license", "repository"),
    )
    with open(corgi, "rb") as f:
        craw = f.read()
    out["corgi_bytes"] = len(craw)
    out["corgi_top_level_keys"] = list(json.loads(craw).keys())
    with open(index, "rb") as f:
        iraw = f.read()
    lines = [json.loads(line) for line in iraw.splitlines() if line.strip()]
    out["index_bytes"] = len(iraw)
    out["index_entries"] = len(lines)
    if lines:
        out["index_entry_keys"] = sorted(lines[-1].keys())
        out["index_bytes_per_entry"] = round(len(iraw) / len(lines), 1)
    print(json.dumps(out, indent=2))


def rows(name):
    path = os.path.join(DATA, name)
    with open(path) as f:
        head = f.readline().split()
        return [dict(zip(head, line.split())) for line in f if line.strip()]


def med(xs):
    return statistics.median(xs) if xs else float("nan")


def ms(x):
    return f"{float(x) * 1000:7.1f}"


def net_table(out):
    conn = rows("net_conn.tsv")
    out.append("== connection cost: cold (new TCP+TLS) versus warm (reused), median of runs, ms")
    out.append(f"{'host':20} {'variant':6} {'runs':>4} {'dns':>7} {'tcp':>7} {'tls':>7} {'cold-first-byte':>15} {'warm-first-byte':>15} {'handshake-saved':>15}")
    for host in sorted({r['host'] for r in conn}):
        for variant in ("h2", "h1", "tls12"):
            cold = [r for r in conn if r['host'] == host and r['variant'] == variant and r['phase'] == 'cold']
            warm = [r for r in conn if r['host'] == host and r['variant'] == variant and r['phase'] == 'warm']
            if not cold:
                continue
            f = lambda rs, k: med([float(r[k]) for r in rs])
            dns = f(cold, 'namelookup')
            tcp = f(cold, 'connect') - dns
            tls = f(cold, 'appconnect') - f(cold, 'connect')
            cfb = f(cold, 'starttransfer')
            wfb = f(warm, 'starttransfer') - 0.0
            proto = cold[0]['http_version']
            out.append(f"{host:20} {variant + '/' + proto:6} {len(cold):4} {ms(dns)} {ms(tcp)} {ms(tls)} {ms(cfb):>15} {ms(wfb):>15} {ms(cfb - wfb):>15}")
    out.append("   (first-byte times include the DNS lookup; the warm request reuses the connection and skips DNS, TCP and TLS.)")

    out.append("")
    out.append("== transfer size by content coding (bytes on the wire, --raw)")
    sizes = rows("net_sizes.tsv")
    by = {}
    for r in sizes:
        by.setdefault((r['object'], r['variant']), {})[r['requested']] = r
    out.append(f"{'object':24} {'variant':7} {'identity':>10} {'gzip':>10} {'br':>10} {'zstd':>10}  gzip/identity  best/identity")
    for (obj, var), codings in by.items():
        ident = int(codings['identity']['size']) if 'identity' in codings else 0
        cell = lambda c: int(codings[c]['size']) if c in codings else None
        show = lambda v: f"{v:10d}" if v is not None else f"{'-':>10}"
        best = min(v for v in (cell('identity'), cell('gzip'), cell('br'), cell('zstd')) if v is not None)
        g = cell('gzip')
        honoured = ",".join(c for c in ('gzip', 'br', 'zstd') if c in codings and codings[c]['coding'] == c) or "none"
        out.append(f"{obj:24} {var:7} {show(cell('identity'))} {show(g)} {show(cell('br'))} {show(cell('zstd'))}  {g / ident:13.3f}  {best / ident:13.3f}  honoured: {honoured}")
    out.append("   (a column shows what came back for that Accept-Encoding; an origin that ignores a coding sends identity, so the number repeats.)")

    out.append("")
    out.append("== transfer time by content coding, single request, new connection (ms)")
    for (obj, var), codings in by.items():
        cells = "  ".join(f"{c}={float(codings[c]['total_time']) * 1000:.0f}" for c in ('identity', 'gzip', 'br', 'zstd') if c in codings)
        out.append(f"{obj + ' ' + var:32} {cells}")

    out.append("")
    out.append("== compression at rest, local (bytes)")
    at = rows("net_atrest.tsv")
    for obj in dict.fromkeys(r['object'] for r in at):
        cells = "  ".join(f"{r['level']}={r['bytes']}" for r in at if r['object'] == obj)
        out.append(f"{obj:20} {cells}")

    out.append("")
    out.append("== conditional request on a warm connection, median ms")
    cond = rows("net_conditional.tsv")
    out.append(f"{'object':32} {'full 200':>9} {'304':>7} {'full bytes':>11} {'304 bytes':>10}")
    for obj in dict.fromkeys(r['object'] for r in cond):
        full = [r for r in cond if r['object'] == obj and r['phase'] == 'full']
        c = [r for r in cond if r['object'] == obj and r['phase'] == 'conditional']
        out.append(f"{obj:32} {ms(med([float(r['total_time']) for r in full])):>9} {ms(med([float(r['total_time']) for r in c])):>7} {int(med([int(r['size']) for r in full])):>11} {int(med([int(r['size']) for r in c])):>10}  (codes {sorted({r['code'] for r in full})}/{sorted({r['code'] for r in c})})")

    fan = rows("net_fanout.tsv")
    out.append("")
    out.append("== fan-out: six index files at once, wall ms (median of runs, includes curl start-up)")
    for mode in dict.fromkeys(r['mode'] for r in fan):
        out.append(f"{mode:28} {med([float(r['wall_ms']) for r in fan if r['mode'] == mode]):8.1f}")
    neg = rows("net_negative.tsv")
    out.append("")
    out.append("== negative answers, new connection, median ms")
    for obj in dict.fromkeys(r['object'] for r in neg):
        rs = [r for r in neg if r['object'] == obj]
        out.append(f"{obj:28} {ms(med([float(r['total_time']) for r in rs]))}  status {sorted({r['code'] for r in rs})}")

    bd = os.path.join(DATA, "net_packument_breakdown.json")
    if os.path.exists(bd):
        b = json.load(open(bd))
        out.append("")
        out.append("== packument trimming potential (typescript, identity bytes)")
        out.append(f"full packument                       {b['packument_bytes']:>10}  ({b['packument_versions']} versions)")
        out.append(f"same, compact re-serialisation       {b['compact_full_bytes']:>10}")
        out.append(f"minus readme                         {b['trim_readme_top']:>10}")
        out.append(f"minus readme and per-version noise   {b['trim_readme_and_per_version_noise']:>10}")
        out.append(f"abbreviated (corgi) document         {b['corgi_bytes']:>10}")
        out.append("largest top-level fields: " + ", ".join(f"{k}={v}" for k, v in b['packument_top_level_bytes'].items()))
        out.append("largest per-version fields (all versions): " + ", ".join(f"{k}={v}" for k, v in list(b['per_version_field_bytes_total'].items())[:6]))
        out.append(f"sparse index tokio: {b['index_bytes']} bytes, {b['index_entries']} entries, {b['index_bytes_per_entry']} bytes/entry")


def sluis_table(out):
    path = os.path.join(DATA, "sluis_scenarios.jsonl")
    if not os.path.exists(path):
        out.append("")
        out.append("== sluis scenarios: no data/sluis_scenarios.jsonl (run 'make bench')")
        return
    recs = [json.loads(line) for line in open(path) if line.strip()]
    out.append("")
    out.append("== sluis scenarios (wall time ms unless noted; runs = repetitions, median shown)")
    out.append(f"{'scenario':34} {'variant':28} {'runs':>4} {'median':>9} {'min':>9} {'max':>9}  note")
    keys = list(dict.fromkeys((r['scenario'], r['variant']) for r in recs))
    for sc, var in keys:
        rs = [r for r in recs if r['scenario'] == sc and r['variant'] == var]
        vals = [r['ms'] for r in rs if 'ms' in r]
        note = rs[0].get('note', '')
        if vals:
            out.append(f"{sc:34} {var:28} {len(vals):4} {med(vals):9.1f} {min(vals):9.1f} {max(vals):9.1f}  {note}")
        else:
            out.append(f"{sc:34} {var:28} {'-':>4} {'-':>9} {'-':>9} {'-':>9}  {note}")


def extra_tables(out):
    idle = os.path.join(DATA, "net_idle.tsv")
    if os.path.exists(idle):
        out.append("")
        out.append("== idle connection kept open by the origin (one connection per cell; layer 1 drops after 20 s)")
        rs = rows("net_idle.tsv")
        for host in dict.fromkeys(r['host'] for r in rs):
            out.append(f"{host:22} " + "  ".join(f"{r['idle_s']}s:{r['outcome']}" for r in rs if r['host'] == host))
    cc = os.path.join(DATA, "client_config.jsonl")
    if os.path.exists(cc):
        recs = [json.loads(line) for line in open(cc) if line.strip()]
        out.append("")
        out.append("== client settings through a warm sluis (new layer 3 per run; median of runs)")
        out.append(f"{'variant':56} {'runs':>4} {'median ms':>10} {'min':>8} {'max':>8} {'artifacts served':>17} {'upstream fetches':>17}")
        for v in dict.fromkeys(r['variant'] for r in recs):
            rs = [r for r in recs if r['variant'] == v]
            ms_ = [r['ms'] for r in rs]
            out.append(f"{v:56} {len(rs):4d} {med(ms_):10.1f} {min(ms_):8.1f} {max(ms_):8.1f} {int(med([r['artifacts'] for r in rs])):17d} {int(med([r['upstream_fetches'] for r in rs])):17d}")
    hd = os.path.join(DATA, "sluis_response_headers.txt")
    if os.path.exists(hd):
        out.append("")
        out.append("== what layer 3 tells clients about caching (data/sluis_response_headers.txt)")
        cur = None
        for line in open(hd).read().splitlines():
            if line.startswith("### "):
                cur = line[4:]
                out.append(cur)
            elif line.split(":")[0] in ("cache-control", "etag", "content-encoding", "connection", "last-modified", "age", "vary"):
                out.append("    " + line)


def fs_table(out):
    path = os.path.join(DATA, "fs.jsonl")
    if not os.path.exists(path):
        return
    recs = [json.loads(line) for line in open(path) if line.strip()]
    out.append("")
    out.append("== local file system and CPU (no network; median ms over runs)")
    for r in recs:
        if r["group"] == "env":
            out.append(f"platform: {r['note']}")
    out.append(f"{'group':8} {'measurement':72} {'median':>9} {'min':>9} {'max':>9}  note")
    for r in recs:
        if r["group"] != "env":
            out.append(f"{r['group']:8} {r['name']:72} {r['median_ms']:9.3f} {r['min_ms']:9.3f} {r['max_ms']:9.3f}  {r['note']}")


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--breakdown":
        breakdown(*sys.argv[2:5])
        return
    if not os.path.exists(os.path.join(DATA, "net_conn.tsv")):
        print("no data/: run 'make bench' first", file=sys.stderr)
        sys.exit(1)
    out = []
    env = os.path.join(DATA, "net_env.txt")
    if os.path.exists(env):
        out.append("== environment")
        out.extend(open(env).read().splitlines())
        out.append("")
    net_table(out)
    sluis_table(out)
    extra_tables(out)
    fs_table(out)
    text = "\n".join(out)
    print(text)


if __name__ == "__main__":
    main()
