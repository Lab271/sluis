"""Spike 006 probe: is a version's `.info` Time when it was published?

index.golang.org lists every version in the order proxy.golang.org first saw
it, with that moment as `Timestamp`. The `.info` file's `Time` is what the go
command and a delay rule would read. This compares the two for a sample of
the index: if `.info` Time is the commit or tag time, it can lie far before
the version became fetchable, and an author can backdate it.

usage: python3 probe.py [SINCE]   (RFC 3339, default: 7 days ago)
"""

import json
import sys
import urllib.request
from datetime import datetime, timedelta, timezone

INDEX = "https://index.golang.org/index"
PROXY = "https://proxy.golang.org"
SAMPLE = 400


def get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "sluis-spike-006-probe"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        return resp.read().decode()


def escape(path):
    return "".join("!" + c.lower() if c.isupper() else c for c in path)


def parse(ts):
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def main():
    since = sys.argv[1] if len(sys.argv) > 1 else (datetime.now(timezone.utc) - timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
    entries = [json.loads(line) for line in get(f"{INDEX}?since={since}&limit={SAMPLE}").splitlines() if line]
    rows = []
    for e in entries:
        try:
            info = json.loads(get(f"{PROXY}/{escape(e['Path'])}/@v/{escape(e['Version'])}.info"))
        except Exception as err:  # gone, retracted from the proxy, or a hiccup
            rows.append((e, None, str(err)))
            continue
        rows.append((e, info, None))
    lag = []
    for e, info, err in rows:
        if info is None:
            continue
        pseudo = "-0." in e["Version"] or e["Version"].count("-") >= 2 and len(e["Version"].split("-")[-1]) == 12
        lag.append(((parse(e["Timestamp"]) - parse(info["Time"])).total_seconds(), pseudo, e, info))
    lag.sort(key=lambda r: r[0])
    print(f"{len(entries)} index entries since {since}; {len(lag)} with an .info, {len(rows) - len(lag)} failed")
    for label, keep in (("tagged", lambda p: not p), ("pseudo-versions", lambda p: p)):
        sub = [r for r in lag if keep(r[1])]
        if not sub:
            continue
        secs = sorted(r[0] for r in sub)
        pct = lambda q: secs[min(len(secs) - 1, int(q * len(secs)))]
        later = sum(1 for s in secs if s < 0)
        print(f"\n{label}: {len(sub)}; first seen minus .info Time")
        print(f"  median {pct(0.5) / 3600:.1f} h, p90 {pct(0.9) / 86400:.1f} d, max {secs[-1] / 86400:.0f} d")
        print(f"  .info Time after first seen: {later}")
        print(f"  first seen > 3 days after .info Time: {sum(1 for s in secs if s > 3 * 86400)} "
              f"({100 * sum(1 for s in secs if s > 3 * 86400) / len(secs):.0f} %)")
        for s, _, e, info in sub[-3:]:
            print(f"    {e['Path']}@{e['Version']}: .info {info['Time']}, first seen {e['Timestamp']} ({s / 86400:.0f} d)")
    origin = sum(1 for _, info, _ in rows if info and "Origin" in info)
    print(f"\n.info with an Origin (VCS, commit hash, ref): {origin} of {len(lag)}")


if __name__ == "__main__":
    main()
