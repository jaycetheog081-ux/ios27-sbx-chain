#!/usr/bin/env python3
# lang: Python 3 — file: matrix.py ; version x vulnerability exposure for iOS 27.x
import csv, sys

VERSIONS = ["27.0.1", "27.1", "27.2", "27.2.1", "27.3"]

def vkey(s):
    return tuple(int(x) for x in s.split("."))

def load(path):
    rows = list(csv.DictReader(open(path)))
    for r in rows:
        r["fixed_in"] = (r.get("fixed_in") or "").strip() or "99.0"
    return rows

def main(path):
    rows = load(path)
    w = max(len(r["cve"]) for r in rows) + 2
    print(f"{'cve':<{w}}{'fixed':<7}" + "".join(f"{v:>8}" for v in VERSIONS) + "  component")
    for r in rows:
        cells = "".join(
            f"{'LIVE' if vkey(v) < vkey(r['fixed_in']) else '-':>8}" for v in VERSIONS
        )
        print(f"{r['cve']:<{w}}{r['fixed_in']:<7}{cells}  {r['component']}")
    print()
    for v in VERSIONS:
        live = [r["cve"] for r in rows if vkey(v) < vkey(r["fixed_in"])]
        print(f"[{v}] live sandbox-escape-class CVEs: {len(live)}")

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "data/cves.csv")
