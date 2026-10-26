#!/usr/bin/env python3
"""
SHADE-Sim D6 -- join agent labels to Zeek flows and score the join.

This is the gate for D5-D6. A testbed whose labels do not join cleanly to its
flows produces a dataset that is worse than useless: it looks fine, trains fine,
and reports accuracy that means nothing.

The join key is (src_ip, src_port). The agent binds source ports explicitly and
each endpoint owns a disjoint 1000-port range, so the join is exact -- no time
windows, no nearest-neighbour matching, no tolerance parameter to tune.

  python3 scripts/join_labels.py \
      --labels data/labels --zeek data/zeek/current --run r001 \
      --out data/labels/joined_r001.csv

Stdlib only: this runs before pandas is needed in week 2.
"""

import argparse
import csv
import glob
import gzip
import os
import sys
from collections import Counter, defaultdict

MIN_JOIN_RATE = 0.95


def read_zeek_tsv(path):
    """Parse a Zeek TSV log using its #fields header. Handles .gz rotations."""
    op = gzip.open if path.endswith(".gz") else open
    fields, sep = None, "\t"
    rows = []
    with op(path, "rt", errors="replace") as fh:
        for line in fh:
            if line.startswith("#separator"):
                raw = line.strip().split(" ", 1)[1]
                sep = raw.encode().decode("unicode_escape")
                continue
            if line.startswith("#fields"):
                fields = line.rstrip("\n").split(sep)[1:]
                continue
            if line.startswith("#"):
                continue
            if fields is None:
                continue
            parts = line.rstrip("\n").split(sep)
            if len(parts) != len(fields):
                continue
            rows.append(dict(zip(fields, parts)))
    return rows


def load_conn(zeek_dir):
    """Collect conn.log plus any rotated/compressed siblings.

    Patterns are deduplicated by resolved path: 'conn.log' and 'conn*.log'
    both match the live log, and counting it twice silently inflates the
    connection count and the duplicate-port warning.
    """
    seen, rows = set(), []
    for pat in ("conn.log", "conn.*.log.gz", "conn*.log"):
        for p in sorted(glob.glob(os.path.join(zeek_dir, pat))):
            rp = os.path.realpath(p)
            if rp in seen:
                continue
            seen.add(rp)
            rows.extend(read_zeek_tsv(p))
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--labels", default="data/labels")
    ap.add_argument("--zeek", default="data/zeek/current")
    ap.add_argument("--run", required=True)
    ap.add_argument("--out", default=None)
    ap.add_argument("--min-join-rate", type=float, default=MIN_JOIN_RATE)
    args = ap.parse_args()

    # ---- labels ----------------------------------------------------------
    lab_files = sorted(glob.glob(os.path.join(
        args.labels, f"sessions_{args.run}_*.csv")))
    if not lab_files:
        sys.exit(f"FATAL: no label files matching sessions_{args.run}_*.csv "
                 f"in {args.labels}")

    labels = []
    for p in lab_files:
        with open(p) as fh:
            for row in csv.DictReader(fh):
                labels.append(row)
    print(f"[join] {len(labels)} labelled flows from {len(lab_files)} endpoints")

    # ---- zeek ------------------------------------------------------------
    conns = load_conn(args.zeek)
    if not conns:
        sys.exit(f"FATAL: no conn.log rows found in {args.zeek}. "
                 f"Is Zeek running and capturing on the corp interface?")
    print(f"[join] {len(conns)} Zeek connections")

    index = {}
    dupes = 0
    for c in conns:
        k = (c.get("id.orig_h"), c.get("id.orig_p"))
        if k in index:
            dupes += 1
        index[k] = c

    # ---- join ------------------------------------------------------------
    joined, missed = [], []
    for L in labels:
        k = (L["src_ip"], str(L["src_port"]))
        c = index.get(k)
        if c is None:
            missed.append(L)
            continue
        joined.append({**L,
                       "condition": L.get("condition", "E0"),
                       "zeek_uid": c.get("uid"),
                       "zeek_ts": c.get("ts"),
                       "resp_h": c.get("id.resp_h"),
                       "resp_p": c.get("id.resp_p"),
                       "proto": c.get("proto"),
                       "service": c.get("service"),
                       "duration": c.get("duration"),
                       "orig_bytes": c.get("orig_bytes"),
                       "resp_bytes": c.get("resp_bytes"),
                       "orig_pkts": c.get("orig_pkts"),
                       "resp_pkts": c.get("resp_pkts"),
                       "conn_state": c.get("conn_state")})

    rate = len(joined) / len(labels) if labels else 0.0
    print(f"[join] matched {len(joined)}/{len(labels)} = {rate:.1%}"
          + (f"   ({dupes} duplicate src ports in conn.log)" if dupes else ""))

    # ---- port-range sanity check ----------------------------------------
    # Each endpoint owns ports 20000+idx*1000 .. +999 (reduced from 2000 --
    # see agent.py for why). A flow outside its own range means the join
    # matched the wrong endpoint.
    bad_range = 0
    for j in joined:
        idx = int("".join(ch for ch in j["emp_id"] if ch.isdigit()) or "0")
        lo = 20000 + idx * 1000
        if not (lo <= int(j["src_port"]) <= lo + 999):
            bad_range += 1
    if bad_range:
        print(f"[join] WARNING: {bad_range} flows outside their endpoint's "
              f"port range -- the join is matching across endpoints")

    # ---- class balance ---------------------------------------------------
    per_class = Counter(j["class"] for j in joined)
    per_emp = Counter(j["emp_id"] for j in joined)
    print("\n[join] flows per class:")
    for k, v in per_class.most_common():
        print(f"   {k:20s} {v:6d}  ({v/len(joined):5.1%})")
    print(f"\n[join] endpoints contributing: {len(per_emp)}"
          f"   min={min(per_emp.values())} max={max(per_emp.values())}")

    # ---- errors and unmatched -------------------------------------------
    errs = Counter(L["error"].split(":")[0] for L in labels if L["error"])
    if errs:
        print("\n[join] client errors (these produce labels with no flow):")
        for k, v in errs.most_common():
            print(f"   {k:30s} {v}")

    if missed:
        by_cls = Counter(m["class"] for m in missed)
        print("\n[join] unmatched labels by class:")
        for k, v in by_cls.most_common(8):
            print(f"   {k:20s} {v}")
        print("   sample:", {k: missed[0][k] for k in
                             ("emp_id", "class", "src_ip", "src_port",
                              "status", "error")})

    # ---- sanity: does the AI/benign contrast exist? ----------------------
    agg = defaultdict(lambda: [0, 0.0, 0.0, 0.0])
    for j in joined:
        try:
            d = float(j["duration"] or 0)
            rb = float(j["resp_bytes"] or 0)
            rp = float(j["resp_pkts"] or 0)
        except ValueError:
            continue
        a = agg[j["class"]]
        a[0] += 1
        a[1] += d
        a[2] += rb
        a[3] += rp
    print("\n[join] mean flow shape by class (the signal your models will use):")
    print(f"   {'class':20s} {'n':>6s} {'dur_s':>8s} {'resp_B':>10s} "
          f"{'resp_pkts':>10s} {'B/pkt':>8s}")
    for k in sorted(agg, key=lambda x: -agg[x][0]):
        n, d, b, p = agg[k]
        if n == 0:
            continue
        print(f"   {k:20s} {n:6d} {d/n:8.2f} {b/n:10.0f} {p/n:10.1f} "
              f"{(b/p if p else 0):8.1f}")

    # ---- write -----------------------------------------------------------
    out = args.out or os.path.join(args.labels, f"joined_{args.run}.csv")
    if joined:
        with open(out, "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(joined[0].keys()))
            w.writeheader()
            w.writerows(joined)
        print(f"\n[join] wrote {out}")

    # ---- gate ------------------------------------------------------------
    print()
    problems = []
    if rate < args.min_join_rate:
        problems.append(f"join rate {rate:.1%} < {args.min_join_rate:.0%}")
    if bad_range:
        problems.append(f"{bad_range} cross-endpoint port matches")
    if len(per_class) < 7:
        problems.append(f"only {len(per_class)} classes present, expected >=7")
    for need in ("benign-chat", "benign-video", "shadow-ai-chat",
                 "sanctioned-ai"):
        if per_class.get(need, 0) < 5:
            problems.append(f"class '{need}' has only {per_class.get(need,0)} flows")

    if problems:
        print("  D5-D6 JOIN GATE: NOT CLEARED")
        for p in problems:
            print(f"   - {p}")
        print("\n  Most likely causes, in order:")
        print("   1. Zeek was not running for the whole collection window")
        print("   2. flows still open when you joined -- conn.log is written at")
        print("      flow close; wait 30s after the run, or check for long")
        print("      benign-chat polls still in flight")
        print("   3. TIME_WAIT port reuse -- raise the per-endpoint port range")
        print("   4. run too short for rare classes; extend --duration")
        sys.exit(1)

    print(f"  D5-D6 JOIN GATE: CLEARED  ({rate:.1%} join, "
          f"{len(per_class)} classes, {len(per_emp)} endpoints)")


if __name__ == "__main__":
    main()
