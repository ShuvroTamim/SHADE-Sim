#!/usr/bin/env python3
"""
SHADE-Sim D14 -- assemble, check, split and freeze the dataset.

Merges per-run feature files into SHADE-Bench, runs integrity checks that
would otherwise surface as inexplicable model behaviour in week 3, assigns
leakage-safe splits, and writes a dataset card.

SPLITTING. Splits are assigned by ENDPOINT, not by flow. A random flow-level
split puts the same employee's traffic in both train and test, and because
each employee is driven by a persona with fixed class weights and think-time
parameters, the model can identify the employee and infer the class from that.
Reported accuracy then measures memorisation. Grouping by endpoint is the
minimum defensible protocol; we also emit a provider column so that
leave-one-provider-out can be run without re-splitting.

  python3 features/build_dataset.py \
      --features data/features --out data/dataset \
      --test-endpoints 4 --seed 42
"""

import argparse
import csv
import glob
import hashlib
import json
import os
import statistics
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone

META_COLS = {"run_id", "condition", "emp_id", "role", "persona", "label",
             "subclass", "provider_host", "src_port", "split",
             "prefix_packets"}

# Any of these appearing as a feature is a leak, not a feature.
FORBIDDEN = {"server_ip", "server_port", "dst_ip", "dst_port", "sni",
             "ja3", "ja4", "client_ip", "ts", "timestamp"}


def load(features_dir):
    rows = []
    files = sorted(glob.glob(os.path.join(features_dir, "*.csv")))
    if not files:
        sys.exit(f"FATAL: no feature CSVs in {features_dir}")
    for p in files:
        with open(p) as fh:
            n = 0
            for r in csv.DictReader(fh):
                rows.append(r)
                n += 1
        print(f"[build] {os.path.basename(p):28s} {n:7d} rows")
    return rows


def check_integrity(rows, feat_cols):
    """Run the checks that catch silent corruption. Returns a problem list."""
    problems, warnings = [], []

    for c in feat_cols:
        if c.lower() in FORBIDDEN:
            problems.append(f"forbidden feature column present: {c}")

    # Constant columns carry no information and usually indicate a bug.
    const = []
    for c in feat_cols:
        vals = {r[c] for r in rows}
        if len(vals) <= 1:
            const.append(c)
    if const:
        warnings.append(f"{len(const)} constant feature(s): "
                        f"{', '.join(sorted(const)[:8])}"
                        + (" ..." if len(const) > 8 else ""))

    # Non-numeric or non-finite values will break every model downstream.
    bad = Counter()
    for r in rows:
        for c in feat_cols:
            v = r[c]
            try:
                f = float(v)
            except (TypeError, ValueError):
                bad[c] += 1
                continue
            if f != f or f in (float("inf"), float("-inf")):
                bad[c] += 1
    if bad:
        problems.append(f"non-finite or non-numeric values in: {dict(bad)}")

    # Exact duplicate feature vectors suggest a double-counted pcap.
    seen, dupes = set(), 0
    for r in rows:
        h = hashlib.md5(
            "|".join(r[c] for c in feat_cols).encode()).hexdigest()
        if h in seen:
            dupes += 1
        seen.add(h)
    if dupes:
        warnings.append(f"{dupes} exactly duplicated feature vectors "
                        f"({dupes/len(rows):.1%}) -- check for a pcap or "
                        f"feature file processed twice")

    # A class present on only one endpoint cannot survive a grouped split.
    per_class_eps = defaultdict(set)
    for r in rows:
        per_class_eps[r["label"]].add(r["emp_id"])
    for cls, eps in sorted(per_class_eps.items()):
        if len(eps) < 2:
            problems.append(f"class '{cls}' appears on only {len(eps)} "
                            f"endpoint(s); a grouped split cannot place it in "
                            f"both train and test")

    # Severe imbalance is not fatal but changes how results must be read.
    counts = Counter(r["label"] for r in rows)
    if counts:
        lo, hi = min(counts.values()), max(counts.values())
        if hi / max(1, lo) > 50:
            warnings.append(f"class imbalance {hi}:{lo} exceeds 50:1 -- "
                            f"report per-class recall, not just accuracy")

    return problems, warnings


def assign_splits(rows, n_test, n_val, seed):
    eps = sorted({r["emp_id"] for r in rows if r["emp_id"]})
    if len(eps) < n_test + n_val + 1:
        sys.exit(f"FATAL: {len(eps)} endpoints cannot be split into "
                 f"{n_test} test + {n_val} val + train")
    import random
    rng = random.Random(seed)
    shuffled = eps[:]
    rng.shuffle(shuffled)
    test = set(shuffled[:n_test])
    val = set(shuffled[n_test:n_test + n_val])
    for r in rows:
        r["split"] = ("test" if r["emp_id"] in test
                      else "val" if r["emp_id"] in val else "train")
    return sorted(test), sorted(val), sorted(set(eps) - test - val)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--features", default="data/features")
    ap.add_argument("--out", default="data/dataset")
    ap.add_argument("--test-endpoints", type=int, default=4)
    ap.add_argument("--val-endpoints", type=int, default=2)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--name", default="shade-bench-v1")
    ap.add_argument("--force", action="store_true",
                    help="write even if integrity checks fail (do not use)")
    args = ap.parse_args()

    rows = load(args.features)
    print(f"[build] {len(rows)} total rows")
    if not rows:
        sys.exit("FATAL: nothing to build")

    all_cols = list(rows[0].keys())
    feat_cols = [c for c in all_cols if c not in META_COLS]
    print(f"[build] {len(feat_cols)} feature columns")

    print("\n[build] integrity checks")
    problems, warnings = check_integrity(rows, feat_cols)
    for w in warnings:
        print(f"   WARN  {w}")
    for p in problems:
        print(f"   FAIL  {p}")
    if problems and not args.force:
        sys.exit("\n[build] integrity checks failed. Fix the cause rather "
                 "than passing --force: every one of these produces results "
                 "that look plausible and are wrong.")

    test, val, train = assign_splits(rows, args.test_endpoints,
                                     args.val_endpoints, args.seed)
    print(f"\n[build] split by endpoint (seed {args.seed})")
    print(f"   train {len(train):2d}: {', '.join(train)}")
    print(f"   val   {len(val):2d}: {', '.join(val)}")
    print(f"   test  {len(test):2d}: {', '.join(test)}")

    by_split = Counter(r["split"] for r in rows)
    print(f"   flows: train={by_split['train']} val={by_split['val']} "
          f"test={by_split['test']}")

    # A class missing from test makes the test set unusable for that class.
    for sp in ("train", "val", "test"):
        cls = {r["label"] for r in rows if r["split"] == sp}
        missing = {r["label"] for r in rows} - cls
        if missing:
            print(f"   WARN  '{sp}' split is missing class(es): "
                  f"{', '.join(sorted(missing))}")

    os.makedirs(args.out, exist_ok=True)
    out_csv = os.path.join(args.out, f"{args.name}.csv")
    cols = [c for c in all_cols if c != "split"] + ["split"]
    with open(out_csv, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)

    with open(out_csv, "rb") as fh:
        sha = hashlib.sha256(fh.read()).hexdigest()

    counts = Counter(r["label"] for r in rows)
    conds = Counter(r["condition"] for r in rows)
    provs = Counter(r["provider_host"] for r in rows if r["provider_host"])
    eps = Counter(r["emp_id"] for r in rows)

    card = {
        "name": args.name,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "sha256": sha,
        "n_flows": len(rows),
        "n_features": len(feat_cols),
        "n_endpoints": len(eps),
        "feature_columns": feat_cols,
        "meta_columns": sorted(META_COLS),
        "excluded_by_design": sorted(FORBIDDEN),
        "class_counts": dict(counts.most_common()),
        "condition_counts": dict(conds.most_common()),
        "provider_counts": dict(provs.most_common()),
        "splits": {"train": train, "val": val, "test": test,
                   "seed": args.seed, "grouped_by": "emp_id"},
        "split_flow_counts": dict(by_split),
        "integrity_warnings": warnings,
        "notes": [
            "Labels are generated by construction and joined on "
            "(src_ip, src_port); label noise is zero.",
            "Destination address, port, SNI and TLS fingerprint are excluded "
            "from features by design; see excluded_by_design.",
            "Splits are grouped by endpoint. Do not re-split at flow level.",
            "Class balance follows the persona mix, which is a modelling "
            "choice rather than a measured organisational composition.",
        ],
    }
    with open(os.path.join(args.out, f"{args.name}.card.json"), "w") as fh:
        json.dump(card, fh, indent=1)

    print(f"\n[build] wrote {out_csv}")
    print(f"[build] sha256 {sha[:32]}...")
    print(f"[build] card   {args.out}/{args.name}.card.json")

    print("\n[build] class balance:")
    for k, v in counts.most_common():
        print(f"   {k:20s} {v:7d}  ({v/len(rows):5.1%})")
    print("[build] conditions:")
    for k, v in conds.most_common():
        print(f"   {k:20s} {v:7d}")

    print("\n[build] DATASET FROZEN. Record the sha256 in the paper.")
    print("[build] From here on, collect nothing new without a version bump.")


if __name__ == "__main__":
    main()
