#!/usr/bin/env python3
"""
SHADE-Sim week 4 -- feature-family ablation (D29).

Splits the 114 leakage-checked features into families by what they measure --
timing, size, and packet-count/structural -- and evaluates B1 (the same
detector class RQ1 used) trained on each family ALONE against the full
feature set, under E0, with the same grouped 5-fold CV methodology as RQ1.
Answers "which family of behavioural signal actually carries the detection
power", a question reviewers ask of any paper claiming feature importance
without checking it directly.

The "host-only" point some ablation studies include is B0 itself (RQ1's own
blocklist result): the 114 features here have a hard leakage guard
(models/data.py's feature_columns()) that forbids host/IP/port columns
entirely, so a host-only subset of THIS feature set does not exist by
construction. B0's RQ1 macro-F1 is the correct comparison point and is not
recomputed here.

  python3 models/ablation.py --dataset data/dataset/shade-bench-v2.csv \
      --out results/ablation.json
"""
import argparse
import json
import os
import sys

from sklearn.model_selection import GroupKFold

sys.path.insert(0, os.path.dirname(__file__))
import data as D
from detectors import B1Trees
from evaluate import score_predictions

# Every one of the 114 features assigned to exactly one family, built by
# inspecting the real column list (models/data.py's feature_columns()) rather
# than assumed from naming conventions guessed in advance.
TIMING = [
    "burst_max", "burst_mean", "burst_min", "burst_p25", "burst_p50",
    "burst_p75", "burst_p90", "burst_sd",
    "bytes_per_sec", "dir_change_rate", "dur_per_kb_down", "duration_s",
    "iat_all_max", "iat_all_mean", "iat_all_min", "iat_all_p25",
    "iat_all_p50", "iat_all_p75", "iat_all_p90", "iat_all_sd",
    "iat_down_cv", "iat_down_entropy", "iat_down_max", "iat_down_mean",
    "iat_down_min", "iat_down_p25", "iat_down_p50", "iat_down_p75",
    "iat_down_p90", "iat_down_sd",
    "iat_up_max", "iat_up_mean", "iat_up_min", "iat_up_p25", "iat_up_p50",
    "iat_up_p75", "iat_up_p90", "iat_up_sd",
    "iath_down_b0", "iath_down_b1", "iath_down_b2", "iath_down_b3",
    "iath_down_b4", "iath_down_b5", "iath_down_b6", "iath_down_b7",
    "iath_down_b8", "iath_down_b9",
    "idle_frac", "idle_max", "idle_mean", "idle_min", "idle_p25",
    "idle_p50", "idle_p75", "idle_p90", "idle_sd", "idle_total_s",
    "n_bursts", "n_idle_gaps_1s", "pkts_per_sec",
    "token_train_frac", "token_train_longest", "token_train_runs",
    "ttfb_ms",
]

SIZE = [
    "byte_ratio_down_up", "bytes_down", "bytes_per_pkt",
    "bytes_per_pkt_down", "bytes_total", "bytes_up",
    "payload_down", "payload_efficiency", "payload_up",
    "pl_down_max", "pl_down_mean", "pl_down_min", "pl_down_p25",
    "pl_down_p50", "pl_down_p75", "pl_down_p90", "pl_down_sd",
    "sz_down_cv", "sz_down_entropy", "sz_down_max", "sz_down_mean",
    "sz_down_min", "sz_down_p25", "sz_down_p50", "sz_down_p75",
    "sz_down_p90", "sz_down_sd",
    "sz_up_max", "sz_up_mean", "sz_up_min", "sz_up_p25", "sz_up_p50",
    "sz_up_p75", "sz_up_p90", "sz_up_sd",
    "szh_down_b0", "szh_down_b1", "szh_down_b2", "szh_down_b3",
    "szh_down_b4", "szh_down_b5", "szh_down_b6", "szh_down_b7",
]

STRUCTURAL = [
    "dir_changes", "n_pkts", "n_pkts_down", "n_pkts_up",
    "pkt_ratio_down_up", "saw_syn",
]

FAMILIES = {"timing": TIMING, "size": SIZE, "structural": STRUCTURAL}


def run_family(df, cols, seed=42):
    X, y = D.xy(df, cols, "y3")
    groups = D.groups(df)
    gkf = GroupKFold(n_splits=5)
    yt, yp = [], []
    for tr, te in gkf.split(X, y, groups=groups):
        det = B1Trees(seed=seed).fit(X[tr], y[tr])
        yp.extend(list(det.predict(X[te])))
        yt.extend(list(y[te]))
    return score_predictions(yt, yp, None, D.CLASS3)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", default="data/dataset/shade-bench-v2.csv")
    ap.add_argument("--out", default="results/ablation.json")
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    df = D.load(args.dataset, condition="E0")
    all_cols = D.feature_columns(df)

    accounted = set(TIMING) | set(SIZE) | set(STRUCTURAL)
    missing = set(all_cols) - accounted
    extra = accounted - set(all_cols)
    if missing:
        sys.exit(f"FATAL: {len(missing)} real feature column(s) not assigned "
                 f"to any family: {sorted(missing)}\n"
                 f"The family lists must partition the ACTUAL feature set, "
                 f"not a remembered one -- update TIMING/SIZE/STRUCTURAL "
                 f"above.")
    if extra:
        sys.exit(f"FATAL: family lists reference {len(extra)} column(s) not "
                 f"present in the dataset: {sorted(extra)}\n"
                 f"Stale entries left over from an earlier feature set.")
    print(f"[ablation] {len(all_cols)} features partitioned: "
          f"timing={len(TIMING)} size={len(SIZE)} structural={len(STRUCTURAL)}")

    print(f"\n=== feature-family ablation: B1-trees under E0, "
          f"grouped 5-fold CV ===")
    out = {}
    full = run_family(df, all_cols, args.seed)
    out["full_114"] = full
    print(f"  {'full (114)':14s} macroF1={full['macro_f1']:.4f}")

    for name, cols in FAMILIES.items():
        m = run_family(df, cols, args.seed)
        out[name] = m
        print(f"  {name:14s} macroF1={m['macro_f1']:.4f}  "
              f"(n={len(cols)} features)")

    print(f"\n  For reference, B0-blocklist (destination-only, from RQ1) "
          f"achieves macroF1=1.000 -- not recomputed here, since a "
          f"host-only subset of these 114 leakage-checked features does "
          f"not exist by construction.")

    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open(args.out, "w") as fh:
        json.dump(out, fh, indent=2, default=float)
    print(f"\n[ablation] wrote {args.out}")


if __name__ == "__main__":
    main()
