#!/usr/bin/env python3
"""
SHADE-Sim week 3 -- evaluation harness.

Runs the experiments the paper's Results section needs, and writes a single
JSON of results so the figures and tables are generated from one source rather
than transcribed by hand.

  python3 models/evaluate.py --dataset data/dataset/shade-bench-v1.csv \
      --out results/ --experiments rq1,rq2,rq3,latency,overhead

Metrics reported for every detector:
  macro-F1, per-class recall, sanctioned->shadow confusion (false accusation),
  ROC-AUC on the binary task, FPR at fixed 95% TPR, wall-clock inference time.

FPR@95TPR is the headline operational number. A detector with 0.99 AUC and a
4% false-positive rate generates, on a 5000-endpoint network, more alerts per
day than a SOC can triage, and is therefore not deployable regardless of how
good the AUC looks.
"""

import argparse
import json
import os
import sys
import time
from collections import defaultdict

import numpy as np
from sklearn.metrics import (confusion_matrix, f1_score, precision_score,
                             recall_score, roc_auc_score)
from sklearn.model_selection import GroupKFold

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import data as D                      # noqa: E402
from detectors import (B0Blocklist, B1Trees, B2Sequence, B3Anomaly)  # noqa: E402


def fpr_at_tpr(y_true_bin, scores, target_tpr=0.95):
    """False positive rate at the threshold achieving target recall.

    Returns (fpr, threshold, achieved_tpr). If the target recall is
    unachievable at any threshold, returns the closest achievable point and
    flags it, rather than silently reporting a number for an operating point
    that does not exist.
    """
    y = np.asarray(y_true_bin).astype(int)
    s = np.asarray(scores, dtype=float)
    if y.sum() == 0 or (1 - y).sum() == 0:
        return float("nan"), float("nan"), float("nan")
    order = np.argsort(-s)
    y = y[order]
    s = s[order]
    tp = np.cumsum(y)
    fp = np.cumsum(1 - y)
    tpr = tp / max(1, y.sum())
    fpr = fp / max(1, (1 - y).sum())
    idx = np.searchsorted(tpr, target_tpr, side="left")
    if idx >= len(tpr):
        idx = len(tpr) - 1
    return float(fpr[idx]), float(s[idx]), float(tpr[idx])


def score_predictions(y_true, y_pred, scores=None, labels=None):
    labels = labels or sorted(set(list(y_true) + list(y_pred)))
    out = {
        "macro_f1": float(f1_score(y_true, y_pred, average="macro",
                                   labels=labels, zero_division=0)),
        "weighted_f1": float(f1_score(y_true, y_pred, average="weighted",
                                      labels=labels, zero_division=0)),
        "accuracy": float(np.mean(np.asarray(y_true) == np.asarray(y_pred))),
    }
    rec = recall_score(y_true, y_pred, average=None, labels=labels,
                       zero_division=0)
    pre = precision_score(y_true, y_pred, average=None, labels=labels,
                          zero_division=0)
    out["per_class"] = {l: {"recall": float(r), "precision": float(p)}
                        for l, r, p in zip(labels, rec, pre)}

    cm = confusion_matrix(y_true, y_pred, labels=labels)
    out["confusion"] = {"labels": labels, "matrix": cm.tolist()}

    # The two operationally meaningful confusions.
    if "sanctioned-ai" in labels and "shadow-ai" in labels:
        i = labels.index("sanctioned-ai")
        j = labels.index("shadow-ai")
        n_s = cm[i].sum()
        out["sanctioned_flagged_as_shadow"] = float(cm[i][j] / n_s) if n_s else 0.0
        n_h = cm[j].sum()
        out["shadow_missed_as_sanctioned"] = float(cm[j][i] / n_h) if n_h else 0.0

    if scores is not None:
        yb = np.array([1 if v == "shadow-ai" else 0 for v in y_true])
        if yb.sum() and (1 - yb).sum():
            try:
                out["auc_shadow"] = float(roc_auc_score(yb, scores))
            except ValueError:
                out["auc_shadow"] = float("nan")
            f, t, a = fpr_at_tpr(yb, scores, 0.95)
            out["fpr_at_95tpr"] = f
            out["threshold_at_95tpr"] = t
            out["achieved_tpr"] = a
    return out


def make_detectors(seed):
    return [B0Blocklist(), B1Trees(seed=seed), B2Sequence(seed=seed),
            B3Anomaly(seed=seed)]


# ---------------------------------------------------------------------------
def rq1_grouped_cv(df, cols, seed=42, n_splits=5):
    """RQ1: can unsanctioned AI use be detected under direct use (E0)?"""
    print("\n=== RQ1: detection under E0, grouped %d-fold CV ===" % n_splits)
    X, y = D.xy(df, cols, "y3")
    g = D.groups(df)
    n_groups = len(set(g))
    n_splits = min(n_splits, n_groups)
    if n_splits < 2:
        sys.exit("FATAL: need at least 2 endpoints for grouped CV")

    gkf = GroupKFold(n_splits=n_splits)
    results = defaultdict(lambda: {"y_true": [], "y_pred": [], "scores": [],
                                   "fit_s": [], "pred_s": []})

    for fold, (tr, te) in enumerate(gkf.split(X, y, groups=g)):
        for det in make_detectors(seed):
            binary_only = getattr(det, "binary_only", False)
            try:
                t0 = time.perf_counter()
                det.fit(X[tr], y[tr], df.iloc[tr])
                t1 = time.perf_counter()
                pred = det.predict(X[te], df.iloc[te])
                t2 = time.perf_counter()
                sc = det.predict_proba_shadow(X[te], df.iloc[te])
            except Exception as e:
                print(f"   fold {fold} {det.name}: FAILED ({e})")
                continue
            r = results[det.name]
            if binary_only:
                # B3 cannot separate sanctioned from shadow; map both to 'ai'
                # and evaluate the binary task only.
                r["y_true"].extend(["ai" if v != "benign" else "benign"
                                    for v in y[te]])
            else:
                r["y_true"].extend(list(y[te]))
            r["y_pred"].extend(list(pred))
            r["scores"].extend(list(sc))
            r["fit_s"].append(t1 - t0)
            r["pred_s"].append((t2 - t1) / max(1, len(te)) * 1000.0)

    out = {}
    for name, r in results.items():
        binary = set(r["y_true"]) <= {"ai", "benign"}
        labels = ["benign", "ai"] if binary else D.CLASS3
        m = score_predictions(r["y_true"], r["y_pred"],
                              None if binary else r["scores"], labels)
        m["mean_fit_s"] = float(np.mean(r["fit_s"]))
        m["mean_predict_ms_per_flow"] = float(np.mean(r["pred_s"]))
        m["binary_task_only"] = binary
        out[name] = m
        extra = ""
        if "fpr_at_95tpr" in m:
            extra = f"  FPR@95TPR={m['fpr_at_95tpr']:.4f}"
        if "sanctioned_flagged_as_shadow" in m:
            extra += (f"  sanctioned->shadow="
                      f"{m['sanctioned_flagged_as_shadow']:.3f}")
        print(f"   {name:16s} macroF1={m['macro_f1']:.4f}"
              f"  acc={m['accuracy']:.4f}{extra}")
    return out


# ---------------------------------------------------------------------------
def rq2_leave_one_provider_out(df, cols, seed=42):
    """RQ2: does a detector transfer to a provider it has never seen?

    The operationally relevant question. New AI services appear constantly, so
    accuracy on known providers overstates deployed performance.
    """
    print("\n=== RQ2: leave-one-provider-out ===")
    providers = sorted(p for p in df["provider_host"].dropna().unique()
                       if any(k in str(p) for k in
                              ("openai", "anthropic", "huggingface")))
    if len(providers) < 2:
        print("   SKIP: fewer than 2 AI providers in the dataset")
        return {}

    out = {}
    for held in providers:
        te_mask = df["provider_host"] == held
        # Hold out the provider's flows AND train only on other providers'
        # AI traffic; benign traffic stays in both.
        tr_mask = ~te_mask
        if te_mask.sum() < 10 or tr_mask.sum() < 50:
            continue
        X, y = D.xy(df, cols, "y3")
        det = B1Trees(seed=seed)
        det.fit(X[tr_mask.values], y[tr_mask.values], df[tr_mask])
        pred = det.predict(X[te_mask.values], df[te_mask])
        sc = det.predict_proba_shadow(X[te_mask.values], df[te_mask])
        m = score_predictions(y[te_mask.values], pred, sc, D.CLASS3)
        m["n_test"] = int(te_mask.sum())
        out[held] = m
        recall = m["per_class"].get("shadow-ai", {}).get("recall", float("nan"))
        print(f"   held out {held:24s} n={m['n_test']:5d}  "
              f"shadow recall={recall:.4f}  macroF1={m['macro_f1']:.4f}")
    return out


# ---------------------------------------------------------------------------
def rq3_evasion(df_all, cols, seed=42, train_condition="E0"):
    """RQ3: degradation under evasion.

    Trained on E0 only, then tested on each condition. This models the real
    deployment: a detector is trained before the employee starts evading, not
    after.
    """
    print("\n=== RQ3: evasion degradation (train on %s) ===" % train_condition)
    tr = df_all[df_all["condition"] == train_condition]
    if tr.empty:
        sys.exit(f"FATAL: no {train_condition} rows to train on")

    Xtr, ytr = D.xy(tr, cols, "y3")
    fitted = {}
    for det in make_detectors(seed):
        try:
            det.fit(Xtr, ytr, tr)
            fitted[det.name] = det
        except Exception as e:
            print(f"   {det.name}: fit failed ({e})")

    out = {}
    for cond in sorted(df_all["condition"].unique()):
        sub = df_all[df_all["condition"] == cond]
        if len(sub) < 20:
            continue
        Xte, yte = D.xy(sub, cols, "y3")
        out[cond] = {}
        line = f"   {cond:4s} n={len(sub):6d} "
        for name, det in fitted.items():
            binary_only = getattr(det, "binary_only", False)
            try:
                pred = det.predict(Xte, sub)
                sc = det.predict_proba_shadow(Xte, sub)
            except Exception as e:
                out[cond][name] = {"error": str(e)}
                continue
            if binary_only:
                yt = ["ai" if v != "benign" else "benign" for v in yte]
                m = score_predictions(yt, pred, None, ["benign", "ai"])
            else:
                m = score_predictions(yte, pred, sc, D.CLASS3)
            out[cond][name] = m
            line += f" {name.split('-')[0]}={m['macro_f1']:.3f}"
        print(line)

    # E5 is not measured. It is proved: on-device inference emits no packets,
    # so any network-only detector has zero recall by construction. Reporting a
    # number computed from an empty capture would be a category error.
    out["E5"] = {
        "_note": "on-device inference produces no corporate-network traffic; "
                 "network-only detection is exactly zero by construction, not "
                 "by measurement. See endpoint telemetry results.",
        "network_detection_macro_f1": 0.0,
        "network_detection_shadow_recall": 0.0,
        "proved_not_measured": True,
    }
    print("   E5   network detection = 0.000 (proved, not measured)")
    return out


# ---------------------------------------------------------------------------
def latency_experiment(dataset_dir, cols_hint, seed=42):
    """Accuracy as a function of packets observed.

    Requires prefix-truncated feature files (extract_features.py
    --prefix-packets). A detector needing 200 packets is useless for real-time
    response even at perfect accuracy.
    """
    print("\n=== detection latency: accuracy vs packets observed ===")
    import glob
    files = sorted(glob.glob(os.path.join(dataset_dir, "prefix_*.csv")))
    if not files:
        print("   SKIP: no prefix_*.csv files. Generate with:")
        print("     for N in 10 20 40 80 160; do "
              "python3 features/extract_features.py --prefix-packets $N ...")
        return {}
    out = {}
    for f in files:
        n = int(os.path.basename(f).split("_")[1].split(".")[0])
        df = D.load(f)
        cols = D.feature_columns(df)
        X, y = D.xy(df, cols, "y3")
        g = D.groups(df)
        gkf = GroupKFold(n_splits=min(5, len(set(g))))
        yt, yp = [], []
        for tr, te in gkf.split(X, y, groups=g):
            det = B1Trees(seed=seed).fit(X[tr], y[tr], df.iloc[tr])
            yp.extend(list(det.predict(X[te], df.iloc[te])))
            yt.extend(list(y[te]))
        m = score_predictions(yt, yp, None, D.CLASS3)
        out[n] = m
        print(f"   first {n:4d} packets: macroF1={m['macro_f1']:.4f}  "
              f"shadow recall="
              f"{m['per_class'].get('shadow-ai',{}).get('recall',0):.4f}")
    return out


def overhead_experiment(df, cols, seed=42):
    """Sensor cost: feature extraction and inference throughput."""
    print("\n=== sensor overhead ===")
    X, y = D.xy(df, cols, "y3")
    n = min(len(X), 5000)
    det = B1Trees(seed=seed).fit(X, y, df)
    t0 = time.perf_counter()
    det.predict(X[:n], df.iloc[:n])
    dt = time.perf_counter() - t0
    per_flow_ms = dt / n * 1000
    out = {
        "n_flows_timed": int(n),
        "total_predict_s": float(dt),
        "per_flow_ms": float(per_flow_ms),
        "flows_per_sec": float(n / dt) if dt > 0 else float("inf"),
        "n_features": len(cols),
    }
    print(f"   inference: {per_flow_ms:.4f} ms/flow "
          f"({out['flows_per_sec']:.0f} flows/s, {len(cols)} features)")
    print("   NOTE: this is inference only. Measure feature extraction "
          "throughput separately -- it dominates in deployment.")
    return out


# ---------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", default="data/dataset/shade-bench-v1.csv")
    ap.add_argument("--dataset-dir", default="data/dataset")
    ap.add_argument("--out", default="results")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--folds", type=int, default=5)
    ap.add_argument("--experiments",
                    default="rq1,rq2,rq3,latency,overhead")
    args = ap.parse_args()

    want = set(x.strip() for x in args.experiments.split(","))
    os.makedirs(args.out, exist_ok=True)

    df_all = D.load(args.dataset)
    D.describe(df_all, os.path.basename(args.dataset))
    cols = D.feature_columns(df_all)
    print(f"[eval] {len(cols)} numeric features after leakage filtering")

    df_e0 = df_all[df_all["condition"] == "E0"]
    if df_e0.empty:
        print("[eval] WARNING: no E0 rows; using all rows for RQ1/RQ2")
        df_e0 = df_all

    results = {
        "dataset": os.path.basename(args.dataset),
        "card": D.load_card(args.dataset).get("sha256", ""),
        "n_flows": int(len(df_all)),
        "n_features": len(cols),
        "seed": args.seed,
        "feature_columns": cols,
    }

    if "rq1" in want:
        results["rq1"] = rq1_grouped_cv(df_e0, cols, args.seed, args.folds)
    if "rq2" in want:
        results["rq2"] = rq2_leave_one_provider_out(df_e0, cols, args.seed)
    if "rq3" in want:
        results["rq3"] = rq3_evasion(df_all, cols, args.seed)
    if "latency" in want:
        results["latency"] = latency_experiment(args.dataset_dir, cols,
                                                args.seed)
    if "overhead" in want:
        results["overhead"] = overhead_experiment(df_e0, cols, args.seed)

    # Feature importances: useful for the paper and a fast sanity check. If
    # something topology-shaped tops the list, revisit the leakage filter.
    try:
        X, y = D.xy(df_e0, cols, "y3")
        det = B1Trees(seed=args.seed, kind="rf").fit(X, y, df_e0)
        imps = det.importances(cols, top=20)
        results["feature_importance_top20"] = imps
        print("\n=== top features (random forest) ===")
        for c, v in imps[:12]:
            print(f"   {c:28s} {v:.4f}")
    except Exception as e:
        print(f"[eval] importance failed: {e}")

    path = os.path.join(args.out, "results.json")
    with open(path, "w") as fh:
        json.dump(results, fh, indent=1, default=float)
    print(f"\n[eval] wrote {path}")
    print("[eval] generate figures with: python3 models/figures.py")


if __name__ == "__main__":
    main()
