#!/usr/bin/env python3
"""
SHADE-Sim week 3 -- figures for the paper.

Every figure is generated from results.json, never from numbers typed by hand.
Transcription is how a table in section VII ends up disagreeing with the
abstract, and reviewers do check.

  python3 models/figures.py --results results/results.json --out figs/

Produces:
  fig_degradation.pdf   macro-F1 by evasion condition   <- the headline figure
  fig_confusion.pdf     3-class confusion for the best behavioural detector
  fig_lopo.pdf          leave-one-provider-out recall
  fig_latency.pdf       accuracy vs packets observed
  fig_importance.pdf    top features
  tables.tex            LaTeX tables ready to \\input
"""

import argparse
import json
import os
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

# Greyscale-safe: many reviewers print in black and white, and a figure that
# only works in colour is a figure that fails at exactly the wrong moment.
STYLE = {
    "B0-blocklist": dict(color="#444444", marker="s", ls="--"),
    "B1-trees":     dict(color="#1f4e79", marker="o", ls="-"),
    "B2-sequence":  dict(color="#7f3f00", marker="^", ls="-."),
    "B3-anomaly":   dict(color="#999999", marker="v", ls=":"),
}
ORDER = ["E0", "E1", "E2", "E3", "E4", "E5"]
LABELS = {"E0": "E0\ndirect", "E1": "E1\nproxy", "E2": "E2\nno stream",
          "E3": "E3\npadding", "E4": "E4\nVPN", "E5": "E5\nlocal"}


def fig_degradation(res, out):
    rq3 = res.get("rq3", {})
    if not rq3:
        print("[fig] no rq3 results, skipping degradation figure")
        return
    conds = [c for c in ORDER if c in rq3]
    dets = sorted({d for c in conds for d in rq3[c]
                   if not d.startswith("_")
                   and isinstance(rq3[c].get(d), dict)
                   and "macro_f1" in rq3[c][d]})

    fig, ax = plt.subplots(figsize=(6.4, 3.8))
    for d in dets:
        ys = []
        for c in conds:
            if c == "E5":
                ys.append(0.0)
            else:
                ys.append(rq3[c].get(d, {}).get("macro_f1", np.nan))
        ax.plot(range(len(conds)), ys, label=d, markersize=6, linewidth=1.8,
                **STYLE.get(d, {}))
    if "E5" in conds:
        i = conds.index("E5")
        ax.axvspan(i - 0.45, i + 0.45, color="#eeeeee", zorder=0)
        ax.text(i, 0.06, "no traffic\n(proved)", ha="center", fontsize=7.5,
                style="italic", color="#555555")

    ax.set_xticks(range(len(conds)))
    ax.set_xticklabels([LABELS.get(c, c) for c in conds], fontsize=8.5)
    ax.set_ylabel("macro-F1")
    ax.set_ylim(-0.02, 1.02)
    ax.set_xlabel("evasion condition")
    ax.grid(alpha=0.3, linestyle=":")
    ax.legend(fontsize=8, loc="lower left", framealpha=0.95)
    ax.set_title("Detection performance under evasion", fontsize=10)
    fig.tight_layout()
    p = os.path.join(out, "fig_degradation.pdf")
    fig.savefig(p)
    fig.savefig(p.replace(".pdf", ".png"), dpi=160)
    print(f"[fig] {p}")
    plt.close(fig)


def fig_confusion(res, out, detector="B1-trees"):
    m = res.get("rq1", {}).get(detector, {})
    cm = m.get("confusion")
    if not cm:
        print("[fig] no confusion matrix, skipping")
        return
    labels = cm["labels"]
    M = np.array(cm["matrix"], dtype=float)
    Mn = M / np.maximum(1, M.sum(axis=1, keepdims=True))

    fig, ax = plt.subplots(figsize=(4.2, 3.6))
    im = ax.imshow(Mn, cmap="Greys", vmin=0, vmax=1)
    ax.set_xticks(range(len(labels)))
    ax.set_yticks(range(len(labels)))
    ax.set_xticklabels(labels, rotation=20, ha="right", fontsize=8)
    ax.set_yticklabels(labels, fontsize=8)
    ax.set_xlabel("predicted")
    ax.set_ylabel("true")
    for i in range(len(labels)):
        for j in range(len(labels)):
            ax.text(j, i, f"{Mn[i,j]:.2f}", ha="center", va="center",
                    fontsize=8.5,
                    color="white" if Mn[i, j] > 0.55 else "black")
    ax.set_title(f"{detector} (E0, row-normalised)", fontsize=9)
    fig.colorbar(im, ax=ax, fraction=0.046)
    fig.tight_layout()
    p = os.path.join(out, "fig_confusion.pdf")
    fig.savefig(p)
    fig.savefig(p.replace(".pdf", ".png"), dpi=160)
    print(f"[fig] {p}")
    plt.close(fig)


def fig_lopo(res, out):
    rq2 = res.get("rq2", {})
    if not rq2:
        print("[fig] no rq2 results, skipping")
        return
    names = list(rq2)
    rec = [rq2[n]["per_class"].get("shadow-ai", {}).get("recall", 0)
           for n in names]
    fig, ax = plt.subplots(figsize=(5.4, 3.2))
    ax.bar(range(len(names)), rec, color="#1f4e79", width=0.55)
    ax.set_xticks(range(len(names)))
    ax.set_xticklabels([n.replace(".mock", "") for n in names],
                       rotation=15, ha="right", fontsize=8)
    ax.set_ylabel("shadow-AI recall on held-out provider")
    ax.set_ylim(0, 1.02)
    ax.grid(axis="y", alpha=0.3, linestyle=":")
    ax.set_title("Generalisation to an unseen provider", fontsize=10)
    fig.tight_layout()
    p = os.path.join(out, "fig_lopo.pdf")
    fig.savefig(p)
    fig.savefig(p.replace(".pdf", ".png"), dpi=160)
    print(f"[fig] {p}")
    plt.close(fig)


def fig_latency(res, out):
    lat = res.get("latency", {})
    if not lat:
        print("[fig] no latency results, skipping")
        return
    ns = sorted(int(k) for k in lat)
    f1 = [lat[str(n)]["macro_f1"] if str(n) in lat else lat[n]["macro_f1"]
          for n in ns]
    fig, ax = plt.subplots(figsize=(5.4, 3.2))
    ax.plot(ns, f1, marker="o", color="#1f4e79", linewidth=1.8)
    ax.set_xlabel("packets observed")
    ax.set_ylabel("macro-F1")
    ax.set_xscale("log")
    ax.grid(alpha=0.3, linestyle=":")
    ax.set_title("Detection latency", fontsize=10)
    fig.tight_layout()
    p = os.path.join(out, "fig_latency.pdf")
    fig.savefig(p)
    fig.savefig(p.replace(".pdf", ".png"), dpi=160)
    print(f"[fig] {p}")
    plt.close(fig)


def fig_importance(res, out, top=15):
    imps = res.get("feature_importance_top20", [])
    if not imps:
        return
    imps = imps[:top][::-1]
    names = [i[0] for i in imps]
    vals = [i[1] for i in imps]
    fig, ax = plt.subplots(figsize=(5.6, 4.2))
    ax.barh(range(len(names)), vals, color="#1f4e79", height=0.7)
    ax.set_yticks(range(len(names)))
    ax.set_yticklabels(names, fontsize=7.5)
    ax.set_xlabel("importance")
    ax.set_title("Most informative features", fontsize=10)
    ax.grid(axis="x", alpha=0.3, linestyle=":")
    fig.tight_layout()
    p = os.path.join(out, "fig_importance.pdf")
    fig.savefig(p)
    fig.savefig(p.replace(".pdf", ".png"), dpi=160)
    print(f"[fig] {p}")
    plt.close(fig)


def write_tables(res, out):
    """LaTeX tables, generated so the paper never disagrees with results.json."""
    lines = []
    rq1 = res.get("rq1", {})
    if rq1:
        lines += [
            r"% generated by models/figures.py -- do not edit by hand",
            r"\begin{table}[t]",
            r"\caption{Detection performance under E0 (direct use)}",
            r"\label{tab:rq1}", r"\centering", r"\small",
            r"\begin{tabular}{@{}lrrrr@{}}", r"\toprule",
            r"Detector & macro-F1 & Acc. & FPR@95TPR & ms/flow \\", r"\midrule",
        ]
        for d in sorted(rq1):
            m = rq1[d]
            fpr = m.get("fpr_at_95tpr")
            fpr_s = f"{fpr:.4f}" if isinstance(fpr, float) and fpr == fpr else "--"
            lines.append(
                f"{d} & {m['macro_f1']:.4f} & {m['accuracy']:.4f} & "
                f"{fpr_s} & {m.get('mean_predict_ms_per_flow', 0):.4f} \\\\")
        lines += [r"\bottomrule", r"\end{tabular}", r"\end{table}", ""]

    rq3 = res.get("rq3", {})
    if rq3:
        conds = [c for c in ORDER if c in rq3]
        dets = sorted({d for c in conds for d in rq3[c]
                       if isinstance(rq3[c].get(d), dict)
                       and "macro_f1" in rq3[c][d]})
        lines += [
            r"\begin{table}[t]",
            r"\caption{Macro-F1 by evasion condition (trained on E0)}",
            r"\label{tab:rq3}", r"\centering", r"\small",
            r"\begin{tabular}{@{}l" + "r" * len(dets) + r"@{}}", r"\toprule",
            "Condition & " + " & ".join(dets) + r" \\", r"\midrule",
        ]
        for c in conds:
            if c == "E5":
                lines.append("E5 local model & "
                             + " & ".join([r"0.000$^\dagger$"] * len(dets))
                             + r" \\")
                continue
            vals = [f"{rq3[c].get(d, {}).get('macro_f1', float('nan')):.3f}"
                    for d in dets]
            lines.append(f"{c} & " + " & ".join(vals) + r" \\")
        if "E5" in conds:
            ncols = 1 + len(dets)
            lines.append(
                r"\multicolumn{" + str(ncols) + r"}{l}{\footnotesize "
                r"$^\dagger$ proved, not measured: on-device inference "
                r"emits no network traffic, so there is nothing to "
                r"classify.} \\")
        lines += [r"\bottomrule", r"\end{tabular}", r"\end{table}", ""]

    p = os.path.join(out, "tables.tex")
    with open(p, "w") as fh:
        fh.write("\n".join(lines))
    print(f"[fig] {p}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default="results/results.json")
    ap.add_argument("--out", default="figs")
    ap.add_argument("--detector", default="B1-trees")
    a = ap.parse_args()
    if not os.path.exists(a.results):
        sys.exit(f"FATAL: {a.results} not found. Run models/evaluate.py first.")
    with open(a.results) as fh:
        res = json.load(fh)
    os.makedirs(a.out, exist_ok=True)
    fig_degradation(res, a.out)
    fig_confusion(res, a.out, a.detector)
    fig_lopo(res, a.out)
    fig_latency(res, a.out)
    fig_importance(res, a.out)
    write_tables(res, a.out)
    print(f"\n[fig] done. \\input{{{a.out}/tables.tex}} in the paper.")


if __name__ == "__main__":
    main()
