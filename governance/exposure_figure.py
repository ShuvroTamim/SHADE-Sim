#!/usr/bin/env python3
"""
SHADE-Sim week 4 -- residual exposure figure (paper Section VIII).

Generated from results/exposure.json, never from numbers typed by hand --
same discipline as models/figures.py for the RQ1-3 figures.

  python3 governance/exposure_figure.py --exposure results/exposure.json \
      --out figs/fig_exposure.pdf

Produces fig_exposure.pdf: entities leaked per 1000 employee-days across the
three governance regimes, with 95% CI error bars and each bar annotated with
its mean detected fraction -- the point being that R1 detects nothing (no
detector deployed) yet leaks the most, since prohibition displaces usage into
evasion conditions a blocklist cannot see.
"""
import argparse
import json
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

REGIME_ORDER = ["R1", "R2", "R3"]
REGIME_SHORT = {
    "R1": "R1\nProhibition",
    "R2": "R2\nBlocklist +\nmonitoring",
    "R3": "R3\nControlled\nenablement",
}
BAR_STYLE = {
    "R1": dict(color="#c0392b", hatch="///"),
    "R2": dict(color="#a8760a", hatch="\\\\\\"),
    "R3": dict(color="#1f4e79", hatch=""),
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--exposure", default="results/exposure.json")
    ap.add_argument("--out", default="figs/fig_exposure.pdf")
    args = ap.parse_args()

    with open(args.exposure) as f:
        ex = json.load(f)
    baseline = ex["baseline"]

    means = [baseline[r]["mean_entities_per_1000_empdays"] for r in REGIME_ORDER]
    los = [baseline[r]["ci95_low"] for r in REGIME_ORDER]
    his = [baseline[r]["ci95_high"] for r in REGIME_ORDER]
    detected = [baseline[r]["mean_detected_fraction"] for r in REGIME_ORDER]
    err_low = [m - lo for m, lo in zip(means, los)]
    err_high = [hi - m for hi, m in zip(his, means)]

    fig, ax = plt.subplots(figsize=(5.2, 4.0))
    x = list(range(len(REGIME_ORDER)))
    ax.bar(
        x, means, yerr=[err_low, err_high], capsize=5, width=0.6,
        color=[BAR_STYLE[r]["color"] for r in REGIME_ORDER],
        hatch=[BAR_STYLE[r]["hatch"] for r in REGIME_ORDER],
        edgecolor="#222222", linewidth=1.0,
        error_kw=dict(ecolor="#222222", elinewidth=1.2),
    )

    for i, (m, hi, d) in enumerate(zip(means, his, detected)):
        ax.text(i, hi + max(means) * 0.03, f"{d*100:.0f}% detected",
                ha="center", fontsize=9, style="italic", color="#333333")

    ax.set_xticks(x)
    ax.set_xticklabels([REGIME_SHORT[r] for r in REGIME_ORDER], fontsize=9)
    ax.set_ylabel("entities leaked / 1000 employee-days")
    ax.set_title("Residual exposure by governance regime")
    ax.set_ylim(0, max(his) * 1.18)
    ax.grid(axis="y", linestyle=":", alpha=0.5)
    ax.set_axisbelow(True)

    ratio = ex.get("r1_over_r3_ratio")
    robust = ex.get("conclusion_robust")
    caption = "R1/R3 = " + f"{ratio:.1f}x"
    caption += ("  (direction consistent across full sensitivity sweep)"
                if robust else "  (NOT robust across sweep -- see caveat)")
    ax.text(0.5, -0.30, caption, transform=ax.transAxes, ha="center",
            fontsize=8.5, style="italic", color="#444444")

    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    fig.tight_layout()
    fig.savefig(args.out, bbox_inches="tight")
    fig.savefig(args.out.replace(".pdf", ".png"), dpi=170, bbox_inches="tight")
    print(f"[exposure-fig] wrote {args.out}")


if __name__ == "__main__":
    main()
