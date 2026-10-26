#!/usr/bin/env python3
"""
SHADE-Sim week 4 -- t-SNE feature-space figure (one of the 6 core figures).

Generated from the frozen dataset via models/data.py's existing leakage-safe
feature_columns(), never a separately-maintained feature list that could
silently drift from the one the detectors actually train on.

  python3 models/tsne_figure.py --dataset data/dataset/shade-bench-v2.csv \
      --out figs/fig_tsne.pdf

Standardizes features (t-SNE is scale-sensitive; raw byte-count and
sub-second-timing features differ by orders of magnitude), stratified
subsamples per class (60k points would be both slow and an unreadable blob),
then projects to 2D. Marker SHAPE, not just colour, distinguishes every
class -- greyscale-safe, same standard as the rest of this project's figures.
"""
import argparse
import os
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from sklearn.manifold import TSNE  # noqa: E402
from sklearn.preprocessing import StandardScaler  # noqa: E402

sys.path.insert(0, os.path.dirname(__file__))
import data as D  # noqa: E402

MARKER = {
    "benign-web":       dict(marker="o", color="#999999"),
    "benign-saas":      dict(marker="s", color="#bbbbbb"),
    "benign-mail":      dict(marker="^", color="#777777"),
    "benign-filesync":  dict(marker="v", color="#555555"),
    "benign-video":     dict(marker="D", color="#333333"),
    "benign-chat":      dict(marker="P", color="#aaaaaa"),
    "sanctioned-ai":    dict(marker="X", color="#1f4e79"),
    "shadow-ai-chat":   dict(marker="*", color="#c0392b"),
    "shadow-ai-bulk":   dict(marker="+", color="#a8760a"),
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", default="data/dataset/shade-bench-v2.csv")
    ap.add_argument("--out", default="figs/fig_tsne.pdf")
    ap.add_argument("--per-class-cap", type=int, default=400,
                    help="max points sampled per class (rare classes keep "
                         "all of theirs; common classes get capped)")
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    df = D.load(args.dataset)
    cols = D.feature_columns(df)
    print(f"[tsne] {len(df)} flows, {len(cols)} leakage-checked feature columns")

    rng = np.random.RandomState(args.seed)
    parts = []
    for cls, g in df.groupby("label"):
        n = min(len(g), args.per_class_cap)
        parts.append(g.sample(n=n, random_state=args.seed))
    sub = pd.concat(parts)
    sub = sub.sample(frac=1.0, random_state=args.seed)  # shuffle draw order
    print(f"[tsne] subsampled to {len(sub)} points "
          f"(cap {args.per_class_cap}/class)")

    X = sub[cols].to_numpy(dtype=np.float64)
    X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
    X = StandardScaler().fit_transform(X)

    perplexity = min(30, max(5, len(sub) // 100))
    emb = TSNE(n_components=2, perplexity=perplexity, init="pca",
              random_state=args.seed, learning_rate="auto").fit_transform(X)

    fig, ax = plt.subplots(figsize=(6.2, 5.2))
    labels = sub["label"].to_numpy()
    for cls in MARKER:
        mask = labels == cls
        if not mask.any():
            continue
        st = MARKER[cls]
        ax.scatter(emb[mask, 0], emb[mask, 1], s=14, alpha=0.65,
                  marker=st["marker"], c=st["color"], label=cls,
                  edgecolors="none")

    ax.set_xlabel("t-SNE dim 1")
    ax.set_ylabel("t-SNE dim 2")
    ax.set_title("Feature space by traffic class (t-SNE)")
    ax.legend(loc="upper left", bbox_to_anchor=(1.02, 1.0), fontsize=7.5,
              frameon=False, markerscale=1.3)
    ax.set_xticks([]); ax.set_yticks([])
    for spine in ax.spines.values():
        spine.set_visible(False)

    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    fig.tight_layout()
    fig.savefig(args.out, bbox_inches="tight")
    fig.savefig(args.out.replace(".pdf", ".png"), dpi=170, bbox_inches="tight")
    print(f"[tsne] wrote {args.out}")


if __name__ == "__main__":
    main()
