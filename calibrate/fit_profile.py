#!/usr/bin/env python3
"""
SHADE-Sim D4 -- fit a timing profile from a raw Ollama capture.

Reads raw/<model>.jsonl from collect_ollama.py and produces:

  profiles/<name>.json   sampling profile consumed by mock/server.py
  figs/<name>_delays.png diagnostic plot (optional, needs matplotlib)

Two representations are stored for every quantity:

  * a parametric fit (lognormal), for reporting in the paper
  * an empirical quantile table, which is what the server actually samples from

The empirical table is used for generation because inter-token delays are
multimodal in practice -- there is a fast path when the token is already in the
KV cache and a slow path on cache misses -- and a single lognormal smooths that
structure away. Sampling the ECDF preserves it. Report the lognormal parameters
anyway: reviewers expect a distributional summary, and a reader who wants to
re-implement without your profile file needs numbers.

  python3 fit_profile.py raw/qwen2.5_0.5b.jsonl --name qwen-0.5b
  python3 fit_profile.py raw/*.jsonl --name blend        # pool several models
"""

import argparse
import glob
import json
import math
import os
import statistics
import sys
from datetime import datetime, timezone

N_QUANTILES = 1001          # 0.000 .. 1.000 in 0.001 steps
TRIM_HI = 0.999             # drop the top 0.1%: GC pauses, scheduler hiccups


def load(paths):
    meta, sessions = None, []
    for p in paths:
        with open(p) as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                obj = json.loads(line)
                if "_meta" in obj:
                    if meta is None:
                        meta = obj["_meta"]
                    else:
                        meta = {**meta, "also": meta.get("also", []) + [obj["_meta"]["model"]]}
                else:
                    sessions.append(obj)
    if not sessions:
        sys.exit("FATAL: no sessions found. Did collect_ollama.py write anything?")
    return meta or {}, sessions


def quantiles(xs, n=N_QUANTILES):
    """Empirical quantile table via linear interpolation on the sorted sample."""
    s = sorted(xs)
    m = len(s)
    out = []
    for i in range(n):
        q = i / (n - 1)
        pos = q * (m - 1)
        lo = int(math.floor(pos))
        hi = min(lo + 1, m - 1)
        frac = pos - lo
        out.append(round(s[lo] * (1 - frac) + s[hi] * frac, 4))
    return out


def lognormal_fit(xs):
    """Method of moments on log-space. Guards against non-positive values."""
    pos = [x for x in xs if x > 0]
    if len(pos) < 2:
        return {"mu": None, "sigma": None, "n_positive": len(pos)}
    logs = [math.log(x) for x in pos]
    return {
        "mu": round(statistics.mean(logs), 6),
        "sigma": round(statistics.pstdev(logs), 6),
        "n_positive": len(pos),
    }


def describe(xs, label):
    if not xs:
        return {"n": 0}
    s = sorted(xs)
    cut = s[:max(1, int(len(s) * TRIM_HI))]
    d = {
        "n": len(s),
        "mean": round(statistics.mean(s), 4),
        "sd": round(statistics.pstdev(s), 4),
        "min": round(s[0], 4),
        "p05": round(s[int(0.05 * (len(s) - 1))], 4),
        "p50": round(statistics.median(s), 4),
        "p95": round(s[int(0.95 * (len(s) - 1))], 4),
        "p99": round(s[int(0.99 * (len(s) - 1))], 4),
        "max": round(s[-1], 4),
        "lognormal": lognormal_fit(cut),
        "quantiles": quantiles(cut),
    }
    print(f"  {label:16s} n={d['n']:6d}  mean={d['mean']:8.2f}  sd={d['sd']:8.2f}  "
          f"p50={d['p50']:8.2f}  p95={d['p95']:8.2f}")
    return d


def plot(name, delays, ttfts, outdir):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("[fit] matplotlib not installed, skipping plots "
              "(pip install matplotlib)")
        return None

    os.makedirs(outdir, exist_ok=True)
    fig, ax = plt.subplots(1, 3, figsize=(13, 3.6))

    cap = sorted(delays)[int(0.99 * (len(delays) - 1))]
    ax[0].hist([d for d in delays if d <= cap], bins=60, color="#3b6ea5")
    ax[0].set_title("inter-token delay")
    ax[0].set_xlabel("ms")

    ax[1].hist(ttfts, bins=30, color="#a5563b")
    ax[1].set_title("time to first token (prefill)")
    ax[1].set_xlabel("ms")

    s = sorted(delays)
    ax[2].plot(s, [i / len(s) for i in range(len(s))], color="#3b6ea5")
    ax[2].set_xscale("log")
    ax[2].set_title("delay ECDF (log x)")
    ax[2].set_xlabel("ms")

    fig.suptitle(f"SHADE-Sim timing calibration: {name}")
    fig.tight_layout()
    path = os.path.join(outdir, f"{name}_delays.png")
    fig.savefig(path, dpi=130)
    print(f"[fit] wrote {path}")
    return path


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("raw", nargs="+", help="raw jsonl file(s), globs allowed")
    ap.add_argument("--name", required=True)
    ap.add_argument("--profiles-dir", default="profiles")
    ap.add_argument("--figs-dir", default="figs")
    ap.add_argument("--no-plot", action="store_true")
    args = ap.parse_args()

    paths = []
    for p in args.raw:
        paths.extend(glob.glob(p))
    if not paths:
        sys.exit(f"FATAL: no files matched {args.raw}")

    meta, sessions = load(paths)
    all_models = [meta.get("model")] + meta.get("also", [])
    all_models = [m for m in all_models if m]
    model_label = all_models[0] if len(all_models) == 1 else "pooled: " + " + ".join(all_models)
    print(f"[fit] {len(sessions)} sessions from {len(paths)} file(s), "
          f"model={model_label}")

    delays, tbytes, ttfts, ntok, pbytes = [], [], [], [], []
    for s in sessions:
        if s.get("ttft_ms") is not None:
            ttfts.append(s["ttft_ms"])
        ntok.append(s.get("n_tokens", 0))
        pbytes.append(s.get("prompt_bytes", 0))
        for t in s.get("tokens", []):
            delays.append(t["dt_ms"])
            tbytes.append(t["bytes"])

    if len(delays) < 200:
        print(f"[fit] WARNING: only {len(delays)} inter-token samples. "
              f"Collect more sessions -- the quantile table will be lumpy.")

    print("[fit] distributions:")
    profile = {
        "schema": "shade-calibration/2",
        "name": args.name,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "source": {
            "engine": meta.get("engine"),
            "model": model_label,
            "models": all_models,
            "platform": meta.get("platform"),
            "processor": meta.get("processor"),
            "n_sessions": len(sessions),
            "n_tokens": len(delays),
            "raw_files": [os.path.basename(p) for p in paths],
        },
        "inter_token_delay_ms": describe(delays, "delay_ms"),
        "token_bytes": describe([float(b) for b in tbytes], "token_bytes"),
        "ttft_ms": describe(ttfts, "ttft_ms"),
        "response_tokens": describe([float(n) for n in ntok], "resp_tokens"),
        "prompt_bytes": describe([float(b) for b in pbytes], "prompt_bytes"),
    }

    med = profile["inter_token_delay_ms"]["p50"]
    profile["derived"] = {
        "median_tokens_per_sec": round(1000.0 / med, 2) if med else None,
        "mean_tokens_per_sec": round(
            1000.0 / profile["inter_token_delay_ms"]["mean"], 2)
        if profile["inter_token_delay_ms"]["mean"] else None,
    }

    os.makedirs(args.profiles_dir, exist_ok=True)
    out = os.path.join(args.profiles_dir, f"{args.name}.json")
    with open(out, "w") as fh:
        json.dump(profile, fh, indent=1)
    print(f"[fit] wrote {out}  "
          f"({profile['derived']['median_tokens_per_sec']} tok/s median)")

    if not args.no_plot and delays and ttfts:
        plot(args.name, delays, ttfts, args.figs_dir)

    print("\n[fit] paper-ready summary line:")
    d = profile["inter_token_delay_ms"]
    print(f"  Inter-token delay: median {d['p50']:.1f} ms "
          f"(IQR-ish p05-p95 {d['p05']:.1f}-{d['p95']:.1f} ms), "
          f"lognormal mu={d['lognormal']['mu']:.3f} sigma={d['lognormal']['sigma']:.3f}, "
          f"n={d['n']} tokens over {profile['source']['n_sessions']} sessions "
          f"({profile['source']['model']}).")


if __name__ == "__main__":
    main()
