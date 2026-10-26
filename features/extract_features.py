#!/usr/bin/env python3
"""
SHADE-Sim D10-D11 -- per-flow feature extraction.

Reads PCAP, computes ~70 behavioural features per TCP flow, and joins each
flow to its ground-truth label on (client_ip, client_port).

LEAKAGE CONTROL -- read this before adding a feature.

Excluded on purpose, and the exclusions are the reason the results mean
anything:

  * server IP and server port. A model given the destination would memorise
    the emulated topology and reproduce the blocklist baseline while appearing
    to be a behavioural detector. The comparison against B0 would then be
    circular.
  * SNI and DNS name. Same reason. These belong to B0 and are extracted
    separately by `blocklist_features.py`.
  * TLS fingerprint (JA3/JA4). Constant across the dataset by construction
    (one HTTP client for all classes), so it carries no information here.
  * client IP. Identifies the employee, and with a persona-driven generator
    that is a direct label leak.
  * absolute timestamps. Session scheduling is diurnal, so wall-clock time
    correlates with class through the persona model. Only durations and
    relative gaps are used.

What is left is the shape of the flow: how much, how fast, in what rhythm,
in what sized pieces. That is the claim the paper makes, so that is all the
model gets.

  python3 features/extract_features.py \
      --pcap data/pcap/r001.pcap \
      --labels data/labels \
      --run r001 \
      --out data/features/r001.csv
"""

import argparse
import csv
import glob
import math
import os
import statistics
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pcap_reader import flows_from_pcap  # noqa: E402

# Size histogram edges, in bytes. Chosen around the structures that matter:
# sub-100 B is bare ACKs and tiny frames, 100-300 B is the SSE envelope range
# measured in calibration, 1000+ is MTU-filling bulk transfer.
SIZE_BINS = [0, 100, 200, 300, 500, 800, 1200, 1500, 1 << 30]

# Inter-arrival histogram edges, in milliseconds. The 10-100 ms band is where
# token cadence lives; sub-1 ms is coalesced or back-to-back; multi-second is
# user think time or polling.
IAT_BINS = [0, 1, 5, 10, 25, 50, 100, 250, 1000, 5000, 1 << 30]


def _stats(xs, prefix, out):
    """Six summary statistics, guarded against empty and single-element input."""
    if not xs:
        for s in ("mean", "sd", "min", "p25", "p50", "p75", "p90", "max"):
            out[f"{prefix}_{s}"] = 0.0
        return
    s = sorted(xs)
    n = len(s)

    def q(p):
        if n == 1:
            return float(s[0])
        pos = p * (n - 1)
        lo = int(pos)
        hi = min(lo + 1, n - 1)
        return float(s[lo] + (s[hi] - s[lo]) * (pos - lo))

    out[f"{prefix}_mean"] = float(statistics.mean(s))
    out[f"{prefix}_sd"] = float(statistics.pstdev(s)) if n > 1 else 0.0
    out[f"{prefix}_min"] = float(s[0])
    out[f"{prefix}_p25"] = q(0.25)
    out[f"{prefix}_p50"] = q(0.50)
    out[f"{prefix}_p75"] = q(0.75)
    out[f"{prefix}_p90"] = q(0.90)
    out[f"{prefix}_max"] = float(s[-1])


def _hist(xs, bins, prefix, out):
    """Normalised histogram. Normalised, not raw counts, so a long flow and a
    short flow with the same shape land in the same place."""
    counts = [0] * (len(bins) - 1)
    for x in xs:
        for i in range(len(bins) - 1):
            if bins[i] <= x < bins[i + 1]:
                counts[i] += 1
                break
    tot = sum(counts) or 1
    for i, c in enumerate(counts):
        out[f"{prefix}_b{i}"] = c / tot


def _entropy(xs, nbins=16):
    """Shannon entropy of a value distribution, in bits. Distinguishes a
    regular cadence (low entropy) from irregular human-driven traffic."""
    if not xs:
        return 0.0
    lo, hi = min(xs), max(xs)
    if hi <= lo:
        return 0.0
    c = Counter(min(nbins - 1, int((x - lo) / (hi - lo) * nbins)) for x in xs)
    n = len(xs)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def token_train_score(sizes, iats, size_tol=0.35, min_gap_ms=2.0,
                      max_gap_ms=200.0, max_size=800, min_run=5):
    """Longest run of similarly sized SMALL downstream packets spaced in the
    decode-plausible band.

    This encodes the project hypothesis directly: token-by-token generation
    produces a long train of near-identical small frames at decode cadence.

    All three constraints are load-bearing, and pilot measurement showed why.
    An earlier version required only similar sizes and a sub-100 ms gap, and
    scored bulk transfer (46) close to AI generation (84), because a bulk
    download is also a long run of identically sized packets closely spaced.
    Adding a lower gap bound separates them: bulk arrives back-to-back at
    sub-millisecond spacing, whereas a model emits a token every few tens of
    milliseconds because it has to compute it. The size ceiling excludes
    MTU-filling transfer, and the upper gap bound excludes polling and video
    keyframe cadence.

    Returns (longest_run, n_runs, fraction_of_packets_in_runs).
    """
    if len(sizes) < min_run:
        return 0, 0, 0.0
    best = cur = 1
    runs = 0
    in_runs = 0
    for i in range(1, len(sizes)):
        prev, s = sizes[i - 1], sizes[i]
        gap = iats[i - 1] if i - 1 < len(iats) else 1e9
        ref = max(prev, 1)
        similar = abs(s - prev) / ref <= size_tol
        small = s <= max_size and prev <= max_size
        close = min_gap_ms <= gap <= max_gap_ms
        if similar and small and close:
            cur += 1
        else:
            if cur >= min_run:
                runs += 1
                in_runs += cur
            best = max(best, cur)
            cur = 1
    if cur >= min_run:
        runs += 1
        in_runs += cur
    best = max(best, cur)
    return (best if best >= min_run else 0), runs, in_runs / len(sizes)


def features_for_flow(f):
    """~70 features for one bidirectional TCP flow."""
    pkts = f["packets"]
    if len(pkts) < 2:
        return None

    cip, cport = f["client_ip"], f["client_port"]
    t0 = pkts[0].ts
    up, down = [], []
    up_pl, down_pl = [], []
    up_ts, down_ts = [], []
    all_ts = []
    dir_seq = []

    for p in pkts:
        is_up = (p.src == cip and p.sport == cport)
        all_ts.append(p.ts)
        dir_seq.append(1 if is_up else 0)
        if is_up:
            up.append(p.size)
            up_ts.append(p.ts)
            if p.payload_len:
                up_pl.append(p.payload_len)
        else:
            down.append(p.size)
            down_ts.append(p.ts)
            if p.payload_len:
                down_pl.append(p.payload_len)

    dur = max(1e-6, pkts[-1].ts - t0)

    def iats(ts):
        return [(ts[i] - ts[i - 1]) * 1000.0 for i in range(1, len(ts))]

    iat_all = iats(all_ts)
    iat_down = iats(down_ts)
    iat_up = iats(up_ts)

    o = {}
    o["duration_s"] = dur
    o["n_pkts"] = len(pkts)
    o["n_pkts_up"] = len(up)
    o["n_pkts_down"] = len(down)
    o["bytes_up"] = float(sum(up))
    o["bytes_down"] = float(sum(down))
    o["bytes_total"] = o["bytes_up"] + o["bytes_down"]
    o["payload_up"] = float(sum(up_pl))
    o["payload_down"] = float(sum(down_pl))

    # Ratios. These are the features most likely to survive evasion, because
    # they describe the shape of the exchange rather than its timing or sizes.
    o["byte_ratio_down_up"] = o["bytes_down"] / max(1.0, o["bytes_up"])
    o["pkt_ratio_down_up"] = len(down) / max(1, len(up))
    o["bytes_per_pkt"] = o["bytes_total"] / max(1, len(pkts))
    o["bytes_per_pkt_down"] = o["bytes_down"] / max(1, len(down))
    o["bytes_per_sec"] = o["bytes_total"] / dur
    o["pkts_per_sec"] = len(pkts) / dur
    # Duration per byte: high for interactive generation (long flow, little
    # data), low for bulk. Survives E2, which kills cadence but not this.
    o["dur_per_kb_down"] = dur / max(0.001, o["bytes_down"] / 1024.0)
    o["payload_efficiency"] = o["payload_down"] / max(1.0, o["bytes_down"])

    _stats(up, "sz_up", o)
    _stats(down, "sz_down", o)
    _stats(down_pl, "pl_down", o)
    _hist(down, SIZE_BINS, "szh_down", o)

    _stats(iat_all, "iat_all", o)
    _stats(iat_down, "iat_down", o)
    _stats(iat_up, "iat_up", o)
    _hist(iat_down, IAT_BINS, "iath_down", o)

    o["iat_down_entropy"] = _entropy(iat_down)
    o["sz_down_entropy"] = _entropy(down)
    # Coefficient of variation of downstream gaps. Near zero means a metronome
    # (video, polling); token generation sits in a middle band.
    m = statistics.mean(iat_down) if iat_down else 0.0
    o["iat_down_cv"] = (statistics.pstdev(iat_down) / m) if m > 0 else 0.0
    sm = statistics.mean(down) if down else 0.0
    o["sz_down_cv"] = (statistics.pstdev(down) / sm) if sm > 0 else 0.0

    run, nruns, frac = token_train_score(down, iat_down)
    o["token_train_longest"] = float(run)
    o["token_train_runs"] = float(nruns)
    o["token_train_frac"] = frac

    # Idle structure: think time between conversational turns.
    idles = [g for g in iat_all if g > 1000.0]
    o["n_idle_gaps_1s"] = float(len(idles))
    o["idle_total_s"] = sum(idles) / 1000.0
    o["idle_frac"] = (sum(idles) / 1000.0) / dur
    _stats(idles, "idle", o)

    # Burst structure: groups of packets separated by >200 ms.
    bursts, cur = [], 1
    for g in iat_all:
        if g > 200.0:
            bursts.append(cur)
            cur = 1
        else:
            cur += 1
    bursts.append(cur)
    o["n_bursts"] = float(len(bursts))
    _stats(bursts, "burst", o)

    # Time-to-first-downstream-byte: prefill latency for generation, near-zero
    # for a cached static asset.
    first_dl = next((p.ts for p in pkts
                     if not (p.src == cip and p.sport == cport)
                     and p.payload_len > 0), None)
    o["ttfb_ms"] = ((first_dl - t0) * 1000.0) if first_dl else 0.0

    # Direction-change rate: how conversational the exchange is.
    changes = sum(1 for i in range(1, len(dir_seq))
                  if dir_seq[i] != dir_seq[i - 1])
    o["dir_changes"] = float(changes)
    o["dir_change_rate"] = changes / max(1, len(dir_seq) - 1)

    o["saw_syn"] = 1.0 if f["saw_syn"] else 0.0
    return o


def load_labels(labels_dir, run):
    idx = {}
    for p in sorted(glob.glob(os.path.join(labels_dir,
                                           f"sessions_{run}_*.csv"))):
        with open(p) as fh:
            for r in csv.DictReader(fh):
                idx[(r["src_ip"], int(r["src_port"]))] = r
    return idx


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap", required=True)
    ap.add_argument("--labels", default="data/labels")
    ap.add_argument("--run", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--condition", default=None,
                    help="evasion condition tag; defaults to the manifest value")
    ap.add_argument("--min-packets", type=int, default=6,
                    help="drop flows below this; handshake-only flows carry no "
                         "behavioural signal and would dominate the benign class")
    ap.add_argument("--keep-unlabelled", action="store_true")
    ap.add_argument("--prefix-packets", type=int, default=0,
                    help="truncate each flow to its first N packets before "
                         "computing features. Used for the detection-latency "
                         "experiment: a detector that needs 200 packets to "
                         "decide is useless for real-time response, so we "
                         "measure accuracy as a function of packets observed.")
    args = ap.parse_args()

    labels = load_labels(args.labels, args.run)
    if not labels and not args.keep_unlabelled:
        sys.exit(f"FATAL: no labels for run {args.run} in {args.labels}")
    print(f"[feat] {len(labels)} labels loaded")

    flows = flows_from_pcap(args.pcap)
    print(f"[feat] {len(flows)} TCP flows in {args.pcap}")

    rows = []
    n_short = n_unlab = n_nosyn = 0
    for f in flows:
        if not f["saw_syn"]:
            n_nosyn += 1
        if len(f["packets"]) < args.min_packets:
            n_short += 1
            continue
        if args.prefix_packets:
            f = dict(f, packets=f["packets"][:args.prefix_packets])
            if len(f["packets"]) < 2:
                continue
        lab = labels.get((f["client_ip"], f["client_port"]))
        if lab is None:
            n_unlab += 1
            if not args.keep_unlabelled:
                continue
        fe = features_for_flow(f)
        if fe is None:
            continue
        rec = {
            "run_id": args.run,
            "condition": args.condition or (lab or {}).get("condition", "E0"),
            "emp_id": (lab or {}).get("emp_id", ""),
            "role": (lab or {}).get("role", ""),
            "persona": (lab or {}).get("persona", ""),
            "label": (lab or {}).get("class", "UNLABELLED"),
            "subclass": (lab or {}).get("subclass", ""),
            # connect_host, when set, is the ACTUAL physical destination a
            # passive sensor observes (e.g. E1's proxy address) -- B0's
            # "sees the true destination" advantage must reflect this, not
            # the logical API host, or evasion that redirects the
            # connection never reaches B0's evaluation at all.
            "provider_host": ((lab or {}).get("connect_host") or
                              (lab or {}).get("host", "")),
            "src_port": f["client_port"],
            "prefix_packets": args.prefix_packets or 0,
        }
        rec.update(fe)
        rows.append(rec)

    if not rows:
        sys.exit("FATAL: no flows survived filtering. Check the pcap covers "
                 "the run window and that the capture interface is corp-side.")

    print(f"[feat] kept {len(rows)}  (dropped {n_short} short, "
          f"{n_unlab} unlabelled, {n_nosyn} without SYN)")

    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    cols = list(rows[0].keys())
    with open(args.out, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)

    n_feat = len([c for c in cols if c not in
                  ("run_id", "condition", "emp_id", "role", "persona",
                   "label", "subclass", "provider_host", "src_port")])
    print(f"[feat] wrote {args.out}  ({len(rows)} rows x {n_feat} features)")

    by = Counter(r["label"] for r in rows)
    print("[feat] class balance:")
    for k, v in by.most_common():
        print(f"   {k:20s} {v:6d}  ({v/len(rows):5.1%})")

    # A quick discriminability read, so a broken extraction is caught here
    # rather than in week 3.
    print("\n[feat] token_train_longest by class (the hypothesis, in one column):")
    agg = {}
    for r in rows:
        agg.setdefault(r["label"], []).append(r["token_train_longest"])
    for k in sorted(agg, key=lambda x: -statistics.mean(agg[x])):
        v = agg[k]
        print(f"   {k:20s} mean={statistics.mean(v):7.1f}  "
              f"max={max(v):7.1f}  n={len(v)}")


if __name__ == "__main__":
    main()
