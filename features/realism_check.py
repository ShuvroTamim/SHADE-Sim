#!/usr/bin/env python3
"""
D21 realism check: compare real captured AI-provider traffic against the
emulated shadow-ai-chat class via per-feature KS statistics.

Compares POOLED packet-level measurements (payload sizes and inter-arrival
times, separated by direction) rather than whole-flow features, since real
browser-based AI usage consolidates into a handful of long-lived, persistent
HTTP/2 connections (confirmed: substantial connections carrying dozens of
real sessions each), fundamentally different from the emulation's
one-connection-per-turn model. A KS test over pooled packet-level values
sidesteps this structural mismatch: the question that matters is whether
the underlying size/timing DISTRIBUTIONS are realistic, not whether the
flow counts match.

IP version (v4/v6) is immaterial here: features are computed from TCP
payload_len only, never orig_len, so IP header differences never enter the
comparison.
"""
import sys
import csv
import json
import argparse
sys.path.insert(0, "features")
from pcap_reader import flows_from_pcap
from scipy import stats


def pooled_stats(flows, client_ips_ports=None, min_packets=1, min_payload=0):
    """min_payload excludes likely keepalive/ping frames from BOTH sides
    symmetrically -- real persistent HTTP/2 connections send periodic small
    control frames during idle time between sessions that the emulation
    (one connection per turn, no idle keepalives by design) never produces,
    so an unfiltered comparison would be diluted by noise on the real side
    only. Applying the same floor to both sides keeps the comparison fair
    rather than one-sided."""
    up_sizes, down_sizes = [], []
    up_iat, down_iat = [], []
    for f in flows:
        if len(f["packets"]) < min_packets:
            continue
        if client_ips_ports is not None:
            key = (f["client_ip"], f["client_port"])
            if key not in client_ips_ports:
                continue
        cip, cport = f["client_ip"], f["client_port"]
        last_up_ts = None
        last_down_ts = None
        for p in f["packets"]:
            is_up = (p.src == cip and p.sport == cport)
            if p.payload_len <= max(0, min_payload - 1):
                continue
            if is_up:
                up_sizes.append(p.payload_len)
                if last_up_ts is not None:
                    up_iat.append(p.ts - last_up_ts)
                last_up_ts = p.ts
            else:
                down_sizes.append(p.payload_len)
                if last_down_ts is not None:
                    down_iat.append(p.ts - last_down_ts)
                last_down_ts = p.ts
    return up_sizes, down_sizes, up_iat, down_iat


def load_shadow_chat_keys(joined_csv):
    keys = set()
    with open(joined_csv) as f:
        for row in csv.DictReader(f):
            if row["class"] == "shadow-ai-chat":
                keys.add((row["src_ip"], int(row["src_port"])))
    return keys


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--real-pcap", required=True)
    ap.add_argument("--name", required=True, help="e.g. chatgpt, claude, gemini")
    ap.add_argument("--emu-runs", nargs="+", default=["d8r005", "d8r006", "d8r007"])
    ap.add_argument("--min-real-packets", type=int, default=1000,
                    help="exclude tiny auxiliary real connections")
    ap.add_argument("--min-payload", type=int, default=0,
                    help="exclude packets at or below this payload size "
                         "(applied symmetrically to real AND emulated) to "
                         "strip likely keepalive/ping frames")
    ap.add_argument("--real-ipv6-only", action="store_true",
                    help="exclude IPv4 real connections -- useful when a "
                         "broad capture also picked up unrelated IPv4 "
                         "background traffic (e.g. other apps) alongside "
                         "genuine IPv6 AI-provider connections")
    ap.add_argument("--out-dir", default="data/realism-check")
    args = ap.parse_args()

    emu_up_sizes, emu_down_sizes = [], []
    emu_up_iat, emu_down_iat = [], []
    for run in args.emu_runs:
        keys = load_shadow_chat_keys(f"data/labels/joined_{run}.csv")
        flows = flows_from_pcap(f"data/pcap/{run}.pcap")
        u, d, ui, di = pooled_stats(flows, client_ips_ports=keys,
                                    min_payload=args.min_payload)
        emu_up_sizes += u
        emu_down_sizes += d
        emu_up_iat += ui
        emu_down_iat += di

    print(f"[realism] emulated shadow-ai-chat ({','.join(args.emu_runs)}): "
          f"{len(emu_up_sizes)} up packets, {len(emu_down_sizes)} down packets")

    real_flows = flows_from_pcap(args.real_pcap)
    if args.real_ipv6_only:
        real_flows = [f for f in real_flows if ":" in f["server_ip"]]
    real_flows_kept = [f for f in real_flows if len(f["packets"]) >= args.min_real_packets]
    print(f"[realism] real {args.name}: {len(real_flows_kept)} substantial "
          f"connections (of {len(real_flows)} total), sizes: "
          f"{[len(f['packets']) for f in real_flows_kept]}")

    real_up, real_down, real_up_iat, real_down_iat = pooled_stats(
        real_flows_kept, min_payload=args.min_payload)
    print(f"[realism] real {args.name}: "
          f"{len(real_up)} up packets, {len(real_down)} down packets")

    print()
    print(f"=== KS statistics: real {args.name} vs emulated shadow-ai-chat ===")
    tests = [
        ("downstream payload size", emu_down_sizes, real_down),
        ("upstream payload size", emu_up_sizes, real_up),
        ("downstream inter-arrival", emu_down_iat, real_down_iat),
        ("upstream inter-arrival", emu_up_iat, real_up_iat),
    ]
    import statistics
    results = {}
    for name, emu, real in tests:
        if not emu or not real:
            print(f"  {name}: SKIP (empty sample, emu={len(emu)}, real={len(real)})")
            continue
        ks = stats.ks_2samp(emu, real)
        results[name] = {"statistic": float(ks.statistic), "pvalue": float(ks.pvalue),
                         "n_emulated": len(emu), "n_real": len(real),
                         "emu_mean": statistics.mean(emu), "emu_median": statistics.median(emu),
                         "real_mean": statistics.mean(real), "real_median": statistics.median(real)}
        print(f"  {name:28s} D={ks.statistic:.4f}  p={ks.pvalue:.2e}  "
              f"(n_emu={len(emu)}, n_real={len(real)})")
        print(f"    {'emulated':>10s}: mean={statistics.mean(emu):10.2f}  median={statistics.median(emu):10.2f}")
        print(f"    {'real':>10s}: mean={statistics.mean(real):10.2f}  median={statistics.median(real):10.2f}")

    out_path = f"{args.out_dir}/{args.name}_ks_results.json"
    with open(out_path, "w") as f:
        json.dump(results, f, indent=2)
    print(f"\n[realism] wrote {out_path}")


if __name__ == "__main__":
    main()
