#!/usr/bin/env python3
"""
SHADE-Sim D4 -- acceptance test for the calibration.

Measures the emulated server's actual on-wire behaviour and compares it against
the profile it was built from, using a two-sample Kolmogorov-Smirnov statistic.

This is the step that turns "the traffic looks plausible" into a defensible
claim. Run it from an endpoint container so the measurement includes the real
TLS stack, the gateway hop and NAT -- exactly the path Zeek observes.

  docker compose exec -T emp-05 python3 /calibrate/validate_emulation.py \
      --url https://api.openai.mock/v1/chat/completions \
      --profile /profiles/qwen-0.5b.json --sessions 20

Acceptance: KS statistic D < 0.15 on inter-token delay. Above that, the
emulation is measurably different from the model it claims to imitate and you
must not proceed to collection.

Pure stdlib: no scipy inside the endpoint containers.
"""

import argparse
import json
import math
import socket
import ssl
import statistics
import sys
import time
from urllib.parse import urlparse


def ks_2samp(a, b):
    """Two-sample KS statistic D and asymptotic p-value."""
    a, b = sorted(a), sorted(b)
    na, nb = len(a), len(b)
    if na == 0 or nb == 0:
        return 1.0, 0.0
    i = j = 0
    d = 0.0
    while i < na and j < nb:
        if a[i] <= b[j]:
            i += 1
        else:
            j += 1
        d = max(d, abs(i / na - j / nb))
    en = math.sqrt(na * nb / (na + nb))
    lam = (en + 0.12 + 0.11 / en) * d
    p = 2.0 * sum((-1) ** (k - 1) * math.exp(-2.0 * k * k * lam * lam)
                  for k in range(1, 101))
    return d, max(0.0, min(1.0, p))


def sample_profile(prof, field, n, rng_seed=7):
    """Draw n values from the profile's empirical quantile table."""
    import random
    rng = random.Random(rng_seed)
    q = prof[field]["quantiles"]
    out = []
    for _ in range(n):
        u = rng.random()
        pos = u * (len(q) - 1)
        lo = int(pos)
        hi = min(lo + 1, len(q) - 1)
        f = pos - lo
        out.append(q[lo] * (1 - f) + q[hi] * f)
    return out


def one_session(url, tokens, timeout=120):
    """Return (ttft_ms, [inter-read gaps ms], [read sizes], total_bytes)."""
    u = urlparse(url)
    host = u.hostname
    port = u.port or 443
    ctx = ssl.create_default_context()

    sock = socket.create_connection((host, port), timeout=timeout)
    s = ctx.wrap_socket(sock, server_hostname=host)

    body = b'{"prompt":"rewrite this customer email for me please"}'
    hdrs = (f"POST {u.path} HTTP/1.1\r\nHost: {host}\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"X-Shade-Tokens: {tokens}\r\n"
            f"Connection: close\r\n\r\n").encode()

    t0 = time.perf_counter()
    s.sendall(hdrs + body)

    gaps, sizes = [], []
    total = 0
    ttft = None
    last = t0
    header_done = False
    s.settimeout(timeout)
    while True:
        try:
            d = s.recv(65535)
        except (socket.timeout, ssl.SSLError):
            break
        if not d:
            break
        now = time.perf_counter()
        if not header_done:
            # first read carries the response headers; body may follow in it
            header_done = True
            ttft = (now - t0) * 1000.0
            last = now
            total += len(d)
            continue
        gaps.append((now - last) * 1000.0)
        sizes.append(len(d))
        total += len(d)
        last = now
    try:
        s.close()
    except Exception:
        pass
    return ttft, gaps, sizes, total


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    ap.add_argument("--profile", required=True)
    ap.add_argument("--sessions", type=int, default=20)
    ap.add_argument("--tokens", type=int, default=120)
    ap.add_argument("--ks-threshold", type=float, default=0.15)
    ap.add_argument("--json-out", default=None)
    args = ap.parse_args()

    with open(args.profile) as fh:
        prof = json.load(fh)

    print(f"[validate] target  {args.url}")
    print(f"[validate] profile {prof.get('name')} "
          f"({prof.get('source', {}).get('model')})")

    all_gaps, all_sizes, all_ttft = [], [], []
    for i in range(args.sessions):
        try:
            ttft, gaps, sizes, total = one_session(args.url, args.tokens)
        except Exception as e:
            print(f"[validate] session {i+1} failed: {e}", file=sys.stderr)
            continue
        if ttft is not None:
            all_ttft.append(ttft)
        all_gaps.extend(gaps)
        all_sizes.extend(sizes)
        print(f"[validate] {i+1}/{args.sessions}  ttft={ttft:7.1f}ms  "
              f"reads={len(gaps)+1:4d}  bytes={total:6d}", flush=True)

    if len(all_gaps) < 50:
        sys.exit("FATAL: too few observations; is the server streaming?")

    # The observed inter-read gap is the emulated inter-token delay as seen
    # through TLS, the gateway and NAT. Small reads coalescing means the
    # observed distribution should be close to, but not identical to, source.
    ref_delays = sample_profile(prof, "inter_token_delay_ms", len(all_gaps))
    d_delay, p_delay = ks_2samp(all_gaps, ref_delays)

    ref_ttft = sample_profile(prof, "ttft_ms", max(len(all_ttft), 10), rng_seed=11)
    d_ttft, p_ttft = ks_2samp(all_ttft, ref_ttft) if all_ttft else (1.0, 0.0)

    def line(name, obs, ref, d, p):
        print(f"  {name:12s} observed mean {statistics.mean(obs):8.2f} ms  "
              f"| profile mean {statistics.mean(ref):8.2f} ms  "
              f"| KS D={d:.4f} p={p:.4f}")

    print("\n[validate] comparison")
    line("delay", all_gaps, ref_delays, d_delay, p_delay)
    if all_ttft:
        line("ttft", all_ttft, ref_ttft, d_ttft, p_ttft)
    print(f"  read sizes   mean {statistics.mean(all_sizes):.1f} B  "
          f"max {max(all_sizes)} B  n={len(all_sizes)}")

    result = {
        "url": args.url,
        "profile": prof.get("name"),
        "n_sessions": args.sessions,
        "n_gaps": len(all_gaps),
        "delay_ks_D": round(d_delay, 5),
        "delay_ks_p": round(p_delay, 5),
        "delay_obs_mean_ms": round(statistics.mean(all_gaps), 3),
        "delay_ref_mean_ms": round(statistics.mean(ref_delays), 3),
        "ttft_ks_D": round(d_ttft, 5),
        "read_size_mean_B": round(statistics.mean(all_sizes), 2),
        "threshold": args.ks_threshold,
        "pass": bool(d_delay < args.ks_threshold),
    }
    if args.json_out:
        with open(args.json_out, "w") as fh:
            json.dump(result, fh, indent=1)
        print(f"[validate] wrote {args.json_out}")

    print()
    if result["pass"]:
        print(f"  PASS  KS D={d_delay:.4f} < {args.ks_threshold} "
              f"-- emulation matches the measured model")
        sys.exit(0)
    print(f"  FAIL  KS D={d_delay:.4f} >= {args.ks_threshold}")
    print("  Likely causes, in order of probability:")
    print("   1. TCP coalescing merged several frames into one read "
          "(observed gaps will be LONGER and fewer than source)")
    print("   2. RATE_SCALE is not 1.0 on the service under test")
    print("   3. host CPU contention -- close other applications and rerun")
    print("   4. the service is using a different profile than the one given here")
    sys.exit(1)


if __name__ == "__main__":
    main()
