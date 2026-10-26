#!/usr/bin/env python3
"""
SHADE-Sim -- collection throughput planner.

Answers "what configuration reaches my flow target, and is my test comparable
to my baseline?" without burning four hours finding out.

It exists because of a real incident. A rate test that raised the arrival rate
5x produced only a 14% increase in flows, which looked like an architectural
ceiling. It was not. The test ran for 20 minutes with DAY_MINUTES=240, so the
virtual clock advanced only from 07:00 to 08:00 -- the morning ramp, where
diurnal intensity is at its lowest. The test sampled mean intensity 0.19 against
the baseline's 0.71, a 3.8x handicap that had nothing to do with the rate knob.

  python3 scripts/plan_throughput.py --endpoints 16 --minutes 240
  python3 scripts/plan_throughput.py --target 45000 --minutes 240 --runs 3
"""

import argparse
import json
import os
import statistics
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "agent"))

# Mean wall-clock duration and flow count per session, derived from the class
# implementations in agent/agent.py. Update these if you change a class.
CLASS_COST = {
    "benign-web":      (4.3, 5.0),
    "benign-saas":     (16.6, 5.5),
    "benign-mail":     (22.8, 3.5),
    "benign-filesync": (3.5, 2.0),
    "benign-video":    (21.7, 1.0),
    "benign-chat":     (45.0, 1.0),
    "sanctioned-ai":   (33.0, 3.0),
    "shadow-ai-chat":  (34.2, 3.0),
    "shadow-ai-bulk":  (6.7, 7.0),
}
# Classes that are genuinely background on a real endpoint: a messaging
# long-poll, a video stream and a file sync do not stop a human from browsing.
BACKGROUND = {"benign-chat", "benign-video", "benign-filesync"}


def diurnal(hour):
    import math
    if hour < 7.5 or hour >= 19.0:
        return 0.04
    if hour < 9.0:
        return 0.25 + 0.5 * (hour - 7.5) / 1.5
    if hour < 12.0:
        return 0.85 + 0.15 * math.sin((hour - 9.0) / 3.0 * math.pi)
    if hour < 13.5:
        return 0.45
    if hour < 16.5:
        return 1.0
    return max(0.15, 1.0 - (hour - 16.5) / 2.5)


def mean_intensity(day_minutes, duration_min, steps=8000):
    vals = []
    for i in range(steps):
        frac = ((duration_min * 60 * i / steps) / (day_minutes * 60.0)) % 1.0
        vals.append(diurnal(7.0 + frac * 12.0))
    return statistics.mean(vals)


def persona_cost(personas, threaded_background=False):
    out = {}
    for name, p in personas.items():
        w = p["class_weights"]
        tot = sum(w.values())
        dur = flows = 0.0
        for c, weight in w.items():
            d, f = CLASS_COST.get(c, (10.0, 3.0))
            share = weight / tot
            # A backgrounded class still generates flows but no longer occupies
            # the agent's scheduling thread.
            dur += share * (0.2 if (threaded_background and c in BACKGROUND)
                            else d)
            flows += share * f
        out[name] = (dur, flows, p["sessions_per_hour"])
    return out


def project(personas, endpoints, minutes, intensity, day_minutes,
            threaded_background=False):
    costs = persona_cost(personas, threaded_background)
    acc = mean_intensity(day_minutes, minutes)
    names = list(personas)
    total_fpm = 0.0
    per = {}
    for i in range(endpoints):
        pname = names[i % len(names)]
        dur, flows, base_rate = costs[pname]
        rate = base_rate * intensity
        gap = 3600.0 / rate
        cycle = gap / max(0.01, acc) + dur
        sess_per_h = 3600.0 / cycle
        fpm = sess_per_h * flows / 60.0
        total_fpm += fpm
        per.setdefault(pname, fpm)
    return {
        "mean_intensity_sampled": acc,
        "flows_per_min_total": total_fpm,
        "flows_per_run": total_fpm * minutes,
        "per_persona_fpm": per,
        "ceiling_fpm_total": sum(
            3600.0 / costs[names[i % len(names)]][0]
            * costs[names[i % len(names)]][1] / 60.0
            for i in range(endpoints)),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--personas", default=os.path.join(ROOT, "agent/personas.json"))
    ap.add_argument("--endpoints", type=int, default=16)
    ap.add_argument("--minutes", type=int, default=240)
    ap.add_argument("--day-minutes", type=int, default=None,
                    help="defaults to --minutes, which is what you want")
    ap.add_argument("--intensity", type=float, default=1.0)
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--target", type=int, default=45000)
    ap.add_argument("--threaded-background", action="store_true")
    a = ap.parse_args()

    dm = a.day_minutes if a.day_minutes is not None else a.minutes
    personas = json.load(open(a.personas))["personas"]

    print("=" * 70)
    print(" SHADE-Sim throughput planner")
    print("=" * 70)

    # The confound check, first, because it is the one that has already cost
    # someone a day.
    if a.day_minutes is not None and a.day_minutes != a.minutes:
        acc_test = mean_intensity(a.day_minutes, a.minutes)
        acc_full = mean_intensity(a.day_minutes, a.day_minutes)
        span_end = 7.0 + ((a.minutes * 60) / (a.day_minutes * 60.0) % 1.0) * 12
        print(f"\n  WARNING: DAY_MINUTES={a.day_minutes} with a {a.minutes}-minute run.")
        print(f"  The virtual clock covers only 07:00 -> {span_end:05.2f}, so this run")
        print(f"  samples mean diurnal intensity {acc_test:.3f} against {acc_full:.3f}")
        print(f"  for a full day -- a {acc_full/acc_test:.1f}x handicap that has nothing")
        print(f"  to do with your arrival rate.")
        print(f"  Set DAY_MINUTES equal to the run length for any comparison.")

    r = project(personas, a.endpoints, a.minutes, a.intensity, dm,
                a.threaded_background)
    print(f"\n  config: {a.endpoints} endpoints, {a.minutes} min, "
          f"intensity x{a.intensity}, DAY_MINUTES={dm}"
          + (", background threaded" if a.threaded_background else ""))
    print(f"  mean diurnal intensity sampled : {r['mean_intensity_sampled']:.3f}")
    print(f"  projected throughput           : {r['flows_per_min_total']:.1f} flows/min")
    print(f"  projected per run              : {r['flows_per_run']:,.0f} flows")
    print(f"  projected over {a.runs} runs           : "
          f"{r['flows_per_run']*a.runs:,.0f} flows")
    print(f"  blocking ceiling               : {r['ceiling_fpm_total']:.1f} flows/min "
          f"({r['flows_per_min_total']/r['ceiling_fpm_total']:.0%} utilised)")

    total = r["flows_per_run"] * a.runs
    if total >= a.target:
        print(f"\n  MEETS the {a.target:,} flow target.")
    else:
        print(f"\n  SHORT of the {a.target:,} target by "
              f"{a.target-total:,.0f} flows ({a.target/total:.1f}x needed).")

    print("\n  --- options to close the gap ---")
    print(f"  {'config':44s} {'flows/min':>10s} {'3 runs':>10s} {'util':>6s}")
    opts = []
    for ep in (a.endpoints, 24, 32, 48):
        for inten in (1.0, 2.0, 3.0, 5.0):
            for tb in (False, True):
                rr = project(personas, ep, a.minutes, inten, dm, tb)
                tot = rr["flows_per_run"] * a.runs
                if tot < a.target:
                    continue
                util = rr["flows_per_min_total"] / rr["ceiling_fpm_total"]
                opts.append((ep * (1 + 0.3 * inten) + (0 if tb else 0.1),
                             ep, inten, tb, rr, tot, util))
    opts.sort(key=lambda x: x[0])
    seen = set()
    for _, ep, inten, tb, rr, tot, util in opts:
        key = (ep, inten, tb)
        if key in seen:
            continue
        seen.add(key)
        label = (f"{ep} endpoints, intensity x{inten:g}"
                 + (", bg threaded" if tb else ""))
        print(f"  {label:44s} {rr['flows_per_min_total']:10.1f} "
              f"{tot:10,.0f} {util:6.0%}")
        if len(seen) >= 6:
            break

    print("\n  --- guidance ---")
    print("  Prefer endpoints over intensity. More endpoints add cross-validation")
    print("  groups and directly weaken the 'scale is a limitation' caveat.")
    print("  Intensity compresses inter-session gaps, which distorts the idle-gap")
    print("  and session-rhythm features; above about x3 an employee starts")
    print("  behaving in a way no real employee does. Whatever you choose is")
    print("  recorded in the run manifest, so report it.")
    if r["flows_per_min_total"] / r["ceiling_fpm_total"] > 0.6:
        print("\n  You are above 60% of the blocking ceiling: sequential session")
        print("  execution is now a real constraint. Use --threaded-background.")


if __name__ == "__main__":
    main()
