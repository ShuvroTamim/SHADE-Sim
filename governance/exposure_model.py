#!/usr/bin/env python3
"""
SHADE-Sim week 4 -- residual exposure model (paper Section VIII).

Converts measured detection performance into an organisational risk measure:
sensitive entities egressing undetected per 1000 employee-days, under three
governance regimes.

THE POINT OF THIS MODEL. Detection metrics are not governance outcomes. A
detector with 0.95 recall sounds good until you ask how much data still leaves,
and whether the policy that produced that number also changed how people
behave. Silic et al. argue for a shift from prohibition to controlled
enablement; that is a normative claim. This turns it into a measured one.

THE MECHANISM BEING TESTED. Prohibition does not eliminate shadow AI, it
displaces it. An employee blocked from a domain routes around the block, and
the routed-around traffic lands in evasion conditions where the blocklist has
no visibility. So a regime can simultaneously raise detection rates on the
traffic it sees and raise total leakage.

  R1 prohibition            no sanctioned tool, blocklist only, high evasion
  R2 blocklist + monitoring  as R1, detector applied
  R3 controlled enablement   sanctioned tool available, behavioural detector

DETECTOR PERFORMANCE IS READ FROM results.json, NOT INVENTED. The model refuses
to run without it. Per-condition recall from RQ3 drives per-condition detection
probability, so the governance conclusion is anchored to the experiment.

PARAMETERS THAT ARE JUDGEMENTS, NOT MEASUREMENTS. Propensity, evasion
escalation, and PII density are modelling choices informed by survey findings,
not quantities this project measured. They are therefore SWEPT, and the paper
must present this as a sensitivity analysis rather than a point prediction.
Anyone who reports a single headline number from this model without the sweep
is overclaiming.

  python3 governance/exposure_model.py --results results/results.json \
      --out results/exposure.json --trials 2000
"""

import argparse
import json
import os
import random
import statistics
import sys
from datetime import datetime, timezone

# ---------------------------------------------------------------------------
# Roles. Propensity values are ORDINAL judgements consistent with Silic et al.'s
# finding that awareness and engagement are high while governance is unclear,
# and that HR, legal, marketing and engineering carry the most exposure. They
# are not measurements. The sweep exists because of this.
# ---------------------------------------------------------------------------
ROLES = {
    #                share  base_propensity  sessions/day  pii_density
    "marketing":    dict(share=0.18, propensity=0.75, sessions=4.0, pii=0.35),
    "engineering":  dict(share=0.22, propensity=0.65, sessions=5.0, pii=0.20),
    "hr":           dict(share=0.10, propensity=0.55, sessions=2.5, pii=0.80),
    "legal":        dict(share=0.08, propensity=0.40, sessions=2.0, pii=0.70),
    "finance":      dict(share=0.12, propensity=0.45, sessions=2.5, pii=0.60),
    "operations":   dict(share=0.30, propensity=0.30, sessions=1.5, pii=0.25),
}

# Mean sensitive entities per prompt when a prompt contains any. Drawn from a
# geometric-ish distribution: most prompts leak one or two identifiers, a few
# leak a whole record.
ENTITIES_MEAN = 2.4

# How usage distributes across evasion conditions, by regime.
#
# This table IS the argument. Under prohibition the employee is blocked and
# routes around it, so mass moves to E1/E4/E5 where a blocklist sees nothing.
# Under controlled enablement most usage moves to the sanctioned tool and the
# residual shadow usage has little reason to evade.
EVASION_MIX = {
    "R1": {"E0": 0.25, "E1": 0.30, "E2": 0.05, "E3": 0.05, "E4": 0.20, "E5": 0.15},
    "R2": {"E0": 0.20, "E1": 0.32, "E2": 0.06, "E3": 0.05, "E4": 0.22, "E5": 0.15},
    "R3": {"E0": 0.70, "E1": 0.10, "E2": 0.04, "E3": 0.03, "E4": 0.08, "E5": 0.05},
}

# Multiplier on base propensity to use UNSANCTIONED AI, by regime.
# R3 is lower not because policy forbids it but because an approved tool exists
# and is easier than evading.
PROPENSITY_MULT = {"R1": 1.00, "R2": 0.95, "R3": 0.35}

# Which detector each regime deploys.
REGIME_DETECTOR = {"R1": None, "R2": "B0-blocklist", "R3": "B1-trees"}

REGIME_LABEL = {
    "R1": "Prohibition (no sanctioned tool, no detector)",
    "R2": "Blocklist + monitoring",
    "R3": "Controlled enablement + behavioural detection",
}


def load_recall(results_path):
    """Per-condition shadow-AI recall for each detector, from the experiment.

    Refuses to fall back to defaults. If RQ3 has not been run, the governance
    model has nothing to be anchored to, and running it anyway would produce a
    number that looks empirical and is not.
    """
    if not os.path.exists(results_path):
        sys.exit(f"FATAL: {results_path} not found.\n"
                 f"Run models/evaluate.py first. This model is driven by "
                 f"measured detector performance and will not invent it.")
    with open(results_path) as fh:
        res = json.load(fh)
    rq3 = res.get("rq3")
    if not rq3:
        sys.exit("FATAL: results.json has no rq3 block. Run:\n"
                 "  python3 models/evaluate.py --experiments rq3")

    recall = {}
    for cond, per_det in rq3.items():
        if not isinstance(per_det, dict):
            continue
        if cond == "E5":
            # Proved zero: on-device inference emits no network traffic.
            for d in REGIME_DETECTOR.values():
                if d:
                    recall.setdefault(d, {})["E5"] = 0.0
            continue
        for det, m in per_det.items():
            if not isinstance(m, dict) or "per_class" not in m:
                continue
            r = m["per_class"].get("shadow-ai", {}).get("recall")
            if r is None:
                # B3 is evaluated on the binary task; use its 'ai' recall.
                r = m["per_class"].get("ai", {}).get("recall", 0.0)
            recall.setdefault(det, {})[cond] = float(r)

    missing = [d for d in REGIME_DETECTOR.values() if d and d not in recall]
    if missing:
        sys.exit(f"FATAL: no RQ3 results for detector(s) {missing}. "
                 f"The governance model cannot proceed without them.")
    return recall, res


def simulate(recall, regime, n_employees, days, rng,
             propensity_scale=1.0, evasion_scale=1.0, pii_scale=1.0,
             detection_on_sanctioned=True):
    """One Monte Carlo replicate. Returns entities leaked per 1000 emp-days."""
    det = REGIME_DETECTOR[regime]
    det_recall = recall.get(det, {}) if det else {}
    mix = dict(EVASION_MIX[regime])

    # evasion_scale shifts mass between E0 and the evasive conditions, so the
    # sweep can test how sensitive the conclusion is to the central assumption
    # that prohibition drives evasion.
    if evasion_scale != 1.0:
        e0 = mix["E0"]
        others = {k: v for k, v in mix.items() if k != "E0"}
        tot_other = sum(others.values())
        new_other = min(0.98, tot_other * evasion_scale)
        scale = new_other / tot_other if tot_other else 0
        mix = {k: v * scale for k, v in others.items()}
        mix["E0"] = max(0.02, 1.0 - new_other)

    conds = list(mix)
    weights = [mix[c] for c in conds]

    roles = list(ROLES)
    shares = [ROLES[r]["share"] for r in roles]

    leaked = 0.0
    total_prompts = 0
    detected_sessions = 0
    shadow_sessions = 0

    for _ in range(n_employees):
        role = rng.choices(roles, weights=shares, k=1)[0]
        cfg = ROLES[role]
        prop = min(1.0, cfg["propensity"] * PROPENSITY_MULT[regime]
                   * propensity_scale)
        for _ in range(days):
            if rng.random() > prop:
                continue
            n_sessions = max(0, int(rng.gauss(cfg["sessions"], 1.2)))
            for _ in range(n_sessions):
                shadow_sessions += 1
                cond = rng.choices(conds, weights=weights, k=1)[0]
                r = det_recall.get(cond, 0.0)
                caught = rng.random() < r
                if caught:
                    detected_sessions += 1
                # A detected session is assumed interrupted: the prompt is
                # blocked before egress. This is optimistic -- real detection
                # is often after the fact -- and the optimism favours the
                # detector, so conclusions against it are conservative.
                n_prompts = max(1, int(rng.gauss(3.0, 1.5)))
                total_prompts += n_prompts
                if caught:
                    continue
                for _ in range(n_prompts):
                    if rng.random() < cfg["pii"] * pii_scale:
                        leaked += 1 + rng.expovariate(1.0 / ENTITIES_MEAN)

    emp_days = n_employees * days
    return {
        "entities_per_1000_empdays": leaked / emp_days * 1000.0,
        "shadow_sessions_per_1000_empdays": shadow_sessions / emp_days * 1000.0,
        "detected_fraction": (detected_sessions / shadow_sessions
                              if shadow_sessions else 0.0),
        "prompts": total_prompts,
    }


def run_regime(recall, regime, trials, n_employees, days, seed, **kw):
    vals, det_frac, sess = [], [], []
    for t in range(trials):
        rng = random.Random(seed + t)
        r = simulate(recall, regime, n_employees, days, rng, **kw)
        vals.append(r["entities_per_1000_empdays"])
        det_frac.append(r["detected_fraction"])
        sess.append(r["shadow_sessions_per_1000_empdays"])
    vals.sort()
    lo = vals[int(0.025 * len(vals))]
    hi = vals[int(0.975 * len(vals))]
    return {
        "regime": regime,
        "label": REGIME_LABEL[regime],
        "detector": REGIME_DETECTOR[regime] or "none",
        "mean_entities_per_1000_empdays": statistics.mean(vals),
        "median_entities_per_1000_empdays": statistics.median(vals),
        "ci95_low": lo, "ci95_high": hi,
        "mean_detected_fraction": statistics.mean(det_frac),
        "mean_shadow_sessions_per_1000_empdays": statistics.mean(sess),
        "trials": trials,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default="results/results.json")
    ap.add_argument("--out", default="results/exposure.json")
    ap.add_argument("--trials", type=int, default=1000)
    ap.add_argument("--employees", type=int, default=200)
    ap.add_argument("--days", type=int, default=5)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--no-sweep", action="store_true")
    args = ap.parse_args()

    recall, res = load_recall(args.results)

    print("=== detector recall by condition (from results.json) ===")
    for det in sorted(recall):
        row = "  %-16s " % det
        for c in ["E0", "E1", "E2", "E3", "E4", "E5"]:
            if c in recall[det]:
                row += f"{c}={recall[det][c]:.3f} "
        print(row)

    print(f"\n=== baseline: {args.employees} employees x {args.days} days "
          f"x {args.trials} trials ===")
    baseline = {}
    for regime in ("R1", "R2", "R3"):
        r = run_regime(recall, regime, args.trials, args.employees,
                       args.days, args.seed)
        baseline[regime] = r
        print(f"  {regime}  {r['mean_entities_per_1000_empdays']:8.1f} "
              f"entities/1000 emp-days  "
              f"[{r['ci95_low']:.1f}, {r['ci95_high']:.1f}]  "
              f"detected={r['mean_detected_fraction']:.1%}  "
              f"({r['label']})")

    r1 = baseline["R1"]["mean_entities_per_1000_empdays"]
    r3 = baseline["R3"]["mean_entities_per_1000_empdays"]
    verdict = ("R3 leaks LESS than R1" if r3 < r1 else
               "R3 leaks MORE than R1" if r3 > r1 else "R1 and R3 equal")
    ratio = r1 / r3 if r3 > 0 else float("inf")
    print(f"\n  {verdict}  (R1/R3 = {ratio:.2f}x)")

    out = {
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "source_results": os.path.basename(args.results),
        "source_dataset_sha256": res.get("card", ""),
        "detector_recall_used": recall,
        "parameters": {
            "roles": ROLES, "evasion_mix": EVASION_MIX,
            "propensity_multiplier": PROPENSITY_MULT,
            "regime_detector": REGIME_DETECTOR,
            "entities_mean": ENTITIES_MEAN,
            "employees": args.employees, "days": args.days,
            "trials": args.trials, "seed": args.seed,
        },
        "baseline": baseline,
        "r1_over_r3_ratio": ratio,
        "verdict": verdict,
        "caveat": "Propensity, evasion mix and PII density are modelling "
                  "judgements informed by survey findings, not measurements "
                  "from this project. Report the sweep, not the point estimate.",
    }

    if not args.no_sweep:
        print("\n=== sensitivity sweep ===")
        print("  Every conclusion below must survive this table to be "
              "reportable.")
        sweep = []
        for name, kw in [
            ("propensity x0.5", dict(propensity_scale=0.5)),
            ("propensity x1.5", dict(propensity_scale=1.5)),
            ("evasion x0.5", dict(evasion_scale=0.5)),
            ("evasion x1.5", dict(evasion_scale=1.5)),
            ("pii x0.5", dict(pii_scale=0.5)),
            ("pii x1.5", dict(pii_scale=1.5)),
        ]:
            row = {"condition": name}
            for regime in ("R1", "R2", "R3"):
                v = run_regime(recall, regime, max(200, args.trials // 4),
                               args.employees, args.days, args.seed, **kw)
                row[regime] = v["mean_entities_per_1000_empdays"]
            row["r1_over_r3"] = (row["R1"] / row["R3"] if row["R3"] > 0
                                 else float("inf"))
            sweep.append(row)
            print(f"  {name:18s} R1={row['R1']:8.1f}  R2={row['R2']:8.1f}  "
                  f"R3={row['R3']:8.1f}   R1/R3={row['r1_over_r3']:5.2f}x")
        out["sweep"] = sweep
        signs = [s["R1"] > s["R3"] for s in sweep]
        out["conclusion_robust"] = all(signs) or not any(signs)
        print(f"\n  direction consistent across all sweep points: "
              f"{out['conclusion_robust']}")
        if not out["conclusion_robust"]:
            print("  -> the ordering DEPENDS on parameter choices. Report it "
                  "as conditional, not as a finding.")

    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open(args.out, "w") as fh:
        json.dump(out, fh, indent=1, default=float)
    print(f"\n[exposure] wrote {args.out}")


if __name__ == "__main__":
    main()
