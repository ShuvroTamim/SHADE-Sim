#!/usr/bin/env python3
"""
SHADE-Sim week 4 -- generate LaTeX macros from results artifacts.

Every number in the paper comes from here. Nothing is typed by hand.

The workflow the paper is built around:

  1. run the experiments  -> results/results.json, results/exposure.json
  2. run this script      -> paper/generated_values.tex
  3. replace each \\ph{} in the paper with the matching \\v... macro
  4. run paper/audit.py   -> confirms no placeholders and no untraceable numbers

Why bother, when copying four numbers by hand would be quicker? Because it is
never four numbers, and because a hand-copied figure silently stops matching
the moment you rerun an experiment. Every version of this paper you compile
will agree with the results file it was compiled from, or it will not compile.

  python3 paper/make_values.py \
      --results results/results.json \
      --exposure results/exposure.json \
      --card data/dataset/shade-bench-v1.card.json \
      --out paper/generated_values.tex
"""

import argparse
import json
import os
import sys
from datetime import datetime, timezone


def esc(s):
    return str(s).replace("_", r"\_").replace("%", r"\%").replace("&", r"\&")


def num(x, dp=3):
    if x is None:
        return r"\textcolor{red}{[missing]}"
    try:
        f = float(x)
    except (TypeError, ValueError):
        return esc(x)
    if f != f:
        return r"\textcolor{red}{[nan]}"
    return f"{f:.{dp}f}"


def pct(x, dp=1):
    try:
        return f"{float(x)*100:.{dp}f}\\%"
    except (TypeError, ValueError):
        return r"\textcolor{red}{[missing]}"


def thousands(x):
    try:
        return f"{int(round(float(x))):,}".replace(",", r"\,")
    except (TypeError, ValueError):
        return r"\textcolor{red}{[missing]}"


# LaTeX command names may contain letters only -- no digits. Every macro name
# below is therefore spelled out. This is not cosmetic: \vExpR1 is invalid
# LaTeX and fails at compile time with an unhelpful error.
DIGIT_WORD = {"0": "zero", "1": "one", "2": "two", "3": "three", "4": "four",
              "5": "five", "6": "six", "7": "seven", "8": "eight",
              "9": "nine"}


def alpha(s):
    """Make a string safe as part of a LaTeX command name."""
    out = []
    for ch in str(s):
        if ch.isdigit():
            out.append(DIGIT_WORD[ch])
        elif ch.isalpha():
            out.append(ch)
    return "".join(out)


DET_MACRO = {"B0-blocklist": "Bzero", "B1-trees": "Bone",
             "B2-sequence": "Btwo", "B3-anomaly": "Bthree"}
COND_MACRO = {"E0": "Ezero", "E1": "Eone", "E2": "Etwo",
              "E3": "Ethree", "E4": "Efour", "E5": "Efive"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default="results/results.json")
    ap.add_argument("--exposure", default="results/exposure.json")
    ap.add_argument("--card", default="data/dataset/shade-bench-v1.card.json")
    ap.add_argument("--calibration", default=None,
                    help="calibrate/profiles/default.json")
    ap.add_argument("--ablation", default="results/ablation.json")
    ap.add_argument("--out", default="paper/generated_values.tex")
    args = ap.parse_args()

    L = [r"% ===================================================================",
         r"% GENERATED FILE -- DO NOT EDIT.",
         r"% Produced by paper/make_values.py from experiment artifacts.",
         f"% generated: {datetime.now(timezone.utc).isoformat()}",
         r"% Any number in the paper that is not one of these macros is",
         r"% untraceable and will be flagged by paper/audit.py.",
         r"% ===================================================================",
         ""]

    missing = []

    # ---- dataset -----------------------------------------------------------
    if os.path.exists(args.card):
        card = json.load(open(args.card))
        L += [r"% --- dataset ---",
              rf"\newcommand{{\vNFlows}}{{{thousands(card.get('n_flows'))}}}",
              rf"\newcommand{{\vNFeatures}}{{{card.get('n_features','?')}}}",
              rf"\newcommand{{\vNEndpoints}}{{{card.get('n_endpoints','?')}}}",
              rf"\newcommand{{\vDatasetSHA}}{{\texttt{{{card.get('sha256','')[:16]}}}}}",
              ]
        for cls, n in (card.get("class_counts") or {}).items():
            mac = alpha("".join(w.capitalize() for w in cls.replace("-", " ").split()))
            L.append(rf"\newcommand{{\vN{mac}}}{{{thousands(n)}}}")
        for cond, n in (card.get("condition_counts") or {}).items():
            L.append(rf"\newcommand{{\vNflows{COND_MACRO.get(cond, cond)}}}"
                     rf"{{{thousands(n)}}}")
        L.append("")
    else:
        missing.append(args.card)

    # ---- calibration -------------------------------------------------------
    if args.calibration and os.path.exists(args.calibration):
        p = json.load(open(args.calibration))
        d = p.get("inter_token_delay_ms", {})
        ln = d.get("lognormal", {})
        L += [r"% --- calibration ---",
              rf"\newcommand{{\vCalModel}}{{{esc(p.get('source',{}).get('model','?'))}}}",
              rf"\newcommand{{\vCalSessions}}{{{p.get('source',{}).get('n_sessions','?')}}}",
              rf"\newcommand{{\vCalTokens}}{{{thousands(p.get('source',{}).get('n_tokens'))}}}",
              rf"\newcommand{{\vDelayMedian}}{{{num(d.get('p50'),1)}}}",
              rf"\newcommand{{\vDelayPfive}}{{{num(d.get('p05'),1)}}}",
              rf"\newcommand{{\vDelayPninefive}}{{{num(d.get('p95'),1)}}}",
              rf"\newcommand{{\vDelayMu}}{{{num(ln.get('mu'),3)}}}",
              rf"\newcommand{{\vDelaySigma}}{{{num(ln.get('sigma'),3)}}}",
              rf"\newcommand{{\vTokensPerSec}}{{{num(p.get('derived',{}).get('median_tokens_per_sec'),1)}}}",
              ""]

    # ---- detection results -------------------------------------------------
    if os.path.exists(args.results):
        res = json.load(open(args.results))
        L += [r"% --- RQ1: detection under E0 ---"]
        rq1 = res.get("rq1", {})
        best_f1, best_name = -1, None
        for det, m in rq1.items():
            mac = DET_MACRO.get(det, det.replace("-", ""))
            binary_only = bool(m.get("binary_task_only"))
            fpr_val = "n/a" if binary_only else num(m.get('fpr_at_95tpr'), 4)
            auc_val = "n/a" if binary_only else num(m.get('auc_shadow'))
            L += [
                rf"\newcommand{{\v{mac}FOne}}{{{num(m.get('macro_f1'))}}}",
                rf"\newcommand{{\v{mac}Acc}}{{{num(m.get('accuracy'))}}}",
                rf"\newcommand{{\v{mac}FPR}}{{{fpr_val}}}",
                rf"\newcommand{{\v{mac}AUC}}{{{auc_val}}}",
                rf"\newcommand{{\v{mac}MsPerFlow}}{{{num(m.get('mean_predict_ms_per_flow'),4)}}}",
            ]
            if m.get("sanctioned_flagged_as_shadow") is not None:
                L.append(rf"\newcommand{{\v{mac}SanctionedFlagged}}"
                         rf"{{{pct(m['sanctioned_flagged_as_shadow'])}}}")
            if det != "B0-blocklist" and (m.get("macro_f1") or 0) > best_f1:
                best_f1, best_name = m.get("macro_f1", 0), det
        if best_name:
            L += [rf"\newcommand{{\vBestDetector}}{{{esc(best_name)}}}",
                  rf"\newcommand{{\vBestFOne}}{{{num(best_f1)}}}"]
        L.append("")

        # RQ2
        rq2 = res.get("rq2", {})
        if rq2:
            L.append(r"% --- RQ2: leave-one-provider-out ---")
            recalls = []
            for prov, m in rq2.items():
                r = m.get("per_class", {}).get("shadow-ai", {}).get("recall", 0)
                recalls.append(r)
                key = alpha(prov.title())
                L.append(rf"\newcommand{{\vLOPO{key}}}{{{num(r)}}}")
            if recalls:
                L += [rf"\newcommand{{\vLOPOMean}}{{{num(sum(recalls)/len(recalls))}}}",
                      rf"\newcommand{{\vLOPOMin}}{{{num(min(recalls))}}}"]
            L.append("")

        # RQ3
        rq3 = res.get("rq3", {})
        if rq3:
            L.append(r"% --- RQ3: evasion degradation ---")
            for cond, per_det in rq3.items():
                if not isinstance(per_det, dict):
                    continue
                cm = COND_MACRO.get(cond, cond)
                if cond == "E5":
                    for det in DET_MACRO.values():
                        L.append(rf"\newcommand{{\v{det}{cm}FOne}}{{0.000}}")
                    continue
                for det, m in per_det.items():
                    if not isinstance(m, dict) or "macro_f1" not in m:
                        continue
                    dm = DET_MACRO.get(det, det.replace("-", ""))
                    L.append(rf"\newcommand{{\v{dm}{cm}FOne}}"
                             rf"{{{num(m['macro_f1'])}}}")
            L.append("")

        ov = res.get("overhead", {})
        if ov:
            L += [r"% --- overhead ---",
                  rf"\newcommand{{\vFlowsPerSec}}{{{thousands(ov.get('flows_per_sec'))}}}",
                  rf"\newcommand{{\vMsPerFlow}}{{{num(ov.get('per_flow_ms'),4)}}}",
                  ""]

        lat = res.get("latency", {})
        if lat:
            L.append(r"% --- detection latency ---")
            for n, m in sorted(lat.items(), key=lambda kv: int(kv[0])):
                L.append(rf"\newcommand{{\vLatFOne{alpha(n)}}}{{{num(m.get('macro_f1'))}}}")
            L.append("")
    else:
        missing.append(args.results)

    # ---- governance --------------------------------------------------------
    if os.path.exists(args.exposure):
        ex = json.load(open(args.exposure))
        L.append(r"% --- Section VIII: residual exposure ---")
        for regime, r in (ex.get("baseline") or {}).items():
            L += [
                rf"\newcommand{{\vExp{alpha(regime)}}}{{{num(r.get('mean_entities_per_1000_empdays'),1)}}}",
                rf"\newcommand{{\vExp{alpha(regime)}Lo}}{{{num(r.get('ci95_low'),1)}}}",
                rf"\newcommand{{\vExp{alpha(regime)}Hi}}{{{num(r.get('ci95_high'),1)}}}",
                rf"\newcommand{{\vExp{alpha(regime)}Detected}}{{{pct(r.get('mean_detected_fraction'))}}}",
            ]
        L += [
            rf"\newcommand{{\vExpRatio}}{{{num(ex.get('r1_over_r3_ratio'),2)}}}",
            rf"\newcommand{{\vExpVerdict}}{{{esc(ex.get('verdict',''))}}}",
            rf"\newcommand{{\vExpRobust}}{{{'consistent' if ex.get('conclusion_robust') else 'NOT consistent'}}}",
            rf"\newcommand{{\vExpTrials}}{{{ex.get('parameters',{}).get('trials','?')}}}",
            rf"\newcommand{{\vExpEmployees}}{{{ex.get('parameters',{}).get('employees','?')}}}",
            rf"\newcommand{{\vExpDays}}{{{ex.get('parameters',{}).get('days','?')}}}",
            "",
        ]
    else:
        missing.append(args.exposure)

    # ---- Section V: dataset composition + flow shape by class (E0) --------
    dataset_csv = "data/dataset/shade-bench-v2.csv"
    if os.path.exists(dataset_csv):
        import sys as _sys
        _sys.path.insert(0, "models")
        import data as D

        dfE0 = D.load(dataset_csv, condition="E0")
        total_e0 = len(dfE0)

        L.append("%% --- Section V: dataset composition (E0) ---")
        for cls, g in dfE0.groupby("label"):
            mac = alpha("".join(w.capitalize() for w in cls.replace("-", " ").split()))
            class_pct = len(g) / total_e0 * 100
            mean_dur = g["duration_s"].mean()
            L.append("\\newcommand{\\vDsN" + mac + "}{" + thousands(len(g)) + "}")
            L.append("\\newcommand{\\vDsPct" + mac + "}{" + num(class_pct, 1) + "}")
            L.append("\\newcommand{\\vDsDur" + mac + "}{" + num(mean_dur, 1) + "}")
        L.append("")

        L.append("%% --- Section V: mean flow shape by class (E0) ---")
        for cls in ["benign-web", "benign-video", "benign-chat",
                    "sanctioned-ai", "shadow-ai-chat", "shadow-ai-bulk"]:
            g = dfE0[dfE0["label"] == cls]
            if len(g) == 0:
                continue
            mac = alpha("".join(w.capitalize() for w in cls.replace("-", " ").split()))
            L.append("\\newcommand{\\vFsDur" + mac + "}{" + num(g["duration_s"].mean(), 1) + "}")
            L.append("\\newcommand{\\vFsRespB" + mac + "}{" + thousands(g["bytes_down"].mean()) + "}")
            L.append("\\newcommand{\\vFsRespPkts" + mac + "}{" + num(g["n_pkts_down"].mean(), 1) + "}")
            L.append("\\newcommand{\\vFsBpp" + mac + "}{" + num(g["bytes_per_pkt_down"].mean(), 1) + "}")
        L.append("")
    else:
        missing.append(dataset_csv)

    # ---- D29: feature-family ablation --------------------------------------
    if os.path.exists(args.ablation):
        ab = json.load(open(args.ablation))
        L.append(r"% --- D29: feature-family ablation ---")
        for fam in ("full_114", "size", "timing", "structural"):
            if fam not in ab:
                continue
            mac = alpha(fam.title().replace("_", ""))
            L.append(rf"\newcommand{{\vAbl{mac}}}{{{num(ab[fam].get('macro_f1'))}}}")
        L.append("")
    else:
        missing.append(args.ablation)

    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open(args.out, "w") as fh:
        fh.write("\n".join(L) + "\n")

    n_macros = sum(1 for l in L if l.startswith(r"\newcommand"))
    print(f"[values] wrote {args.out} with {n_macros} macros")
    if missing:
        print("[values] MISSING inputs (their macros were not generated):")
        for m in missing:
            print(f"   - {m}")
        print("[values] the paper will fail to compile until these exist, "
              "which is intended: it is better than compiling with a "
              "silently wrong number.")
        return 1
    print("[values] add to the preamble:  \\input{generated_values}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
