#!/usr/bin/env python3
"""
SHADE-Sim -- paper provenance audit.

Answers one question: can every empirical claim in this paper be traced to a
generated artifact?

It reports four categories of problem:

  1. REMAINING PLACEHOLDERS   \\ph or \\todo still in the text
  2. UNTRACEABLE NUMBERS      numeric literals in prose that are not macros
  3. UNDEFINED MACROS         \\v... used but not in generated_values.tex
  4. UNVERIFIED CITATIONS     bib entries still marked UNVERIFIED

Category 2 is the important one and the reason this exists. A number typed
directly into the text has no provenance: nobody, including the author six
weeks later, can tell whether it came from an experiment, from an earlier draft,
or from a guess that hardened into a fact. Every empirical number should be a
macro from paper/make_values.py.

The tool is not clever. It flags legitimate numbers too -- years, section
counts, thresholds you chose deliberately. That is fine. Each flagged number
gets exactly one of two responses: replace it with a macro, or add it to the
allowlist with a reason. The allowlist is the audit trail.

  python3 paper/audit.py --tex paper/shade-bench.tex
  python3 paper/audit.py --tex paper/shade-bench.tex --strict   # nonzero exit
"""

import argparse
import json
import os
import re
import sys

# Numbers that are legitimately typed by hand, with the reason recorded.
# Add to this list rather than silencing the check. Anything here is a claim
# YOU are standing behind, not one the pipeline generated.
ALLOWLIST = {
    "2025": "citation years",
    "2024": "citation years",
    "2026": "citation years",
    "140": "Silic et al.'s own survey sample size, cited from their paper, "
           "not a result of this study",
    "0.5": "governance sensitivity-sweep scale factor, a fixed design "
           "constant in governance/exposure_model.py's sweep, not a "
           "measured result",
    "1.5": "governance sensitivity-sweep scale factor, same as 0.5 above",
    "0.15": "KS acceptance threshold, a design choice stated in the text",
    "95": "the fixed recall operating point for FPR@95TPR",
    "100": "sequence length / percentage",
    "1000": "per-1000-employee-days normalisation",
    # --- Corrected 2026-10-10: 0.042/0.63/24.13/24.35/612 and the four
    # envelope-size figures below were NOT measured results. They are the
    # worked "Target output" example from RUNBOOK-D3-D4.md (line ~205),
    # copied into the paper and into this allowlist with a false "measured/
    # logged" justification. The six real logged validation runs, in
    # docs/d4-evidence/validation_*.json, all FAIL the 0.15 threshold
    # (D=0.30-0.60 depending on profile; see relay-overhead-finding.md for
    # root cause). The real numbers now appear in prose directly (see the
    # new ALLOWLIST entries below). These entries are kept, with corrected
    # justifications, only because the disproven figures are still *named*
    # inside the \todo note in \S Provider-envelope-modelling, for context.
    "0.042": "DISPROVEN -- not a logged result; see correction note above. "
             "Retained only because it is named, for context, inside a "
             "\\todo note.",
    "0.63": "DISPROVEN -- see 0.042 above.",
    "24.13": "DISPROVEN pilot figure -- see 0.042 above.",
    "24.35": "DISPROVEN pilot figure -- see 0.042 above.",
    "612": "DISPROVEN pilot sample size -- see 0.042 above.",
    "165.5": "DISPROVEN envelope-size figure -- never measured; named only "
             "inside the \\todo note in \\S Provider-envelope-modelling.",
    "121.6": "DISPROVEN envelope-size figure -- see 165.5 above.",
    "53.2": "DISPROVEN envelope-size figure -- see 165.5 above.",
    "25.2": "DISPROVEN envelope-size figure -- see 165.5 above.",
    "0.03": "DISPROVEN envelope-timing figure -- see 165.5 above.",
    # --- Real D4 validation numbers (2026-10-10), from
    # docs/d4-evidence/validation_{openai,anthropic,copilot}.json. All three
    # runs FAIL the 0.15 acceptance threshold.
    "0.30": "real KS D-statistic, low end of the 3-backend range "
            "(validation_anthropic.json: 0.30451), FAILS threshold",
    "0.31": "real KS D-statistic, high end of the 3-backend range "
            "(validation_openai.json: 0.31148), FAILS threshold",
    "0.33": "real KS D-statistic, SNI-relay-bypassed direct test "
            "(relay-overhead-finding.md), still FAILS threshold",
    "2440": "real KS test sample size (n_gaps), all three "
            "docs/d4-evidence/validation_*.json files",
    "14.4": "real observed mean delay, ms, low end of 3-backend range "
            "(validation_anthropic.json: 14.358)",
    "14.6": "real observed mean delay, ms, high end of 3-backend range "
            "(validation_openai_retry.json: 14.6)",
    "13.1": "real calibration-profile reference mean delay, ms "
            "(delay_ref_mean_ms: 13.113, all validation_*.json files)",
    "11": "approximate %% gap between real observed and profile mean delay "
          "(14.5 vs 13.1 ms), stated in prose, not a separate measurement",
    "0.001": "conservative p-value bound; scipy reports delay_ks_p: 0.0 in "
             "all validation_*.json files (underflow), p<0.001 avoids "
             "over-claiming exact 0",
    "10": "detection-latency packet-prefix operating point, a fixed "
          "experimental design choice, not a measured result",
    "20": "detection-latency packet-prefix operating point, same as 10 above",
    "40": "detection-latency packet-prefix operating point, same as 10 above",
    "80": "detection-latency packet-prefix operating point, same as 10 above",
    "160": "detection-latency packet-prefix operating point, same as 10 above",
    "62": "E2 pilot read count",
    "60": "approximate feature count in prose",
    "80": "approximate feature count in prose",
    "1": "ordinal",
    "2": "ordinal",
    "3": "ordinal",
    "4": "ordinal",
    "5": "ordinal",
    "6": "ordinal",
    "9": "number of traffic classes, a design choice",
    "10": "ordinal",
    "0": "ordinal",
}

# Environments where numbers are structural, not claims.
SKIP_ENVS = ["tabular", "table", "figure", "verbatim", "lstlisting", "equation"]


def strip_comments(tex):
    out = []
    for line in tex.splitlines():
        i = 0
        esc = False
        cut = len(line)
        while i < len(line):
            if line[i] == "\\":
                esc = not esc
            elif line[i] == "%" and not esc:
                cut = i
                break
            else:
                esc = False
            i += 1
        out.append(line[:cut])
    return "\n".join(out)


def strip_envs(tex):
    for env in SKIP_ENVS:
        tex = re.sub(rf"\\begin{{{env}}}.*?\\end{{{env}}}", " ", tex,
                     flags=re.S)
    return tex


def audit(tex_path, values_path, bib_path, strict=False):
    problems = 0
    warnings = 0

    if not os.path.exists(tex_path):
        print(f"FATAL: {tex_path} not found")
        return 1
    raw = open(tex_path).read()
    body = strip_envs(strip_comments(raw))
    # Placeholder macros are defined once in the preamble (\newcommand{\ph}...,
    # \newcommand{\todo}...); scanning from \begin{document} onward avoids
    # matching those definitions as if they were unfilled placeholders.
    doc_start = body.find(r"\begin{document}")
    doc_body = body[doc_start:] if doc_start != -1 else body

    print("=" * 68)
    print(" PAPER PROVENANCE AUDIT")
    print("=" * 68)
    print(f" tex:    {tex_path}")
    print(f" values: {values_path}")

    # --- 1. placeholders ---------------------------------------------------
    print("\n[1] remaining placeholders")
    ph = re.findall(r"\\ph(?:\[[^\]]*\])?\{?", doc_body)
    todo = re.findall(r"\\todo\{([^}]{0,60})", doc_body)
    if ph:
        print(f"  FAIL  {len(ph)} \\ph placeholder(s) remain")
        problems += 1
    else:
        print("  PASS  no \\ph placeholders")
    if todo:
        print(f"  FAIL  {len(todo)} \\todo note(s) remain:")
        for t in todo[:6]:
            print(f"          - {t.strip()[:60]}")
        if len(todo) > 6:
            print(f"          ... and {len(todo)-6} more")
        problems += 1
    else:
        print("  PASS  no \\todo notes")

    # --- 2. untraceable numbers -------------------------------------------
    print("\n[2] untraceable numeric literals in prose")
    # Remove macro invocations first, so \vBoneFOne does not look like text.
    prose = re.sub(r"\\v[A-Za-z]+", " ", body)
    prose = re.sub(r"\\(cite|ref|label|input|includegraphics|newcommand)"
                   r"\{[^}]*\}", " ", prose)
    prose = re.sub(r"\\[A-Za-z]+", " ", prose)
    found = re.findall(r"(?<![\w.])(\d+\.\d+|\d+)(?![\w])", prose)
    flagged = {}
    for n in found:
        if n in ALLOWLIST:
            continue
        flagged[n] = flagged.get(n, 0) + 1
    if flagged:
        print(f"  WARN  {len(flagged)} distinct untraceable number(s):")
        for n, c in sorted(flagged.items(), key=lambda kv: -kv[1])[:15]:
            print(f"          {n:>10s}  x{c}")
        print("        For each: replace with a \\v macro from")
        print("        generated_values.tex, or add to ALLOWLIST with a reason.")
        warnings += 1
    else:
        print("  PASS  every number in prose is a macro or allowlisted")

    # --- 3. undefined macros ----------------------------------------------
    print("\n[3] macro definitions")
    used = set(re.findall(r"\\(v[A-Za-z]+)", raw))
    defined = set()
    if os.path.exists(values_path):
        vals = open(values_path).read()
        defined = set(re.findall(r"\\newcommand\{\\(v[A-Za-z]+)\}", vals))
        print(f"  INFO  {len(defined)} macros generated, {len(used)} used")
    else:
        print(f"  WARN  {values_path} not found -- run paper/make_values.py")
        warnings += 1
    undef = used - defined
    if undef and defined:
        print(f"  FAIL  {len(undef)} macro(s) used but not defined: "
              f"{sorted(undef)[:8]}")
        problems += 1
    elif defined:
        print("  PASS  every macro used is defined")
    unused = defined - used
    if unused:
        print(f"  INFO  {len(unused)} generated macros unused "
              f"(fine -- not every result goes in the paper)")

    # --- 4. citations ------------------------------------------------------
    print("\n[4] bibliography verification")
    if os.path.exists(bib_path):
        bib = open(bib_path).read()
        entries = re.findall(r"@\w+\{([^,]+),", bib)
        unver = re.findall(r"note\s*=\s*\{UNVERIFIED", bib)
        cited = set()
        for m in re.findall(r"\\cite\{([^}]*)\}", raw):
            cited.update(k.strip() for k in m.split(","))
        undefined_cites = cited - set(entries)
        if undefined_cites:
            print(f"  FAIL  cited but not in bib: {sorted(undefined_cites)}")
            problems += 1
        else:
            print(f"  PASS  all {len(cited)} cite keys resolve")
        if unver:
            print(f"  FAIL  {len(unver)} bib entries still marked UNVERIFIED")
            print("        A fabricated citation discredits the whole paper.")
            print("        Check each against DBLP or the publisher and "
                  "update the note field.")
            problems += 1
        else:
            print("  PASS  no UNVERIFIED entries remain")
    else:
        print(f"  WARN  {bib_path} not found")
        warnings += 1

    # --- 5. artifact freshness --------------------------------------------
    print("\n[5] artifact freshness")
    if os.path.exists(values_path):
        vt = os.path.getmtime(values_path)
        stale = []
        for art in ("results/results.json", "results/exposure.json"):
            if os.path.exists(art) and os.path.getmtime(art) > vt:
                stale.append(art)
        if stale:
            print(f"  FAIL  {stale} newer than {values_path}")
            print("        Rerun paper/make_values.py -- the paper is "
                  "quoting an older experiment than the one on disk.")
            problems += 1
        else:
            print("  PASS  generated values are current")

    print("\n" + "=" * 68)
    if problems == 0 and warnings == 0:
        print(" AUDIT CLEAN -- every empirical claim is traceable.")
    else:
        print(f" {problems} blocking problem(s), {warnings} warning(s)")
        if problems:
            print(" NOT READY FOR SUBMISSION.")
    print("=" * 68)
    return 1 if (problems and strict) else 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tex", default="paper/shade-bench.tex")
    ap.add_argument("--values", default="paper/generated_values.tex")
    ap.add_argument("--bib", default="paper/references.bib")
    ap.add_argument("--strict", action="store_true")
    a = ap.parse_args()
    sys.exit(audit(a.tex, a.values, a.bib, a.strict))


if __name__ == "__main__":
    main()
