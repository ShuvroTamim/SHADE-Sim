# SHADE-Sim Week 4 Runbook: Governance Model, Paper, Submission

*Continues from RUNBOOK-WEEK3. Requires `results/results.json` to exist.*

| Day | Task | Gate |
|---|---|---|
| D22–D23 | Residual-exposure model | sweep direction consistent, or reported as conditional |
| D24–D25 | Figures, architecture, generated values | audit check 3 passes |
| D26–D28 | Write the paper | all 127 placeholders replaced |
| D29 | Ablation, citation verification | 0 UNVERIFIED entries |
| D30 | Reproduction package, submission | audit clean |

---

## D22–D23 — The residual-exposure model

```bash
python3 governance/exposure_model.py \
  --results results/results.json \
  --out results/exposure.json --trials 2000
```

### What it does and why it is the paper's most interesting section

Detection metrics are not governance outcomes. A detector with 0.95 recall
sounds excellent until you ask how much data still leaves, and whether the
policy that produced that number changed how people behave.

The model tests a specific mechanism: **prohibition does not eliminate shadow
AI, it displaces it.** An employee blocked from a domain routes around the
block, and the routed-around traffic lands in evasion conditions where the
blocklist has no visibility. A regime can therefore raise detection rates on the
traffic it sees while raising total leakage.

Three regimes: R1 prohibition, R2 blocklist plus monitoring, R3 controlled
enablement plus behavioural detection.

### It refuses to invent detector performance

Per-condition recall is read from `results.json`. If RQ3 has not been run, the
script exits rather than falling back to defaults. A governance model
disconnected from the experiment would produce a number that looks empirical and
is not.

Sample output on a test run:

```
=== detector recall by condition (from results.json) ===
  B0-blocklist     E0=1.000 E1=0.400 E2=1.000 E3=1.000 E4=0.000 E5=0.000
  B1-trees         E0=0.833 E1=0.833 E2=0.833 E3=0.833 E4=0.833 E5=0.000

  R1    4493.7 entities/1000 emp-days  [3862.6, 5155.3]  detected=0.0%
  R2    2399.8 entities/1000 emp-days  [2019.9, 2809.1]  detected=43.8%
  R3     325.5 entities/1000 emp-days  [200.1,  465.8]  detected=79.2%
```

### The sweep is not optional

Propensity, evasion mix and PII density are **modelling judgements**, not things
this project measured. The sweep varies each by ±50%:

```
  propensity x0.5    R1/R3=14.11x
  evasion x0.5       R1/R3=15.21x
  pii x1.5           R1/R3=13.81x
  direction consistent across all sweep points: True
```

If direction is consistent, report the finding with the sweep as evidence of
robustness. **If it is not consistent, report it as conditional** — the script
tells you which. A conclusion that flips when a guessed parameter moves 50% is
not a finding, and presenting it as one is the kind of overclaim that gets
caught.

### One assumption to state explicitly

The model treats a detected session as interrupted before egress. Real detection
is often after the fact. This is optimistic *in favour of the detector*, so
conclusions arguing against detection are conservative. Say so.

---

## D24–D25 — Figures and generated values

```bash
python3 models/figures.py --results results/results.json --out figs/
python3 paper/make_architecture.py --out figs/fig_architecture.pdf
python3 paper/make_values.py \
  --results results/results.json --exposure results/exposure.json \
  --card data/dataset/shade-bench-v1.card.json \
  --calibration calibrate/profiles/default.json \
  --out paper/generated_values.tex
```

The architecture figure is drawn **from `docker-compose.yml`**, so it cannot
drift from the testbed. Scale to 16 endpoints, rerun, the figure follows.

`make_values.py` produces ~97 macros. Add to the preamble:

```latex
\input{generated_values}
```

Then replace each `\ph` with the matching macro. For example:

```latex
% before
Our headline finding is \ph{headline}.
% after
B1 achieves macro-F1 \vBoneFOne\ at FPR@95TPR \vBoneFPR.
```

**Macro names contain no digits** — LaTeX forbids them. `\vExpRone`, not
`\vExpR1`. My first version got this wrong and the audit caught it, which is a
fair advertisement for running the audit.

---

## D26–D28 — Writing

Order matters. Fill Results first, then Discussion, then the Abstract **last**.
Writing the abstract first is how people end up promising what the results did
not deliver.

Run the audit continuously:

```bash
python3 paper/audit.py --tex paper/shade-bench.tex
```

It reports remaining placeholders, untraceable numbers, undefined macros,
unverified citations, and artifact staleness. Check 5 is the subtle one: it
fails if `results.json` is newer than `generated_values.tex`, meaning the paper
quotes an older experiment than the one on disk.

### If the results are not what you hoped

Read the `\todo` notes in Section VII — several suggest framings for contrary
outcomes. Take them seriously.

The project was designed so it is publishable whichever way results fall.
Robust detection validates the discovery framework and supplies numbers it has
always lacked. Collapsing detection shows a widely deployed countermeasure is
unsound. **The only outcome that fails is a negative result massaged into a
hedged positive one.**

---

## D29 — Ablation and citations

### Feature-family ablation

Reviewers always ask which features carry the result:

```bash
python3 models/evaluate.py --dataset ... --out results/ablation_timing/ \
  --experiments rq1     # then repeat with feature subsets
```

The interesting comparison is timing-only versus size-only versus both, because
E2 and E3 attack those families separately. If timing-only survives E3 and
size-only survives E2, the ablation explains the degradation curve rather than
merely reporting it.

### Citations — do this properly

Only 3 of 19 references are verified. **The rest were assembled with LLM
assistance and some are probably wrong.** Check each against DBLP, Google
Scholar, or the publisher; correct author, venue, year, pages; then change
`UNVERIFIED` to `VERIFIED`.

Priority: `weiss2024keylogging`, `mcdonald2025whisperleak`,
`carlini2024timing`, `netecho2025` — these determine your novelty framing
against the LLM side-channel literature.

A reviewer who finds one fabricated citation discounts the whole paper.

---

## D30 — Reproduction package and submission

```bash
bash scripts/reproduce.sh smoke      # confirm a clean run still works
python3 tests/selftest.py
python3 paper/audit.py --tex paper/shade-bench.tex --strict
```

Release: repository, `shade-bench-v1.csv` + card, `results/*.json`,
`repro-*.log`. Deposit the dataset with a DOI (Zenodo) and cite it in the paper.

### Submission checklist

- [ ] `tests/selftest.py` passes
- [ ] audit reports zero blocking problems
- [ ] 0 `\ph`, 0 `\todo`
- [ ] 0 UNVERIFIED bib entries
- [ ] dataset sha256 matches card, `results.json`, and the paper
- [ ] all figures regenerated from current `results.json`
- [ ] sweep direction reported honestly
- [ ] threats to validity states scale, TLS fingerprint, adversary model, and
      parameter judgements
- [ ] ethics approval referenced
- [ ] AI-assistance disclosure per the venue's policy
- [ ] page limit and template match the target venue

---

## Reading the numbers honestly

Three specific temptations, worth naming:

**Do not report smoke-mode numbers.** They come from minutes-long runs and tiny
class counts. The reproduce script says so in its own output.

**Do not report self-test numbers.** The fixture is a hand-built pcap designed
to exercise code paths. Its values are test data.

**Do not quietly drop a condition that behaved badly.** If E4 gives strange
results, investigate and report. A condition removed without explanation is the
kind of gap a careful reviewer notices, and it costs more credibility than the
bad result would have.

See `VALIDATION.md` for the full chain of custody and what an examiner can
verify independently.
