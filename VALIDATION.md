# VALIDATION — How to verify nothing in this project is fabricated

This document exists because a simulated testbed can produce a paper full of
confident numbers that mean nothing, and because the failure is usually
accidental. A placeholder gets copied into a draft, a figure is regenerated but
a table is not, a citation is never checked. None of that requires dishonesty.
It requires only inattention.

So the project is built so that fabrication is **detectable by a script**, not
merely discouraged by good intentions.

---

## 1. The rule the whole project rests on

> Every empirical number in the paper is a LaTeX macro generated from a results
> file. If a number is typed into the text by hand, `paper/audit.py` flags it.

Chain of custody:

```
testbed run  →  manifest_<run>.json     (configuration, git commit)
     ↓
   pcap + labels
     ↓
features/extract_features.py  →  data/features/*.csv
     ↓
features/build_dataset.py     →  shade-bench-v1.csv + card.json (sha256)
     ↓
models/evaluate.py            →  results/results.json  (records dataset sha256)
     ↓
governance/exposure_model.py  →  results/exposure.json (reads real recall)
     ↓
paper/make_values.py          →  paper/generated_values.tex  (97 macros)
     ↓
paper/audit.py                →  verdict
```

Nothing is transcribed by hand at any step. Break the chain anywhere and the
audit notices.

---

## 2. What is measured, what is modelled, what is not yet real

Being precise about this is the single most important thing in the project.

### Genuinely measured (pilot runs, logged)

| Claim | Value | Where |
|---|---|---|
| Emulation matches source distribution | KS D=0.042, p=0.63, n=612 | `calibrate/validate_emulation.py` |
| Provider envelope sizes differ | 165.5 / 121.6 / 53.2 / 25.2 B | D4 config test |
| E2 collapses cadence, preserves duration | 62 reads → 1; 1528 ms for 462 B | D4 evasion rehearsal |
| E3 flattens size, preserves timing | 502.6 B uniform; gap 23.9 ms | D4 evasion rehearsal |
| Rate sweep manipulates cadence cleanly | 11.7 / 23.1 / 45.9 ms | D4 rate sweep |
| Real TLS 1.3 with internal CA validation | cipher negotiated, CN verified | D2 smoke test |

These are in `ALLOWLIST` in `paper/audit.py` with a stated reason. They are the
only hand-entered numbers permitted, and each one is traceable to a logged run.

### Modelled, not measured — must be swept and labelled

- **Persona class weights and shadow propensity.** Ordinal judgements informed
  by Silic et al.'s survey, not derived from it. Never present these as
  measurements.
- **Evasion mix by regime** in `governance/exposure_model.py`. This table *is*
  the argument of Section VIII, and it is an assumption. The sweep exists
  precisely because of this.
- **PII density per role.** A modelling choice.
- **Compression factor** (`DAY_MINUTES`). Changes session rates, not within-flow
  behaviour. Report it.

### Not yet real at all

Every `\ph` in `paper/shade-bench.tex`. Currently 127 placeholders and 18 TODO
notes. They render in red and bold so they cannot be overlooked, and the audit
blocks on them.

### Explicitly synthetic — never put in the paper

Numbers produced by `tests/selftest.py` and by any smoke-mode reproduction run.
The self-test fixture is a hand-built pcap designed to exercise code paths. Its
`token_train_longest` values, class balances, and any model scores from it are
**test data, not findings**. Smoke mode exists to prove the pipeline runs, not
to produce results.

---

## 3. Verify the code before trusting the data

```bash
python3 tests/selftest.py
```

Expected: `PASS 39   WARN 0   FAIL 0`.

Thirteen check groups. The three that matter most for integrity:

**Determinism.** Extraction is run twice and the outputs compared byte for byte.
Non-deterministic extraction means results that cannot be reproduced.

**Leakage guard, tested by injection.** The suite adds a forbidden `server_ip`
column and confirms the dataset build is *refused*. A safety check never shown
to fire is not a safety check.

**Metric correctness.** `FPR@95TPR` is verified against two constructed cases
with known answers, including perfect separation.

The self-test prints its own caveat, and it is the right one:

> this validates the machinery, not your data. A passing self-test with a broken
> capture still gives you a broken dataset.

---

## 4. Reproduce end to end

```bash
bash scripts/reproduce.sh smoke     # ~35 min, proves the pipeline runs
bash scripts/reproduce.sh full      # ~14 h, the real thing
```

Smoke mode runs every stage at reduced scale. It is the fastest way to confirm
that a fresh checkout on a different machine produces artifacts at all.

**Smoke numbers are not results.** The script says so in its own output. Runs
are minutes long; class counts are tiny; confidence intervals are meaningless.
Only `full` output belongs in the paper.

---

## 5. Audit the paper

```bash
python3 paper/make_values.py \
  --results results/results.json --exposure results/exposure.json \
  --card data/dataset/shade-bench-v1.card.json \
  --calibration calibrate/profiles/default.json \
  --out paper/generated_values.tex

python3 paper/audit.py --tex paper/shade-bench.tex
```

Five checks:

1. **Remaining placeholders** — any `\ph` or `\todo` blocks submission.
2. **Untraceable numbers** — numeric literals in prose that are not macros and
   not allowlisted. This is the core anti-fabrication check.
3. **Undefined macros** — a `\v...` used but never generated. Catches a stale
   paper quoting an experiment that no longer exists.
4. **Unverified citations** — bib entries still marked `UNVERIFIED`.
5. **Artifact freshness** — fails if `results.json` is newer than
   `generated_values.tex`, meaning the paper quotes an older experiment than the
   one on disk. This is the subtle one, and it is the most likely real-world
   failure.

Current status on the draft, correctly reported:

```
[1] FAIL  127 \ph placeholders, 18 \todo notes
[2] WARN  4 untraceable numbers
[4] FAIL  16 bib entries still UNVERIFIED
 NOT READY FOR SUBMISSION.
```

That is the tool working. It should stay red until the experiments are run.

---

## 6. Citations — the highest-risk item

Only 3 of 19 references are verified: the source PDFs. **The rest were
assembled with LLM assistance and some are probably wrong** — misattributed
authors, wrong venue, wrong year, or in the worst case a paper that does not
exist.

Verify each against DBLP, Google Scholar, or the publisher, then change
`UNVERIFIED` to `VERIFIED` in the note field. The audit counts what remains.

Highest priority, because they determine the novelty framing:
`weiss2024keylogging`, `mcdonald2025whisperleak`, `carlini2024timing`,
`netecho2025`.

A reviewer who finds one fabricated citation discounts the entire paper, and is
right to.

---

## 7. Clean-up checklist before release

```bash
# 1. remove generated artifacts from version control
cat .gitignore     # data/, results/, figs/, calibrate/raw/, __pycache__

# 2. no stray bytecode or fixtures
find . -name __pycache__ -type d -exec rm -rf {} +
find . -name '*.pyc' -delete
rm -rf /tmp/shade-selftest-*

# 3. the pipeline still passes from clean
python3 tests/selftest.py

# 4. checksum matches what the paper claims
sha256sum data/dataset/shade-bench-v1.csv
grep -o '"sha256": "[^"]*"' data/dataset/shade-bench-v1.card.json
grep vDatasetSHA paper/generated_values.tex

# 5. results were computed from THIS dataset
python3 -c "import json;print(json.load(open('results/results.json'))['card'])"
```

Step 5 is the one to actually run. `results.json` records the dataset sha256 it
was computed from. If it disagrees with the current dataset, the paper is
quoting results from a dataset that no longer exists.

---

## 8. What a reviewer or examiner can check independently

Hand over: the repository, `shade-bench-v1.csv` + card, `results/*.json`, and
`repro-*.log`.

They can then verify, without rerunning anything:

- the dataset checksum matches the card and the paper
- `results.json` records that same checksum
- every number in the paper is a macro in `generated_values.tex`
- `generated_values.tex` derives only from the two results files
- `tests/selftest.py` passes on their machine
- run manifests record the exact configuration of each collection

And by rerunning: `bash scripts/reproduce.sh smoke` on a clean checkout, which
exercises every stage.

---

## 9. Honest limitations to state in the paper

Do not let the reproducibility machinery imply more validity than it delivers.
The pipeline being sound says nothing about whether the emulation resembles a
real enterprise.

- Emulated traffic is not production traffic. Timing is calibrated and
  distributionally validated; CDN buffering, load-balancer batching, and real
  RTT are not modelled.
- 16 endpoints is not an enterprise. Per-flow claims are relatively
  scale-insensitive; FPR estimates are not.
- One TLS fingerprint across the dataset — the deliberate cost of removing
  client-tool leakage. JA3/JA4 cannot be evaluated here.
- The adversary is a low-effort employee, not an adaptive one with knowledge of
  the detector. Results are not an upper bound on evasion.
- Governance parameters are judgements. Report the sweep, never a single number.

A stated limitation costs almost nothing. A limitation a reviewer discovers
costs the paper.

---

## 10. If a check fails

| Symptom | Meaning | Action |
|---|---|---|
| self-test fails | code fault | fix before collecting anything |
| join rate below 95% | flows still open, or a labelling fault | extend drain, recheck capture |
| integrity check fails | leaked column, duplicates, dead feature | fix the cause; do **not** use `--force` |
| audit finds untraceable numbers | hand-typed values | replace with macros or allowlist with a reason |
| freshness check fails | paper quotes a stale experiment | rerun `make_values.py` |
| results.json hash ≠ dataset hash | results from a different dataset | rerun evaluation |

The correct response to a failing check is never to disable the check.
