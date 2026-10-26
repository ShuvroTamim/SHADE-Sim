# SHADE-Sim Week 3 Runbook: Models, Evaluation, Figures

*Continues from RUNBOOK-D7-WEEK2. Do not start until the dataset is frozen and
its sha256 recorded.*

| Day | Task | Gate |
|---|---|---|
| D15 | **Self-test** — verify weeks 1–2 | 39/39 checks pass |
| D15–D16 | B0 blocklist + B1 trees, grouped CV | RQ1 numbers exist |
| D17 | B3 anomaly, leave-one-provider-out | RQ2 numbers exist |
| D18–D19 | B2 sequence model | **drop-dead D19** |
| D20 | Evasion sweep, latency, overhead | RQ3 + the headline figure |
| D21 | Realism check against real traffic | KS/overlap reported |

---

## D15 — Verify weeks 1 and 2 before trusting anything

Run this first. It checks the machinery end to end without needing Docker up.

```bash
cd ~/projects/shade-sim
pip install scikit-learn pandas matplotlib scipy pyyaml
python3 tests/selftest.py
```

**Expected:**
```
 PASS 39   WARN 0   FAIL 0
 SELF-TEST PASSED -- the pipeline is sound.
```

Thirteen groups of checks. The ones worth understanding:

**Structure, compose, certs, DNS, personas, ports.** Static checks. They catch
a duplicate endpoint IP, a TLS host with no certificate, a hard negative
deleted from a persona, or the port-range formula drifting apart between
`agent.py` and `join_labels.py` — which would make the join's range check throw
false alarms.

**Pcap reader.** Builds a synthetic capture with realistic per-class packet
structure, then confirms every flow is recovered with correct client/server
orientation.

**Feature extractor.** Confirms ~114 features, no forbidden columns, and
**byte-identical output on rerun**. Non-deterministic extraction means your
results will not reproduce, and it is the kind of fault that hides for weeks.

**Hypothesis check.** Prints `token_train_longest` by class. On the fixture:

```
shadow-ai-chat       mean=   129.2
sanctioned-ai        mean=   121.5
shadow-ai-bulk       mean=     0.0
benign-chat          mean=     0.0
benign-web           mean=     0.0
benign-video         mean=     0.0
```

Generative classes separate; everything else is exactly zero.

**Label join.** Constructs a `conn.log` with 3% of flows deliberately deleted,
then verifies the join rate matches. It also checks the connection count is
read *once* — this specifically guards the double-counting bug found in D6,
where overlapping glob patterns inflated 312 connections to 624.

**Dataset builder.** Verifies splits are endpoint-disjoint, then **injects a
forbidden `server_ip` column and confirms the build is refused.** A safety
check that has never been shown to fire is not a safety check.

**Models and metrics.** All four detectors fit and predict; B0 correctly
separates the sanctioned host; `FPR@95TPR` is verified against two constructed
cases with known answers.

### If it fails

The failure names the check. Fix the cause rather than the symptom — every one
of these guards a fault that produces plausible-looking wrong results. Use
`--keep` to retain the fixture for inspection.

**One caveat, stated in the output:** a passing self-test validates the
machinery, not your data. If your capture was broken, the pipeline will process
it flawlessly into a broken dataset.

---

## D15–D16 — B0 and B1

```bash
python3 models/evaluate.py \
  --dataset data/dataset/shade-bench-v1.csv \
  --out results/ --experiments rq1
```

### The task framing, which matters more than the models

The obvious framing is binary: AI or not. It is also wrong.

An organisation with an approved assistant does not want a detector that flags
LLM-shaped traffic, because that detector flags its own sanctioned tool at full
recall. The governance question is three-way: **benign / sanctioned-ai /
shadow-ai**. That is the primary task; binary shadow-vs-rest is reported as
secondary.

The single most important number is not accuracy or macro-F1. It is
`sanctioned_flagged_as_shadow` — an employee using the *approved* tool being
accused of policy violation. Report it prominently. `shadow_missed_as_sanctioned`
is its counterpart, and the one the organisation cares about.

### Why B0 is given the destination

B0 sees the true destination host, which every behavioural model is denied.
That is deliberate: giving the baseline its best possible case means that if it
still fails under evasion, the failure belongs to the mechanism rather than to a
handicapped implementation. Expect B0 near-perfect at E0 — commercial
domain-pattern detection works fine when nobody is evading. That is the point.

### FPR@95TPR is the operational number

A detector with 0.99 AUC and 4% FPR generates, on a 5000-endpoint network, more
alerts per day than a SOC can triage. Lead with FPR@95TPR, not AUC.

---

## D17 — B3 and leave-one-provider-out

```bash
python3 models/evaluate.py --dataset ... --out results/ --experiments rq1,rq2
```

**B3 is evaluated on the binary task only**, and the code enforces this. An
isolation forest trained on benign traffic finds *both* sanctioned and shadow
AI anomalous; it has no basis for separating them. Reporting a 3-class number
for B3 would be meaningless, so the harness maps both AI classes to `ai` and
says so in the output.

### Reading RQ2 honestly

Leave-one-provider-out is harder than it looks, and low numbers are often
*correct* rather than a bug. On the test fixture, holding out
`api.openai.mock` gave shadow recall 0.00 — because the only remaining
shadow-AI training data was `huggingface.mock`, which is `shadow-ai-bulk`:
behaviourally a bulk download, nothing like interactive chat.

That is a real finding, not a failure. **Behavioural detection generalises
across providers of the same interaction type, not across interaction types.**
If you see this in your data, report it and say what it implies: a deployed
detector needs training examples of each interaction pattern, not merely of
each provider.

---

## D18–D19 — B2, with a hard stop

```bash
python3 models/evaluate.py --dataset ... --experiments rq1,rq2,rq3
```

B2 uses an MLP over timing and size-histogram features. If you install torch
and swap in a 1D CNN over raw packet sequences, **say which one you used**. "A
fully connected network over binned sequence statistics" is a different claim
from "a 1D CNN over packet sequences", and conflating them is exactly what
reviewers catch.

**Drop-dead is D19.** If B2 is not working, cut it and write one sentence
saying you evaluated three detector families. B1 alone carries the core claim.
An over-ambitious deep model is the standard way a one-month project runs out of
month.

You will see `ConvergenceWarning` from the MLP on small datasets. Either raise
`max_iter` or report the warning; do not silently ignore it.

---

## D20 — Evasion, latency, overhead

### Latency needs prefix-truncated features

```bash
for N in 10 20 40 80 160; do
  python3 features/extract_features.py \
    --pcap data/pcap/r001.pcap --labels data/labels --run r001 \
    --prefix-packets $N --out data/dataset/prefix_$N.csv
done
python3 models/evaluate.py --dataset ... --experiments latency
```

This answers "how many packets before the detector is confident". A detector
needing 200 packets cannot support real-time response no matter how accurate it
eventually becomes.

### The full run

```bash
python3 models/evaluate.py \
  --dataset data/dataset/shade-bench-v1.csv \
  --dataset-dir data/dataset --out results/ \
  --experiments rq1,rq2,rq3,latency,overhead
python3 models/figures.py --results results/results.json --out figs/
```

Produces `fig_degradation.pdf` (the headline), `fig_confusion.pdf`,
`fig_lopo.pdf`, `fig_latency.pdf`, `fig_importance.pdf`, and `tables.tex`.

**Figures are generated from `results.json`, never typed by hand.** Put
`\input{figs/tables.tex}` in the paper. Transcription is how a table in Section
VII ends up disagreeing with the abstract.

Figures are greyscale-safe by design — many reviewers print in black and white.

### The E5 rule, once more

RQ3 emits E5 as exactly 0.000 with `"proved_not_measured": true`. On-device
inference emits no packets; there is nothing to classify. Reporting a number
computed from an empty capture would be a category error.

The measurable part of E5 is endpoint telemetry, reported separately, with the
deployment cost stated plainly: E5 detection needs an agent on every endpoint,
which is a materially different proposition from a passive gateway sensor.

### Check the feature importances

The harness prints the top 20. **If anything topology-shaped appears near the
top, stop and revisit the leakage filter.** Expect timing and burst structure
features to dominate — on the fixture, `iat_all_p25`, `iath_down_b6`,
`burst_max` and `sz_down_entropy` led, which is the right shape: inter-arrival
structure and burst geometry, not destination.

---

## D21 — The realism check

The one experiment that connects the emulator to reality. Roughly three hours,
and it converts your largest weakness into a validated claim.

Capture ~30 sessions of your *own* traffic to a real AI provider on your *own*
account, on your own machine. Extract the same feature vector. Compare
distributions against your emulated `shadow-ai-chat` flows.

Retain **feature vectors only, never prompt content**. Note the ethics approval
reference in the paper.

```bash
sudo tcpdump -i any -s 96 -w real.pcap 'tcp port 443'
# ... use the AI tool normally for ~30 sessions ...
python3 features/extract_features.py --pcap real.pcap --labels ... --keep-unlabelled ...
```

Report per-feature KS statistics between real and emulated. Perfect agreement
is not expected and not the point — a documented, bounded gap is far better than
an undocumented one. Reviewers forgive a stated limitation; they do not forgive
finding one you failed to mention.

---

## Gate criteria for week 3

- [ ] `tests/selftest.py` passes 39/39
- [ ] RQ1 reported for all four detectors, including
      `sanctioned_flagged_as_shadow`
- [ ] FPR@95TPR reported, not just AUC
- [ ] RQ2 leave-one-provider-out complete, low numbers explained not hidden
- [ ] RQ3 degradation across E0–E4; E5 reported as proved zero
- [ ] latency curve from prefix features
- [ ] overhead measured; note that extraction, not inference, dominates
- [ ] all figures generated from `results.json`
- [ ] feature importances inspected for leakage
- [ ] realism check run and reported
- [ ] `results.json` committed alongside the dataset checksum

---

## What week 4 is

The residual-exposure Monte Carlo (Section VIII), then filling the 26 red
placeholders in `paper/shade-bench.tex`.

Two reminders. Verify every bibliography entry — only 4 of 19 are confirmed,
and a fabricated citation discredits the whole paper. And write the abstract
**last**: writing it first is how people end up promising what the results did
not deliver.

Whatever the numbers say, the project is publishable. Robust detection validates
the discovery framework and supplies the numbers it has always lacked. Collapsing
detection shows a widely deployed countermeasure is unsound. The only outcome
that fails is a negative result massaged into a hedged positive one.
