# SHADE-Sim

SHADE-Sim is a simulator for testing shadow-AI detection on enterprise networks. It builds a small corporate network in Docker, sends realistic AI and non-AI traffic through a gateway, captures it, and turns the capture into labelled flow data. Detectors can then be tested on that data.

"Shadow AI" means AI tools that staff use without approval, for example a personal ChatGPT account used at work, as opposed to a sanctioned tool such as Microsoft Copilot.

This repository is the code for the Flinders University Masters project report *SHADE-Bench* (ENGR9710A/B). The simulator is the main contribution. SHADE-Bench, the dataset it produced, and the four example detectors are used to show that the simulator works.

Author: Tamim Ahmed Shapon

---

## 1. Quick example: reproduce the report figures (about 1 minute, no Docker)

This rebuilds the result figures and tables from the saved results file `results/results.json`.

```bash
git clone https://github.com/ShuvroTamim/SHADE-Sim.git
cd SHADE-Sim
python3 -m pip install -r requirements.txt
python3 models/figures.py --results results/results.json --out figs/
```

It writes these files into `figs/`:

| File | What it shows |
|---|---|
| `fig_degradation.pdf/.png` | Detector macro-F1 under each evasion condition |
| `fig_confusion.pdf/.png` | 3-class confusion matrix for the tree detector (B1) |
| `fig_lopo.pdf/.png` | Leave-one-provider-out recall |
| `fig_latency.pdf/.png` | Accuracy against the number of packets observed |
| `fig_importance.pdf/.png` | Top features |
| `tables.tex` | The result tables in LaTeX |

`results/results.json` was computed from `shade-bench-v2.csv`: 60,251 flows, 114 features, 24 endpoints, seed 42. The dataset's SHA-256 is stored in the file and in `data/dataset/shade-bench-v2.card.json`. The tree detector (B1) scores a macro-F1 of 0.978 on that data.

---

## 2. Re-run the evaluation from the dataset

The dataset is too large for Git, so it is not in this repository. Download `shade-bench-v2.csv` from the Releases page of this repository and put it in `data/dataset/`. Check it against the SHA-256 in `data/dataset/shade-bench-v2.card.json`:

```bash
shasum -a 256 data/dataset/shade-bench-v2.csv
```

Then run the detectors:

```bash
python3 models/evaluate.py \
  --dataset data/dataset/shade-bench-v2.csv \
  --dataset-dir data/dataset \
  --out results/ \
  --experiments rq1,rq2,rq3,overhead
python3 models/figures.py --results results/results.json --out figs/
```

The experiments are:

| Name | Question |
|---|---|
| `rq1` | How well do the four detectors do, with 5-fold cross-validation grouped by endpoint? |
| `rq2` | What happens when a provider is left out of training? |
| `rq3` | What happens under evasion (E1 to E5)? |
| `overhead` | How long does a prediction take? |
| `latency` | How much traffic must be seen before the detector is right? Needs the `prefix_*.csv` files from the same Release. |

The detectors are B0 (blocklist), B1 (gradient-boosted trees), B2 (small neural network) and B3 (isolation forest).

---

## 3. Run the simulator

Requirements: Docker Engine 24+ with Compose v2, about 4 GB RAM and 10 GB disk, and Python 3 with the packages in `requirements.txt`. A Linux host is the best choice. On Docker Desktop for macOS or Windows the timing is slower and less steady, which is described in the report.

```bash
make up          # build and start the network (waits 20 s)
make verify      # checks the testbed is working
make down        # stop it
```

To run the whole pipeline once, use the script:

```bash
bash scripts/reproduce.sh smoke    # about 35 minutes, proves the pipeline runs end to end
bash scripts/reproduce.sh full     # about 14 hours, the full collection
```

Smoke mode uses short runs. Its numbers are not results. Only `full` mode output matches the report.

Before the first run, `calibrate/profiles/default.json` holds the timing profile. The mock services will not start without a profile, on purpose.

Run the self-test with `make selftest`.

---

## 4. What the simulator builds

```
 corporate network 172.28.0.0/24                emulated internet 172.29.0.0/24
 ┌──────────────────────────────┐              ┌────────────────────────────────┐
 │ 24 endpoints (agent personas)│   ┌───────┐  │ mock AI services (OpenAI-style,│
 │ DNS (CoreDNS)                ├───┤gateway├──┤ Anthropic-style, HF-style)     │
 │                              │   └───┬───┘  │ Copilot-style service          │
 └──────────────────────────────┘       │      │ web and SaaS services          │
                                  Zeek + tcpdump│ evasion: proxy, tunnel         │
                                  (corporate side)└──────────────────────────────┘
```

Both networks are `internal: true`, so nothing in the testbed can reach the real internet. No real AI provider is contacted at any point.

Labels come from the traffic generator, not from after-the-fact annotation, and each flow is joined to its label by the 5-tuple and time window.

---

## 5. Folder guide

| Folder | What is in it |
|---|---|
| `agent/` | Endpoint traffic generator: personas, sessions, think-time |
| `endpoint/` | Endpoint container setup and a probe script |
| `mock/` | Mock AI, web and SaaS server (`server.py`) |
| `evasion/` | Evasion services: proxy, tunnel, local model |
| `gateway/` | Gateway: SNI relay, packet capture |
| `dns/` | CoreDNS configuration |
| `ca/` | Internal certificate authority (certificates are generated at start) |
| `zeek/` | Zeek sensor configuration |
| `calibrate/` | Timing calibration against local models, and emulation checks |
| `features/` | Packet reader, flow feature extraction, dataset builder |
| `models/` | Detectors, evaluation, ablation, figures |
| `governance/` | Exposure model |
| `scripts/` | Run, join, soak-test and reproduce scripts |
| `tests/` | Self-test |
| `data/` | Dataset cards, realism-check files and small feature files |
| `results/` | Saved results used by the figure script |
| `figs/` | The report figures |
| `paper/` | LaTeX source for the paper draft |
| `docs/` | Evidence from each stage of the work, and `docs/runbooks/` |

`INDEX.md` lists the runbooks and where to find each stage. `VALIDATION.md` sets out the validation checks.

---

## 6. Validation of the simulator

The checks are in `VALIDATION.md`. The evidence files are in `docs/`, and the stage-by-stage notes are in `docs/runbooks/`. The checks cover:

- label join rate in every collection run
- packet loss over a long soak test
- timing of the emulated services against the calibrated profile
- comparison of simulator flows with flows from real AI services (`data/realism-check/`)
