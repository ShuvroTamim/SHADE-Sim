# SHADE-Sim — D3–D4 Student Runbook: Timing Calibration

**Goal:** replace the invented constants in the mock server with a timing
distribution measured from a real language model, and prove the replacement
worked with a statistical test rather than by eyeballing it.

**Why this is the highest-value day of week 1.** Right now your testbed produces
traffic that *looks* like AI traffic. A reviewer's first question will be "how do
you know?" — and "I picked 45 milliseconds because it seemed reasonable" ends the
conversation. After D3–D4 the answer is a measured distribution, a profile file
you can publish, and a KS statistic. This is the difference between a testbed and
a toy.

**Budget:** 2 days, roughly 5 hours of work. Most of it is waiting for Ollama.

---

## What changes

| | D1–D2 (placeholder) | D3–D4 (calibrated) |
|---|---|---|
| Inter-token delay | fixed 45 ms ± 15 | sampled from measured empirical distribution |
| Prefill (TTFT) | not modelled | measured and modelled separately |
| Token size | fixed 28 bytes | sampled from measured distribution |
| Response length | fixed 180 tokens | sampled from measured distribution |
| Frame format | one generic format | per-provider envelopes (OpenAI / Anthropic / Ollama) |
| Evasion support | none | `STREAM_MODE=none` (E2), `PAD_TO` (E3) |
| Provenance | none | profile JSON with model, platform, sample counts |

The server now **refuses to start without a profile**. That is deliberate: it
makes it impossible to accidentally collect a dataset with fabricated timings.

---

## Step 1 — Install Ollama and pull a model (30 min, mostly download)

Ollama runs on your **host**, not in Docker. The testbed stays air-gapped;
calibration happens outside it and only the resulting numbers go in.

**Linux:**
```bash
curl -fsSL https://ollama.com/install.sh | sh
```

**macOS:** download Ollama.app from ollama.com, or `brew install ollama`.

**Windows:** install the Windows build and run collection from PowerShell, or
install inside WSL2 and run everything there.

**Pull three models.** Not one — you need a range of token rates, and the reason
is in Step 6:

```bash
ollama pull qwen2.5:0.5b     # ~400 MB, fast
ollama pull qwen2.5:1.5b     # ~1 GB, medium
ollama pull llama3.2:3b      # ~2 GB, slower
```

**Verify:**
```bash
ollama list
curl -s http://127.0.0.1:11434/api/tags | head -c 200
```

If `curl` fails, start the server explicitly: `ollama serve` (leave it running in
its own terminal).

**No GPU is fine.** A 0.5B model generates roughly 20–60 tokens/second on a modern
laptop CPU, which is a perfectly realistic cadence. If a 3B model is unbearably
slow, skip it and use `RATE_SCALE` in Step 6 to cover the slow end instead.

---

## Step 2 — Collect real timing data (45 min, mostly waiting)

```bash
cd ~/projects/shade-sim/calibrate

python3 collect_ollama.py --model qwen2.5:0.5b --sessions 40
python3 collect_ollama.py --model qwen2.5:1.5b --sessions 40
python3 collect_ollama.py --model llama3.2:3b  --sessions 30
```

Each run prints one line per session:
```
[collect] 12/40  ttft=214ms  tokens=163  41.2 tok/s
```

**While it runs, understand what it is doing.** It sends 13 workplace-realistic
prompts drawn from the roles Silic et al. identify as high-risk for shadow AI —
HR, legal, marketing, engineering — cycling through short, medium and long
prompts because prompt length drives prefill time. For every streamed token it
records arrival time, inter-token gap, and token byte length.

**Three details that matter more than they look:**

*Warmup is discarded.* The first request after a model loads has a TTFT ten to a
hundred times normal because weights are being read from disk. `collect_ollama.py`
fires a throwaway request and drops it. If you write your own collector, do the
same, or your prefill distribution will be dominated by a single outlier.

*TTFT is kept separate from inter-token delay.* They are different physical
processes — prefill versus decode — with different distributions. Pooling them
produces a bimodal mess that fits nothing.

*Do not use the laptop while collecting.* Inter-token delay at this resolution
picks up CPU contention from your browser. Close things, plug in the power
adapter, and disable any aggressive power management.

**Expected output:** `calibrate/raw/qwen2.5_0.5b.jsonl` and friends, each a few MB.

**Sanity check before moving on:**
```bash
wc -l raw/*.jsonl        # expect sessions + 1 metadata line each
```
If more than 20% of sessions failed, Ollama is unstable — restart it and rerun.

---

## Step 3 — Fit the profiles (10 min)

```bash
python3 fit_profile.py raw/qwen2.5_0.5b.jsonl --name fast
python3 fit_profile.py raw/qwen2.5_1.5b.jsonl --name medium
python3 fit_profile.py raw/llama3.2_3b.jsonl  --name slow

# and a pooled profile as your default
python3 fit_profile.py raw/*.jsonl --name default
```

Output for each:
```
[fit] distributions:
  delay_ms         n=  5231  mean=   24.87  sd=   19.14  p50=   18.89  p95=   66.05
  ttft_ms          n=    40  mean=  215.57  sd=   79.72  p50=  193.92  p95=  348.77
  ...
[fit] wrote profiles/fast.json  (52.93 tok/s median)

[fit] paper-ready summary line:
  Inter-token delay: median 18.9 ms (p05-p95 12.2-66.0 ms), lognormal
  mu=3.054 sigma=0.488, n=5231 tokens over 40 sessions (qwen2.5:0.5b).
```

**Copy that summary line straight into your methods section.** It is exactly what
a reviewer needs and exactly what you will not be able to reconstruct in week 4.

**Look at `figs/fast_delays.png`.** (`pip install matplotlib` if it was skipped.)
You are looking for whether the delay histogram is **unimodal or bimodal**. In
practice it is often bimodal — a fast path when the next token is cheap and a slow
path on cache misses. If yours is bimodal, that is a finding worth a sentence in
the paper, and it is precisely why the profile stores an empirical quantile table
rather than only a lognormal fit: sampling the ECDF preserves the structure a
single lognormal would smooth away.

---

## Step 4 — Deploy the calibrated server (20 min)

The compose file now mounts `calibrate/profiles/` into every mock service and
reads its configuration from `.env`:

```bash
cd ~/projects/shade-sim
cat .env            # PROFILE_NAME, RATE_SCALE, STREAM_MODE, PAD_TO, SEED
```

Set `PROFILE_NAME=default`, then rebuild and restart:

```bash
docker compose build mock 2>/dev/null || docker compose build
docker compose up -d --force-recreate svc-openai svc-anthropic svc-hf \
                                      svc-web svc-saas svc-copilot
docker compose logs svc-openai | tail -3
```

**Expected:**
```
[svc-openai] :443 style=openai stream=sse pad=0 rate_scale=1.0
[svc-openai] profile: default [qwen2.5:0.5b] 52.93 tok/s median
```

If instead you see `FATAL: missing calibration profile`, the profile name in
`.env` does not match a file in `calibrate/profiles/`. That guard is intentional.

**Confirm the per-provider envelopes are live:**
```bash
docker compose exec -T emp-01 curl -s https://api.openai.mock/profile
docker compose exec -T emp-01 curl -s https://api.anthropic.mock/profile
```

---

## Step 5 — Validate (30 min) — this is the gate

Measure what the emulator actually puts on the wire and compare it to the profile
it claims to imitate, from inside an endpoint so the measurement includes TLS,
the gateway hop and NAT:

```bash
docker compose exec -T emp-05 python3 /calibrate/validate_emulation.py \
  --url https://api.openai.mock/v1/chat/completions \
  --profile /profiles/default.json \
  --sessions 20 --tokens 120 \
  --json-out /labels/validation_openai.json
```

**Target output:**
```
[validate] comparison
  delay        observed mean    24.13 ms  | profile mean    24.35 ms  | KS D=0.0425 p=0.6296
  read sizes   mean 167.6 B  max 175 B  n=612

  PASS  KS D=0.0425 < 0.15 -- emulation matches the measured model
```

**Acceptance: KS D < 0.15 on inter-token delay.** That threshold is a judgement
call, so justify it in the paper rather than presenting it as a standard: it is
tight enough that the distributions are visually indistinguishable and loose
enough to tolerate TCP coalescing and scheduler noise.

Run it against Anthropic and the sanctioned copilot too — same timing profile,
different envelope, so delay should pass identically while mean read size differs:

```bash
for u in https://api.anthropic.mock/v1/messages \
         https://copilot.corp.local/v1/chat/completions; do
  docker compose exec -T emp-05 python3 /calibrate/validate_emulation.py \
    --url $u --profile /profiles/default.json --sessions 15
done
```

**If it FAILS**, the script prints causes in likelihood order. The usual one is
TCP coalescing: if your median delay is very short, several frames arrive in one
`recv()` and observed gaps come out longer and fewer than source. Check whether
observed read count is much lower than token count. If so, this is a measurement
artefact, not an emulation fault — document it and consider raising `RATE_SCALE`
slightly, or note the coalescing threshold as a finding, since it also bounds what
any real detector can resolve.

---

## Step 6 — The token-rate sweep (45 min) — do not skip this

This is the design change I'd press hardest for. A detector tuned to one cadence
is a fragile result; showing detection performance **as a function of token rate**
is a much stronger paper and costs you one afternoon.

```bash
for r in 0.5 1.0 2.0 4.0; do
  RATE_SCALE=$r docker compose up -d --force-recreate svc-openai
  sleep 5
  docker compose exec -T emp-05 python3 /calibrate/validate_emulation.py \
    --url https://api.openai.mock/v1/chat/completions \
    --profile /profiles/default.json --sessions 10 \
    --json-out /labels/sweep_rate_$r.json || true
done
```

Verified behaviour of `RATE_SCALE`: mean inter-frame gap moves 11.7 → 23.1 → 45.9 ms
for scales 0.5 → 1.0 → 2.0, with frame sizes untouched. So you get a clean,
one-dimensional manipulation of cadence with everything else held constant —
which is exactly what a controlled experiment needs.

**Why this matters for the argument.** Hosted frontier models run faster than a
0.5B model on your laptop, and a reviewer will say so. The sweep is your answer:
you are not claiming your laptop reproduces GPT-4's cadence, you are reporting
detection performance across a *range* of cadences that brackets it. Frame it that
way in the paper and the objection dissolves.

---

## Step 7 — Rehearse the evasion conditions (20 min)

E2 and E3 are not needed until week 3, but confirm the machinery works now, while
you have context loaded:

```bash
# E2: streaming disabled
STREAM_MODE=none docker compose up -d --force-recreate svc-openai
docker compose exec -T emp-05 probe shadow-ai-chat

# E3: uniform frame padding
STREAM_MODE=sse PAD_TO=512 docker compose up -d --force-recreate svc-openai
docker compose exec -T emp-05 probe shadow-ai-chat

# back to baseline
docker compose up -d --force-recreate svc-openai
```

Measured behaviour, 60-token response:

| Condition | Reads | Mean read | Duration | Mean gap |
|---|---|---|---|---|
| E0 baseline | 62 | 165.5 B | 1616 ms | 23.1 ms |
| E2 no streaming | 1 | 315 B | 1528 ms | — |
| E3 pad to 512 | 62 | 502.6 B | 1668 ms | 23.9 ms |

Read that table carefully, because it previews your headline result. Under E2 the
token-cadence signature is **completely gone** — one packet instead of sixty-two —
yet the flow still takes 1.5 seconds to return 462 bytes. Duration-to-bytes ratio
survives when cadence does not. Under E3 the reverse: sizes are flattened, timing
is untouched. Neither evasion defeats both feature families, which is the
substantive claim your evaluation will make.

---

## Step 8 — Close out D4 (30 min)

```bash
mkdir -p docs/d4-evidence
cp calibrate/profiles/*.json          docs/d4-evidence/
cp calibrate/figs/*.png               docs/d4-evidence/ 2>/dev/null
cp data/labels/validation_*.json      docs/d4-evidence/
cp data/labels/sweep_rate_*.json      docs/d4-evidence/ 2>/dev/null
docker compose exec -T svc-openai python3 -c "print(open('/profiles/default.json').read()[:400])" \
  > docs/d4-evidence/deployed_profile_head.txt

git add -A
git commit -m "D4: calibrated timing from Ollama; KS D=0.04 vs profile; rate sweep 0.5-4.0x"
```

**Commit `raw/*.jsonl` too** if they are under ~50 MB. The raw capture is what
makes the calibration reproducible, and reviewers of dataset papers do check.

---

## Gate criteria

- [ ] ≥3 raw captures collected, ≥30 sessions each, warmup excluded
- [ ] profiles fitted; `figs/*_delays.png` inspected; unimodal or bimodal noted
- [ ] all six mock services start and log a real model name, not a placeholder
- [ ] KS D < 0.15 on inter-token delay for OpenAI, Anthropic and copilot endpoints
- [ ] rate sweep at 0.5 / 1.0 / 2.0 / 4.0 produces monotonically increasing gaps
- [ ] E2 and E3 verified to change the wire signature in the expected directions
- [ ] paper-ready summary line saved into your methods notes
- [ ] `RATE_SCALE` back to 1.0, `STREAM_MODE=sse`, `PAD_TO=0` before you leave

That last one has bitten people. Leaving a service in an evasion configuration and
then collecting a "baseline" dataset on D8 is silent, total, and only discovered
when the classifier behaves strangely a week later.

---

## Threats to validity you have now bought, and the one you have not

**Resolved:** timing is measured rather than invented; distributions are published;
frame formats differ per provider in a documented way; the emulation is
statistically validated against its source.

**Not resolved, and you must say so:** a 0.5B–3B model on a laptop is not a
hosted frontier model behind a CDN. Real providers add network RTT, load
balancer buffering and batching effects your emulation does not reproduce. The
rate sweep brackets the cadence but not those other effects. State this plainly
in threats to validity, and point at the week-3 realism check — 30 sessions of
your own traffic to a real provider — as the partial answer. Reviewers forgive a
known, bounded limitation. They do not forgive discovering one you did not
mention.

---

## What D5–D6 is

Persona-driven generators: diurnal rhythm, realistic think-time between prompts,
session-length variation, and multiple concurrent employees. `probe.sh` is already
upgraded to pin TCP source ports with `curl --local-port` and log them, so joining
Zeek flows to labels is exact on `(src_ip, src_port)` rather than a fuzzy time
window. Keep that property — fuzzy joins are how simulated datasets quietly
acquire the label noise they were supposed to avoid.
