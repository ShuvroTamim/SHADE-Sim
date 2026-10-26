# SHADE-Sim — D7 and Week 2 Runbook: Scale, Collect, Extract, Freeze

*Continues from RUNBOOK-D5-D6. Do not start until the join gate is cleared at
≥95%.*

Week 2 turns a working testbed into a dataset. By Friday you should have a
frozen, checksummed, split file that week 3 consumes and nobody touches again.

| Day | Task | Gate |
|---|---|---|
| D7 | Scale to 16 endpoints, soak test | no port exhaustion, no packet loss, join ≥95% |
| D8–D9 | Full E0 collection, 3 runs | 40–60k flows |
| D10–D11 | Feature extraction | ~110 features, classes separable by eye |
| D12–D13 | Evasion conditions E1–E5 | one run per condition |
| D14 | **Dataset freeze** | integrity checks pass, sha256 recorded |

**The hard rule for this week:** after D14, collect nothing new without bumping
the version. A dataset that keeps changing while you train on it produces
results you cannot reproduce and cannot defend.

---

## D7 — Scale and soak

### Why a soak test exists

Eight endpoints for twenty minutes hides the failures that matter. Port
exhaustion, Zeek dropping packets under load, memory growth, disk fill — all
appear only at scale and duration. Finding one of them four hours into a D8
collection costs a day the project does not have.

### Run it

```bash
cd ~/projects/shade-sim
make reset-config          # confirm baseline before anything else
bash scripts/soak_test.sh 16 30
```

This scales the compose file to 16 endpoints, restarts, runs a 30-minute
collection with packet capture, then checks five things.

### Read the output carefully

**Zeek packet loss.** Anything above roughly 1% invalidates your timing
features, and it does so asymmetrically: under load, the packets dropped are
disproportionately the small ones, which are exactly the token frames the
project depends on. If `capture_loss.log` shows meaningful loss, reduce to 12
endpoints rather than pressing on.

To enable loss reporting, add to `zeek/local.zeek`:
```
@load misc/capture-loss
```

**Source port headroom.** Each endpoint owns 2000 ports. The script prints
usage per endpoint and flags anything above 1500. A 30-minute run using 400
ports extrapolates to roughly 3200 over four hours — which wraps, and wrapping
silently breaks the join. If you see this, either widen the range in
`agent/agent.py` and the matching check in `scripts/join_labels.py` (change
both, or the range check starts producing false alarms), or split D8 into
shorter runs.

**Disk.** The script reports MB consumed. Multiply by eight for a four-hour
run, then by three for three runs. PCAP dominates; capture is header-only
(`-s 96`) precisely because full capture would produce tens of gigabytes with
no analytical gain, since the payload is encrypted and we never look at it.

**Memory.** Zeek's memory should plateau. Steady growth over 30 minutes means
it will not survive four hours.

**The join.** Same gate as D6, now at 16 endpoints.

### If the soak fails

Drop to 12 endpoints and rerun. Scale is a reportable limitation, not a
failure; a broken four-hour collection is a lost day. State the endpoint count
in the paper and move on.

---

## D8–D9 — Full E0 collection

### Three runs, varied phase

```bash
make reset-config

DAY_MINUTES=240 bash scripts/run_collection.sh r001 240
# ... check, then:
DAY_MINUTES=240 bash scripts/run_collection.sh r002 240
DAY_MINUTES=180 bash scripts/run_collection.sh r003 240
```

Three runs rather than one long one, for two reasons. If something goes wrong
you lose four hours rather than twelve. And varying `DAY_MINUTES` shifts the
diurnal phase, so the dataset contains genuinely different time-of-day mixtures
instead of three copies of the same curve.

**Verify each run before starting the next.** The temptation to queue all three
overnight is strong and wrong:

```bash
python3 scripts/join_labels.py --run r001
ls -lh data/pcap/r001.pcap
cat data/labels/manifest_r001.json
```

The manifest must read `"rate_scale": "1.0", "stream_mode": "sse",
"pad_to": "0"`. A baseline collected with an evasion setting still active is
worthless and the fact is invisible until week 3.

### Target volume

40–60k flows total across the three runs. If you are well short, raise
`sessions_per_hour` in `agent/personas.json` rather than extending runtime —
more sessions per employee-hour is a cheaper way to get flows than more hours,
and it is recorded in the manifest either way.

---

## D10–D11 — Feature extraction

### Extract

```bash
for r in r001 r002 r003; do
  python3 features/extract_features.py \
    --pcap data/pcap/$r.pcap --labels data/labels \
    --run $r --out data/features/$r.csv
done
```

Roughly 110 features per flow. Expect a few minutes per gigabyte of pcap; the
parser is pure Python and dependency-free, because containers with no internet
cannot `pip install dpkt`.

### What is deliberately excluded, and why it matters more than what is included

The extractor drops server IP, server port, SNI, DNS name, TLS fingerprint,
client IP, and absolute timestamps.

Every one of these exclusions is load-bearing. Give a model the destination and
it memorises the emulated topology — it reproduces the blocklist baseline while
appearing to be a behavioural detector, and the comparison against B0 becomes
circular. Give it the client IP and it identifies the employee, which under a
persona-driven generator is a direct label leak. Give it wall-clock time and it
exploits the diurnal schedule, since session timing correlates with class
through the persona model.

What remains is the shape of the flow: how much, how fast, in what rhythm, in
what sized pieces. That is exactly the claim the paper makes, so that is all
the model gets. If a reviewer asks whether your accuracy is real, this
paragraph is your answer.

### Read the diagnostic output

The extractor prints `token_train_longest` by class. This is the hand-built
feature encoding the project's central hypothesis, and it is the fastest way to
tell whether extraction worked.

In pilot testing on synthetic traffic with realistic per-class structure:

```
sanctioned-ai        mean=  121.1   max=  157.0
shadow-ai-chat       mean=  116.1   max=  142.0
benign-chat          mean=    0.0   max=    0.0
benign-web           mean=    0.0   max=    0.0
benign-video         mean=    0.0   max=    0.0
shadow-ai-bulk       mean=    0.0   max=    0.0
```

Generative classes score high; everything else scores exactly zero.

**This feature took two attempts, and the first failure is instructive.** The
original version required only similarly sized packets at sub-100 ms spacing,
and scored bulk transfer at 46 against AI at 84 — poor separation. A bulk
download *is* a long run of identically sized packets closely spaced. Adding a
lower bound on the gap fixed it: bulk arrives back-to-back at sub-millisecond
spacing, whereas a model emits a token every few tens of milliseconds because it
has to compute it first. A size ceiling excludes MTU-filling transfer, and an
upper gap bound excludes polling and video cadence.

The general lesson, which is worth a sentence in your methods section: what
distinguishes generative streaming is not any single property but the
*conjunction* of small frames, similar sizes, and gaps in the decode band. Each
constraint alone admits a benign confuser.

**If your real data shows all classes near zero,** the extractor is not seeing
downstream packets. Check that the pcap covers the run window and that capture
is on the corp-side interface.

**If benign classes score above zero,** report it rather than tuning it away.
It means a benign class genuinely occupies the decode band, and that is a
finding about the false-positive floor.

### Sanity check the feature space

```bash
python3 - <<'EOF'
import csv, statistics
rows=list(csv.DictReader(open('data/features/r001.csv')))
cols=['duration_s','bytes_down','bytes_per_pkt_down','dur_per_kb_down',
      'iat_down_p50','sz_down_p50','token_train_longest']
print(f"{'class':18s}"+"".join(f"{c[:11]:>12s}" for c in cols))
for c in sorted({r['label'] for r in rows}):
    sub=[r for r in rows if r['label']==c]
    print(f"{c:18s}"+"".join(
        f"{statistics.median(float(r[k]) for r in sub):12.2f}" for k in cols))
EOF
```

The comparison that matters is `sanctioned-ai` against `shadow-ai-chat`. In
pilot testing these came out at 3.36 vs 3.16 s, 223 vs 228 B/packet, 18.9 vs
19.1 ms median gap — near-identical, differing essentially only in destination.

That is not a problem with your testbed. **That is the research problem**, and
it is the clearest possible statement of why destination-independent detection
is hard. Put this table in the paper.

---

## D12–D13 — Evasion conditions

### Build and start the infrastructure

```bash
docker compose build
docker compose up -d ca                      # issue the two new certificates
docker compose --profile evasion up -d svc-proxy svc-tunnel
docker compose ps | grep svc-
```

Two new hosts, deliberately benign-sounding: `cdn.assets-cache.mock` (E1
proxy) and `vpn.exit-node.mock` (E4 tunnel exit). The names matter — an
evasion host called `evil-proxy.mock` would make E1 trivially detectable by
name and the condition meaningless.

### Run the sweep

```bash
bash scripts/run_evasion_sweep.sh 25
```

Roughly two hours for all five conditions. What each does:

**E1, personal proxy.** Shadow-AI traffic is redirected to a benign-looking
host that relays to the real destination without buffering. B0 should fail
completely; behavioural features should survive largely intact. The proxy
deliberately does not buffer, because buffering would smooth the cadence and
conflate E1 with E2 — the conditions must stay independently interpretable.

**E2, streaming disabled.** Server buffers and replies once. Pilot measurement:
62 downstream reads collapse to 1, while the flow still takes 1528 ms to return
462 B. Cadence dies, duration-to-bytes ratio survives.

**E3, padding.** Frames padded to uniform 512 B. Pilot: mean frame 502.6 B,
near-uniform, inter-frame gap unchanged at 23.9 ms. Sizes die, timing survives.

**E4, VPN tunnel.** All shadow-AI requests multiplex onto one long-lived TLS
connection. This is qualitatively different from E1: per-flow features stop
existing, because the sensor sees one flow carrying a mixture. Detection must
move to windowed or aggregate features, or fail.

Note that benign classes are *not* tunnelled. A real employee tunnels the thing
that is blocked, not their entire working day — and tunnelling everything would
make the condition separable on destination alone, which defeats the purpose.

**E5, on-device inference.** Loopback-only model inside the endpoint. Produces
**zero packets** on the corporate network. Endpoint telemetry is collected to
`data/labels/endpoint_telemetry.csv`.

### The E5 rule

Do not run a network classifier on an empty capture and report the resulting
number as a measurement. There is no traffic to classify. E5 network detection
is exactly 0.00 by construction, and it should be reported as a **proved
negative result**, not an empirical one.

The measurable part of E5 is endpoint telemetry: process presence, listening
port 11434, CPU delta, model-artefact file growth. Report that separately, and
state the deployment cost plainly — E5 detection requires an agent on every
endpoint, which is a materially different proposition from a passive gateway
sensor. That contrast is one of the paper's cleaner findings.

### Extract features per condition

```bash
for c in e1 e2 e3 e4; do
  R="${c}_$(date +%m%d)"
  python3 features/extract_features.py \
    --pcap data/pcap/$R.pcap --labels data/labels \
    --run $R --condition ${c^^} --out data/features/$R.csv
done
```

---

## D14 — Dataset freeze

```bash
python3 features/build_dataset.py \
  --features data/features --out data/dataset \
  --test-endpoints 4 --val-endpoints 2 --seed 42
```

### Splits are grouped by endpoint, not by flow

A random flow-level split puts the same employee in train and test. Because
each employee is driven by a persona with fixed class weights and think-time
parameters, the model can identify the employee and infer the class from that.
Reported accuracy then measures memorisation, and it will look excellent.

Grouping by endpoint is the minimum defensible protocol. The builder enforces
it and refuses to proceed if a class appears on only one endpoint, since such a
class cannot be placed in both train and test.

### Integrity checks

The builder runs six checks. Take them seriously — each one catches a failure
that otherwise surfaces as inexplicable model behaviour a week later:

| Check | What it catches |
|---|---|
| Forbidden columns | a leaked destination or identifier feature |
| Constant features | extraction bug producing a dead column |
| Non-finite values | division-by-zero that will break every model |
| Duplicate vectors | a pcap or feature file processed twice |
| Single-endpoint classes | a class that cannot survive a grouped split |
| Extreme imbalance | accuracy will be misleading; report per-class recall |

Failures block the build. `--force` exists but should not be used: every one of
these produces results that look plausible and are wrong.

### Record the checksum

```bash
cat data/dataset/shade-bench-v1.card.json | head -30
sha256sum data/dataset/shade-bench-v1.csv
```

Put the sha256 in the paper. When someone asks in six months whether your
reported results used the same data you released, this is the answer.

```bash
mkdir -p docs/week2-evidence
cp data/dataset/shade-bench-v1.card.json docs/week2-evidence/
cp data/labels/manifest_*.json docs/week2-evidence/
git add -A
git commit -m "D14: SHADE-Bench v1 frozen, $(wc -l < data/dataset/shade-bench-v1.csv) flows"
```

---

## Troubleshooting

**`this is a pcapng file, not classic pcap`.** Something wrote pcapng. The
capture script uses `tcpdump -w`, which writes classic pcap; if you captured
manually with `dumpcap` or Wireshark, re-capture with tcpdump or convert with
`editcap -F pcap`.

**Feature extraction drops most flows as "short".** `--min-packets 6` filters
handshake-only flows, which carry no behavioural signal and would otherwise
dominate the benign class. If it is dropping real traffic, capture started late
— check the orchestrator started capture before the agents.

**Many flows "without SYN".** Capture began mid-run. Those flows have unknown
client/server orientation and are excluded from the count but still processed
if labelled. If the fraction is large, restart the run.

**Extraction is very slow.** Header-only capture (`-s 96`) should keep pcaps
manageable. If a file is multiple gigabytes, check the capture filter is
applied. You can also cap with `--max-packets` while debugging.

**E4 produces almost no flows.** The tunnel client must be running inside each
endpoint before collection starts. Check with
`docker compose exec emp-05 pgrep -f tunnel.py`.

**Class missing from a split.** The builder warns. With 16 endpoints and 4 test
endpoints a rare class can miss the test set entirely. Either raise its persona
weight and re-collect, or change the seed — and say which you did.

---

## Gate criteria for week 2

- [ ] soak at 16 endpoints passes: no port exhaustion, packet loss under ~1%
- [ ] three E0 runs collected, each independently join-verified
- [ ] all three manifests read `rate_scale 1.0, stream_mode sse, pad_to 0`
- [ ] 40–60k flows total
- [ ] features extracted; `token_train_longest` separates generative classes
- [ ] `sanctioned-ai` and `shadow-ai-chat` are close in flow shape — confirmed,
      not assumed
- [ ] E1–E4 collected with per-condition manifests; E5 telemetry collected
- [ ] dataset built with grouped splits, integrity checks passing
- [ ] sha256 recorded in the paper draft
- [ ] committed

---

## What week 3 is

Models. B0 blocklist, B1 gradient-boosted trees, B2 sequence model, B3 anomaly
detection — evaluated on the frozen dataset with grouped cross-validation,
leave-one-provider-out, and per-condition degradation.

Two things to carry forward. The dataset is frozen: if week 3 tempts you back
into collection, the correct response is to note the limitation in the paper
and proceed. And the drop-dead date for B2 is D19 — if the sequence model is not
working by then, cut it and say so. B1 alone is sufficient for the core claim,
and an over-ambitious deep model is the classic way a one-month project runs out
of month.
