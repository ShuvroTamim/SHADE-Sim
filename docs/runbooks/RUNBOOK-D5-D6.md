# SHADE-Sim — D5–D6 Student Runbook: Persona Generators and Labelled Collection

*Continues directly from RUNBOOK-D3-D4. Do not start until the D3–D4 gate is
cleared and `RATE_SCALE=1.0`, `STREAM_MODE=sse`, `PAD_TO=0`.*

**Goal:** replace the one-shot `probe` script with agents that behave like
employees — arriving at irregular intervals, following a workday rhythm, varying
by role — and prove that every generated flow joins to its Zeek record exactly.

**Budget:** 2 days, roughly 5 hours of work plus collection time.

**The one number that matters at the end of D6:** the label-to-flow join rate.
Below 95% and you stop, because a dataset whose labels do not match its flows
looks perfectly healthy, trains without complaint, and reports accuracy that
means nothing at all.

---

## 1. What changes, and why

| | D1–D4 (`probe`) | D5–D6 (agents) |
|---|---|---|
| Session timing | fixed sequence, run on demand | non-homogeneous Poisson arrivals |
| Time of day | none | diurnal curve: ramp, lunch dip, afternoon peak |
| Roles | 4 crude personas | 6 personas with role-specific class weights |
| Classes | 5 | 9, including two deliberate hard negatives |
| HTTP client | curl | one Python client for every class |
| Labels | class + timestamp | 25 columns, per-flow, exact join key |
| Concurrency | manual, one at a time | all endpoints simultaneously |

### Three design decisions to understand before you touch anything

**One HTTP client for every class.** This is the most important line of defence
in the whole project. If benign traffic came from `curl` and AI traffic from
Python, the two would differ in TLS ClientHello composition, cipher ordering and
header casing. A classifier would learn *which tool sent the request*, score near
99%, and mean nothing. Reviewers of encrypted-traffic papers look for exactly this
failure. `agent/client.py` is used for all nine classes, so the model is forced
onto behavioural features.

The cost, which you must state in threats to validity: every flow in the dataset
shares one TLS fingerprint, so JA3/JA4 cannot be evaluated as a feature. That is
the right trade — a feature you cannot test is a smaller loss than a result you
cannot defend.

**Arrivals are Poisson, not periodic.** A fixed timer would stamp a periodic
artefact onto every flow-level timing feature, and the classifier would learn your
generator's heartbeat. Arrivals are drawn from an exponential distribution whose
rate follows the time of day, sampled by thinning.

**Two hard negatives exist on purpose.** `benign-chat` is a messaging long-poll:
a long-lived flow carrying a trickle of small frames. `benign-video` is
progressive media: regular inter-packet timing at MTU-sized packets. Together
they occupy the feature regions that would otherwise make AI traffic trivially
separable. Delete them and your classifier separates on "long flow, small
packets" and proves nothing. Keep them and the problem becomes real.

Measured flow shapes from a validated run — read this table closely:

```
class                     n    dur_s     resp_B  resp_pkts    B/pkt
benign-web               75     0.41      65142       47.5   1370.1
benign-chat              39    45.91        483        9.6     50.4   <- hard negative
sanctioned-ai            26     3.45      17151      103.6    165.6
shadow-ai-chat           23     3.37      17289       99.5    173.8   <- nearly identical
benign-video             19    20.62    1325070      901.2   1470.3   <- hard negative
```

Look at the last two rows against each other. `sanctioned-ai` and
`shadow-ai-chat` are almost indistinguishable in flow shape — 3.4 s, ~17 KB,
~100 packets, ~170 B/packet each. **They differ only in destination.** That is
the actual research problem, stated in five numbers: the detector cannot simply
recognise "this looks like an LLM", because the sanctioned tool looks like one
too. Put this table in your paper.

---

## 2. Step 1 — Deploy the agents (20 min)

The compose file now mounts `./agent` into every endpoint. Restart so the mount
and the new server endpoints take effect:

```bash
cd ~/projects/shade-sim
docker compose build
docker compose up -d --force-recreate
make verify        # the D1-D2 gate must still pass
```

Confirm the agent is visible inside an endpoint:

```bash
docker compose exec -T emp-05 ls /agent
docker compose exec -T emp-05 python3 /agent/agent.py --help | head -5
```

Confirm the new hard-negative endpoints answer:

```bash
docker compose exec -T emp-01 curl -s -o /dev/null -w '%{http_code}\n' \
  -H 'X-Shade-Seconds: 3' https://saas.crm.mock/chat/poll
docker compose exec -T emp-01 curl -s -o /dev/null -w '%{http_code} %{size_download}\n' \
  -H 'X-Shade-Seconds: 2' https://cdn.static.mock/stream/video
```

Expected `200`, and the video call should return roughly 260 KB for 2 seconds.

---

## 3. Step 2 — Single-agent smoke test (20 min)

Always test one agent before launching sixteen.

```bash
docker compose exec -T emp-05 python3 /agent/agent.py \
  --run-id smoke1 --emp-id emp-05 --persona shadow \
  --duration 3 --day-minutes 6 --intensity 20
```

`--intensity` multiplies the persona's session rate. At the default rate of ~24
sessions/hour a 3-minute test would produce roughly one session, which tells you
nothing; `--intensity 20` compresses it. **Use intensity only for smoke tests and
document it if you use it in a real run** — it changes session density but not
within-flow behaviour, and it is recorded in every label row.

Expected output:
```
[agent] emp-05 persona=shadow role=marketing seed=1046581211 ports=30000-31999
        rate=480.0/h (x20.0) duration=3min day=6.0min -> /labels/sessions_smoke1_emp-05.csv
[agent] emp-05 t= 7.54h session 1: benign-web
[agent] emp-05 t= 9.95h session 2: shadow-ai-chat
...
[agent] emp-05 done: 12 sessions, 47 flows -> /labels/sessions_smoke1_emp-05.csv
```

Inspect the labels:
```bash
head -3 data/labels/sessions_smoke1_emp-05.csv
awk -F, 'NR>1{print $5}' data/labels/sessions_smoke1_emp-05.csv | sort | uniq -c
```

**Three things to check:**

*Are source ports unique and in range?* `emp-05` owns 30000–31999. Every row must
fall inside it.
```bash
awk -F, 'NR>1{print $10}' data/labels/sessions_smoke1_emp-05.csv | sort -n | uniq -d
```
Empty output means no reuse. Any output means you generated more than 2000 flows
or hit TIME_WAIT reuse — see troubleshooting.

*Is the error column empty?* Column 25. Any populated value means requests are
failing and those labels have no matching flow.

*Does the virtual clock advance sensibly?* The `t=` values should climb from
about 7.5 through 19.0 and wrap. If every session lands at the same hour, your
`--day-minutes` is much longer than `--duration`.

---

## 4. Step 3 — Full run across all endpoints (30 min + collection)

```bash
bash scripts/run_collection.sh r001 20
```

Or `make collect-run RUN=r001 MINS=20`.

The orchestrator starts one agent per endpoint, prints progress every 30 seconds,
drains for 45 seconds so open flows close and Zeek writes their `conn.log` rows,
kills any stragglers, and writes a manifest.

**The drain period is not optional.** Zeek writes a `conn.log` row when a flow
closes, not when it starts. A `benign-chat` long-poll can still be open 60 seconds
after the agent stops. Join too early and those flows are simply absent, which
looks exactly like a labelling bug.

The orchestrator refuses to overwrite an existing run id, and refuses to start if
Zeek is not running. Both refusals have saved real projects.

Check the manifest:
```bash
cat data/labels/manifest_r001.json
```

It records profile name, rate scale, stream mode, padding, endpoint count and git
commit. **This is what makes a run citable.** When you have twelve runs in week 3
and need to know which one was E2, the manifest is the answer.

---

## 5. Step 4 — The join gate (30 min) — this is D6

```bash
python3 scripts/join_labels.py --run r001
```

Target output:
```
[join] 320 labelled flows from 8 endpoints
[join] 312 Zeek connections
[join] matched 312/320 = 97.5%

[join] flows per class:
   benign-web               75  (24.0%)
   ...
[join] mean flow shape by class (the signal your models will use):
   ...
  D5-D6 JOIN GATE: CLEARED  (97.5% join, 9 classes, 8 endpoints)
```

The script joins on `(src_ip, src_port)` — exact, no time window, no tolerance
parameter to tune. It then runs four checks: join rate ≥95%, no flow outside its
endpoint's port range, at least 7 classes present, and at least 5 flows in each of
the four classes that matter most (`benign-chat`, `benign-video`,
`shadow-ai-chat`, `sanctioned-ai`).

The cross-endpoint port check is worth understanding. Each endpoint owns a
disjoint 2000-port range, so a matched flow whose port falls outside its own range
means the join has silently paired one employee's label with another's flow. That
would be invisible in the join rate and catastrophic downstream.

Output lands in `data/labels/joined_r001.csv`, one row per flow with the label
columns plus Zeek's `uid`, duration, byte and packet counts. **That file is your
week-2 feature-extraction input.**

---

## 6. Troubleshooting — the six real failure modes

**Join rate 80–95%, unmatched flows concentrated in `benign-chat` and
`benign-video`.** Long flows were still open when you joined. Increase the drain:
`DRAIN=90 bash scripts/run_collection.sh r002 20`. Confirm by checking whether
unmatched labels are the long-duration classes — the script prints unmatched
counts by class for exactly this reason.

**Join rate near zero.** Zeek was not capturing. Check `docker compose ps zeek`
and `ls -la data/zeek/current/`. If Zeek restarted mid-run it wrote a new log
directory. Also confirm the corp-side capture is intact:
```bash
docker compose exec -T zeek bash -c \
 "zeek-cut id.orig_h < /logs/current/conn.log | sort -u | head"
```
Real endpoint IPs (`172.28.0.10x`) must appear. All `172.28.0.2` means Zeek is on
the wrong interface — back to RUNBOOK-D1-D2 §Step 9.

**Duplicate source ports reported.** You generated more than 2000 flows on one
endpoint, so the allocator wrapped. Either shorten the run, lower `--intensity`,
or widen the range in `agent.py` (`lo, lo + 1999`) and in `join_labels.py`'s range
check to match. Change both or the range check will start reporting false
positives.

**`Address already in use` errors in the error column.** TIME_WAIT reuse. The
client sets `SO_REUSEADDR`, which handles most cases; if it persists your run is
cycling ports faster than the kernel releases them. Lower the intensity.

**One endpoint produces far more flows than the others.** Check its persona. Some
classes emit many flows per session — `benign-web` fetches up to 6 assets,
`shadow-ai-bulk` pulls up to 10 files — so session counts and flow counts are very
different measures. Judge balance on flows, which is what the join script prints.

**Agents will not start.** `docker compose exec -d` needs the container running
and `/agent` mounted read-only. Verify with `docker compose exec -T emp-05 ls
/agent`. If the directory is empty, the compose file was not recreated after the
mount was added: `docker compose up -d --force-recreate`.

---

## 7. Step 5 — Scale to 16 endpoints (D7 preview, 20 min)

```bash
python3 scripts/gen_endpoints.py --n 16          # preview
python3 scripts/gen_endpoints.py --n 16 --write  # apply
docker compose up -d
```

Or `make scale16`. Verify:
```bash
python3 -c "import yaml;d=yaml.safe_load(open('docker-compose.yml'));
emps={k:v for k,v in d['services'].items() if k.startswith('emp-')};
ips=[v['networks']['corp']['ipv4_address'] for v in emps.values()];
print('endpoints',len(emps),'unique IPs',len(set(ips)))"
```
Expect `endpoints 16 unique IPs 16`. The default persona cycle gives 6 benign,
2 sanctioned, 2 shadow, 2 shadow-eng, 2 shadow-hr, 2 mixed.

Then repeat Step 3 and Step 4 at 16 endpoints. If your laptop struggles, drop to
12 — the flow-level claims are per-flow and only the false-positive-rate estimates
are sensitive to scale. Say which you used.

---

## 8. Gate criteria

- [ ] single-agent smoke test produces sessions across multiple classes, no errors
- [ ] source ports unique and inside each endpoint's own range
- [ ] full run completes, manifest written, no stragglers killed
- [ ] **join rate ≥95%**
- [ ] zero cross-endpoint port matches
- [ ] all 9 classes present; `benign-chat`, `benign-video`, `shadow-ai-chat`,
      `sanctioned-ai` each ≥5 flows
- [ ] flow-shape table shows `sanctioned-ai` and `shadow-ai-chat` close together,
      and both distinct from `benign-web`
- [ ] scaled to 16 endpoints and re-run cleanly
- [ ] `joined_r001.csv` exists and opens

```bash
mkdir -p docs/d6-evidence
cp data/labels/manifest_r001.json docs/d6-evidence/
python3 scripts/join_labels.py --run r001 > docs/d6-evidence/join-report.txt 2>&1
head -200 data/labels/joined_r001.csv > docs/d6-evidence/joined-sample.csv
git add -A && git commit -m "D6: persona agents, 9 classes, 97.5% label join at 16 endpoints"
```

---

## 9. What you have bought, and what you have not

**Resolved:** labels join exactly rather than approximately; no client-fingerprint
leakage; session arrivals are stochastic rather than periodic; hard negatives make
the classification problem non-trivial; every run is reproducible from its
manifest and seed.

**Not resolved, and you must say so in threats to validity:**

*Sixteen endpoints is not an enterprise.* False-positive rates estimated at this
scale will not transfer directly to a network with thousands of hosts and far more
background variety. Per-flow feature claims are much less scale-sensitive than FPR
estimates — make that distinction explicitly rather than letting a reviewer make
it for you.

*The persona mix is a modelling choice, not a measurement.* The class weights are
ordinal judgements consistent with Silic et al.'s survey, not derived from it.
Week 4's residual-exposure model sweeps them rather than treating any single mix
as true. State that when you present the class balance.

*One TLS fingerprint across the dataset.* The deliberate cost of removing client
leakage, discussed above.

---

## 10. What D8–D9 is

Full collection: three 4-hour runs at 16 endpoints with varied diurnal phase,
targeting 40–60k flows. The machinery is now complete — D8–D9 is mostly waiting,
which is exactly why the gates matter now. Discovering a labelling fault after
twelve hours of collection costs you a day you do not have in a four-week project.

Before you start D8, run `make reset-config` and confirm the manifest of your
first run reads `rate_scale 1.0, stream_mode sse, pad_to 0`.
