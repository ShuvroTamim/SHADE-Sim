# Note: collection throughput and the diurnal confound

Recorded because this cost time once and would cost it again.

## What happened

A rate test raised the configured arrival rate 5x and produced only a 14%
increase in flow output:

| Run | Config | Result |
|---|---|---|
| `d8r001` | 240 min, `DAY_MINUTES=240`, 1x | 3,337 flows — 13.90 flows/min |
| `ratetest1` | 20 min, `DAY_MINUTES=240`, 5x | 317 flows — 15.85 flows/min |

This looks like an architectural ceiling. It is not.

## The actual cause

`virtual_hour()` maps elapsed real time onto a 07:00–19:00 workday scaled by
`DAY_MINUTES`. A 20-minute run with `DAY_MINUTES=240` advances the virtual
clock only from **07:00 to 08:00** — the morning ramp, where `diurnal()`
returns its lowest values.

```
DAY_MINUTES=240, 240 min run  ->  virtual 07:00-18:59,  mean intensity 0.713
DAY_MINUTES=240,  20 min run  ->  virtual 07:00-08:00,  mean intensity 0.187
DAY_MINUTES= 20,  20 min run  ->  virtual 07:00-18:59,  mean intensity 0.713
```

The short test carried a **3.8x handicap** unrelated to the rate knob.

`scripts/plan_throughput.py` models both runs and reproduces the measurements:
14.5 predicted vs 13.90 measured; 18.5 predicted vs 15.85 measured. Run
correctly, the same 5x configuration projects to **55.1 flows/min** — a 3.8x
gain, which is what the rate knob was supposed to deliver.

**Rule: for any comparison between runs, set `DAY_MINUTES` equal to the run
length.** Two runs of different lengths at the same `DAY_MINUTES` sample
different parts of the workday and are not comparable.

## The secondary finding, which was real

Sessions execute sequentially, so effective throughput is

```
cycle = (mean_gap / accept_probability) + mean_session_duration
```

Long classes therefore monopolise the agent. Measured share of agent wall time:

| Persona | benign-chat + benign-video |
|---|---|
| benign | **43.2%** of wall time, 20.0% of sessions |
| shadow | 27.4% of wall time, 16.0% of sessions |

At 1x this is negligible (session duration is ~7% of the cycle). Above roughly
60% of the blocking ceiling it dominates.

## The fix, and why it is a correctness fix rather than a speed hack

`--threaded-background` runs `benign-chat`, `benign-video` and
`benign-filesync` on separate bounded threads.

These are genuinely background processes on a real endpoint. A messaging
long-poll and a video stream do not stop a human from opening a web page.
Running them inline modelled an employee who cannot browse while Teams is
connected, which is simply wrong. Foreground classes remain strictly
sequential, because one human does do one thing at a time.

Thread safety: port allocation and the label writer are locked. Without the
lock two threads can receive the same source port, silently breaking the
`(src_ip, src_port)` join — the exact failure the labelling scheme exists to
prevent. Background threads are joined before the label file closes, or their
rows are lost and the join rate drops for precisely those classes.

Concurrency is capped by `MAX_BACKGROUND` (default 3).

## Planning a collection

```bash
make plan N=24 MINS=240 INTENSITY=3 RUNS=3 TARGET=45000 BG=1
```

Prefer **endpoints over intensity**. More endpoints add cross-validation groups
and directly weaken the "16 endpoints is not an enterprise" caveat. Intensity
compresses inter-session gaps, which distorts the idle-gap and session-rhythm
features; above about x3, the agent behaves in a way no real employee does.

Both are recorded in the run manifest. Report whichever you use.

## For the paper

Two sentences in the testbed section:

> Long-duration background classes execute on separate threads, reflecting that
> messaging long-polls and media streams are concurrent with foreground activity
> on a real endpoint. Foreground classes execute sequentially, modelling a single
> user.

And one line in threats to validity, giving the compression factor and endpoint
count actually used.
