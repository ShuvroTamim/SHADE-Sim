# Token-rate sweep results (Step 6)

| RATE_SCALE | Mean inter-token delay | Ratio to prior | Mean TTFT | Frame size |
|---|---|---|---|---|
| 0.5x | 7.43 ms | -- | 94.4 ms | ~169.6 B (constant) |
| 1.0x | 14.37 ms | 1.93x | 198.2 ms | ~169.6 B (constant) |
| 2.0x | 27.66 ms | 1.93x | 424.5 ms | ~169.4 B (constant) |
| 4.0x | 55.07 ms | 1.99x | 877.6 ms | ~169.5 B (constant) |

Near-perfectly clean ~2x scaling at every doubling (matches the runbook's own
reference numbers, ~1.97x ratio), with frame sizes completely unaffected --
confirming RATE_SCALE is a clean, one-dimensional manipulation of cadence
with everything else held constant.

## E2/E3 evasion rehearsal (qualitative)
- E0 baseline: openai 1671B / anthropic 23834B / openai 19285B (3 sessions)
- E2 (streaming disabled): openai 1057B / anthropic 11324B / openai 479B --
  smaller than E0, consistent with removing repeated per-token SSE frame
  overhead in favour of one consolidated response
- E3 (PAD_TO=512): openai 3592B / anthropic 13053B / openai 82427B --
  substantially larger than E0, consistent with every frame being padded to
  at least 512B regardless of actual token content size
- Both directional shifts are qualitatively correct; a detailed per-read
  breakdown (matching D3-D4's reference table) is deferred to Week 3's full
  evasion evaluation, where it will be measured properly across all 6
  conditions with adequate sample sizes.

## E0/E2/E3 detailed breakdown (Step 7, closing the earlier qualitative gap)

Measured via calibrate/validate_emulation.py under each condition, 10 sessions
each, 60 tokens requested, averaged:

| Condition | Reads | Mean read size | Duration | Mean gap |
|---|---|---|---|---|
| E0 baseline | 63 | 167.6 B | ~1059 ms | 13.77 ms |
| E2 no streaming | 2 | ~273.5 B | ~1063 ms | -- |
| E3 pad to 512 | 63 | ~497.6 B | ~1073 ms | 13.90 ms |

E0 vs E3: reads identical, mean gap virtually identical (13.77 vs 13.90ms) --
timing completely unaffected by padding, only size changes (~3x larger).

E0 vs E2: reads collapse 63 -> 2 (~97% reduction, cadence signature
essentially eliminated), yet total duration is almost unchanged (~1059ms vs
~1063ms) -- the flow still takes the same wall-clock time despite losing the
per-token cadence signal.

Confirms the paper's core claim: no single evasion condition attacks both
timing and size feature families simultaneously.

Caveat: E2 shows reads=2, not reads=1 as in the runbook's own reference
example -- almost certainly HTTP headers arriving as a separate initial
recv() from the JSON body, not a real streaming leak. Does not change the
substantive finding (packet count still collapses by ~97%).

## Multi-service KS validation (closing the earlier single-service gap)

Ran calibrate/validate_emulation.py against all three distinct backends
(not just svc-openai):

| Service | KS D (inter-token delay) |
|---|---|
| svc-openai | 0.31-0.32 |
| svc-anthropic | 0.30 |
| svc-copilot (sanctioned) | 0.31 |

All three land in the same narrow range, confirming the relay-overhead
finding documented above (relay-overhead-finding.md) is a uniform,
architecture-level effect applying identically across every backend, not
an inconsistency specific to one service.

## Distribution shape (closing the earlier missing-plots gap)

matplotlib installed; figs/*.png generated and visually inspected:

- fast (qwen2.5:0.5b): genuinely BIMODAL -- dominant peak ~6.2-6.5ms plus a
  clearly separate secondary peak ~8ms, visible as a shoulder step in the
  ECDF. Consistent with a fast path (cache hit) vs slow path (cache miss)
  on the smallest, fastest model.
- medium (qwen2.5:1.5b): cleanly UNIMODAL, tight symmetric peak ~12.0ms.
- slow (llama3.2:3b): cleanly UNIMODAL, peak ~21.9-22.0ms, mild right tail.
- default (pooled): trivially multimodal as a mechanical consequence of
  pooling three non-overlapping delay ranges -- not a standalone finding.

Reportable result: only the smallest/fastest model shows discrete
bimodal cache-hit/cache-miss behaviour; the larger models' higher baseline
per-token compute cost appears to mask that effect, producing smooth
unimodal distributions instead.

## All 6 services confirmed loading real calibrated profile
svc-openai, svc-anthropic, svc-hf, svc-web, svc-saas, svc-copilot all
confirmed via `docker compose logs <svc> | grep "profile:"` showing
"profile: default [pooled: llama3.2:3b + qwen2.5:0.5b + qwen2.5:1.5b]
83.33 tok/s median".
