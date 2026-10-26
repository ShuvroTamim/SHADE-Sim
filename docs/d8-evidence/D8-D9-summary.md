# D8-D9: Full E0 Collection — COMPLETE

## Final result
| Run | DAY_MINUTES | Flows | Join | Classes | Endpoints |
|---|---|---|---|---|---|
| d8r005 | 240 | 19,362 | 100.0% | 9/9 | 24/24 |
| d8r006 | 240 | 19,325 | 100.0% | 9/9 | 24/24 |
| d8r007 | 180 | 19,432 | 100.0% | 9/9 | 24/24 |
| **Total** | | **58,119** | **100.0%** | **9/9** | **24/24** |

Target was 40-60k flows across 3 runs. Landed near the top of range with
genuinely consistent quality across all three independent runs (flow counts
within 0.5% of each other, matching class distributions).

## The path to this result
Several real problems were found and fixed before reaching this clean
collection, all documented separately:

1. **d8r001** (16 endpoints, no fix applied yet): 3,337 flows, clean but far
   short of target. Traced the shortfall to a genuine per-employee execution
   bottleneck (agents are single-threaded and sequential; long-duration
   classes monopolise the scheduler) -- see the original throughput
   investigation earlier in this project's history.

2. **Port-range overflow bug**: found while testing horizontal scaling to 24
   endpoints -- the per-employee port allocation formula overflowed past the
   valid TCP port range above ~22 employees. Fixed (2000-port blocks reduced
   to 1000).

3. **Supervisor-provided throughput fix merged** (agent.py threaded
   background execution, plan_throughput.py capacity planner). Root-caused
   the earlier "rate scaling doesn't work" finding to a DAY_MINUTES/run-length
   confound in the original test methodology, not a real ceiling.

4. **Threading contention discovered**: THREADED_BACKGROUND=1 produced wildly
   inconsistent throughput (90.3 down to 10.8 flows/min across otherwise
   identical runs) -- root-caused via A/B test to contention between the new
   per-employee background threading and this project's own SNI relay
   gateway (a machine-specific architecture required after Docker Desktop's
   IP routing proved unreliable, unknown to the threading feature's original
   author). Decision: threading disabled for the real collection.
   See docs/d8-evidence/threading-contention-finding.md.

5. **pcap manifest field quoting bug**: fixed a heredoc quoting error that
   left literal stray quote characters in the recorded pcap path, which
   would have broken feature extraction's ability to locate the file.

6. **System sleep interrupted an early attempt** (mid-run, laptop slept
   overnight, corrupting that run's timing data). Diagnosed pmset's sleep=1
   setting and fixed with `caffeinate -dis &` held active for the duration
   of all three final runs.

## Configuration actually used
- 24 endpoints (scaled from the original 16 for higher throughput, matching
  the planner's recommendation to prefer endpoints over intensity)
- THREADED_BACKGROUND=0 (disabled, see finding above)
- RATE_SCALE=1.0, STREAM_MODE=sse, PAD_TO=0 (baseline E0, confirmed in every
  manifest)
- d8r005/d8r006: DAY_MINUTES=240 (full workday coverage)
- d8r007: DAY_MINUTES=180 (different diurnal phase mix, per the runbook's
  own guidance to vary this across runs)

## Next: D10-D11, feature extraction
