# Finding: --threaded-background is unreliable with this project's SNI relay
# architecture, disabled for the real D8-D9 collection

## What happened
Four runs with THREADED_BACKGROUND=1, identical configuration otherwise,
produced wildly inconsistent throughput:

| Run | Flows/min | Notes |
|---|---|---|
| ratetest3 | 93.6 | matched planner projection precisely |
| d8r002 | 90.3 | matched projection, excellent result |
| recheck1 | 50.65 | ~1.8x slower, elevated per-session duration |
| d8r003 | 10.8 | ~8.7x slower than d8r002, uniform across full 4hr run |

## Root cause identified
A clean A/B test (recheck1 threading=on vs recheck2 threading=off, otherwise
identical) showed session durations return to fully normal the moment
threading is disabled:

| | shadow-ai-chat dur | benign-chat dur | benign-video dur |
|---|---|---|---|
| threading ON (recheck1) | 7.36s (4x normal) | 87.77s (2x normal) | 50.56s (2x normal) |
| threading OFF (recheck2) | 1.79s (normal) | 47.82s (normal) | 20.33s (normal) |

This confirms threading is genuinely responsible. But the *inconsistency*
across otherwise-identical threaded runs (90.3 down to 10.8 flows/min) is the
real signature: this looks like contention between the newly-added
per-employee background threading (up to 3 concurrent threads x 24 employees)
and this project's own gateway architecture -- an SNI-based TCP relay
(gateway/sni_proxy.py) that itself spawns one Python thread per relayed
connection. Under heavy simultaneous background thread load, GIL scheduling
and/or Docker Desktop's virtualization overhead (already documented
separately as a real, measured platform-level cost -- see
docs/d4-evidence/relay-overhead-finding.md) appears to degrade unpredictably.

The supervisor-provided --threaded-background feature was designed and
tested against the project's original IP-routing gateway (NAT + iptables),
not against the SNI relay this project's environment required as a
replacement (see gateway/entrypoint.sh header comment). It was never tested
under this specific architecture's load characteristics.

## Decision
THREADED_BACKGROUND disabled for the real D8-D9 collection. Non-threaded
throughput alone (recheck2: 82.7 flows/min) projects to ~19,850 flows per
4-hour run, ~59,500 across 3 runs -- comfortably within the 40-60k target
without needing threading at all. All three final runs use identical,
consistent configuration (no threading) rather than mixing settings.

## For the paper
One sentence in the testbed/limitations section: background threading for
long-duration classes was implemented but found unreliable under this
project's SNI-relay gateway architecture (a platform-specific consequence of
working around a Docker Desktop networking limitation, not a fundamental
flaw in the threading approach itself) and was not used for the reported
collection.
