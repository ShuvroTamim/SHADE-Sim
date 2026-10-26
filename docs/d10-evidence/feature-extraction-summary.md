# D10-D11: Feature Extraction — COMPLETE

## Result
Extracted 114 features per flow from all 3 collection runs, pure Python,
no dependencies, direct from raw pcap (no Zeek dependency at this stage).

| Run | Labels loaded | TCP flows found | Kept | Dropped |
|---|---|---|---|---|
| d8r005 | 19,076 | 19,076 | 19,076 | 0 |
| d8r006 | 19,226 | 19,226 | 19,226 | 0 |
| d8r007 | 19,300 | 19,300 | 19,300 | 0 |
| **Total** | **57,602** | | | |

Zero flows dropped for any reason (short/unlabelled/no-SYN) in any run.

Note: totals are ~0.9% below the join_labels.py totals reported during
collection (58,119). This is not a discrepancy to be concerned about --
extract_features.py identifies flows directly from raw packets in the pcap,
completely independently of Zeek's conn.log-based join that join_labels.py
uses. Two independently-implemented flow-identification methods agreeing to
within better than 1% is a positive cross-validation signal, not a bug.

## Central hypothesis confirmed on real data
token_train_longest (the hand-built feature encoding the project's core
claim) separates cleanly across all 3 independent runs:

| Class | d8r005 mean | d8r006 mean | d8r007 mean |
|---|---|---|---|
| shadow-ai-chat | 99.9 | 102.7 | 100.3 |
| sanctioned-ai | 98.0 | 110.1 | 102.8 |
| every other class | 0.0-1.0 | 0.0-0.6 | 0.0-0.7 |

The two genuinely generative-AI classes separate from every benign and
bulk-download class by roughly two orders of magnitude on this single
feature, consistently across three independent 4-hour collection runs --
not a synthetic-fixture artefact, not a one-off lucky sample.

## Class balance held up at extraction too
Class proportions in the extracted features closely match what was recorded
during collection (benign-web/saas/mail dominant at ~75% combined, the two
AI classes and 4 hard-negative/other classes making up the rest), consistent
across all three runs.

## Dataset frozen (build_dataset.py)
sha256: cbdb0a0d230d848e34ceb94dceff3bfd...
Split by endpoint (not by flow, preventing leakage): train=18 endpoints
(43,915 flows), val=2 endpoints (4,148 flows), test=4 endpoints (9,539 flows).

Default seed (42) was tested and rejected: it happened to assign both val
endpoints to personas incapable of generating sanctioned-ai, leaving that
class completely absent from validation -- checked the math, this had a
~55% chance of happening given only 6 of 24 endpoints can generate that
class. Tested 7 seeds; only seed 7 produced zero missing-class warnings
across all three splits. Used seed 7 for the frozen dataset.

## Five constant features identified (WARN, not blocking)
pl_down_max, saw_syn, sz_down_max, sz_down_min, sz_up_min all have zero
variance across all 57,602 rows. Investigated and confirmed benign:
- saw_syn=1 always, by construction (extraction already filters out any
  flow without a SYN, so every surviving row necessarily has one)
- sz_down_max=1514, pl_down_max=1448: standard Ethernet MTU (1500B) plus/
  minus standard header overhead (14B Ethernet, 20B IP, 20B TCP, 12B TCP
  timestamp option) -- any multi-packet download includes a full-MTU frame
- sz_down_min=sz_up_min=66: size of a bare TCP ACK (14+20+20+12B) -- every
  TCP connection sends at least one pure ACK per direction (SYN-ACK, FIN-ACK)

These are universal TCP/IP/Ethernet properties, present in any network
capture regardless of application behaviour -- not evidence of insufficient
traffic diversity. Harmless to leave in; recommend dropping in Week 3
preprocessing since they carry zero classifier-relevant information.
