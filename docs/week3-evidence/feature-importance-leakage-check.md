# Feature importance leakage check (Week 3 gate criterion)

Per RUNBOOK-WEEK3.md's guidance: "If anything topology-shaped appears near
the top, stop and revisit the leakage filter."

## Top 12 features by random forest importance (from RQ1, real data)
1. payload_up (0.0830)
2. pl_down_min (0.0682)
3. payload_down (0.0365)
4. pl_down_mean (0.0306)
5. token_train_longest (0.0292)
6. sz_down_entropy (0.0268)
7. bytes_per_pkt_down (0.0254)
8. token_train_frac (0.0250)
9. iath_down_b3 (0.0238)
10. token_train_runs (0.0236)
11. szh_down_b2 (0.0235)
12. dir_change_rate (0.0228)

## Check result: PASS
All 12 are payload/size/timing/rhythm features -- exactly the shape the
project's leakage filter is designed to allow through. Nothing
topology-shaped (no host, IP, port, SNI, or destination-derived feature)
appears anywhere in the top ranks, consistent with the leakage filter
working correctly. This matches the expected pattern described in the
runbook and in the earlier self-test's synthetic-fixture result.
