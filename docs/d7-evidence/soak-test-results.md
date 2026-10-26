# D7 Soak Test: PASSED (16 endpoints, 45-minute run)

## Real bug found and fixed
soak_test.sh's port-usage check read column $10 (src_ip) instead of $11
(src_port) -- an off-by-one caused by the "condition" column being inserted
at position 2 in agent.py's HEADER, which the supplied soak_test.sh script
(written by the same source) never accounted for in its own awk field
reference. This caused a false "PORT REUSE" alarm on literally every
employee in the first 30-min run, despite a clean 100% join rate proving
the underlying port allocation was correct. Confirmed via direct inspection
(emp-14: 28 flows, 28 genuinely unique ports) before fixing.

## Final results (soak105144, 45 min, 16 endpoints)
- Join gate: CLEARED -- 100.0% (418/418), 9 classes, 16/16 endpoints
- Packet loss: 0.00% (0 dropped / 65544 received) -- confirmed directly via
  Zeek's capture-loss module, enabled for this run
- Port usage: 14-41 unique ports per employee in 45 min real data (was
  falsely reported as 1 before the fix) -- max ~217 projected for a 4-hour
  run, ~11% of the 2000-port ceiling, large safety margin
- Memory: flat across all containers (8-15MB range), no growth trend
- Disk: 4MB for 45 min; pcap 4.0MB -- trivial relative to 194GB free

## Extrapolation to D8 (4-hour runs, 5.3x this duration)
- Disk: ~21MB/run x 3 runs = ~64MB total
- PCAP: ~21MB/run x 3 runs = ~64MB total
- Ports: ~217/employee/run, well within the 2000 ceiling

All checks support proceeding to D8-D9 at 16 endpoints with high confidence.
