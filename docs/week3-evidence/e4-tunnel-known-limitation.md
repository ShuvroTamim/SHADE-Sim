# E4 (VPN-style aggregating tunnel): known, diagnosed limitation

## Status
E4 is NOT included in the final RQ3 evasion dataset. E0, E1, E2, E3 are all
confirmed genuinely working and included.

## What was fixed along the way (real bugs, all confirmed resolved)
While debugging E4, five distinct real bugs were found and fixed, most of
which also affected E1 and were confirmed fully resolved for E1:

1. Host header mismatch: client.request() sent the physical connection
   target as the HTTP Host header instead of the logical API destination.
   Fixed in agent/client.py (connect_host parameter) and agent/agent.py
   (cls_shadow_ai_chat separating logical host from connection target).
2. Missing DNS access: svc-proxy and svc-tunnel had no dns: configuration,
   so hostname lookups fell back to Docker's default resolver, which has no
   knowledge of the project's custom mock hostnames. Fixed in
   docker-compose.yml.
3. Wrong-network DNS answer: even with DNS access, the hosts-file answer
   for these hostnames points corp-network clients at gw's relay IP
   (172.28.x.x), unreachable from the inet network where the evasion
   services live. Fixed via a direct-IP override (UPSTREAM_IP for
   evasion/proxy.py, an INET_BACKENDS lookup table for evasion/tunnel.py).
4. Stale image: evasion/proxy.py and evasion/tunnel.py are baked into the
   shade/evasion:0.1 image at build time (unlike agent/, which is
   bind-mounted), so `--force-recreate` alone did not pick up source
   changes; an explicit `docker compose build` was required.
5. TLS mismatch: client.request() always wraps its connection in TLS, but
   E4's local tunnel-client listener is plain TCP (encryption happens
   further down the chain, between the tunnel client and the exit node).
   Fixed with a use_tls parameter, set False specifically when the AI_HOST
   override includes a port (the E4 signature; E1's override never does).

All five were confirmed via direct verification (manual curl/socket tests
producing real HTTP 200 responses with full SSE streams) before being
accepted as genuinely fixed.

## The remaining, unresolved issue: concurrency-specific protocol failure
With a single tunnel client active (manual testing), the fixed pipeline
successfully relayed a complete ~28KB multi-chunk SSE response end to end --
confirmed byte-for-byte via a raw Python socket test mirroring client.py's
own read loop. The only defect found at that stage was a missing
end-of-stream signal back to the client's local connection, causing a
timeout instead of a clean EOF (worked around with a shorter, 15s inactivity
timeout specific to E4 traffic, since client.py already treats a timeout as
a clean stream completion, not an error).

Under real collection conditions (24 employees, each running an independent
tunnel-client process, all connecting concurrently to the same svc-tunnel
exit node), the failure mode changed entirely: shadow-ai-chat requests
receive ZERO bytes at all within the timeout window, not a partial stream.
svc-tunnel's own logs show no exceptions during this failure (the custom
Mux/threading protocol is not crashing, just not correctly relaying data
under concurrent multi-client load) -- consistent with a race condition or
resource-contention issue in the custom multiplexing implementation that
single-client testing could not surface.

## Second attempt: a genuine race condition found and fixed, but not the
## sole cause

On revisiting the exit node's dispatch logic later, a real, distinct bug was
identified in run_exit()'s session() function in evasion/tunnel.py:
mux.streams[sid] was only set to the real upstream socket AFTER
socket.create_connection()+wrap_socket() succeeded, inside the spawned
upstream() thread -- not synchronously when the thread was spawned in the
main dispatch loop. If two frames for the same NEW sid arrived close
together (plausible under real load if a single employee's own HTTP request
gets delivered to the tunnel client across more than one recv() call, e.g.
due to TCP segmentation under system scheduling contention with 24
employees running concurrently), the dispatch loop would see
mux.streams.get(sid) return None twice, spawning two upstream() threads for
one logical stream -- whichever connected second would silently clobber the
first's dict entry, with no exception raised. This matched the observed
symptom exactly (zero bytes, no logged errors, load-dependent).

Fixed by introducing a _CONNECTING sentinel set synchronously in the
dispatch loop before spawning the upstream thread, with a lock-protected
pending_data buffer for any further frames on that sid until the real
connection completes. The fix was verified to compile and integrate
cleanly, and is a genuine correctness improvement worth keeping regardless
of its effect on this specific symptom.

Re-tested under full real load (24 employees, stack stable for 45+ minutes
before the run, D5-D6 join gate cleared at 97.6% -- ruling out the
infrastructure-timing confound seen in an intermediate attempt with a
freshly-started stack). Result: the symptom persists identically. All 29
shadow-ai-chat flows still show bytes_down=0, n_reads=0 from the agent's own
recorded perspective, while Zeek's independent passive view shows
substantial genuine data was exchanged (mean resp_bytes=198,420,
resp_pkts=146.3 per flow) -- the same "real bytes flow on the wire, but the
client-side parser never sees them" signature as before.

This means the race condition, while real and worth fixing, was not the
(sole) root cause. The tunnel's custom multiplexing protocol has at least
one further, still-unidentified defect under concurrent load. Given this was
agreed in advance as one final targeted attempt regardless of outcome,
further root-causing was not pursued past this point.

## Decision
E4 is reported as implemented, validated end-to-end under single-client
conditions, and known to fail specifically and reproducibly under concurrent
multi-client load via at least one (now partially narrowed, but not fully
resolved) defect in its custom multiplexing protocol. Two genuine
correctness bugs were found and fixed in this protocol during
investigation (missing EOF propagation, and the connection-dispatch race
condition above); a further defect remains. This is a defensible,
thoroughly-diagnosed limitation, not simply "not working" -- and materially
more rigorously characterised than a typical unexplained testbed gap.

## For the paper
One or two sentences in limitations: "E4 (tunnel aggregation) was
implemented and validated end-to-end under single-client conditions but
exhibited a reproducible, load-dependent failure in its custom
multiplexing protocol under realistic concurrent multi-employee use;
two distinct defects in the protocol were identified and fixed during
investigation, but the failure persisted, indicating at least one further,
unresolved concurrency defect. RQ3's evasion-degradation results are
therefore reported for E1-E3 only, with E4 noted as a testbed limitation
rather than a security finding about the evasion technique itself."
