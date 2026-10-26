#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# SHADE-Sim D7 -- scale and soak test.
#
# D7 exists to find the failures that only appear at scale and duration:
# port exhaustion, memory growth, Zeek dropping packets under load, disk fill.
# Finding any of these during a 4-hour D8 collection costs a day you do not
# have.
#
#   bash scripts/soak_test.sh 16 30      # endpoints, minutes
# ---------------------------------------------------------------------------
set -uo pipefail

N="${1:-16}"
MINS="${2:-30}"
RUN="soak$(date +%H%M%S)"
DC="docker compose"

echo "=== D7 soak: $N endpoints, $MINS min ==="

python3 scripts/gen_endpoints.py --n "$N" --write || exit 1
$DC up -d
echo "[soak] waiting 25s for endpoints to settle"; sleep 25

UP=$($DC ps --services --filter status=running | grep -c '^emp-' || echo 0)
echo "[soak] $UP/$N endpoints running"
[ "$UP" -lt "$N" ] && echo "[soak] WARNING: not all endpoints came up"

DISK0=$(df -Pk . | awk 'NR==2{print $4}')
MEM0=$(docker stats --no-stream --format '{{.MemUsage}}' "$($DC ps -q zeek)" 2>/dev/null | head -1)
echo "[soak] baseline: disk ${DISK0}KB free, zeek mem $MEM0"

bash scripts/run_collection.sh "$RUN" "$MINS" || exit 1

echo
echo "=== post-run checks ==="

# 1. Zeek packet loss. Anything above ~1% invalidates timing features, because
#    the dropped packets are disproportionately the small ones we care about.
if [ -f data/zeek/current/capture_loss.log ]; then
  echo "-- capture_loss.log --"
  tail -3 data/zeek/current/capture_loss.log
else
  echo "-- capture_loss.log absent (load Misc/CaptureLoss to enable) --"
fi
echo "-- reporter.log warnings --"
grep -c . data/zeek/current/reporter.log 2>/dev/null || echo "0"

# 2. Resource growth.
echo "-- container memory --"
$DC ps -q | head -20 | while read -r id; do
  docker stats --no-stream --format '{{.Name}} {{.MemUsage}} {{.CPUPerc}}' "$id" 2>/dev/null
done | sort -k2 -h -r | head -6

DISK1=$(df -Pk . | awk 'NR==2{print $4}')
echo "-- disk used by this run: $(( (DISK0-DISK1)/1024 )) MB --"
PCAP=data/pcap/$RUN.pcap
[ -f "$PCAP" ] && echo "-- pcap: $(du -h "$PCAP" | cut -f1) --"

# 3. Per-endpoint source port headroom. Each endpoint owns 1000 ports; if a run
#    approaches that, longer collections will wrap and break the join.
echo "-- source port usage per endpoint (max 1000) --"
for f in data/labels/sessions_"$RUN"_*.csv; do
  [ -f "$f" ] || continue
  E=$(basename "$f" .csv | sed "s/sessions_${RUN}_//")
  U=$(awk -F, 'NR>1{print $11}' "$f" | sort -u | wc -l | tr -d ' ')
  T=$(awk -F, 'NR>1' "$f" | wc -l | tr -d ' ')
  printf "   %-8s %5s flows, %5s unique ports" "$E" "$T" "$U"
  [ "$U" -gt 750 ] && printf "   <-- APPROACHING LIMIT"
  [ "$T" != "$U" ] && printf "   <-- PORT REUSE"
  echo
done

# 4. The join, which is the actual gate.
echo
python3 scripts/join_labels.py --run "$RUN"
RC=$?

echo
if [ $RC -eq 0 ]; then
  cat <<MSG
D7 SOAK: PASSED
Extrapolate before committing to D8:
  a 4-hour run is $(awk "BEGIN{printf \"%.1f\", 240/$MINS}")x this one.
  Check that projected disk and port usage stay within limits.
MSG
else
  echo "D7 SOAK: FAILED -- fix before D8. Do not collect on a broken testbed."
fi
exit $RC
