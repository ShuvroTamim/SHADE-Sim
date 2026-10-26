#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# SHADE-Sim collection run orchestrator (D5-D6, reused for D8-D9).
#
#   scripts/run_collection.sh r001 20        # run id, duration in minutes
#   DAY_MINUTES=60 scripts/run_collection.sh r002 60
#
# Starts one agent per endpoint, waits for the duration plus a drain period,
# then writes a manifest recording exactly how the run was configured. The
# manifest is what makes a run reproducible and is what you cite in the paper.
# ---------------------------------------------------------------------------
set -uo pipefail

RUN_ID="${1:-r001}"
DURATION="${2:-20}"
DRAIN="${DRAIN:-45}"
DAY_MINUTES="${DAY_MINUTES:-240}"
DC="docker compose"
LABELS=./data/labels

mkdir -p "$LABELS"

endpoints() { $DC ps --services 2>/dev/null | grep '^emp-' | sort; }

EPS=$(endpoints)
if [ -z "$EPS" ]; then
    echo "FATAL: no endpoint services found. Is the stack up? (make up)"
    exit 1
fi
N=$(echo "$EPS" | wc -l | tr -d ' ')

echo "=============================================="
echo " run id     : $RUN_ID"
echo " duration   : ${DURATION} min (+${DRAIN}s drain)"
echo " endpoints  : $N"
echo " day length : ${DAY_MINUTES} min = 1 virtual workday"
echo " config     : profile=${PROFILE_NAME:-default} rate=${RATE_SCALE:-1.0}" \
     "stream=${STREAM_MODE:-sse} pad=${PAD_TO:-0}"
echo "=============================================="

# Refuse to overwrite an existing run: silently clobbering a collection you
# already analysed is a very expensive mistake.
if ls "$LABELS"/sessions_"$RUN_ID"_*.csv >/dev/null 2>&1; then
    echo "FATAL: labels for run '$RUN_ID' already exist. Pick a new run id"
    echo "       or delete: $LABELS/sessions_${RUN_ID}_*.csv"
    exit 1
fi

# Zeek must be alive for the whole window, otherwise the join will fail later.
if ! docker inspect -f '{{.State.Running}}' "$($DC ps -q zeek)" 2>/dev/null \
     | grep -q true; then
    echo "FATAL: zeek is not running. Start it before collecting."
    exit 1
fi
ZEEK_START=$(date -u +%Y-%m-%dT%H:%M:%SZ)

# Packet capture: Zeek gives flow records, the feature extractor needs packets.
$DC exec -T gw capture start "$RUN_ID" || {
    echo "FATAL: could not start packet capture"; exit 1; }

echo "[run] launching agents (threaded-background=${THREADED_BACKGROUND:-0})..."
for e in $EPS; do
    $DC exec -d -T \
        -e THREADED_BACKGROUND="${THREADED_BACKGROUND:-0}" \
        -e EVASION="${EVASION:-E0}" \
        -e AI_HOST="${AI_HOST:-}" \
        "$e" \
        python3 /agent/agent.py \
        --run-id "$RUN_ID" --emp-id "$e" \
        --duration "$DURATION" --day-minutes "$DAY_MINUTES" \
        >/dev/null 2>&1 \
      && echo "   started $e" \
      || echo "   FAILED to start $e"
done

TOTAL=$(awk "BEGIN{print int($DURATION*60)}")
echo "[run] collecting for ${DURATION} min..."
for ((i=0; i<TOTAL; i+=30)); do
    sleep 30
    LINES=$(cat "$LABELS"/sessions_"$RUN_ID"_*.csv 2>/dev/null | wc -l | tr -d ' ')
    printf "\r[run] %4ds/%ds elapsed, %s label rows" "$((i+30))" "$TOTAL" "$LINES"
done
echo

echo "[run] draining ${DRAIN}s so open flows close and Zeek writes conn.log..."
sleep "$DRAIN"

# Any agent still alive after its duration is a bug worth knowing about.
for e in $EPS; do
    if $DC exec -T "$e" pgrep -f agent.py >/dev/null 2>&1; then
        echo "[run] WARNING: agent still running on $e, terminating"
        $DC exec -T "$e" pkill -f agent.py >/dev/null 2>&1
    fi
done

$DC exec -T gw capture stop || true

ROWS=$(cat "$LABELS"/sessions_"$RUN_ID"_*.csv 2>/dev/null | grep -vc '^run_id' || echo 0)
FILES=$(ls "$LABELS"/sessions_"$RUN_ID"_*.csv 2>/dev/null | wc -l | tr -d ' ')

cat > "$LABELS/manifest_$RUN_ID.json" <<EOF
{
  "run_id": "$RUN_ID",
  "started_utc": "$ZEEK_START",
  "finished_utc": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "duration_min": $DURATION,
  "drain_s": $DRAIN,
  "day_minutes": $DAY_MINUTES,
  "n_endpoints": $N,
  "n_label_files": $FILES,
  "n_label_rows": $ROWS,
  "pcap": "data/pcap/$RUN_ID.pcap",
  "profile_name": "${PROFILE_NAME:-default}",
  "rate_scale": "${RATE_SCALE:-1.0}",
  "stream_mode": "${STREAM_MODE:-sse}",
  "pad_to": "${PAD_TO:-0}",
  "evasion_condition": "${EVASION:-E0}",
  "git_commit": "$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
}
EOF

echo "[run] $ROWS labelled flows across $FILES endpoints"
echo "[run] manifest: $LABELS/manifest_$RUN_ID.json"
echo
echo "Next:  python3 scripts/join_labels.py --run $RUN_ID"
