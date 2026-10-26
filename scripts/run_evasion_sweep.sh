#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# SHADE-Sim D12-D13 -- collect one run per evasion condition.
#
#   bash scripts/run_evasion_sweep.sh 25     # minutes per condition
#
# E0 baseline must already be collected (D8-D9). This adds E1-E5.
# Each condition gets its own run id, pcap and manifest, so conditions can be
# analysed separately or pooled.
# ---------------------------------------------------------------------------
set -uo pipefail
MINS="${1:-25}"
DC="docker compose"
STAMP=$(date +%m%d)

reset_services () {
  RATE_SCALE=1.0 STREAM_MODE=sse PAD_TO=0 $DC up -d --force-recreate \
    svc-openai svc-anthropic svc-hf svc-web svc-saas svc-copilot >/dev/null 2>&1
  sleep 5
}

echo "=== evasion sweep, ${MINS} min per condition ==="

# --- E1: personal reverse proxy ------------------------------------------
echo; echo "### E1 personal proxy"
$DC --profile evasion up -d svc-proxy >/dev/null 2>&1; sleep 4
reset_services
EVASION=E1 AI_HOST=cdn.assets-cache.mock \
  bash scripts/run_collection.sh "e1_$STAMP" "$MINS"

# --- E2: streaming disabled ----------------------------------------------
echo; echo "### E2 streaming disabled"
STREAM_MODE=none $DC up -d --force-recreate svc-openai svc-anthropic svc-copilot >/dev/null 2>&1
sleep 5
EVASION=E2 STREAM_MODE=none bash scripts/run_collection.sh "e2_$STAMP" "$MINS"
reset_services

# --- E3: uniform frame padding -------------------------------------------
echo; echo "### E3 padding"
PAD_TO=512 $DC up -d --force-recreate svc-openai svc-anthropic svc-copilot >/dev/null 2>&1
sleep 5
EVASION=E3 PAD_TO=512 bash scripts/run_collection.sh "e3_$STAMP" "$MINS"
reset_services

# --- E4: aggregating tunnel ----------------------------------------------
echo; echo "### E4 VPN tunnel"
$DC --profile evasion up -d svc-tunnel >/dev/null 2>&1; sleep 4
for e in $($DC ps --services | grep '^emp-'); do
  $DC exec -d -T "$e" python3 /evasion/tunnel.py client \
     --listen 9000 --exit vpn.exit-node.mock:443 --target api.openai.mock:443 \
     >/dev/null 2>&1 || true
done
sleep 3
EVASION=E4 AI_HOST=127.0.0.1:9000 \
  bash scripts/run_collection.sh "e4_$STAMP" "$MINS"
for e in $($DC ps --services | grep '^emp-'); do
  $DC exec -T "$e" pkill -f tunnel.py >/dev/null 2>&1 || true
done

# --- E5: on-device inference ---------------------------------------------
# No network collection: E5 produces no corporate-network traffic at all.
# We collect ENDPOINT telemetry only, and report network detection as an exact
# zero rather than measuring an empty capture.
echo; echo "### E5 local inference (endpoint telemetry only)"
for e in $($DC ps --services | grep '^emp-0[5-8]'); do
  $DC exec -d -T "$e" python3 /evasion/local_model.py \
     --profile /profiles/${PROFILE_NAME:-default}.json \
     --emp-id "$e" --duration "$MINS" >/dev/null 2>&1 || true
done
echo "[E5] running ${MINS} min; telemetry -> data/labels/endpoint_telemetry.csv"
sleep $(( MINS * 60 + 10 ))

echo
echo "=== sweep complete ==="
ls -la data/labels/manifest_*.json 2>/dev/null | tail -6
reset_services
echo "services reset to baseline"
