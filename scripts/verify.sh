#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# SHADE-Sim D1-D2 gate check.
# Exits non-zero if the testbed is not ready to proceed to D3-D4.
# ---------------------------------------------------------------------------
set -uo pipefail

DC="docker compose"
LOGDIR="./data/zeek/current"
PASS=0; FAIL=0

ok()   { echo "  PASS  $1"; PASS=$((PASS+1)); }
bad()  { echo "  FAIL  $1"; FAIL=$((FAIL+1)); }
head() { echo; echo "== $1"; }

head "1. containers running"
for s in gw dns zeek svc-openai svc-anthropic svc-hf svc-web svc-saas svc-copilot \
         emp-01 emp-02 emp-03 emp-04 emp-05 emp-06 emp-07 emp-08; do
    if [ "$($DC ps -q "$s" 2>/dev/null | wc -l)" -gt 0 ] \
       && [ "$(docker inspect -f '{{.State.Running}}' "$($DC ps -q "$s")" 2>/dev/null)" = "true" ]; then
        ok "$s up"
    else
        bad "$s not running"
    fi
done

head "2. CA material present"
if $DC exec -T emp-01 test -f /certs/rootCA.pem; then ok "rootCA.pem visible to endpoints"
else bad "rootCA.pem missing"; fi

head "3. endpoint default route via gateway"
R=$($DC exec -T emp-01 ip route show default 2>/dev/null | tr -d '\r')
if echo "$R" | grep -q "172.28.0.2"; then ok "emp-01 default route: $R"
else bad "emp-01 default route wrong: '$R'"; fi

head "4. DNS resolution"
for d in api.openai.mock copilot.corp.local www.news.mock; do
    A=$($DC exec -T emp-01 getent hosts "$d" 2>/dev/null | awk '{print $1}' | head -1)
    if [ -n "$A" ]; then ok "$d -> $A"; else bad "$d did not resolve"; fi
done

head "5. TLS to each service (cert must validate against internal CA)"
for u in https://api.openai.mock/health https://api.anthropic.mock/health \
         https://huggingface.mock/health https://www.news.mock/health \
         https://saas.crm.mock/health https://copilot.corp.local/health; do
    C=$($DC exec -T emp-01 curl -sS -o /dev/null -w '%{http_code}' --max-time 10 "$u" 2>/dev/null)
    if [ "$C" = "200" ]; then ok "$u -> 200"; else bad "$u -> '$C'"; fi
done

head "6. generating labelled traffic on all 8 endpoints"
for i in 01 02 03 04 05 06 07 08; do
    $DC exec -T "emp-$i" probe >/dev/null 2>&1 &
done
wait
echo "  ...traffic generated, waiting 15s for Zeek to flush"
sleep 15

head "7. Zeek logs"
for f in conn.log ssl.log dns.log; do
    if [ -s "$LOGDIR/$f" ]; then
        N=$(grep -vc '^#' "$LOGDIR/$f" 2>/dev/null || echo 0)
        if [ "$N" -gt 0 ]; then ok "$f exists, $N records"; else bad "$f exists but has 0 records"; fi
    else
        bad "$LOGDIR/$f missing or empty"
    fi
done

head "8. conn.log preserves real endpoint IPs (pre-NAT capture)"
if [ -s "$LOGDIR/conn.log" ]; then
    SEEN=$(docker compose exec -T zeek \
             bash -c "zeek-cut id.orig_h < /logs/current/conn.log 2>/dev/null | sort -u" \
             2>/dev/null | grep -c '^172\.28\.0\.10')
    SEEN=${SEEN:-0}
    if [ "$SEEN" -ge 6 ]; then ok "$SEEN distinct endpoint IPs in conn.log"
    else bad "only $SEEN endpoint IPs seen (expected >=6) -- is Zeek on the corp interface?"; fi
fi

head "9. ssl.log contains SNI for AI and sanctioned destinations"
if [ -s "$LOGDIR/ssl.log" ]; then
    for d in api.openai.mock copilot.corp.local; do
        if grep -q "$d" "$LOGDIR/ssl.log"; then ok "SNI '$d' present"
        else bad "SNI '$d' absent from ssl.log"; fi
    done
fi

head "10. ground-truth label file"
if [ -s ./data/labels/events.csv ]; then
    ok "events.csv has $(wc -l < ./data/labels/events.csv) rows"
else
    bad "data/labels/events.csv missing or empty"
fi

echo
echo "==============================="
echo " PASS: $PASS   FAIL: $FAIL"
if [ "$FAIL" -eq 0 ]; then
    echo " D1-D2 GATE: CLEARED -> proceed to D3-D4 (timing calibration)"
    exit 0
else
    echo " D1-D2 GATE: NOT CLEARED"
    exit 1
fi
