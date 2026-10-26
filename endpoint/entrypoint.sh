#!/usr/bin/env bash
set -euo pipefail

GW_IP="${GW_IP:-}"
if [ -z "$GW_IP" ]; then
    for i in $(seq 1 30); do
        GW_IP=$(getent hosts gw | awk '{print $1}')
        [ -n "$GW_IP" ] && break
        sleep 1
    done
fi
if [ -z "$GW_IP" ]; then
    echo "FATAL: could not resolve gw's IP via DNS after 30s" >&2
    exit 1
fi
EMP_ID="${EMP_ID:-unknown}"
PERSONA="${PERSONA:-benign}"

# 1. Trust the SHADE-Sim internal CA so curl validates TLS normally.
#    (No -k anywhere: we want a realistic handshake, including cert validation.)
if [ -f /certs/rootCA.pem ]; then
    cp /certs/rootCA.pem /usr/local/share/ca-certificates/shade-root.crt
    update-ca-certificates >/dev/null 2>&1
    echo "[$EMP_ID] internal CA installed"
else
    echo "[$EMP_ID] WARNING: /certs/rootCA.pem missing"
fi

# 2. Force all egress through the gateway so Zeek sees it.
ip route replace default via "$GW_IP"
echo "[$EMP_ID] default route -> $GW_IP  (persona=$PERSONA)"

mkdir -p /labels
echo "$(date -u +%Y-%m-%dT%H:%M:%SZ),$EMP_ID,$PERSONA,boot" >> /labels/events.csv

exec sleep infinity
