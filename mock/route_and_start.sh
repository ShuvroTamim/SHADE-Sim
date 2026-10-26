#!/bin/sh
set -e

CORP_SUBNET="172.28.0.0/24"

GW_IP=""
for i in $(seq 1 30); do
    GW_IP=$(getent hosts gw | awk '{print $1}')
    [ -n "$GW_IP" ] && break
    sleep 1
done

if [ -n "$GW_IP" ]; then
    echo "[route_and_start] resolved gw -> $GW_IP"
    ip route add "$CORP_SUBNET" via "$GW_IP" 2>/dev/null || \
        echo "[route_and_start] route may already exist, continuing"
else
    echo "[route_and_start] WARNING: could not resolve gw's IP after 30s" >&2
fi

exec "$@"
