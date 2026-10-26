#!/usr/bin/env bash
set -euo pipefail

CAPTURE_CIDR="${CAPTURE_CIDR:-172.28.0.}"
LOGDIR="${LOGDIR:-/logs}"

# Wait for the gateway to finish configuring the shared netns.
for i in $(seq 1 30); do
    IFACE="$(ip -4 -o addr show | awk -v p="$CAPTURE_CIDR" '$4 ~ "^"p {print $2; exit}')"
    [ -n "${IFACE:-}" ] && break
    echo "[zeek] waiting for interface on ${CAPTURE_CIDR}0/24 ($i)"
    sleep 2
done

if [ -z "${IFACE:-}" ]; then
    echo "[zeek] FATAL: no interface found on ${CAPTURE_CIDR}0/24"
    ip -4 -o addr show
    exit 1
fi

RUN="$LOGDIR/current"
mkdir -p "$RUN"
cd "$RUN"

echo "[zeek] capturing on $IFACE -> $RUN"
echo "[zeek] version: $(zeek --version 2>&1 | head -1)"

# -C : do not drop packets with bad checksums (mandatory under Docker veth,
#      otherwise conn.log fills with half-open flows and ssl.log stays empty)
exec zeek -C -i "$IFACE" /opt/shade/local.zeek
