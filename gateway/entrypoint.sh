#!/bin/sh
set -eu

CORP_CIDR="172.28.0."
INET_CIDR="172.29.0."

iface_for() {
    ip -4 -o addr show | awk -v p="$1" '$4 ~ "^"p {print $2; exit}'
}

CORP_IF="$(iface_for "$CORP_CIDR")"
INET_IF="$(iface_for "$INET_CIDR")"

if [ -z "$CORP_IF" ] || [ -z "$INET_IF" ]; then
    echo "[gw] FATAL: could not resolve interfaces (corp='$CORP_IF' inet='$INET_IF')"
    ip -4 -o addr show
    exit 1
fi

echo "[gw] corp interface = $CORP_IF"
echo "[gw] inet interface = $INET_IF"

# Docker veth pairs use checksum offload; Zeek must be told to ignore bad
# checksums (-C) AND we disable offload here so pcaps look sane.
for i in "$CORP_IF" "$INET_IF"; do
    ethtool -K "$i" tx off rx off tso off gso off gro off 2>/dev/null || true
done

sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true

# NOTE: NAT/MASQUERADE removed -- hit a persistent, unresolved Docker Desktop
# for Mac networking issue where inter-network forwarding through this
# container silently dropped all traffic despite every internal setting
# (ip_forward, FORWARD rules, rp_filter, driver_opts) being correctly
# configured. Switched to pure routing instead (real source IPs preserved
# by construction, mock services get an explicit return route added at
# their own startup) -- this exact pattern is proven working on this
# machine from an earlier, independent project.

iptables -C FORWARD -i "$CORP_IF" -o "$INET_IF" -j ACCEPT 2>/dev/null \
  || iptables -A FORWARD -i "$CORP_IF" -o "$INET_IF" -j ACCEPT
iptables -C FORWARD -i "$INET_IF" -o "$CORP_IF" -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null \
  || iptables -A FORWARD -i "$INET_IF" -o "$CORP_IF" -m state --state RELATED,ESTABLISHED -j ACCEPT

echo "[gw] forwarding rules active (fallback only -- see sni_proxy.py note below)"
echo "$CORP_IF" > /tmp/corp_if

# Primary path: SNI-based TCP relay. Employees connect to gw's own corp-IP
# (DNS now maps every mock hostname here instead of to the real inet-side
# IPs), and gw relays each connection to the correct backend based on the
# TLS SNI hostname. This exists because IP-level forwarding through gw was
# unreliable on this Docker Desktop installation; every leg of this relay
# uses gw's own address as source or destination, which is proven reliable.
echo "[gw] starting SNI relay on :443"
exec python3 /sni_proxy.py
