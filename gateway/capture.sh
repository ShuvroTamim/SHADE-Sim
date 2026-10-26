#!/bin/sh
# Rotating PCAP capture on the corp-side interface.
#   capture.sh start <run_id>   |   capture.sh stop
#
# Zeek gives flow records; the feature extractor needs packet-level timing and
# sizes, which only a pcap provides. Both run on the same interface.
set -eu
PCAPDIR=/pcap
CORP_CIDR="172.28.0."
PIDF=/tmp/capture.pid

iface() { ip -4 -o addr show | awk -v p="$CORP_CIDR" '$4 ~ "^"p {print $2; exit}'; }

case "${1:-}" in
  start)
    RUN="${2:-run}"
    IF="$(iface)"
    [ -z "$IF" ] && { echo "FATAL: no corp interface"; exit 1; }
    mkdir -p "$PCAPDIR"
    # -s 96 : headers only. We never inspect payload -- it is encrypted -- and
    #         full capture would produce tens of GB for no analytical gain.
    # -Z root, -U : unbuffered so the file is usable if the run is interrupted.
    tcpdump -i "$IF" -s 96 -U -w "$PCAPDIR/$RUN.pcap" \
            'tcp and not port 22' >/dev/null 2>&1 &
    echo $! > "$PIDF"
    echo "[capture] $IF -> $PCAPDIR/$RUN.pcap (pid $(cat $PIDF))"
    ;;
  stop)
    if [ -f "$PIDF" ]; then
      kill "$(cat "$PIDF")" 2>/dev/null || true
      sleep 1
      rm -f "$PIDF"
      echo "[capture] stopped"
    else
      echo "[capture] not running"
    fi
    ;;
  *) echo "usage: capture.sh start <run_id> | stop"; exit 1 ;;
esac
