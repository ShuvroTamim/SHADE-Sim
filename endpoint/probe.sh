#!/usr/bin/env bash
# SHADE-Sim traffic probe v0.2 (D3-D4).
#
# Key change from v0.1: every session pins its TCP source port with
# curl --local-port, and logs it. That makes the join between the label file
# and Zeek's conn.log EXACT on (src_ip, src_port) instead of a fuzzy
# time-window match. Do not remove this -- fuzzy joins are how datasets
# acquire label noise, and the whole value of a simulated testbed is that
# the labels are perfect.
#
#   probe                 -> run the class implied by $PERSONA
#   probe <class>         -> force one class
#   probe <class> <n>     -> repeat n times
set -uo pipefail

EMP_ID="${EMP_ID:-unknown}"
PERSONA="${PERSONA:-benign}"
LABELS=/labels/events.csv
PORT_LO="${PORT_LO:-30000}"
PORT_HI="${PORT_HI:-60000}"

mkdir -p /labels
if [ ! -s "$LABELS" ]; then
  echo "ts_start,ts_end,emp_id,persona,class,target,src_port,http_code,bytes" >> "$LABELS"
fi

pick_port() { echo $(( PORT_LO + RANDOM % (PORT_HI - PORT_LO) )); }

# session <class> <url> [curl args...]
session() {
    local cls="$1"; shift
    local url="$1"; shift
    local port host t0 t1 out code bytes
    port=$(pick_port)
    host=$(echo "$url" | sed -e 's#https\?://##' -e 's#/.*##')
    t0=$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)
    out=$(curl -sS -o /dev/null --local-port "$port" \
                -w '%{http_code} %{size_download}' \
                --max-time 300 "$@" "$url" 2>/dev/null) || out="000 0"
    t1=$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)
    code=$(echo "$out" | awk '{print $1}')
    bytes=$(echo "$out" | awk '{print $2}')
    echo "$t0,$t1,$EMP_ID,$PERSONA,$cls,$host,$port,$code,$bytes" >> "$LABELS"
    echo "  [$EMP_ID] $cls $host sport=$port code=$code bytes=$bytes"
}

think() { sleep "$(awk -v n="$RANDOM" 'BEGIN{srand(n);printf "%.1f", 2+rand()*8}')"; }

run_class() {
    case "$1" in
      benign-web)
        session benign-web https://www.news.mock/
        session benign-web https://cdn.static.mock/bulk ;;

      benign-saas)
        for _ in 1 2 3 4 5; do
            session benign-saas https://saas.crm.mock/api/sync \
                    -X POST -d '{"sync":1}'
            sleep 2
        done ;;

      sanctioned-ai)
        session sanctioned-ai https://copilot.corp.local/v1/chat/completions \
                -X POST -d '{"prompt":"summarise this ticket"}'
        think
        session sanctioned-ai https://copilot.corp.local/v1/chat/completions \
                -X POST -d '{"prompt":"now list the action items"}' ;;

      shadow-ai-chat)
        session shadow-ai-chat https://api.openai.mock/v1/chat/completions \
                -X POST -d '{"prompt":"rewrite this customer email"}'
        think
        session shadow-ai-chat https://api.anthropic.mock/v1/messages \
                -X POST -d '{"prompt":"and make it shorter"}'
        think
        session shadow-ai-chat https://api.openai.mock/v1/chat/completions \
                -X POST -d '{"prompt":"add a polite closing line"}' ;;

      shadow-ai-bulk)
        for _ in 1 2 3 4 5 6 7 8; do
            session shadow-ai-bulk https://huggingface.mock/resolve/model.bin
        done ;;

      *) echo "unknown class: $1" >&2; return 1 ;;
    esac
}

if [ $# -ge 1 ]; then
    n="${2:-1}"
    for _ in $(seq 1 "$n"); do run_class "$1"; done
    exit 0
fi

case "$PERSONA" in
  benign)     run_class benign-web;  run_class benign-saas ;;
  sanctioned) run_class benign-web;  run_class sanctioned-ai ;;
  shadow)     run_class benign-web;  run_class shadow-ai-chat ;;
  mixed)      run_class benign-saas; run_class sanctioned-ai; run_class shadow-ai-bulk ;;
  *)          run_class benign-web ;;
esac
