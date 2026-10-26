#!/bin/sh
# SHADE-Sim internal CA.  Idempotent: re-running does not regenerate.
set -eu

CERTS=/certs
DAYS=825

mkdir -p "$CERTS"

if [ -f "$CERTS/rootCA.pem" ]; then
    echo "[ca] root CA already present, skipping generation"
else
    echo "[ca] generating root CA"
    openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 3650 \
        -keyout "$CERTS/rootCA.key" -out "$CERTS/rootCA.pem" \
        -subj "/C=AU/ST=SA/O=SHADE-Sim/CN=SHADE-Sim Internal Root CA" 2>/dev/null
    chmod 644 "$CERTS/rootCA.pem"
fi

# service_name:comma,separated,domains
SERVICES="
svc-openai:api.openai.mock
svc-anthropic:api.anthropic.mock
svc-hf:huggingface.mock
svc-web:www.news.mock,cdn.static.mock
svc-saas:saas.crm.mock
svc-copilot:copilot.corp.local
svc-proxy:cdn.assets-cache.mock
svc-tunnel:vpn.exit-node.mock
"

for entry in $SERVICES; do
    name="${entry%%:*}"
    domains="${entry#*:}"
    [ -z "$name" ] && continue

    if [ -f "$CERTS/$name.crt" ]; then
        echo "[ca] $name cert exists, skipping"
        continue
    fi

    # build the SAN list
    san=""
    old_ifs="$IFS"; IFS=','
    for d in $domains; do
        if [ -z "$san" ]; then san="DNS:$d"; else san="$san,DNS:$d"; fi
    done
    IFS="$old_ifs"

    cn="${domains%%,*}"
    echo "[ca] issuing $name  CN=$cn  SAN=$san"

    openssl req -newkey rsa:2048 -nodes -sha256 \
        -keyout "$CERTS/$name.key" -out "$CERTS/$name.csr" \
        -subj "/C=AU/ST=SA/O=SHADE-Sim/CN=$cn" 2>/dev/null

    cat > /tmp/ext.cnf <<EOF
subjectAltName = $san
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
EOF

    openssl x509 -req -in "$CERTS/$name.csr" -sha256 -days "$DAYS" \
        -CA "$CERTS/rootCA.pem" -CAkey "$CERTS/rootCA.key" -CAcreateserial \
        -extfile /tmp/ext.cnf -out "$CERTS/$name.crt" 2>/dev/null

    rm -f "$CERTS/$name.csr" /tmp/ext.cnf
    chmod 644 "$CERTS/$name.key" "$CERTS/$name.crt"
done

echo "[ca] done:"
ls -1 "$CERTS"
