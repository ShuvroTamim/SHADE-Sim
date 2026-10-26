FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
        curl ca-certificates iproute2 dnsutils python3 procps \
    && rm -rf /var/lib/apt/lists/*
COPY entrypoint.sh /entrypoint.sh
COPY probe.sh /usr/local/bin/probe
RUN chmod +x /entrypoint.sh /usr/local/bin/probe
ENTRYPOINT ["/entrypoint.sh"]
