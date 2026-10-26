FROM alpine:3.20
RUN apk add --no-cache iproute2 iptables ethtool tcpdump bind-tools curl python3
COPY entrypoint.sh /entrypoint.sh
COPY sni_proxy.py /sni_proxy.py
COPY capture.sh /usr/local/bin/capture
RUN chmod +x /entrypoint.sh /usr/local/bin/capture
ENTRYPOINT ["/entrypoint.sh"]
