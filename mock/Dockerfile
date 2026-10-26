FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 dnsutils \
    && rm -rf /var/lib/apt/lists/*
COPY server.py /srv/server.py
COPY route_and_start.sh /route_and_start.sh
RUN chmod +x /route_and_start.sh
EXPOSE 443
ENTRYPOINT ["/route_and_start.sh"]
CMD ["python3", "-u", "/srv/server.py"]
