#!/usr/bin/env python3
"""
SHADE-Sim evasion E1 -- personal reverse proxy on a benign-looking host.

Models the single most realistic evasion: an employee whose access to an AI
domain is blocked routes through a small server they control. This is not an
exotic capability; commercial documentation identifies AI proxy and aggregator
services as a recognised evasion category, and setting one up requires no
security expertise.

Effect on detection:
  * destination and SNI now indicate a benign, unknown host -> B0 blocklist
    fails completely
  * flow behaviour is preserved end to end, because the proxy relays bytes
    without buffering -> behavioural features should survive

The proxy performs TLS termination toward the client and re-originates TLS to
the true destination. It deliberately does NOT buffer: buffering would smooth
the token cadence and conflate E1 with E2, and we want the conditions to be
independently interpretable.

Env:
  SVC_NAME      cert basename (svc-proxy)
  UPSTREAM_MAP  "host:upstream_host" pairs, comma separated
  PORT          listen port (443)
"""

import os
import select
import socket
import ssl
import sys
import threading

SVC_NAME = os.environ.get("SVC_NAME", "svc-proxy")
CERT = f"/certs/{SVC_NAME}.crt"
KEY = f"/certs/{SVC_NAME}.key"
PORT = int(os.environ.get("PORT", "443"))
CA = os.environ.get("CA_FILE", "/certs/rootCA.pem")

# Where to send traffic that arrives here. Default routes everything to the
# OpenAI mock; override to model an aggregator fronting several providers.
UPSTREAM_HOST = os.environ.get("UPSTREAM_HOST", "api.openai.mock")
UPSTREAM_PORT = int(os.environ.get("UPSTREAM_PORT", "443"))
# svc-proxy lives on the inet network with the real backend services, but
# DNS's hosts-file answer for UPSTREAM_HOST points corp-side clients at gw's
# relay IP (172.28.x.x), which inet-network services cannot route to at all.
# UPSTREAM_IP lets the proxy connect directly to the real inet-side address
# while UPSTREAM_HOST is still used for TLS SNI/certificate validation.
UPSTREAM_IP = os.environ.get("UPSTREAM_IP", "")


def relay(a, b, stop):
    """Byte-for-byte relay with no buffering beyond one read."""
    try:
        while not stop.is_set():
            r, _, _ = select.select([a], [], [], 1.0)
            if not r:
                continue
            data = a.recv(65535)
            if not data:
                break
            b.sendall(data)
    except Exception:
        pass
    finally:
        stop.set()


def handle(client):
    up = None
    try:
        ctx = ssl.create_default_context(cafile=CA) if os.path.exists(CA) \
            else ssl._create_unverified_context()
        raw = socket.create_connection(
            (UPSTREAM_IP or UPSTREAM_HOST, UPSTREAM_PORT), timeout=30)
        up = ctx.wrap_socket(raw, server_hostname=UPSTREAM_HOST)
        stop = threading.Event()
        t1 = threading.Thread(target=relay, args=(client, up, stop))
        t2 = threading.Thread(target=relay, args=(up, client, stop))
        t1.start()
        t2.start()
        t1.join()
        t2.join()
    except Exception as e:
        sys.stderr.write(f"[proxy] {e}\n")
    finally:
        for s in (client, up):
            if s:
                try:
                    s.close()
                except Exception:
                    pass


def main():
    for p in (CERT, KEY):
        if not os.path.exists(p):
            sys.exit(f"FATAL: missing {p}")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT, KEY)
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(64)
    print(f"[proxy] :{PORT} -> {UPSTREAM_HOST}:{UPSTREAM_PORT} (E1)",
          flush=True)
    while True:
        try:
            c, _ = srv.accept()
            c = ctx.wrap_socket(c, server_side=True)
            threading.Thread(target=handle, args=(c,), daemon=True).start()
        except Exception as e:
            sys.stderr.write(f"[proxy] accept: {e}\n")


if __name__ == "__main__":
    main()
