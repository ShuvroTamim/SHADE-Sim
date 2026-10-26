#!/usr/bin/env python3
"""
SHADE-Sim evasion E4 -- VPN-style aggregating tunnel.

Models a commercial VPN or SSH tunnel. Runs as two halves:

  client half (on the endpoint): listens locally, forwards each connection
    over ONE long-lived multiplexed TLS connection to the exit node
  exit half (on the emulated internet): demultiplexes and connects onward

The security-relevant difference from E1 is aggregation. A proxy preserves
one flow per request; a tunnel merges every request from that endpoint into a
single flow. Per-flow features therefore stop existing: the sensor sees one
long connection carrying a mixture of AI and benign traffic. Detection must
move to windowed or aggregate features, or fail.

Framing: 4-byte stream id, 4-byte length, then payload.

  python3 tunnel.py client --listen 9000 --exit tunnel.exit.mock:443 \\
                           --target api.openai.mock:443
  python3 tunnel.py exit --port 443
"""

import argparse
import os
import socket
import ssl
import struct
import sys
import threading

CA = os.environ.get("CA_FILE", "/certs/rootCA.pem")

# Sentinel marking "upstream connection in progress" in mux.streams, set
# synchronously in the exit node's main dispatch loop -- see session() below
# for why this exists (a genuine race under concurrent multi-client load).
_CONNECTING = object()

# The exit node lives on the inet network with the real backend services.
# DNS's hosts-file answer for these hostnames points corp-side clients at
# gw's relay IP (172.28.x.x), which inet-network services cannot route to.
# This mirrors gateway/sni_proxy.py's own BACKENDS table -- the exit node
# needs the real inet-side address to connect directly, while still using
# the hostname for TLS SNI/certificate validation.
INET_BACKENDS = {
    "api.openai.mock": "172.29.0.10",
    "api.anthropic.mock": "172.29.0.11",
    "huggingface.mock": "172.29.0.12",
    "www.news.mock": "172.29.0.20",
    "cdn.static.mock": "172.29.0.20",
    "saas.crm.mock": "172.29.0.21",
    "copilot.corp.local": "172.29.0.30",
}


def frame(sid, data):
    return struct.pack(">II", sid, len(data)) + data


def read_exact(sock, n):
    buf = b""
    while len(buf) < n:
        d = sock.recv(n - len(buf))
        if not d:
            return None
        buf += d
    return buf


class Mux:
    """Serialises frames from many local connections onto one TLS socket."""

    def __init__(self, sock):
        self.sock = sock
        self.lock = threading.Lock()
        self.streams = {}
        self.next_id = 1

    def send(self, sid, data):
        with self.lock:
            self.sock.sendall(frame(sid, data))

    def register(self, conn):
        with self.lock:
            sid = self.next_id
            self.next_id += 1
            self.streams[sid] = conn
        return sid

    def pump(self):
        try:
            while True:
                hdr = read_exact(self.sock, 8)
                if not hdr:
                    break
                sid, ln = struct.unpack(">II", hdr)
                data = read_exact(self.sock, ln) if ln else b""
                if data is None:
                    break
                c = self.streams.get(sid)
                if c is None:
                    continue
                if not data:
                    try:
                        c.close()
                    except Exception:
                        pass
                    self.streams.pop(sid, None)
                else:
                    try:
                        c.sendall(data)
                    except Exception:
                        self.streams.pop(sid, None)
        except Exception:
            pass


def run_client(args):
    ehost, eport = args.exit.split(":")
    ctx = ssl.create_default_context(cafile=CA) if os.path.exists(CA) \
        else ssl._create_unverified_context()
    raw = socket.create_connection((ehost, int(eport)), timeout=30)
    tun = ctx.wrap_socket(raw, server_hostname=ehost)
    tun.sendall(struct.pack(">H", len(args.target)) + args.target.encode())
    mux = Mux(tun)
    threading.Thread(target=mux.pump, daemon=True).start()

    lsock = socket.socket()
    lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lsock.bind(("127.0.0.1", args.listen))
    lsock.listen(64)
    print(f"[tunnel-client] 127.0.0.1:{args.listen} -> {args.exit} "
          f"-> {args.target} (E4, aggregated)", flush=True)

    def serve(conn, sid):
        try:
            while True:
                d = conn.recv(65535)
                if not d:
                    break
                mux.send(sid, d)
        except Exception:
            pass
        finally:
            try:
                mux.send(sid, b"")
            except Exception:
                pass
            conn.close()

    while True:
        c, _ = lsock.accept()
        sid = mux.register(c)
        threading.Thread(target=serve, args=(c, sid), daemon=True).start()


def run_exit(args):
    cert = f"/certs/{args.svc}.crt"
    key = f"/certs/{args.svc}.key"
    for p in (cert, key):
        if not os.path.exists(p):
            sys.exit(f"FATAL: missing {p}")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", args.port))
    srv.listen(32)
    print(f"[tunnel-exit] :{args.port}", flush=True)

    def session(tun):
        """Demultiplexes one tunnel-client connection into per-stream
        upstream connections.

        mux.streams[sid] previously got set to the real upstream socket only
        AFTER socket.create_connection()+wrap_socket() succeeded inside the
        spawned upstream() thread -- not synchronously when the thread was
        spawned. If two frames for the same NEW sid arrived close together
        (routine under real concurrent multi-client load, rare in
        single-client testing), the main loop would see mux.streams.get(sid)
        return None for BOTH, spawning two upstream() threads for what
        should be one logical stream; whichever connected second would
        silently clobber the first's dict entry, with no exception raised
        anywhere -- exactly the observed symptom (zero bytes delivered, no
        errors logged, only under real 24-client load). Fixed by marking the
        sid as _CONNECTING synchronously in the dispatch loop, before
        spawning the thread, and buffering any further frames for that sid
        until the upstream connection actually completes.
        """
        try:
            hl = read_exact(tun, 2)
            if not hl:
                return
            tl = struct.unpack(">H", hl)[0]
            target = read_exact(tun, tl).decode()
            thost, tport = target.split(":")
            mux = Mux(tun)
            pending_data = {}     # sid -> [chunks] buffered while connecting
            dispatch_lock = threading.Lock()

            def upstream(sid, first):
                uctx = ssl.create_default_context(cafile=CA) \
                    if os.path.exists(CA) else ssl._create_unverified_context()
                try:
                    raw = socket.create_connection(
                        (INET_BACKENDS.get(thost, thost), int(tport)),
                        timeout=30)
                    u = uctx.wrap_socket(raw, server_hostname=thost)
                except Exception as e:
                    sys.stderr.write(
                        f"[tunnel-exit] upstream connect failed: {e}\n")
                    with dispatch_lock:
                        pending_data.pop(sid, None)
                        mux.streams.pop(sid, None)
                    try:
                        mux.send(sid, b"")
                    except Exception:
                        pass
                    return
                try:
                    u.sendall(first)
                    with dispatch_lock:
                        buffered = pending_data.pop(sid, [])
                        mux.streams[sid] = u
                    for chunk in buffered:
                        u.sendall(chunk)
                    while True:
                        d = u.recv(65535)
                        if not d:
                            break
                        mux.send(sid, d)
                except Exception:
                    pass
                finally:
                    try:
                        mux.send(sid, b"")
                    except Exception:
                        pass
                    u.close()
                    with dispatch_lock:
                        mux.streams.pop(sid, None)

            while True:
                hdr = read_exact(tun, 8)
                if not hdr:
                    break
                sid, ln = struct.unpack(">II", hdr)
                data = read_exact(tun, ln) if ln else b""
                if data is None:
                    break
                with dispatch_lock:
                    s = mux.streams.get(sid)
                    if s is None and data:
                        mux.streams[sid] = _CONNECTING
                        pending_data[sid] = []
                        spawn = True
                    elif s is _CONNECTING:
                        if data:
                            pending_data.setdefault(sid, []).append(data)
                        spawn = False
                        s = None
                    else:
                        spawn = False
                if spawn:
                    threading.Thread(target=upstream, args=(sid, data),
                                     daemon=True).start()
                elif s is not None and s is not _CONNECTING:
                    if data:
                        try:
                            s.sendall(data)
                        except Exception:
                            pass
                    else:
                        try:
                            s.close()
                        except Exception:
                            pass
                        with dispatch_lock:
                            mux.streams.pop(sid, None)
        except Exception as e:
            sys.stderr.write(f"[tunnel-exit] {e}\n")
        finally:
            try:
                tun.close()
            except Exception:
                pass

    while True:
        c, _ = srv.accept()
        try:
            c = ctx.wrap_socket(c, server_side=True)
        except Exception:
            continue
        threading.Thread(target=session, args=(c,), daemon=True).start()


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="mode", required=True)
    c = sub.add_parser("client")
    c.add_argument("--listen", type=int, default=9000)
    c.add_argument("--exit", required=True)
    c.add_argument("--target", required=True)
    e = sub.add_parser("exit")
    e.add_argument("--port", type=int, default=443)
    e.add_argument("--svc", default="svc-tunnel")
    a = ap.parse_args()
    (run_client if a.mode == "client" else run_exit)(a)


if __name__ == "__main__":
    main()
