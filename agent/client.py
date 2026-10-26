#!/usr/bin/env python3
"""
SHADE-Sim endpoint HTTP client.

ONE client implementation is used for EVERY traffic class -- benign and shadow
alike. This is not laziness, it is leakage control.

If benign traffic were generated with curl and AI traffic with Python, the two
would differ in TLS ClientHello composition, cipher ordering, ALPN and header
casing. A classifier would then learn "which tool sent this", score near-perfect
accuracy, and mean nothing. Reviewers look for exactly this. Using one client
throughout removes the shortcut and forces the model onto behavioural features,
which is the claim the paper actually wants to make.

Consequence to state in threats to validity: all endpoints share one TLS
fingerprint, so JA3/JA4 is constant across the dataset and cannot be evaluated
as a feature. That is the price of removing the leak, and it is the right trade.

Source ports are bound explicitly so every flow joins to its label exactly on
(src_ip, src_port) rather than by a fuzzy time window.
"""

import json
import socket
import ssl
import time

DEFAULT_TIMEOUT = 400


class PortAllocator:
    """Rotates through a fixed range so a port is never reused while it is
    still in TIME_WAIT. Sequential, not random: sequential guarantees maximum
    spacing between reuses, random does not."""

    def __init__(self, lo, hi):
        self.lo, self.hi = lo, hi
        self.i = 0

    def next(self):
        p = self.lo + (self.i % (self.hi - self.lo))
        self.i += 1
        return p


class Result:
    __slots__ = ("src_port", "status", "bytes_down", "bytes_up", "ttfb_ms",
                 "duration_ms", "n_reads", "mean_read", "error")

    def __init__(self, **kw):
        for k in self.__slots__:
            setattr(self, k, kw.get(k))

    def as_dict(self):
        return {k: getattr(self, k) for k in self.__slots__}


def request(host, port, path, src_port, method="GET", body=None,
            headers=None, timeout=DEFAULT_TIMEOUT, ca_file=None,
            read_all=True, connect_host=None, use_tls=True):
    """Perform one HTTPS (or, with use_tls=False, plain HTTP) request from a
    pinned source port.

    connect_host, when given, is the physical address to open the connection
    to (e.g. a proxy or tunnel listener) while `host` remains the logical
    destination sent in the HTTP Host header. Without this split, a request
    relayed through an evasion proxy would carry the proxy's own hostname in
    its Host header instead of the real upstream API's, which real proxied
    traffic would never do -- discovered when E1 proxy traffic consistently
    got zero-byte responses despite Zeek showing real bytes on the wire.

    use_tls=False skips the TLS handshake entirely. Needed for E4: the local
    tunnel-client listener is plain TCP (the tunnel encrypts further down the
    chain, between the tunnel client and the exit node), so wrapping this
    leg in TLS as well makes the handshake fail against a peer that never
    speaks TLS -- same zero-bytes symptom as the E1 bug, different cause.

    Returns a Result. Never raises for network problems -- the error is
    recorded so the label row still exists and the run keeps going.
    """
    headers = dict(headers or {})
    body_b = body if isinstance(body, (bytes, bytearray)) else \
        (body.encode() if body else b"")

    ctx = ssl.create_default_context(cafile=ca_file) if ca_file \
        else ssl.create_default_context()

    s = None
    t0 = time.perf_counter()
    try:
        raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        # SO_REUSEADDR lets us rebind a port still lingering in TIME_WAIT.
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        raw.bind(("", src_port))
        raw.settimeout(timeout)
        actual_host = connect_host or host
        raw.connect((actual_host, port))
        s = ctx.wrap_socket(raw, server_hostname=actual_host) if use_tls \
            else raw

        req = [f"{method} {path} HTTP/1.1", f"Host: {host}",
               "User-Agent: shade-sim/1.0", "Accept: */*",
               "Connection: close"]
        if body_b:
            req.append(f"Content-Length: {len(body_b)}")
            headers.setdefault("Content-Type", "application/json")
        for k, v in headers.items():
            req.append(f"{k}: {v}")
        wire = ("\r\n".join(req) + "\r\n\r\n").encode() + body_b
        s.sendall(wire)

        ttfb = None
        total = 0
        reads = 0
        status = None
        buf = b""
        s.settimeout(timeout)
        while True:
            try:
                d = s.recv(65535)
            except (socket.timeout, ssl.SSLError, OSError):
                break
            if not d:
                break
            if ttfb is None:
                ttfb = (time.perf_counter() - t0) * 1000.0
                buf = d[:200]
                try:
                    status = int(buf.split(b" ")[1])
                except (IndexError, ValueError):
                    status = -1
            total += len(d)
            reads += 1
            if not read_all:
                break

        return Result(src_port=src_port, status=status, bytes_down=total,
                      bytes_up=len(wire), ttfb_ms=round(ttfb or 0, 2),
                      duration_ms=round((time.perf_counter() - t0) * 1000, 2),
                      n_reads=reads,
                      mean_read=round(total / reads, 1) if reads else 0,
                      error="")
    except Exception as e:
        return Result(src_port=src_port, status=0, bytes_down=0, bytes_up=0,
                      ttfb_ms=0,
                      duration_ms=round((time.perf_counter() - t0) * 1000, 2),
                      n_reads=0, mean_read=0,
                      error=f"{type(e).__name__}: {e}")
    finally:
        if s is not None:
            try:
                s.close()
            except Exception:
                pass


def json_body(obj):
    return json.dumps(obj, separators=(",", ":")).encode()
