#!/usr/bin/env python3
"""
SHADE-Sim mock service v0.2 -- calibrated.

Differences from the D1-D2 placeholder:

  * inter-token delays, token sizes, TTFT and response length are SAMPLED FROM A
    MEASURED PROFILE (calibrate/profiles/*.json), not from invented constants
  * provider-specific SSE envelope formats, so packet sizes differ per provider
    in the same way they do in reality -- this is what makes the
    leave-one-provider-out experiment meaningful rather than trivial
  * TTFT (prefill) is modelled separately from inter-token delay
  * STREAM_MODE=none reproduces evasion condition E2 (streaming disabled)
  * PAD_TO=N reproduces evasion condition E3 (uniform frame size)
  * server-side ground-truth log with the client 5-tuple

Environment:
  SVC_NAME        cert basename, e.g. svc-openai            (required)
  SVC_DOMAINS     informational
  PROFILE         path to calibration profile JSON          (required)
  PROVIDER_STYLE  openai | anthropic | ollama | generic     (default openai)
  STREAM_MODE     sse | none                                (default sse)
  PAD_TO          pad each frame to N bytes, 0 = off        (default 0)
  RATE_SCALE      multiply sampled delays, for the token-rate sweep (default 1.0)
  SEED            RNG seed for reproducibility              (default 0 = random)
  GT_LOG          server-side ground truth path  (default /labels/server_gt.csv)
"""

import json
import os
import random
import ssl
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SVC_NAME = os.environ.get("SVC_NAME", "svc-unknown")
CERT = f"/certs/{SVC_NAME}.crt"
KEY = f"/certs/{SVC_NAME}.key"
PORT = int(os.environ.get("PORT", "443"))
PROFILE_PATH = os.environ.get("PROFILE", "/profiles/default.json")
PROVIDER_STYLE = os.environ.get("PROVIDER_STYLE", "openai")
STREAM_MODE = os.environ.get("STREAM_MODE", "sse")
PAD_TO = int(os.environ.get("PAD_TO", "0"))
RATE_SCALE = float(os.environ.get("RATE_SCALE", "1.0"))
SEED = int(os.environ.get("SEED", "0"))
GT_LOG = os.environ.get("GT_LOG", "/labels/server_gt.csv")

_gt_lock = threading.Lock()


# --------------------------------------------------------------------------
# profile sampling
# --------------------------------------------------------------------------
class Profile:
    """Inverse-transform sampling from the empirical quantile tables."""

    def __init__(self, path):
        with open(path) as fh:
            self.p = json.load(fh)
        if not self.p.get("schema", "").startswith("shade-calibration/"):
            raise ValueError(f"{path}: not a SHADE calibration profile")
        self.rng = random.Random(SEED or None)
        self._q = {}
        for field in ("inter_token_delay_ms", "token_bytes", "ttft_ms",
                      "response_tokens"):
            block = self.p.get(field, {})
            q = block.get("quantiles")
            if not q:
                raise ValueError(f"{path}: '{field}' has no quantile table")
            self._q[field] = q

    def sample(self, field):
        q = self._q[field]
        u = self.rng.random()
        pos = u * (len(q) - 1)
        lo = int(pos)
        hi = min(lo + 1, len(q) - 1)
        f = pos - lo
        return q[lo] * (1 - f) + q[hi] * f

    def delay_s(self):
        return max(0.0, self.sample("inter_token_delay_ms") * RATE_SCALE / 1000.0)

    def ttft_s(self):
        return max(0.0, self.sample("ttft_ms") * RATE_SCALE / 1000.0)

    def token_len(self):
        return max(1, int(round(self.sample("token_bytes"))))

    def n_tokens(self):
        return max(1, int(round(self.sample("response_tokens"))))

    def label(self):
        s = self.p.get("source", {})
        return (f"{self.p.get('name')} [{s.get('model')}] "
                f"{self.p.get('derived', {}).get('median_tokens_per_sec')} tok/s median")


# --------------------------------------------------------------------------
# provider envelope formats -- these determine on-wire frame sizes
# --------------------------------------------------------------------------
def frame_openai(token, cid):
    payload = {"id": cid, "object": "chat.completion.chunk",
               "model": "gpt-4o-mini",
               "choices": [{"index": 0, "delta": {"content": token},
                            "finish_reason": None}]}
    return ("data: " + json.dumps(payload, separators=(",", ":")) + "\n\n").encode()


def frame_anthropic(token, cid):
    payload = {"type": "content_block_delta", "index": 0,
               "delta": {"type": "text_delta", "text": token}}
    return ("event: content_block_delta\ndata: "
            + json.dumps(payload, separators=(",", ":")) + "\n\n").encode()


def frame_ollama(token, cid):
    payload = {"model": "local", "response": token, "done": False}
    return (json.dumps(payload, separators=(",", ":")) + "\n").encode()


def frame_generic(token, cid):
    return ("data: " + json.dumps({"t": token}, separators=(",", ":")) + "\n\n").encode()


FRAMERS = {"openai": frame_openai, "anthropic": frame_anthropic,
           "ollama": frame_ollama, "generic": frame_generic}

TERMINATORS = {
    "openai": b"data: [DONE]\n\n",
    "anthropic": b"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
    "ollama": b'{"done":true}\n',
    "generic": b"data: [DONE]\n\n",
}


def make_token(n_bytes):
    """A token-like string of the requested byte length."""
    if n_bytes <= 1:
        return " "
    return " " + "x" * (n_bytes - 1)


BULK = b"x" * 64000
CHUNK64 = b"y" * 65536


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "shade-mock/0.2"
    profile = None

    def log_message(self, fmt, *args):
        sys.stdout.write("[%s] %s %s\n" % (SVC_NAME, self.client_address[0], fmt % args))
        sys.stdout.flush()

    # -- ground truth ------------------------------------------------------
    def _gt(self, rec):
        try:
            os.makedirs(os.path.dirname(GT_LOG), exist_ok=True)
            with _gt_lock, open(GT_LOG, "a") as fh:
                fh.write(",".join(str(rec.get(k, "")) for k in (
                    "ts", "svc", "provider_style", "stream_mode", "req_id",
                    "client_ip", "client_port", "path", "n_tokens",
                    "resp_bytes", "dur_ms")) + "\n")
        except Exception as e:
            sys.stderr.write(f"[{SVC_NAME}] gt log failed: {e}\n")

    def _send_body(self, body, ctype="text/html"):
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    # -- the calibrated generation path ------------------------------------
    def _generate(self):
        p = Handler.profile
        req_id = uuid.uuid4().hex[:12]
        t0 = time.perf_counter()

        n = self.headers.get("X-Shade-Tokens")
        n = int(n) if n else p.n_tokens()
        framer = FRAMERS.get(PROVIDER_STYLE, frame_generic)
        cid = "chatcmpl-" + req_id

        # prefill: the server is "thinking" -- no bytes on the wire at all.
        # This silent gap before a long small-packet train is itself a feature.
        time.sleep(p.ttft_s())

        sent = 0

        if STREAM_MODE == "none":
            # Evasion E2: buffer everything, reply once. The token-cadence
            # signature disappears; byte asymmetry and the prefill gap remain.
            body = "".join(make_token(p.token_len()) for _ in range(n))
            for _ in range(n - 1):
                time.sleep(p.delay_s())          # same wall-clock cost, no packets
            blob = json.dumps({"id": cid, "choices": [
                {"message": {"role": "assistant", "content": body}}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(blob)))
            self.end_headers()
            self.wfile.write(blob)
            sent = len(blob)
        else:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for i in range(n):
                frame = framer(make_token(p.token_len()), cid)
                if PAD_TO and len(frame) < PAD_TO:
                    # Evasion E3: uniform frame size. Padding rides inside the
                    # JSON so the frame stays parseable.
                    pad = PAD_TO - len(frame)
                    frame = framer(make_token(p.token_len() + pad), cid)
                self.wfile.write(b"%x\r\n" % len(frame) + frame + b"\r\n")
                self.wfile.flush()
                sent += len(frame)
                if i < n - 1:
                    time.sleep(p.delay_s())
            term = TERMINATORS.get(PROVIDER_STYLE, b"data: [DONE]\n\n")
            self.wfile.write(b"%x\r\n" % len(term) + term + b"\r\n")
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
            sent += len(term)

        self._gt({
            "ts": datetime.now(timezone.utc).isoformat(),
            "svc": SVC_NAME, "provider_style": PROVIDER_STYLE,
            "stream_mode": STREAM_MODE, "req_id": req_id,
            "client_ip": self.client_address[0],
            "client_port": self.client_address[1],
            "path": self.path, "n_tokens": n, "resp_bytes": sent,
            "dur_ms": round((time.perf_counter() - t0) * 1000, 2),
        })

    # -- benign confusers: these are the HARD NEGATIVES -------------------
    def _long_poll(self):
        """Messaging-style long poll: a long-lived flow carrying a trickle of
        small frames. This is the closest benign analogue to LLM streaming and
        the single most important negative class in the dataset. Without it a
        classifier can separate AI traffic on 'long duration + small packets'
        alone, which would be a trivial and unpublishable result."""
        dur = float(self.headers.get("X-Shade-Seconds", "45"))
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        rng = random.Random()
        end = time.perf_counter() + dur
        n = 0
        while time.perf_counter() < end:
            time.sleep(rng.uniform(2.0, 12.0))
            frame = json.dumps({"t": "presence", "n": n}).encode() + b"\n"
            self.wfile.write(b"%x\r\n" % len(frame) + frame + b"\r\n")
            self.wfile.flush()
            n += 1
        self.wfile.write(b"0\r\n\r\n")
        self.wfile.flush()

    def _video(self):
        """Progressive media: large chunks on a steady cadence. The other hard
        negative -- regular inter-packet timing, but at MTU-sized packets."""
        secs = float(self.headers.get("X-Shade-Seconds", "20"))
        interval = 0.5
        nchunks = max(1, int(secs / interval))
        self.send_response(200)
        self.send_header("Content-Type", "video/mp4")
        self.send_header("Content-Length", str(nchunks * len(CHUNK64)))
        self.end_headers()
        for _ in range(nchunks):
            self.wfile.write(CHUNK64)
            self.wfile.flush()
            time.sleep(interval)

    def do_GET(self):
        if self.path.startswith("/chat/poll"):
            return self._long_poll()
        if self.path.startswith("/stream/video"):
            return self._video()
        if self.path.startswith("/mail/poll"):
            return self._send_body(b'{"messages":[]}' + b" " * 2048,
                                   "application/json")
        if self.path.startswith("/health"):
            self._send_body(b"ok", "text/plain")
        elif self.path.startswith("/profile"):
            self._send_body(json.dumps({
                "svc": SVC_NAME, "profile": Handler.profile.p.get("name"),
                "model": Handler.profile.p.get("source", {}).get("model"),
                "provider_style": PROVIDER_STYLE, "stream_mode": STREAM_MODE,
                "rate_scale": RATE_SCALE, "pad_to": PAD_TO,
            }).encode(), "application/json")
        elif self.path.startswith("/bulk") or self.path.startswith("/resolve"):
            self._send_body(BULK, "application/octet-stream")
        else:
            self._send_body(b"<html><body><h1>" + SVC_NAME.encode()
                            + b"</h1></body></html>")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length:
            self.rfile.read(length)
        if self.path.startswith("/sync/upload"):
            return self._send_body(b'{"stored":true}', "application/json")
        if any(k in self.path for k in ("/v1/", "/messages", "/chat/completions",
                                        "/api/generate")):
            self._generate()
        else:
            self._send_body(b'{"ok":true}', "application/json")


def main():
    for path in (CERT, KEY):
        if not os.path.exists(path):
            sys.exit(f"FATAL: missing {path} -- did the ca service run?")
    if not os.path.exists(PROFILE_PATH):
        sys.exit(f"FATAL: missing calibration profile {PROFILE_PATH}\n"
                 f"Run calibrate/collect_ollama.py then calibrate/fit_profile.py.\n"
                 f"The server refuses to start uncalibrated -- that is deliberate.")

    Handler.profile = Profile(PROFILE_PATH)

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=CERT, keyfile=KEY)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    httpd = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    print(f"[{SVC_NAME}] :{PORT} style={PROVIDER_STYLE} stream={STREAM_MODE} "
          f"pad={PAD_TO} rate_scale={RATE_SCALE}", flush=True)
    print(f"[{SVC_NAME}] profile: {Handler.profile.label()}", flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
