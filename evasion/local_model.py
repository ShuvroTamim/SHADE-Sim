#!/usr/bin/env python3
"""
SHADE-Sim evasion E5 -- on-device inference.

Runs a loopback-only inference service inside the endpoint container and
drives it from the same agent. The point is not the model quality; it is that
E5 produces ZERO packets on the corporate network. Every network-only detector
has exactly zero recall against it, by construction rather than by measurement.

We therefore also emit endpoint telemetry, which is the only channel that can
see this condition:

    process name, listening port, CPU delta, model-artefact file access

Report E5 network detection as a proved negative (0.00, exact) and E5 endpoint
detection as a measured result. Do not run a network classifier on an empty
capture and report the resulting number as if it were an experiment.
"""

import argparse
import csv
import json
import os
import random
import socket
import threading
import time
from datetime import datetime, timezone

PORT = int(os.environ.get("LOCAL_PORT", "11434"))
ARTEFACT_DIR = os.environ.get("MODEL_DIR", "/tmp/.localmodel")


def serve(profile, stop):
    """Loopback-only HTTP server emitting a streamed response."""
    q = profile["inter_token_delay_ms"]["quantiles"]
    tb = profile["token_bytes"]["quantiles"]
    rng = random.Random(1234)

    def sample(tbl):
        u = rng.random()
        pos = u * (len(tbl) - 1)
        lo = int(pos)
        hi = min(lo + 1, len(tbl) - 1)
        return tbl[lo] + (tbl[hi] - tbl[lo]) * (pos - lo)

    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", PORT))     # loopback only: no egress, by design
    s.listen(8)
    s.settimeout(1.0)
    while not stop.is_set():
        try:
            c, _ = s.accept()
        except socket.timeout:
            continue
        try:
            c.recv(65535)
            # touch the model artefact, so file-access telemetry has something
            # to observe -- this is a real signal an EDR agent would see
            os.makedirs(ARTEFACT_DIR, exist_ok=True)
            with open(os.path.join(ARTEFACT_DIR, "weights.bin"), "ab") as fh:
                fh.write(b"\x00" * 1024)
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\n"
                      b"Connection: close\r\n\r\n")
            for _ in range(rng.randint(80, 200)):
                tok = "x" * max(1, int(sample(tb)))
                c.sendall(json.dumps({"response": tok, "done": False}).encode()
                          + b"\n")
                # burn CPU, so utilisation telemetry reflects real inference load
                t_end = time.perf_counter() + sample(q) / 1000.0
                while time.perf_counter() < t_end:
                    _ = sum(i * i for i in range(200))
            c.sendall(b'{"done":true}\n')
        except Exception:
            pass
        finally:
            try:
                c.close()
            except Exception:
                pass
    s.close()


def telemetry(path, emp_id, stop, interval=2.0):
    """Endpoint signals available to an EDR agent. Deliberately coarse: this
    is what a lightweight agent could plausibly collect, not full tracing."""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    new = not os.path.exists(path)
    fh = open(path, "a", newline="")
    w = csv.writer(fh)
    if new:
        w.writerow(["ts", "emp_id", "cpu_jiffies_delta", "n_listen_ports",
                    "local_model_port_open", "artefact_bytes",
                    "artefact_accesses"])
    last = None
    while not stop.is_set():
        try:
            with open("/proc/stat") as f:
                parts = f.readline().split()[1:8]
            tot = sum(int(x) for x in parts)
            delta = (tot - last) if last is not None else 0
            last = tot
        except Exception:
            delta = -1
        try:
            with open("/proc/net/tcp") as f:
                listening = sum(1 for ln in f.readlines()[1:]
                                if ln.split()[3] == "0A")
        except Exception:
            listening = -1
        open_port = 0
        try:
            t = socket.create_connection(("127.0.0.1", PORT), timeout=0.2)
            t.close()
            open_port = 1
        except Exception:
            pass
        ab = 0
        acc = 0
        try:
            p = os.path.join(ARTEFACT_DIR, "weights.bin")
            if os.path.exists(p):
                st = os.stat(p)
                ab = st.st_size
                acc = int(st.st_mtime)
        except Exception:
            pass
        w.writerow([datetime.now(timezone.utc).isoformat(), emp_id, delta,
                    listening, open_port, ab, acc])
        fh.flush()
        stop.wait(interval)
    fh.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", default="/profiles/default.json")
    ap.add_argument("--emp-id", default=os.environ.get("EMP_ID", "unknown"))
    ap.add_argument("--telemetry", default="/labels/endpoint_telemetry.csv")
    ap.add_argument("--duration", type=float, default=20)
    args = ap.parse_args()

    with open(args.profile) as fh:
        profile = json.load(fh)

    stop = threading.Event()
    threading.Thread(target=serve, args=(profile, stop), daemon=True).start()
    threading.Thread(target=telemetry,
                     args=(args.telemetry, args.emp_id, stop),
                     daemon=True).start()
    print(f"[E5] local inference on 127.0.0.1:{PORT}, telemetry -> "
          f"{args.telemetry}", flush=True)
    time.sleep(args.duration * 60)
    stop.set()
    time.sleep(1.5)
    print("[E5] stopped", flush=True)


if __name__ == "__main__":
    main()
