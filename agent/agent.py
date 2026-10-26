#!/usr/bin/env python3
"""
SHADE-Sim endpoint agent (D5-D6).

One agent runs inside each endpoint container and drives that employee's traffic
for the duration of a collection run.

Three modelling choices worth understanding before you change anything:

1. SESSION ARRIVALS ARE A NON-HOMOGENEOUS POISSON PROCESS.
   Sessions do not arrive on a fixed timer -- that would put a periodic artefact
   in every flow-level timing feature and a classifier would happily learn the
   generator's heartbeat instead of the traffic's behaviour. Arrivals are drawn
   from an exponential distribution whose rate varies with time of day, sampled
   by thinning.

2. THE VIRTUAL WORKDAY IS COMPRESSED.
   DAY_MINUTES real minutes represent one 8-hour workday, so a 4-hour run covers
   a full diurnal cycle including the morning ramp, the lunch dip and the
   afternoon peak. Report the compression factor in the paper; it changes
   absolute session rates but not the within-flow features the detectors use.

3. EVERY SESSION IS LABELLED AT THE FLOW LEVEL.
   Each request binds a known source port, so labels join to Zeek's conn.log
   exactly on (src_ip, src_port). Each endpoint owns a disjoint port range, which
   gives you a redundant check: a port outside an endpoint's range means the
   join is wrong.

Usage (normally launched by scripts/run_collection.sh):
  python3 /agent/agent.py --run-id r001 --duration 240 --emp-id emp-05
"""

import argparse
import csv
import json
import math
import os
import random
import signal
import socket
import sys
import threading
import time
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import client  # noqa: E402

RUNNING = True


def _stop(signum, frame):
    global RUNNING
    RUNNING = False
    print("[agent] stop requested, finishing current session", flush=True)


signal.signal(signal.SIGTERM, _stop)
signal.signal(signal.SIGINT, _stop)


# ---------------------------------------------------------------------------
# diurnal intensity: 0.0 at night, ramp from 09:00, lunch dip, afternoon peak
# ---------------------------------------------------------------------------
def diurnal(hour):
    if hour < 7.5 or hour >= 19.0:
        return 0.04                      # after-hours trickle, not zero
    if hour < 9.0:
        return 0.25 + 0.5 * (hour - 7.5) / 1.5
    if hour < 12.0:
        return 0.85 + 0.15 * math.sin((hour - 9.0) / 3.0 * math.pi)
    if hour < 13.5:
        return 0.45                      # lunch dip
    if hour < 16.5:
        return 1.0
    return max(0.15, 1.0 - (hour - 16.5) / 2.5)


def virtual_hour(elapsed_s, day_minutes):
    """Map elapsed real seconds onto a virtual workday clock 07:00-19:00."""
    frac = (elapsed_s / (day_minutes * 60.0)) % 1.0
    return 7.0 + frac * 12.0


# ---------------------------------------------------------------------------
# traffic classes
# ---------------------------------------------------------------------------
def cls_benign_web(ctx):
    ctx.do("benign-web", "page", "www.news.mock", "/")
    for _ in range(ctx.rng.randint(2, 6)):
        ctx.do("benign-web", "asset", "cdn.static.mock", "/bulk")
        ctx.sleep(ctx.rng.uniform(0.2, 1.5))


def cls_benign_saas(ctx):
    for _ in range(ctx.rng.randint(3, 8)):
        ctx.do("benign-saas", "sync", "saas.crm.mock", "/api/sync",
               method="POST", body=client.json_body({"sync": 1}))
        ctx.sleep(ctx.rng.uniform(1.5, 4.0))


def cls_benign_mail(ctx):
    for _ in range(ctx.rng.randint(2, 5)):
        ctx.do("benign-mail", "poll", "saas.crm.mock", "/mail/poll")
        ctx.sleep(ctx.rng.uniform(3.0, 10.0))


def cls_benign_filesync(ctx):
    ctx.do("benign-filesync", "upload", "saas.crm.mock", "/sync/upload",
           method="POST", body=b"f" * ctx.rng.choice([65536, 262144, 1048576]))
    ctx.sleep(ctx.rng.uniform(0.5, 2.0))
    ctx.do("benign-filesync", "download", "cdn.static.mock", "/bulk")


def cls_benign_video(ctx):
    """HARD NEGATIVE: regular inter-packet timing at MTU-sized packets."""
    secs = ctx.rng.choice([15, 20, 30])
    ctx.do("benign-video", "play", "cdn.static.mock", "/stream/video",
           headers={"X-Shade-Seconds": str(secs)})


def cls_benign_chat(ctx):
    """HARD NEGATIVE: long-lived flow carrying a trickle of small frames --
    the closest benign analogue to LLM streaming. If your classifier cannot
    separate this from shadow-ai-chat, you have learned nothing useful."""
    secs = ctx.rng.choice([30, 45, 60])
    ctx.do("benign-chat", "longpoll", "saas.crm.mock", "/chat/poll",
           headers={"X-Shade-Seconds": str(secs)})


def _ai_turns(ctx, cls, host, path):
    turns = ctx.rng.randint(1, 5)
    for i in range(turns):
        if ctx.deadline is not None and time.time() >= ctx.deadline:
            # Stop starting new turns once the run's overall deadline has
            # passed. Turns already completed above are already written and
            # flushed (ctx.do() does this immediately per call), so this only
            # prevents committing to further turns + think-time gaps that
            # could otherwise run arbitrarily long past the collection window.
            break
        ctx.do(cls, f"turn{i+1}", host, path, method="POST",
               body=client.json_body({"prompt": ctx.rng.choice(PROMPTS)}))
        if i < turns - 1:
            # think time: the user reads the answer and types the next prompt.
            # Lognormal, because a few pauses are very long and most are short.
            ctx.sleep(min(120.0, ctx.rng.lognormvariate(math.log(9.0), 0.8)))


def cls_sanctioned_ai(ctx):
    _ai_turns(ctx, "sanctioned-ai", "copilot.corp.local", "/v1/chat/completions")


def cls_shadow_ai_chat(ctx):
    """Under E1 and E4 the shadow-AI destination is redirected.

    E1 points at a benign-looking proxy host; E4 points at a local tunnel
    listener that aggregates everything onto one flow. Benign classes are
    NOT redirected: a real employee tunnels the thing that is blocked, not
    their whole working day, and redirecting everything would make the
    condition trivially separable on destination alone.

    The logical destination (used for the path and the HTTP Host header)
    stays api.openai.mock/api.anthropic.mock regardless of where the
    connection physically lands -- a real employee routing through a
    personal proxy or tunnel still targets the real API logically; only the
    network hop changes. Conflating the two made every E1 request return
    zero bytes to the client despite Zeek showing real bytes on the wire,
    because the upstream mock never recognised the proxy's own hostname in
    the Host header and had nothing valid to respond with."""
    host, path = ctx.rng.choice([
        ("api.openai.mock", "/v1/chat/completions"),
        ("api.anthropic.mock", "/v1/messages"),
    ])
    override = os.environ.get("AI_HOST", "").strip()
    if override:
        if ":" in override:
            h, p = override.rsplit(":", 1)
            ctx.ai_port = int(p)
            ctx.ai_connect_host = h
            ctx.ai_use_tls = False
        else:
            ctx.ai_connect_host = override
    _ai_turns(ctx, "shadow-ai-chat", host, path)


def cls_shadow_ai_bulk(ctx):
    for _ in range(ctx.rng.randint(4, 10)):
        ctx.do("shadow-ai-bulk", "weights", "huggingface.mock",
               "/resolve/model.bin")
        ctx.sleep(ctx.rng.uniform(0.1, 0.8))


CLASSES = {
    "benign-web": cls_benign_web,
    "benign-saas": cls_benign_saas,
    "benign-mail": cls_benign_mail,
    "benign-filesync": cls_benign_filesync,
    "benign-video": cls_benign_video,
    "benign-chat": cls_benign_chat,
    "sanctioned-ai": cls_sanctioned_ai,
    "shadow-ai-chat": cls_shadow_ai_chat,
    "shadow-ai-bulk": cls_shadow_ai_bulk,
}

PROMPTS = [
    "rewrite this customer email more politely",
    "summarise these meeting notes into action items",
    "draft a job advertisement for a junior analyst",
    "explain this contract clause in plain english",
    "write test cases for the login form",
    "turn these bullet points into a paragraph",
    "check this paragraph for bias",
    "suggest three subject lines for the launch email",
]


# Classes that are genuinely BACKGROUND on a real endpoint. A messaging
# long-poll, a video stream and a file sync do not stop a human from browsing,
# so running them on the scheduling thread is not merely slow, it is wrong:
# it models an employee who cannot open a web page while Teams is connected.
#
# Measured effect: benign-chat and benign-video are ~16-20% of sessions but
# consume ~30-43% of agent wall time. Backgrounding them raises throughput and
# makes the endpoint behave more like a real one.
#
# Foreground classes stay strictly sequential, because one human does do one
# thing at a time.
BACKGROUND = {"benign-chat", "benign-video", "benign-filesync"}


# ---------------------------------------------------------------------------
class Ctx:
    """Shared agent state.

    Thread safety: background classes run on their own threads (see
    BACKGROUND above), so port allocation and the label writer are both
    locked. Without the lock two threads can be handed the same source port,
    which silently breaks the (src_ip, src_port) join -- the exact failure the
    labelling scheme exists to prevent.
    """

    def __init__(self, args, persona, ports, ca_file, writer, fh, deadline=None):
        self.args = args
        self.persona = persona
        self.ports = ports
        self.ca = ca_file
        self.writer = writer
        self.fh = fh
        self.rng = random.Random(args.seed)
        self.src_ip = _my_ip()
        self.lock = threading.Lock()
        self.bg_sem = threading.Semaphore(
            max(1, int(os.environ.get("MAX_BACKGROUND", "3"))))
        self.n = 0
        # Overall run deadline (epoch seconds). _ai_turns checks this between
        # turns so a multi-turn conversation starting near the end of the run
        # doesn't compound several turns' worth of think-time (up to 120s
        # each) well past the collection window -- caught this causing forced
        # agent kills in a real run, with the killed employee's entire
        # in-progress conversation (in one case, the only sanctioned-ai-
        # generating employee) lost completely.
        self.deadline = deadline
        self.ai_port = None
        self.ai_connect_host = None
        self.ai_use_tls = True
        self.condition = os.environ.get("EVASION", "E0")

    def sleep(self, s):
        end = time.time() + s
        while RUNNING and time.time() < end:
            time.sleep(min(0.5, end - time.time()))

    def do(self, cls, subclass, host, path, method="GET", body=None,
           headers=None):
        if not RUNNING:
            return
        with self.lock:
            sp = self.ports.next()
        t0 = datetime.now(timezone.utc)
        # Tunnelled AI traffic goes to a local listener, not 443.
        port = self.ai_port if (self.ai_port and cls == "shadow-ai-chat") else 443
        # Evasion (E1/E4) physically connects elsewhere but must still send
        # the real API's Host header -- otherwise the upstream mock doesn't
        # recognise the request and returns nothing usable, even though
        # bytes are genuinely exchanged on the wire (Zeek sees them; the
        # client-side HTTP parser doesn't, since it never gets a real
        # response). Real proxied/tunnelled traffic works the same way: the
        # physical hop changes, the logical request target does not.
        connect_host = (self.ai_connect_host
                        if (self.ai_connect_host and cls == "shadow-ai-chat")
                        else None)
        use_tls = not (cls == "shadow-ai-chat" and not self.ai_use_tls)
        # E4's custom tunnel multiplexing protocol relays real response
        # bytes correctly (confirmed: a full ~28KB multi-chunk stream came
        # through end to end in testing) but does not reliably propagate the
        # final end-of-stream frame back to the client's local connection,
        # so the client never sees a clean EOF. Rather than chase that
        # protocol-level bug further, a short inactivity timeout lets the
        # read loop complete naturally shortly after the real data finishes
        # arriving -- client.py already treats a timeout as a clean stream
        # end, not an error, so total/reads are still captured correctly.
        req_timeout = (15 if (cls == "shadow-ai-chat" and not self.ai_use_tls)
                      else client.DEFAULT_TIMEOUT)
        r = client.request(host, port, path, sp, method=method, body=body,
                           headers=headers, ca_file=self.ca,
                           connect_host=connect_host, use_tls=use_tls,
                           timeout=req_timeout)
        t1 = datetime.now(timezone.utc)
        with self.lock:
            self._write(cls, subclass, host, path, sp, r, t0, t1)
        if r.error:
            print(f"[agent] {cls}/{subclass} {host} sport={sp} ERROR {r.error}",
                  file=sys.stderr, flush=True)

    def _write(self, cls, subclass, host, path, sp, r, t0, t1):
        # connect_host records the ACTUAL physical destination a passive
        # sensor would observe (e.g. the proxy/tunnel address under E1/E4),
        # separate from `host`, which is the logical API destination used
        # for the HTTP Host header. B0's "sees the true destination"
        # advantage must read this field, not `host` -- otherwise E1's
        # destination redirection never reaches B0's evaluation at all,
        # since `host` deliberately stays api.openai.mock/anthropic.mock
        # for the request itself to work.
        connect_host = (self.ai_connect_host
                        if (self.ai_connect_host and cls == "shadow-ai-chat")
                        else "")
        self.writer.writerow([
            self.args.run_id, self.condition,
            self.args.emp_id, self.persona["role"],
            self.persona["name"], cls, subclass, host, connect_host, path,
            self.src_ip, sp,
            t0.isoformat(), t1.isoformat(),
            r.status, r.bytes_up, r.bytes_down, r.n_reads, r.mean_read,
            r.ttfb_ms, r.duration_ms,
            os.environ.get("STREAM_MODE", "sse"),
            os.environ.get("PAD_TO", "0"),
            os.environ.get("RATE_SCALE", "1.0"),
            os.environ.get("PROFILE_NAME", "default"),
            self.args.intensity,
            r.error,
        ])
        self.fh.flush()
        self.n += 1


def _my_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("172.29.0.10", 1))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        try:
            return socket.gethostbyname(socket.gethostname())
        except Exception:
            return "unknown"


HEADER = ["run_id", "condition", "emp_id", "role", "persona", "class", "subclass",
          "host", "connect_host", "path", "src_ip", "src_port", "ts_start", "ts_end",
          "status", "bytes_up", "bytes_down", "n_reads", "mean_read",
          "ttfb_ms", "duration_ms", "stream_mode", "pad_to", "rate_scale",
          "profile_name", "intensity", "error"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--emp-id", default=os.environ.get("EMP_ID", "unknown"))
    ap.add_argument("--persona", default=os.environ.get("PERSONA", "benign"))
    ap.add_argument("--duration", type=float, default=60,
                    help="run length in real minutes")
    ap.add_argument("--day-minutes", type=float,
                    default=float(os.environ.get("DAY_MINUTES", "240")),
                    help="real minutes representing one virtual workday")
    ap.add_argument("--personas", default="/agent/personas.json")
    ap.add_argument("--labels-dir", default="/labels")
    ap.add_argument("--ca", default="/certs/rootCA.pem")
    ap.add_argument("--intensity", type=float,
                    default=float(os.environ.get("INTENSITY", "1.0")),
                    help="multiplies sessions_per_hour. Use >1 to compress a "
                         "long workday into a short run, or ~20 for a smoke "
                         "test. Record it in the manifest: it changes session "
                         "density but not within-flow behaviour.")
    ap.add_argument("--seed", type=int, default=None)
    ap.add_argument("--threaded-background", action="store_true",
                    default=os.environ.get("THREADED_BACKGROUND", "") == "1",
                    help="run benign-chat, benign-video and benign-filesync on "
                         "separate threads. More faithful to a real endpoint, "
                         "and removes them from the scheduling bottleneck.")
    args = ap.parse_args()

    with open(args.personas) as fh:
        personas = json.load(fh)
    persona = personas["personas"].get(args.persona)
    if persona is None:
        sys.exit(f"FATAL: persona '{args.persona}' not in {args.personas}. "
                 f"Known: {list(personas['personas'])}")

    # Deterministic per (run, endpoint): reruns of the same run_id reproduce
    # the same sequence, different endpoints stay independent.
    if args.seed is None:
        args.seed = abs(hash(f"{args.run_id}|{args.emp_id}")) % (2 ** 31)

    idx = int("".join(c for c in args.emp_id if c.isdigit()) or "0")
    # Block size reduced from 2000 to 1000 -- with 2000-port blocks starting
    # at 20000, employee ranges exceed the valid 0-65535 TCP port space once
    # idx reaches ~22 (confirmed via a real OverflowError at idx=23, port
    # 66000, when testing a 24-endpoint scale-up). Max observed usage from a
    # real 4-hour run was ~217 ports/employee, so 1000 still gives ~4.6x
    # margin while supporting up to ~44 employees.
    lo = 20000 + idx * 1000
    ports = PortAllocator = client.PortAllocator(lo, lo + 999)

    os.makedirs(args.labels_dir, exist_ok=True)
    path = os.path.join(args.labels_dir, f"sessions_{args.run_id}_{args.emp_id}.csv")
    fh = open(path, "w", newline="")
    w = csv.writer(fh)
    w.writerow(HEADER)

    t_start = time.time()
    t_end = t_start + args.duration * 60.0

    ctx = Ctx(args, persona, ports, args.ca if os.path.exists(args.ca) else None,
              w, fh, deadline=t_end)

    weights = persona["class_weights"]
    names = list(weights)
    wts = [weights[n] for n in names]
    base_rate = persona["sessions_per_hour"] * args.intensity   # at diurnal == 1.0
    lam_max = base_rate / 3600.0

    print(f"[agent] {args.emp_id} persona={args.persona} role={persona['role']} "
          f"seed={args.seed} ports={lo}-{lo+999} "
          f"rate={base_rate:.1f}/h (x{args.intensity}) "
          f"bg={'threaded' if args.threaded_background else 'inline'} "
          f"duration={args.duration}min "
          f"day={args.day_minutes}min -> {path}", flush=True)

    sessions = 0
    bg_threads = []

    while RUNNING and time.time() < t_end:
        # thinning: propose at the maximum rate, accept in proportion to the
        # current diurnal intensity
        gap = ctx.rng.expovariate(lam_max)
        ctx.sleep(gap)
        if not RUNNING or time.time() >= t_end:
            break
        h = virtual_hour(time.time() - t_start, args.day_minutes)
        if ctx.rng.random() > diurnal(h):
            continue
        cls = ctx.rng.choices(names, weights=wts, k=1)[0]
        fn = CLASSES.get(cls)
        if fn is None:
            continue
        sessions += 1
        bg = args.threaded_background and cls in BACKGROUND
        print(f"[agent] {args.emp_id} t={h:5.2f}h session {sessions}: {cls}"
              + ("  [bg]" if bg else ""), flush=True)
        if bg:
            def _run(fn=fn, cls=cls):
                # Bounded: an unbounded pool would let a slow long-poll class
                # accumulate threads until the container runs out of them.
                with ctx.bg_sem:
                    try:
                        fn(ctx)
                    except Exception as e:
                        print(f"[agent] bg class {cls} raised {e}",
                              file=sys.stderr, flush=True)
            t = threading.Thread(target=_run, daemon=True)
            t.start()
            bg_threads.append(t)
        else:
            try:
                fn(ctx)
            except Exception as e:
                print(f"[agent] class {cls} raised {e}", file=sys.stderr,
                      flush=True)

    # Let background sessions finish before closing the label file, or their
    # rows are lost and the join rate drops for exactly those classes.
    alive = [t for t in bg_threads if t.is_alive()]
    if alive:
        print(f"[agent] {args.emp_id} waiting for {len(alive)} background "
              f"session(s)", flush=True)
        for t in alive:
            t.join(timeout=90)

    fh.close()
    print(f"[agent] {args.emp_id} done: {sessions} sessions, {ctx.n} flows -> {path}",
          flush=True)


if __name__ == "__main__":
    main()
