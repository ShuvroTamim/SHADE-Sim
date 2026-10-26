#!/usr/bin/env python3
"""
SHADE-Sim D3 -- collect real per-token timing from a local model.

Runs a set of workplace-realistic prompts against Ollama and records, for every
streamed token: arrival timestamp, inter-token delay, token text length in bytes.
Also records time-to-first-token (TTFT), which is prefill latency and behaves
completely differently from inter-token delay -- keeping them separate matters.

Runs on the HOST, not inside Docker. Ollama listens on 127.0.0.1:11434.

  python3 collect_ollama.py --model qwen2.5:0.5b --sessions 30
  python3 collect_ollama.py --model qwen2.5:0.5b --out raw/qwen0.5b.jsonl

Output: JSON Lines, one object per session. No dependencies beyond stdlib.
"""

import argparse
import json
import os
import platform
import random
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

# Prompts spanning the roles the Silic et al. survey flags as high-risk for
# shadow AI (HR, legal, marketing, engineering) plus generic productivity use.
# Prompt length affects prefill time, so keep the mix of lengths.
PROMPTS = [
    # short
    "Summarise this in one line: the sprint slipped by two days.",
    "Rewrite more politely: this deadline is impossible.",
    "Give me three subject lines for a product launch email.",
    "What does EBITDA stand for?",
    "Fix the grammar: their going to send the invoice tommorow.",
    # medium
    "Draft a short reply declining a meeting invitation because of a clash, "
    "offering two alternative times next week.",
    "Write a job advertisement for a junior data analyst, four sentences, "
    "emphasising training and mentoring.",
    "Explain to a non-technical manager why we need to upgrade the database "
    "before the end of the quarter.",
    "Turn these notes into a paragraph: customer unhappy, delivery late twice, "
    "wants discount, we offered 10 percent, they want 20.",
    "Write test cases for a login form that has an email field, a password "
    "field and a remember-me checkbox.",
    # long
    "Review the following clause and tell me what obligations it puts on us: "
    "The supplier shall maintain, for the duration of this agreement and for "
    "seven years following its termination, complete and accurate records of "
    "all transactions, and shall permit the customer or its nominated auditors "
    "to inspect those records upon fourteen days written notice, provided that "
    "such inspections occur no more than twice in any calendar year.",
    "Here is a candidate summary. Tell me whether the wording could be seen as "
    "biased and suggest neutral alternatives. The candidate is a young and "
    "energetic recent graduate, a real digital native, who would fit well with "
    "our youthful team culture and bring fresh energy to an ageing department.",
    "Write a 150 word internal announcement explaining that the company is "
    "introducing an approved AI assistant, that staff should stop using "
    "external chatbots for work content, and that a short training session "
    "will run next month. Keep the tone supportive rather than punitive.",
]


def now():
    return time.perf_counter()


def run_session(host, model, prompt, timeout, num_predict):
    """Stream one completion, returning per-token records."""
    body = json.dumps({
        "model": model,
        "prompt": prompt,
        "stream": True,
        "options": {"num_predict": num_predict},
    }).encode()

    req = urllib.request.Request(
        f"{host}/api/generate",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    t_start = now()
    tokens = []
    ttft_ms = None
    last = t_start
    meta = {}

    with urllib.request.urlopen(req, timeout=timeout) as resp:
        for raw in resp:
            if not raw.strip():
                continue
            t = now()
            try:
                obj = json.loads(raw.decode("utf-8"))
            except json.JSONDecodeError:
                continue

            if obj.get("done"):
                meta = {k: obj.get(k) for k in
                        ("eval_count", "eval_duration", "prompt_eval_count",
                         "prompt_eval_duration", "total_duration")}
                break

            piece = obj.get("response", "")
            if piece == "":
                continue

            if ttft_ms is None:
                ttft_ms = (t - t_start) * 1000.0
            else:
                tokens.append({
                    "dt_ms": round((t - last) * 1000.0, 4),
                    "bytes": len(piece.encode("utf-8")),
                })
            last = t

    return {
        "prompt_bytes": len(prompt.encode("utf-8")),
        "prompt_chars": len(prompt),
        "ttft_ms": round(ttft_ms, 4) if ttft_ms is not None else None,
        "n_tokens": len(tokens) + (1 if ttft_ms is not None else 0),
        "wall_ms": round((now() - t_start) * 1000.0, 4),
        "tokens": tokens,
        "ollama_meta": meta,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="qwen2.5:0.5b")
    ap.add_argument("--host", default="http://127.0.0.1:11434")
    ap.add_argument("--sessions", type=int, default=30)
    ap.add_argument("--num-predict", type=int, default=200,
                    help="cap tokens per response so collection is bounded")
    ap.add_argument("--timeout", type=int, default=180)
    ap.add_argument("--out", default=None)
    ap.add_argument("--seed", type=int, default=1337)
    args = ap.parse_args()

    random.seed(args.seed)
    out_path = args.out or f"raw/{args.model.replace(':', '_').replace('/', '_')}.jsonl"
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)

    # Reachability check with a clear message -- this is the #1 failure.
    try:
        with urllib.request.urlopen(f"{args.host}/api/tags", timeout=10) as r:
            tags = json.loads(r.read().decode())
        names = [m["name"] for m in tags.get("models", [])]
    except Exception as e:
        sys.exit(f"FATAL: cannot reach Ollama at {args.host} ({e})\n"
                 f"Start it with:  ollama serve\n"
                 f"Then:           ollama pull {args.model}")

    if args.model not in names:
        sys.exit(f"FATAL: model '{args.model}' not present. Available: {names}\n"
                 f"Pull it with:  ollama pull {args.model}")

    print(f"[collect] model={args.model} sessions={args.sessions} -> {out_path}")

    # WARMUP -- the first request loads weights into memory and its TTFT is
    # 10-100x normal. Including it would poison the prefill distribution.
    print("[collect] warmup (discarded)...", flush=True)
    try:
        run_session(args.host, args.model, "hello", args.timeout, 16)
    except Exception as e:
        sys.exit(f"FATAL: warmup failed: {e}")

    env = {
        "schema": "shade-raw/1",
        "collected_utc": datetime.now(timezone.utc).isoformat(),
        "model": args.model,
        "engine": "ollama",
        "num_predict": args.num_predict,
        "platform": platform.platform(),
        "processor": platform.processor() or platform.machine(),
        "python": platform.python_version(),
    }

    with open(out_path, "w") as fh:
        fh.write(json.dumps({"_meta": env}) + "\n")
        done = 0
        for i in range(args.sessions):
            prompt = PROMPTS[i % len(PROMPTS)]
            try:
                rec = run_session(args.host, args.model, prompt,
                                  args.timeout, args.num_predict)
            except Exception as e:
                print(f"[collect] session {i+1} failed: {e}", file=sys.stderr)
                continue
            rec["session"] = i
            fh.write(json.dumps(rec) + "\n")
            fh.flush()
            done += 1
            rate = rec["n_tokens"] / (rec["wall_ms"] / 1000.0) if rec["wall_ms"] else 0
            print(f"[collect] {i+1}/{args.sessions}  "
                  f"ttft={rec['ttft_ms']:.0f}ms  tokens={rec['n_tokens']}  "
                  f"{rate:.1f} tok/s", flush=True)
            time.sleep(random.uniform(0.5, 2.0))

    print(f"[collect] wrote {done} sessions to {out_path}")
    if done < args.sessions * 0.8:
        print("[collect] WARNING: many sessions failed; check Ollama stability")


if __name__ == "__main__":
    main()
