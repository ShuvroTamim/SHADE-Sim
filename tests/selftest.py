#!/usr/bin/env python3
"""
SHADE-Sim self-test.

Verifies the testbed's LOGIC and PIPELINE without needing Docker running. Run
it any time; run it before every collection; run it after any edit.

What it checks:
  1  repository structure          all expected files present
  2  compose validity              services, unique IPs, no port clashes
  3  certificate coverage          every TLS host has a cert issued
  4  DNS coverage                  every host resolves
  5  persona sanity                weights, hard negatives, class coverage
  6  port range disjointness       the label join depends on this
  7  pcap reader                   round-trips a synthetic capture
  8  feature extractor             correct count, no leakage, determinism
  9  hypothesis check              token-train separates generative classes
 10  label join                    exact join, gate logic, error branches
 11  dataset builder               grouped splits, integrity checks fire
 12  model pipeline                all four detectors train and predict
 13  metric correctness            FPR@TPR verified against a known case

Exit code 0 means the pipeline is sound. It does NOT mean your data is good --
only that the machinery processing it is behaving.

  python3 tests/selftest.py            # all checks
  python3 tests/selftest.py --quick    # skip the model pipeline
"""

import argparse
import csv
import json
import math
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "features"))
sys.path.insert(0, os.path.join(ROOT, "models"))

PASS = FAIL = WARN = 0
FAILURES = []


def ok(msg):
    global PASS
    PASS += 1
    print(f"  \033[32mPASS\033[0m  {msg}")


def bad(msg):
    global FAIL
    FAIL += 1
    FAILURES.append(msg)
    print(f"  \033[31mFAIL\033[0m  {msg}")


def warn(msg):
    global WARN
    WARN += 1
    print(f"  \033[33mWARN\033[0m  {msg}")


def section(n, title):
    print(f"\n\033[1m[{n}] {title}\033[0m")


# ---------------------------------------------------------------------------
def check_structure():
    section(1, "repository structure")
    expected = [
        "docker-compose.yml", "Makefile", ".env",
        "ca/gen-certs.sh", "dns/Corefile",
        "gateway/entrypoint.sh", "gateway/capture.sh",
        "zeek/entrypoint.sh", "zeek/local.zeek",
        "mock/server.py", "endpoint/entrypoint.sh",
        "agent/agent.py", "agent/client.py", "agent/personas.json",
        "calibrate/collect_ollama.py", "calibrate/fit_profile.py",
        "calibrate/validate_emulation.py",
        "features/pcap_reader.py", "features/extract_features.py",
        "features/build_dataset.py",
        "evasion/proxy.py", "evasion/tunnel.py", "evasion/local_model.py",
        "scripts/verify.sh", "scripts/join_labels.py",
        "scripts/run_collection.sh", "scripts/gen_endpoints.py",
        "scripts/soak_test.sh", "scripts/run_evasion_sweep.sh",
        "models/data.py", "models/detectors.py", "models/evaluate.py",
    ]
    missing = [f for f in expected if not os.path.exists(os.path.join(ROOT, f))]
    if missing:
        bad(f"missing files: {missing}")
    else:
        ok(f"all {len(expected)} expected files present")

    for f in ["ca/gen-certs.sh", "scripts/verify.sh", "gateway/capture.sh",
              "scripts/run_collection.sh"]:
        p = os.path.join(ROOT, f)
        if os.path.exists(p) and not os.access(p, os.X_OK):
            warn(f"{f} is not executable (chmod +x)")


def check_compose():
    section(2, "docker-compose validity")
    try:
        import yaml
    except ImportError:
        warn("pyyaml not installed; skipping compose checks")
        return
    with open(os.path.join(ROOT, "docker-compose.yml")) as fh:
        d = yaml.safe_load(fh)
    svcs = d.get("services", {})
    ok(f"YAML parses, {len(svcs)} services")

    emps = {k: v for k, v in svcs.items() if k.startswith("emp-")}
    if not emps:
        bad("no endpoint services")
        return
    ips = []
    for k, v in emps.items():
        try:
            ips.append(v["networks"]["corp"]["ipv4_address"])
        except (KeyError, TypeError):
            bad(f"{k} has no corp IP")
    if len(ips) != len(set(ips)):
        bad(f"duplicate endpoint IPs: {len(ips)-len(set(ips))} collisions")
    else:
        ok(f"{len(emps)} endpoints, all IPs unique")

    all_ips = []
    for k, v in svcs.items():
        nets = v.get("networks") or {}
        if isinstance(nets, dict):
            for n, cfg in nets.items():
                if isinstance(cfg, dict) and "ipv4_address" in cfg:
                    all_ips.append((cfg["ipv4_address"], k))
    seen = {}
    clash = False
    for ip, name in all_ips:
        if ip in seen:
            bad(f"IP {ip} used by both {seen[ip]} and {name}")
            clash = True
        seen[ip] = name
    if not clash:
        ok(f"{len(all_ips)} static IPs across all services, no collisions")

    for net in ("corp", "inet"):
        if not d.get("networks", {}).get(net, {}).get("internal"):
            bad(f"network '{net}' is not internal:true -- the testbed could "
                f"reach the real internet")
    else:
        ok("both networks are internal (air-gapped)")

    if svcs.get("zeek", {}).get("network_mode") != "service:gw":
        bad("zeek is not sharing the gateway network namespace")
    else:
        ok("zeek shares the gateway namespace")


def check_certs_and_dns():
    section(3, "certificate and DNS coverage")
    ca = open(os.path.join(ROOT, "ca/gen-certs.sh")).read()
    corefile = open(os.path.join(ROOT, "dns/Corefile")).read()

    cert_hosts = set()
    in_block = False
    for line in ca.splitlines():
        if line.startswith("SERVICES="):
            in_block = True
            continue
        if in_block:
            if line.strip() == '"':
                break
            if ":" in line:
                for h in line.split(":", 1)[1].split(","):
                    if h.strip():
                        cert_hosts.add(h.strip())
    ok(f"CA issues certs for {len(cert_hosts)} hostnames")

    dns_hosts = set()
    for line in corefile.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0].count(".") == 3:
            dns_hosts.add(parts[1])

    missing_dns = cert_hosts - dns_hosts
    if missing_dns:
        bad(f"hosts with certs but no DNS: {sorted(missing_dns)}")
    else:
        ok("every certificate hostname resolves in DNS")

    missing_cert = dns_hosts - cert_hosts
    if missing_cert:
        warn(f"hosts in DNS with no cert: {sorted(missing_cert)}")


def check_personas():
    section(4, "persona definitions")
    p = os.path.join(ROOT, "agent/personas.json")
    with open(p) as fh:
        cfg = json.load(fh)
    personas = cfg["personas"]
    ok(f"{len(personas)} personas defined")

    all_classes = set()
    for name, pr in personas.items():
        for k in ("role", "sessions_per_hour", "class_weights"):
            if k not in pr:
                bad(f"persona '{name}' missing '{k}'")
        w = pr.get("class_weights", {})
        if any(v < 0 for v in w.values()):
            bad(f"persona '{name}' has a negative weight")
        if sum(w.values()) <= 0:
            bad(f"persona '{name}' has zero total weight")
        all_classes |= set(w)

    # Hard negatives must exist in every persona: without them the classifier
    # separates AI on 'long flow, small packets' alone.
    for hard in ("benign-chat", "benign-video"):
        missing = [n for n, pr in personas.items()
                   if hard not in pr.get("class_weights", {})]
        if missing:
            bad(f"hard negative '{hard}' missing from personas: {missing}")
    if not [1 for hard in ("benign-chat", "benign-video")
            for n, pr in personas.items()
            if hard not in pr.get("class_weights", {})]:
        ok("both hard negatives present in every persona")

    for needed in ("sanctioned-ai", "shadow-ai-chat", "shadow-ai-bulk"):
        if needed not in all_classes:
            bad(f"no persona generates '{needed}'")
    ok(f"{len(all_classes)} distinct traffic classes across personas")

    # Every class needs at least 2 personas or a grouped split cannot place it
    # in both train and test.
    for cls in all_classes:
        n = sum(1 for pr in personas.values()
                if pr.get("class_weights", {}).get(cls, 0) > 0)
        if n < 2:
            warn(f"class '{cls}' generated by only {n} persona -- a grouped "
                 f"split may not place it in both train and test")


def check_port_ranges():
    section(5, "source port range disjointness")
    agent = open(os.path.join(ROOT, "agent/agent.py")).read()
    if "20000 + idx * 1000" not in agent:
        warn("port range formula changed; verify join_labels.py matches")
    join = open(os.path.join(ROOT, "scripts/join_labels.py")).read()
    if "20000 + idx * 1000" not in join:
        bad("agent.py and join_labels.py disagree on the port range formula -- "
            "the range check will produce false alarms")
    else:
        ok("agent and join script agree on port ranges")

    ranges = [(20000 + i * 1000, 20000 + i * 1000 + 999) for i in range(1, 45)]
    overlap = any(ranges[i][1] >= ranges[i + 1][0]
                  for i in range(len(ranges) - 1))
    if overlap:
        bad("endpoint port ranges overlap")
    else:
        ok(f"16 endpoints span {ranges[0][0]}-{ranges[-1][1]}, disjoint")
    if ranges[-1][1] > 65535:
        bad("port range exceeds 65535")


# ---------------------------------------------------------------------------
def make_fixture(tmp, seed=5, n_endpoints=6):
    """Build a synthetic pcap + labels with realistic per-class structure."""
    random.seed(seed)
    recs = []

    def frame(src, dst, sp, dp, pl, flags=0x18):
        pl = int(round(max(0, pl)))
        ip4 = lambda s: bytes(int(x) for x in s.split("."))
        tcp = struct.pack(">HHIIBBHHH", sp, dp, 1, 1, (5 << 4), flags,
                          65535, 0, 0)
        tot = 20 + len(tcp) + pl
        ip = (struct.pack(">BBHHHBBH", 0x45, 0, tot, 0, 0x4000, 64, 6, 0)
              + ip4(src) + ip4(dst))
        return b"\xaa" * 6 + b"\xbb" * 6 + struct.pack(">H", 0x0800) + ip + tcp \
            + b"\x00" * pl

    SRV = {"shadow-ai-chat": "172.29.0.10", "sanctioned-ai": "172.29.0.30",
           "benign-web": "172.29.0.20", "benign-video": "172.29.0.20",
           "benign-chat": "172.29.0.21", "shadow-ai-bulk": "172.29.0.12",
           "benign-saas": "172.29.0.21"}
    HOST = {"shadow-ai-chat": "api.openai.mock",
            "sanctioned-ai": "copilot.corp.local",
            "benign-web": "www.news.mock", "benign-video": "cdn.static.mock",
            "benign-chat": "saas.crm.mock",
            "shadow-ai-bulk": "huggingface.mock",
            "benign-saas": "saas.crm.mock"}

    def flow(cls, t, cl, port):
        srv = SRV[cls]
        recs.append((t, frame(cl, srv, port, 443, 0, 0x02))); t += 0.0005
        recs.append((t, frame(srv, cl, 443, port, 0, 0x12))); t += 0.0005
        recs.append((t, frame(cl, srv, port, 443, 0, 0x10))); t += 0.001
        recs.append((t, frame(cl, srv, port, 443, 517))); t += 0.002
        recs.append((t, frame(srv, cl, 443, port, 1400))); t += 0.003
        if cls in ("shadow-ai-chat", "sanctioned-ai"):
            recs.append((t, frame(cl, srv, port, 443, 220)))
            t += random.lognormvariate(math.log(0.21), 0.35)
            for _ in range(random.randint(80, 160)):
                recs.append((t, frame(srv, cl, 443, port,
                                      max(20, random.gauss(165, 12)))))
                t += (random.lognormvariate(math.log(0.018), 0.25)
                      if random.random() < 0.85
                      else random.lognormvariate(math.log(0.055), 0.4))
        elif cls in ("benign-web", "shadow-ai-bulk"):
            recs.append((t, frame(cl, srv, port, 443, 120))); t += 0.004
            for _ in range(45):
                recs.append((t, frame(srv, cl, 443, port, 1448)))
                t += random.uniform(0.0002, 0.0009)
        elif cls == "benign-video":
            recs.append((t, frame(cl, srv, port, 443, 130))); t += 0.01
            for i in range(300):
                recs.append((t, frame(srv, cl, 443, port, 1448)))
                t += 0.0005 if i % 45 else 0.5
        elif cls == "benign-chat":
            recs.append((t, frame(cl, srv, port, 443, 140))); t += 0.02
            for _ in range(10):
                recs.append((t, frame(srv, cl, 443, port,
                                      max(20, random.gauss(48, 8)))))
                t += random.uniform(2, 12)
        elif cls == "benign-saas":
            recs.append((t, frame(cl, srv, port, 443, 90))); t += 0.005
            for _ in range(3):
                recs.append((t, frame(srv, cl, 443, port, 160)))
                t += random.uniform(0.002, 0.01)
        recs.append((t, frame(cl, srv, port, 443, 0, 0x11)))
        return t

    HDR = ["run_id", "condition", "emp_id", "role", "persona", "class",
           "subclass", "host", "path", "src_ip", "src_port", "ts_start",
           "ts_end", "status", "bytes_up", "bytes_down", "n_reads",
           "mean_read", "ttfb_ms", "duration_ms", "stream_mode", "pad_to",
           "rate_scale", "profile_name", "intensity", "error"]
    labdir = os.path.join(tmp, "labels")
    os.makedirs(labdir, exist_ok=True)
    writers, files = {}, {}
    for i in range(1, n_endpoints + 1):
        e = f"emp-{i:02d}"
        f = open(os.path.join(labdir, f"sessions_t900_{e}.csv"), "w",
                 newline="")
        w = csv.DictWriter(f, fieldnames=HDR)
        w.writeheader()
        writers[e], files[e] = w, f

    plan = (["shadow-ai-chat"] * 6 + ["sanctioned-ai"] * 6 +
            ["benign-web"] * 6 + ["benign-chat"] * 5 +
            ["benign-video"] * 3 + ["shadow-ai-bulk"] * 4 +
            ["benign-saas"] * 6)
    ts = 1786000000.0
    ports = {i: 20000 + i * 1000 for i in range(1, n_endpoints + 1)}
    total = 0
    for rep in range(3):
        random.shuffle(plan)
        for cls in plan:
            i = random.randint(1, n_endpoints)
            e = f"emp-{i:02d}"
            cl = f"172.28.0.{100+i}"
            p = ports[i]
            ports[i] += 1
            ts = flow(cls, ts, cl, p) + random.uniform(0.2, 1.5)
            writers[e].writerow({
                "run_id": "t900", "condition": "E0", "emp_id": e,
                "role": "r", "persona": "p", "class": cls, "subclass": "s",
                "host": HOST[cls], "path": "/", "src_ip": cl, "src_port": p,
                "ts_start": "", "ts_end": "", "status": 200, "bytes_up": 300,
                "bytes_down": 0, "n_reads": 0, "mean_read": 0, "ttfb_ms": 0,
                "duration_ms": 0, "stream_mode": "sse", "pad_to": "0",
                "rate_scale": "1.0", "profile_name": "default",
                "intensity": 1.0, "error": ""})
            total += 1
    for f in files.values():
        f.close()

    recs.sort(key=lambda r: r[0])
    pcap = os.path.join(tmp, "t900.pcap")
    with open(pcap, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for t, fr in recs:
            fh.write(struct.pack("<IIII", int(t), int(round((t % 1) * 1e6)),
                                 len(fr), len(fr)) + fr)
    return pcap, labdir, total, len(recs)


def check_pipeline(tmp, quick=False):
    section(6, "pcap reader")
    pcap, labdir, n_flows, n_pkts = make_fixture(tmp)
    print(f"        fixture: {n_pkts} packets, {n_flows} flows, 6 endpoints")

    from pcap_reader import flows_from_pcap
    flows = flows_from_pcap(pcap)
    if len(flows) != n_flows:
        bad(f"reader found {len(flows)} flows, expected {n_flows}")
    else:
        ok(f"reader recovered all {len(flows)} flows")
    if all(f["saw_syn"] for f in flows):
        ok("client/server orientation resolved for every flow")
    else:
        bad(f"{sum(1 for f in flows if not f['saw_syn'])} flows without SYN")
    if all(f["server_port"] == 443 for f in flows):
        ok("server side correctly identified as :443 in all flows")
    else:
        bad("some flows have the client/server orientation reversed")

    section(7, "feature extractor")
    out1 = os.path.join(tmp, "feat", "t900.csv")
    r = subprocess.run(
        [sys.executable, os.path.join(ROOT, "features/extract_features.py"),
         "--pcap", pcap, "--labels", labdir, "--run", "t900", "--out", out1],
        capture_output=True, text=True)
    if r.returncode != 0:
        bad(f"extractor failed: {r.stderr[-400:]}")
        return None
    rows = list(csv.DictReader(open(out1)))
    ok(f"extracted {len(rows)} rows")

    meta = {"run_id", "condition", "emp_id", "role", "persona", "label",
            "subclass", "provider_host", "src_port", "prefix_packets"}
    feats = [c for c in rows[0] if c not in meta]
    if len(feats) < 60:
        bad(f"only {len(feats)} features; expected 100+")
    else:
        ok(f"{len(feats)} feature columns")

    forbidden = ["server_ip", "server_port", "dst_", "sni", "ja3", "ja4",
                 "client_ip", "timestamp"]
    leaked = [c for c in feats
              if any(f in c.lower() for f in forbidden)]
    if leaked:
        bad(f"LEAKAGE: forbidden feature columns present: {leaked}")
    else:
        ok("no destination or identity features present (leakage guard)")

    # Determinism: same input must give byte-identical output.
    out2 = os.path.join(tmp, "feat2", "t900.csv")
    subprocess.run(
        [sys.executable, os.path.join(ROOT, "features/extract_features.py"),
         "--pcap", pcap, "--labels", labdir, "--run", "t900", "--out", out2],
        capture_output=True, text=True)
    if open(out1).read() == open(out2).read():
        ok("extraction is deterministic (byte-identical on rerun)")
    else:
        bad("extraction is NOT deterministic -- results will not reproduce")

    # Prefix truncation, for the latency experiment.
    out3 = os.path.join(tmp, "feat3", "prefix_20.csv")
    r3 = subprocess.run(
        [sys.executable, os.path.join(ROOT, "features/extract_features.py"),
         "--pcap", pcap, "--labels", labdir, "--run", "t900",
         "--prefix-packets", "20", "--out", out3],
        capture_output=True, text=True)
    if r3.returncode == 0 and os.path.exists(out3):
        pr = list(csv.DictReader(open(out3)))
        full = {r["src_port"]: float(r["n_pkts"]) for r in rows}
        trunc = {r["src_port"]: float(r["n_pkts"]) for r in pr}
        viol = [k for k in trunc if trunc[k] > 20]
        if viol:
            bad(f"prefix truncation exceeded 20 packets on {len(viol)} flows")
        else:
            ok(f"prefix truncation caps flows at 20 packets ({len(pr)} rows)")
    else:
        bad("prefix truncation failed")

    section(8, "hypothesis check: token-train separation")
    import statistics
    agg = {}
    for r_ in rows:
        agg.setdefault(r_["label"], []).append(
            float(r_["token_train_longest"]))
    gen = ["shadow-ai-chat", "sanctioned-ai"]
    gen_means = [statistics.mean(agg[g]) for g in gen if g in agg]
    other = [statistics.mean(v) for k, v in agg.items() if k not in gen]
    for k in sorted(agg, key=lambda x: -statistics.mean(agg[x])):
        print(f"        {k:20s} mean={statistics.mean(agg[k]):8.1f}  "
              f"n={len(agg[k])}")
    if gen_means and min(gen_means) > 20 and (not other or max(other) < 5):
        ok(f"generative classes separate cleanly "
           f"(min gen {min(gen_means):.1f} vs max other "
           f"{max(other) if other else 0:.1f})")
    else:
        bad("token_train_longest does not separate generative classes -- "
            "check the gap/size bounds in token_train_score")

    section(9, "label join")
    # Build a Zeek conn.log from the fixture, with 3% deliberately dropped so
    # the join-rate branch is exercised rather than assumed.
    zdir = os.path.join(tmp, "zeek")
    os.makedirs(zdir, exist_ok=True)
    fields = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
              "proto", "service", "duration", "orig_bytes", "resp_bytes",
              "conn_state", "orig_pkts", "resp_pkts"]
    random.seed(99)
    dropped = 0
    with open(os.path.join(zdir, "conn.log"), "w") as fh:
        fh.write("#separator \\x09\n#fields\t" + "\t".join(fields) + "\n")
        for i, r_ in enumerate(rows):
            if random.random() < 0.03:
                dropped += 1
                continue
            fh.write("\t".join([
                f"{1786000000+i}.0", f"C{i:08d}",
                f"172.28.0.{100+int(r_['emp_id'].split('-')[1])}",
                str(r_["src_port"]), "172.29.0.10", "443", "tcp", "ssl",
                r_["duration_s"], r_["bytes_up"], r_["bytes_down"], "SF",
                r_["n_pkts_up"], r_["n_pkts_down"]]) + "\n")
    rj = subprocess.run(
        [sys.executable, os.path.join(ROOT, "scripts/join_labels.py"),
         "--labels", labdir, "--zeek", zdir, "--run", "t900",
         "--out", os.path.join(tmp, "joined.csv")],
        capture_output=True, text=True)
    txt = rj.stdout
    import re
    m = re.search(r"matched (\d+)/(\d+) = ([\d.]+)%", txt)
    if m:
        rate = float(m.group(3))
        expected = 100.0 * (1 - dropped / max(1, len(rows)))
        if abs(rate - expected) < 1.5:
            ok(f"join rate {rate:.1f}% matches the {dropped} deliberately "
               f"dropped flows")
        else:
            bad(f"join rate {rate:.1f}%, expected ~{expected:.1f}%")
    else:
        bad("could not parse join output")
    if "GATE: CLEARED" in txt or "GATE: NOT CLEARED" in txt:
        ok("join gate logic executes and reports a verdict")
    else:
        bad("join gate produced no verdict")
    if "conn.log" in txt or "Zeek connections" in txt:
        n = re.search(r"\[join\] (\d+) Zeek connections", txt)
        if n and int(n.group(1)) == len(rows) - dropped:
            ok(f"no double-counting: {n.group(1)} connections read once")
        elif n:
            bad(f"read {n.group(1)} connections, expected {len(rows)-dropped} "
                f"-- glob patterns may be overlapping")

    section(10, "dataset builder")
    dsdir = os.path.join(tmp, "ds")
    rb = subprocess.run(
        [sys.executable, os.path.join(ROOT, "features/build_dataset.py"),
         "--features", os.path.dirname(out1), "--out", dsdir,
         "--test-endpoints", "2", "--val-endpoints", "1", "--seed", "42"],
        capture_output=True, text=True)
    if rb.returncode != 0:
        bad(f"builder failed: {rb.stderr[-400:]}")
        return None
    dsp = os.path.join(dsdir, "shade-bench-v1.csv")
    if not os.path.exists(dsp):
        bad("dataset file not written")
        return None
    ok("dataset built")

    drows = list(csv.DictReader(open(dsp)))
    splits = {}
    for r_ in drows:
        splits.setdefault(r_["split"], set()).add(r_["emp_id"])
    overlap = (splits.get("train", set()) & splits.get("test", set())) | \
              (splits.get("train", set()) & splits.get("val", set()))
    if overlap:
        bad(f"ENDPOINT LEAKAGE: {overlap} appear in multiple splits")
    else:
        ok(f"splits are endpoint-disjoint "
           f"(train {len(splits.get('train',[]))}, "
           f"val {len(splits.get('val',[]))}, "
           f"test {len(splits.get('test',[]))})")

    card = json.load(open(dsp.replace(".csv", ".card.json")))
    if card.get("sha256") and len(card["sha256"]) == 64:
        ok("dataset card carries a sha256 checksum")
    else:
        bad("dataset card missing checksum")
    if card.get("splits", {}).get("grouped_by") == "emp_id":
        ok("card records the grouping variable")

    # The integrity checks must actually fire on bad input, not just pass on
    # good input. Inject a forbidden column and confirm the build is refused.
    bad_dir = os.path.join(tmp, "badfeat")
    os.makedirs(bad_dir, exist_ok=True)
    with open(out1) as fi, open(os.path.join(bad_dir, "x.csv"), "w",
                                newline="") as fo:
        rd = csv.DictReader(fi)
        cols = rd.fieldnames + ["server_ip"]
        wr = csv.DictWriter(fo, fieldnames=cols)
        wr.writeheader()
        for r_ in rd:
            r_["server_ip"] = "172.29.0.10"
            wr.writerow(r_)
    rbad = subprocess.run(
        [sys.executable, os.path.join(ROOT, "features/build_dataset.py"),
         "--features", bad_dir, "--out", os.path.join(tmp, "ds2"),
         "--test-endpoints", "2", "--val-endpoints", "1"],
        capture_output=True, text=True)
    if rbad.returncode != 0 and "forbidden" in rbad.stdout.lower():
        ok("integrity check REFUSES a dataset containing a leaked column")
    else:
        bad("integrity check did not catch an injected forbidden column")

    return dsp


def check_models(dsp):
    section(11, "model pipeline")
    try:
        import numpy as np  # noqa: F401
        import sklearn  # noqa: F401
    except ImportError:
        warn("scikit-learn not installed; skipping model checks "
             "(pip install scikit-learn pandas)")
        return
    import data as D
    from detectors import B0Blocklist, B1Trees, B2Sequence, B3Anomaly

    df = D.load(dsp)
    cols = D.feature_columns(df)
    ok(f"loaded {len(df)} flows, {len(cols)} features after leakage filter")

    counts = df["y3"].value_counts().to_dict()
    if set(counts) >= {"benign", "sanctioned-ai", "shadow-ai"}:
        ok(f"all three task classes present: {counts}")
    else:
        bad(f"missing task classes: {counts}")

    X, y = D.xy(df, cols, "y3")
    for det in [B0Blocklist(), B1Trees(seed=1), B2Sequence(seed=1),
                B3Anomaly(seed=1)]:
        try:
            det.fit(X, y, df)
            pred = det.predict(X, df)
            sc = det.predict_proba_shadow(X, df)
            if len(pred) != len(X) or len(sc) != len(X):
                bad(f"{det.name}: output length mismatch")
            else:
                ok(f"{det.name}: fits and predicts ({len(set(pred))} "
                   f"distinct outputs)")
        except Exception as e:
            bad(f"{det.name}: {type(e).__name__}: {e}")

    # B0 must recognise the sanctioned host, or the three-way task collapses.
    b0 = B0Blocklist()
    p = b0.predict(X, df)
    san = df["provider_host"] == "copilot.corp.local"
    if san.sum() and all(v == "sanctioned-ai" for v in p[san.values]):
        ok("B0 correctly separates the sanctioned host from shadow providers")
    elif san.sum():
        bad("B0 misclassifies the sanctioned tool")

    section(12, "metric correctness")
    from evaluate import fpr_at_tpr
    # Constructed case: 10 positives scored above 10 negatives except one
    # negative slipped to the top. At 95%+ recall the FPR must be > 0.
    yb = [1] * 10 + [0] * 10
    sc = [0.99] + [0.9 - i * 0.01 for i in range(9)] + \
         [0.995] + [0.1 - i * 0.001 for i in range(9)]
    f, t, a = fpr_at_tpr(yb, sc, 0.95)
    if a >= 0.95 and 0.0 < f <= 0.2:
        ok(f"FPR@95TPR behaves on a constructed case (fpr={f:.2f}, tpr={a:.2f})")
    else:
        bad(f"FPR@95TPR wrong: fpr={f}, tpr={a} (expected tpr>=0.95, fpr>0)")

    # Perfect separation must give FPR 0.
    f2, _, a2 = fpr_at_tpr([1] * 10 + [0] * 10,
                           list(range(20, 10, -1)) + list(range(10, 0, -1)),
                           0.95)
    if f2 == 0.0:
        ok("FPR@95TPR returns 0 under perfect separation")
    else:
        bad(f"FPR@95TPR = {f2} under perfect separation, expected 0")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--keep", action="store_true",
                    help="keep the temporary fixture for inspection")
    args = ap.parse_args()

    print("\033[1m" + "=" * 66)
    print(" SHADE-Sim self-test")
    print("=" * 66 + "\033[0m")
    print(f" repo: {ROOT}")

    check_structure()
    check_compose()
    check_certs_and_dns()
    check_personas()
    check_port_ranges()

    tmp = tempfile.mkdtemp(prefix="shade-selftest-")
    try:
        dsp = check_pipeline(tmp, args.quick)
        if dsp and not args.quick:
            check_models(dsp)
    finally:
        if args.keep:
            print(f"\n[selftest] fixture kept at {tmp}")
        else:
            shutil.rmtree(tmp, ignore_errors=True)

    print("\n" + "=" * 66)
    print(f" PASS {PASS}   WARN {WARN}   FAIL {FAIL}")
    if FAIL:
        print("\n Failures:")
        for f in FAILURES:
            print(f"   - {f}")
        print("\n \033[31mSELF-TEST FAILED\033[0m -- fix before collecting.")
        return 1
    print("\n \033[32mSELF-TEST PASSED\033[0m -- the pipeline is sound.")
    print(" Note: this validates the machinery, not your data. A passing "
          "self-test\n with a broken capture still gives you a broken dataset.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
