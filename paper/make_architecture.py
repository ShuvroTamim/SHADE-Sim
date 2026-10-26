#!/usr/bin/env python3
"""
SHADE-Sim -- generate the architecture figure (paper Figure 1).

Drawn from docker-compose.yml rather than by hand, so the figure cannot drift
away from the testbed it depicts. If you scale to 16 endpoints, rerun this and
the figure follows.

  python3 paper/make_architecture.py --out figs/fig_architecture.pdf
"""
import argparse, os, sys
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

def load(compose):
    try:
        import yaml
    except ImportError:
        sys.exit("pyyaml required: pip install pyyaml")
    d = yaml.safe_load(open(compose))
    s = d.get("services", {})
    emps, svcs = [], []
    dns_ips = []
    for k, v in s.items():
        if k.startswith("emp-"):
            emps.append((k, (v.get("environment") or {}).get("PERSONA", "?")))
        elif k.startswith("svc-"):
            nets = v.get("networks") or {}
            ip = ""
            if isinstance(nets, dict):
                for _, cfg in nets.items():
                    if isinstance(cfg, dict):
                        ip = cfg.get("ipv4_address", "")
            svcs.append((k, ip, "evasion" in (v.get("profiles") or [])))
        elif k == "dns":
            nets = v.get("networks") or {}
            if isinstance(nets, dict):
                for net_name, cfg in nets.items():
                    if isinstance(cfg, dict) and cfg.get("ipv4_address"):
                        dns_ips.append((net_name, cfg["ipv4_address"]))
    return sorted(emps), sorted(svcs), dns_ips

def box(ax, x, y, w, h, text, fc="white", ec="#333333", fs=7.2, lw=1.0, style="round,pad=0.02"):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle=style,
                                facecolor=fc, edgecolor=ec, linewidth=lw))
    ax.text(x + w/2, y + h/2, text, ha="center", va="center", fontsize=fs)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compose", default="docker-compose.yml")
    ap.add_argument("--out", default="figs/fig_architecture.pdf")
    a = ap.parse_args()
    emps, svcs, dns_ips = load(a.compose)

    fig, ax = plt.subplots(figsize=(8.15, 4.3))
    ax.set_xlim(-2.3, 10); ax.set_ylim(0, 6.4); ax.axis("off")

    # corp network
    ax.add_patch(FancyBboxPatch((0.15, 0.3), 3.5, 5.7, boxstyle="round,pad=0.05",
                 facecolor="#f4f7fb", edgecolor="#1f4e79", linewidth=1.4))
    ax.text(1.9, 5.78, "corporate network  172.28.0.0/24",
            ha="center", fontsize=7.6, color="#1f4e79", weight="bold")
    ax.text(1.9, 5.52, "(internal: no route to the Internet)",
            ha="center", fontsize=6.3, color="#1f4e79", style="italic")

    show = emps[:8]
    for i, (name, persona) in enumerate(show):
        yy = 5.05 - i * 0.47
        fc = {"benign": "#ffffff", "sanctioned": "#dbe7f3"}.get(persona, "#f6e3d5")
        box(ax, 0.35, yy, 3.1, 0.38, f"{name}   persona={persona}", fc=fc, fs=6.6)
    if len(emps) > 8:
        ax.text(1.9, 5.05 - 8*0.47 + 0.12, f"... {len(emps)-8} more endpoints",
                ha="center", fontsize=6.3, style="italic", color="#555")
    dns_label = "CoreDNS  " + " / ".join(ip for _, ip in dns_ips) \
        if dns_ips else "CoreDNS"
    box(ax, 0.35, 0.45, 3.1, 0.38, dns_label, fc="#eeeeee", fs=6.4)

    # gateway + sensor
    box(ax, 4.05, 2.05, 1.75, 2.2,
        "gateway\n172.28.0.2\n\nSNI relay\n(DNS points\nhere; never\ndecrypts)\n\n" + r"$\bf{Zeek + tcpdump}$" + "\ncorp side",
        fc="#fff8e1", ec="#a8760a", lw=1.5, fs=6.6)
    ax.text(4.93, 1.72, "SENSOR", ha="center", fontsize=6.6,
            weight="bold", color="#a8760a")

    # inet
    ax.add_patch(FancyBboxPatch((6.2, 0.3), 3.65, 5.7, boxstyle="round,pad=0.05",
                 facecolor="#f7f4f4", edgecolor="#7f3f00", linewidth=1.4))
    ax.text(8.02, 5.78, "emulated Internet  172.29.0.0/24",
            ha="center", fontsize=7.6, color="#7f3f00", weight="bold")
    ax.text(8.02, 5.52, "(internal: air-gapped by construction)",
            ha="center", fontsize=6.3, color="#7f3f00", style="italic")

    for i, (name, ip, ev) in enumerate(svcs[:8]):
        yy = 4.98 - i * 0.55  # matches the left column's ~0.09-unit gap
                               # to its subtitle above -- these boxes are
                               # taller (0.44 vs 0.38), so starting at the
                               # same y as the left column left only 0.03
                               # units of clearance, visibly tight/crowded
        if "copilot" in name: fc = "#dbe7f3"
        elif any(k in name for k in ("openai", "anthropic", "hf")): fc = "#f6e3d5"
        elif ev: fc = "#f0e0e8"
        else: fc = "#ffffff"
        tag = "  (evasion)" if ev else ""
        box(ax, 6.4, yy, 3.25, 0.44, f"{name}  {ip}{tag}", fc=fc, fs=6.6)

    for y in (3.6, 2.9):
        ax.add_patch(FancyArrowPatch((3.65, y), (4.05, y), arrowstyle="->",
                                     mutation_scale=11, color="#333333"))
        ax.add_patch(FancyArrowPatch((5.80, y), (6.20, y), arrowstyle="->",
                                     mutation_scale=11, color="#333333"))
    ax.text(4.93, 4.45, "TLS 1.3, internal CA", ha="center", fontsize=6.4,
            style="italic", color="#333")

    # E5 (on-device inference): deliberately drawn OUTSIDE the network
    # topology and with a dashed border, not solid like the real components
    # -- it generates no network traffic at all, so it has no place in a
    # diagram of network paths. No arrow connects it to anything: that
    # absence is the entire point, not an omission. Box made taller than a
    # first pass to give the two-line heading and six-line body room to
    # breathe without overlapping.
    ax.add_patch(FancyBboxPatch((-2.2, 1.65), 2.05, 3.1, boxstyle="round,pad=0.03",
                 facecolor="#f2f2f2", edgecolor="#555555", linewidth=1.2,
                 linestyle=(0, (4, 3))))
    ax.text(-1.175, 4.47, "\u2298", ha="center", fontsize=13,
            color="#7a1f1f")
    ax.text(-1.175, 4.14, "E5: on-device", ha="center", fontsize=7.0,
            weight="bold", color="#222222")
    ax.text(-1.175, 3.93, "inference (Ollama)", ha="center", fontsize=7.0,
            weight="bold", color="#222222")
    ax.add_patch(FancyBboxPatch((-2.02, 3.78), 1.69, 0.006, boxstyle="square,pad=0",
                 facecolor="#999999", edgecolor="none"))
    ax.text(-1.175, 3.55,
            "No outbound traffic --\nnot observable to any\npassive network sensor.\n\n"
            "Detection would need\nendpoint telemetry,\nnot shown here.",
            ha="center", va="top", fontsize=6.3, color="#333333", linespacing=1.35)

    from matplotlib.patches import Patch
    ax.legend(handles=[
        Patch(facecolor="#ffffff", edgecolor="#333", label="benign"),
        Patch(facecolor="#dbe7f3", edgecolor="#333", label="sanctioned AI"),
        Patch(facecolor="#f6e3d5", edgecolor="#333", label="shadow AI"),
        Patch(facecolor="#f0e0e8", edgecolor="#333", label="evasion infra"),
        Patch(facecolor="#f2f2f2", edgecolor="#555", linestyle=(0, (4, 3)),
              label="on-device (unobservable)"),
    ], loc="lower center", bbox_to_anchor=(0.5, -0.045), ncol=5, fontsize=6.3,
        frameon=False)

    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    fig.tight_layout()
    fig.savefig(a.out); fig.savefig(a.out.replace(".pdf", ".png"), dpi=170)
    print(f"[arch] wrote {a.out} ({len(emps)} endpoints, {len(svcs)} services)")

if __name__ == "__main__":
    main()
