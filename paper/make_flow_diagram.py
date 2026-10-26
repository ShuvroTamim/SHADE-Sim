#!/usr/bin/env python3
"""
SHADE-Sim -- request-flow sequence diagram, companion to fig_architecture.

fig_architecture shows static topology: what is connected to what. This
figure shows the missing piece a topology diagram cannot: the TEMPORAL
sequence of one request's actual journey through the system, and why that
sequence is what makes the SNI-relay gateway design work at all. Built after
supervisor feedback (14 Sep 2026 meeting) that a viewer unfamiliar with the
project could not tell from the topology diagram alone why CoreDNS exists or
when it is used.

Two flows are shown: the normal case (a request reaching the real backend
via CoreDNS + the gateway's SNI relay) and E5 (on-device inference), which
never leaves the laptop at all.

Step numbers are small circles at the START of each arrow (standard UML
sequence-diagram convention), kept off the arrow's own label text.
Annotation text that sits ON a lifeline gets a white background patch so the
dashed lifeline doesn't visually cut through it. Generous vertical spacing
throughout -- the first attempt at this style was too tight and every label
below step 2 collided with something.

  python3 paper/make_flow_diagram.py --out figs/fig_flow.pdf
"""
import argparse
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Circle, FancyArrowPatch, FancyBboxPatch


def lifeline(ax, x, label, y_top, y_bot, fc, ec):
    ax.add_patch(FancyBboxPatch((x - 0.85, y_top), 1.7, 0.5,
                 boxstyle="round,pad=0.03", facecolor=fc, edgecolor=ec,
                 linewidth=1.3, zorder=3))
    ax.text(x, y_top + 0.25, label, ha="center", va="center", fontsize=7.3,
            weight="bold", color=ec, zorder=4)
    ax.plot([x, x], [y_top, y_bot], color="#999999", lw=1.0,
           ls=(0, (3, 2)), zorder=1)


def msg(ax, x1, x2, y, text, num, color="#222222", dashed=False):
    ls = "dashed" if dashed else "solid"
    ax.add_patch(FancyArrowPatch((x1, y), (x2, y), arrowstyle="-|>",
                 mutation_scale=10, color=color, linewidth=1.2,
                 linestyle=ls, shrinkA=2, shrinkB=2, zorder=2))
    cx = x1 + (0.35 if x2 > x1 else -0.35)
    ax.add_patch(Circle((cx, y + 0.18), 0.14, facecolor="white",
                edgecolor=color, linewidth=1.1, zorder=5))
    ax.text(cx, y + 0.18, str(num), ha="center", va="center", fontsize=6.9,
           weight="bold", color=color, zorder=6)
    mid = (x1 + x2) / 2
    ax.text(mid, y - 0.22, text, ha="center", va="top", fontsize=6.7,
           color="#333333", linespacing=1.6, zorder=4,
           bbox=dict(facecolor="white", edgecolor="none", pad=1.5))


def side_note(ax, x, y, text, color):
    # Off the lifeline (not centred on it) so the dashed line never crosses
    # the text, with a white patch as a second layer of safety.
    ax.text(x, y, text, ha="center", va="top", fontsize=6.3, style="italic",
           color=color, linespacing=1.6, zorder=4,
           bbox=dict(facecolor="white", edgecolor="none", pad=1.5))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="figs/fig_flow.pdf")
    args = ap.parse_args()

    fig, ax = plt.subplots(figsize=(8.0, 9.0))
    ax.set_xlim(0, 10.5)
    ax.set_ylim(-3.9, 9.9)
    ax.axis("off")

    X_EMP, X_DNS, X_GW, X_BE = 1.1, 3.7, 6.3, 9.3
    TOP, BOT = 8.2, -1.4

    ax.text(5.7, 9.55,
           "Normal flow (E0\u2013E4): a shadow-AI request reaching a real backend",
           ha="center", fontsize=8.8, weight="bold", color="#1f4e79")

    lifeline(ax, X_EMP, "Employee\n(emp-XX)", TOP, BOT, "#f4f7fb", "#1f4e79")
    lifeline(ax, X_DNS, "CoreDNS", TOP, BOT, "#eeeeee", "#555555")
    lifeline(ax, X_GW, "Gateway\n(SNI relay +\nZeek/tcpdump)", TOP, BOT,
            "#fff8e1", "#a8760a")
    lifeline(ax, X_BE, "Real backend\n(emulated Internet)", TOP, BOT,
            "#f7f4f4", "#7f3f00")

    y1 = TOP - 0.6
    msg(ax, X_EMP, X_DNS, y1, "lookup\napi.openai.mock", 1)

    y2 = y1 - 1.5
    msg(ax, X_DNS, X_EMP, y2,
       "answer: 172.28.0.2\n(the gateway, not the\nreal backend)", 2)

    y3 = y2 - 1.7
    msg(ax, X_EMP, X_GW, y3,
       "TCP connect + TLS ClientHello\n(SNI = api.openai.mock)", 3)

    y_note = y3 - 1.3
    side_note(ax, X_GW + 0.05, y_note, "peeks at SNI only,\nnever decrypts",
             "#a8760a")

    y4 = y_note - 0.95
    msg(ax, X_GW, X_BE, y4,
       "opens a new connection to the\nreal backend, by hostname map", 4)

    # Step 5 is one continuous relay behaviour, but it is genuinely TWO
    # hops on the wire -- the response has to reach the gateway from the
    # real backend before the gateway can forward it to the employee. A
    # single arrow here previously hid the backend's own role in the
    # return path, which is exactly the ambiguity worth avoiding.
    y5 = y4 - 1.6
    msg(ax, X_BE, X_GW, y5, "response arrives\nfrom the real backend", 5,
       dashed=True)
    ax.add_patch(FancyArrowPatch((X_GW, y5), (X_EMP, y5), arrowstyle="-|>",
                 mutation_scale=10, color="#222222", linewidth=1.2,
                 linestyle="dashed", shrinkA=2, shrinkB=2, zorder=2))
    ax.text((X_EMP + X_GW) / 2, y5 - 0.22,
           "...then relayed onward\nto the employee", ha="center",
           va="top", fontsize=6.7, color="#333333", linespacing=1.6,
           zorder=4, bbox=dict(facecolor="white", edgecolor="none", pad=1.5))

    # Badge sits at the Gateway lifeline, not Employee -- that is where
    # Zeek/tcpdump actually live and where this observation happens.
    y6 = y5 - 1.6
    ax.add_patch(Circle((X_GW, y6 + 0.18), 0.14, facecolor="white",
                edgecolor="#a8760a", linewidth=1.1, zorder=5))
    ax.text(X_GW, y6 + 0.18, "6", ha="center", va="center",
           fontsize=6.9, weight="bold", color="#a8760a", zorder=6)
    ax.text(X_GW, y6 - 0.10,
           "Zeek + tcpdump (co-located with the gateway)\npassively observe "
           "every byte of steps 3\u20135\non the corp-side interface",
           ha="center", va="top", fontsize=6.7, color="#a8760a",
           style="italic", linespacing=1.6, zorder=4,
           bbox=dict(facecolor="white", edgecolor="none", pad=1.5))

    # ---- E5 contrast, well clear of the lifelines above --------------------
    e5y0, e5y1 = -3.75, -1.95
    ax.add_patch(FancyBboxPatch((0.4, e5y0), 9.7, e5y1 - e5y0,
                 boxstyle="round,pad=0.04", facecolor="#f2f2f2",
                 edgecolor="#555555", linewidth=1.1, linestyle=(0, (4, 3))))
    ax.text(1.15, e5y1 - 0.28, "\u2298", fontsize=14, color="#7a1f1f")
    ax.text(1.85, e5y1 - 0.28, "E5: on-device inference (Ollama)",
           fontsize=7.8, weight="bold", color="#222222", va="center")
    ax.text(5.6, (e5y0 + e5y1) / 2 - 0.15,
           "Employee runs the model locally  \u2192  no DNS lookup, no "
           "outbound connection, nothing to relay\n"
           "Zeek + tcpdump see NOTHING \u2014 not a detector failure, an "
           "architectural fact: there is no traffic to observe",
           ha="center", va="center", fontsize=7.2, color="#333333",
           linespacing=1.8)

    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    fig.tight_layout()
    fig.savefig(args.out, bbox_inches="tight")
    fig.savefig(args.out.replace(".pdf", ".png"), dpi=170, bbox_inches="tight")
    print(f"[flow] wrote {args.out}")


if __name__ == "__main__":
    main()
