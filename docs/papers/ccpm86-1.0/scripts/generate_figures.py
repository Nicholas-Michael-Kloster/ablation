#!/usr/bin/env python3
"""Generate monochrome Halbwachs-style symmetric vector/PNG figures for the Concurrent CP/M-86 1.0 paper.

Style strictly enforces halbwachs-mode:
  - White canvas (#FFFFFF), monochrome ink (#111111), 0.9-1.1pt strokes
  - Zero gradients, zero drop shadows, zero overlapping labels
  - DejaVu Serif for titles, node IDs, and (a)/(b) sublabels
  - DejaVu Sans Mono for signals, addresses, and contracts
"""
from __future__ import annotations

import math
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.patches as patches
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch
import matplotlib.pyplot as plt

OUT_DIR = Path(__file__).resolve().parents[1] / "figures"
OUT_DIR.mkdir(parents=True, exist_ok=True)

INK = "#111111"
GRAY = "#555555"
LIGHT = "#F2F2F2"
SERIF = "DejaVu Serif"
MONO = "DejaVu Sans Mono"


def _box(ax, x, y, w, h, title, sub="", *, dashed=False, fill="#FFFFFF", lw=1.0, title_size=9.0, sub_size=7.2):
    ls = "--" if dashed else "-"
    rect = patches.Rectangle((x, y), w, h, facecolor=fill, edgecolor=INK, linewidth=lw, linestyle=ls)
    ax.add_patch(rect)
    if sub:
        ax.text(x + w / 2, y + h * 0.64, title, ha="center", va="center", fontfamily=SERIF, fontsize=title_size, fontweight="bold", color=INK)
        ax.text(x + w / 2, y + h * 0.28, sub, ha="center", va="center", fontfamily=MONO, fontsize=sub_size, color=INK)
    else:
        ax.text(x + w / 2, y + h / 2, title, ha="center", va="center", fontfamily=SERIF, fontsize=title_size, fontweight="bold", color=INK)


def _arrow(ax, x1, y1, x2, y2, *, rad=0.0, lw=1.0, ls="-"):
    arr = FancyArrowPatch(
        (x1, y1),
        (x2, y2),
        arrowstyle="-|>,head_length=5,head_width=3",
        connectionstyle=f"arc3,rad={rad}",
        color=INK,
        linewidth=lw,
        linestyle=ls,
    )
    ax.add_patch(arr)


def fig1_architecture() -> None:
    """Fig. 1: Bilateral 6-module CCPM.SYS microkernel & 13-RSP architecture (Halbwachs Fig. 11.1)."""
    fig, ax = plt.subplots(figsize=(7.2, 4.1), dpi=300)
    fig.patch.set_facecolor("#FFFFFF")
    ax.set_facecolor("#FFFFFF")
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 58)
    ax.axis("off")

    ax.text(50, 55.2, "Concurrent CP/M-86 1.0 Kernel Layout (CCPM.SYS: 0050h..1742h, 95,264 B)",
            ha="center", va="center", fontfamily=SERIF, fontsize=10.0, fontweight="bold", color=INK)

    # Top: User transient utilities (21 .CMD) & Track 0 boot entry
    _box(ax, 4, 44, 40, 7.6, "21 Transient Utilities (.CMD)", "5 ASM86 direct | 16 PL/M-86 stub", fill=LIGHT, title_size=8.6, sub_size=6.8)
    _box(ax, 54, 44, 42, 7.6, "13 Resident System Processes", "VOUT0..3, Tmp0..3, PIN,\nABORT, CLOCK, DIR, DSKRESET", fill=LIGHT, title_size=8.6, sub_size=6.2)

    # Center hub: SUP Master INT E0h Router
    _box(ax, 18, 28.5, 64, 8.8, "SUP Master Router (0050:0000, 4,704 B)", "INT E0h -> 0050:01BF | SYSDAT+00A0h (256 x 3B) | mask 043Fh", lw=1.2, title_size=8.8, sub_size=6.6)

    _arrow(ax, 24, 44, 38, 37.3)
    _arrow(ax, 75, 44, 62, 37.3)
    ax.text(17.5, 40.6, "INT E0h? (CL=0..255)", ha="center", va="center", fontfamily=MONO, fontsize=6.6, color=INK)
    ax.text(81.5, 40.6, "SUP! / SYSDAT+42h", ha="center", va="center", fontfamily=MONO, fontsize=6.6, color=INK)

    # Bottom row: 5 symmetric kernel subsystems
    mods = [
        ("RTM", "0176h | 3,504 B\n18 fns | 3 PDs\n4 MX* queues"),
        ("MEM", "0251h | 2,704 B\n9 fns | MXmemory\n16B para alloc"),
        ("CIO", "02FAh | 2,368 B\n20 fns | 4 VCs\nDyn / Buf mode"),
        ("BDOS", "038Eh | 9,424 B\n44 fns | MXdisk\nFile/Rec locks"),
        ("XIOS", "05DB:1000h\n26-entry table\nPIT/CRTC/DMA"),
    ]
    xs = [3, 22.5, 42, 61.5, 81]
    for x, (name, sub) in zip(xs, mods):
        _box(ax, x, 10.5, 16, 11.0, name, sub, sub_size=6.4)
        _arrow(ax, 50, 28.5, x + 8, 21.5)

    # Shared SYSDAT bus at bottom
    _box(ax, 3, 2.0, 94, 5.2, "SYSDAT Shared Control Segment (05DB:0000h, 71,280 B)",
         "RLR=09E0h (Init/Idle/Tick) | QLR=03A0h (MXLoad/MXcli/MXmemory/MXdisk) | 60 Hz tick | ver 1430h/1410h",
         dashed=True, sub_size=6.4)
    for x in xs:
        _arrow(ax, x + 8, 10.5, x + 8, 7.2, lw=0.8)

    fig.tight_layout(pad=0.3)
    fig.savefig(OUT_DIR / "fig1_architecture.png", dpi=300)
    plt.close(fig)


def fig2_assert_c_wrapper() -> None:
    """Fig. 2: Halbwachs Fig. 9.1 Verification Wrapper & Fig. 9.3 Modular assert-C Substitution."""
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.2, 3.35), dpi=300)
    fig.patch.set_facecolor("#FFFFFF")
    for ax in (ax1, ax2):
        ax.set_facecolor("#FFFFFF")
        ax.set_xlim(0, 100)
        ax.set_ylim(0, 68)
        ax.axis("off")

    # Panel (a): Verification wrapper P' = P -> B (v1 unordered flaw)
    ax1.text(50, 64.5, "(a) Wrapper P' on v1 (Unordered MX*)", ha="center", va="center", fontfamily=SERIF, fontsize=8.8, fontweight="bold", color=INK)
    wrapper1 = patches.Rectangle((12, 8), 75, 50, facecolor="#FFFFFF", edgecolor=INK, linewidth=1.0, linestyle="--")
    ax1.add_patch(wrapper1)
    ax1.text(15.0, 54.5, "P'", fontfamily=SERIF, fontsize=8.8, fontweight="bold", color=INK)

    _box(ax1, 15, 32, 30, 17, "RTM + MX* (v1)", "P1: mem -> disk\nP2: disk -> mem", title_size=7.4, sub_size=6.0)
    _box(ax1, 56, 32, 28, 17, "Observer B", "never_deadlock\nnever_orphan_mx", title_size=7.4, sub_size=5.9)
    _box(ax1, 16, 12, 67, 12, "Z3 Witness (SAT)", "Cycle: P1 -> MXdisk -> P2 -> MXmem", fill=LIGHT, title_size=7.4, sub_size=6.0)

    _arrow(ax1, 45, 40.5, 56, 40.5)
    _arrow(ax1, 84, 40.5, 99, 40.5)
    _arrow(ax1, 1, 40.5, 15, 40.5)
    _arrow(ax1, 70, 32, 49.5, 24)
    ax1.text(6.0, 45.2, "REQ?", fontfamily=MONO, fontsize=6.2, ha="center")
    ax1.text(94.0, 45.2, "OK=0!", fontfamily=MONO, fontsize=6.2, ha="center")
    ax1.text(50.5, 45.2, "pre(S)", fontfamily=MONO, fontsize=5.8, ha="center")

    # Panel (b): Modular assert-C substitution (v2 strict order -> UNSAT)
    ax2.text(50, 64.5, "(b) assert C Substitution on v2 (Strict Order)", ha="center", va="center", fontfamily=SERIF, fontsize=8.8, fontweight="bold", color=INK)
    wrapper2 = patches.Rectangle((12, 8), 75, 50, facecolor="#FFFFFF", edgecolor=INK, linewidth=1.0, linestyle="--")
    ax2.add_patch(wrapper2)
    ax2.text(15.0, 54.5, "P''", fontfamily=SERIF, fontsize=8.8, fontweight="bold", color=INK)

    _box(ax2, 15, 32, 30, 17, "RTM + assert C", "MXcli < MXLoad\n< MXmem < MXdisk", title_size=7.4, sub_size=5.8)
    _box(ax2, 56, 32, 28, 17, "Observer B", "never_deadlock\n1,000-op lockstep", title_size=7.4, sub_size=5.8)
    _box(ax2, 15, 12, 69, 12, "Z3 Proof (UNSAT)", "Cycles k=2,3,4 UNSAT | 0 divergences", fill=LIGHT, title_size=7.4, sub_size=5.8)

    _arrow(ax2, 45, 40.5, 56, 40.5)
    _arrow(ax2, 84, 40.5, 99, 40.5)
    _arrow(ax2, 1, 40.5, 15, 40.5)
    _arrow(ax2, 70, 32, 49.5, 24)
    ax2.text(6.0, 45.2, "REQ?", fontfamily=MONO, fontsize=6.2, ha="center")
    ax2.text(94.0, 45.2, "OK=1!", fontfamily=MONO, fontsize=6.2, ha="center")
    ax2.text(50.5, 45.2, "pre(S)", fontfamily=MONO, fontsize=5.8, ha="center")

    fig.tight_layout(pad=0.35)
    fig.savefig(OUT_DIR / "fig2_assert_c_wrapper.png", dpi=300)
    plt.close(fig)


def fig3_rtm_automaton() -> None:
    """Fig. 3: Halbwachs Fig. 6.3 Reduced Automaton of Concurrent CP/M-86 RTM Process States."""
    fig, ax = plt.subplots(figsize=(7.2, 4.0), dpi=300)
    fig.patch.set_facecolor("#FFFFFF")
    ax.set_facecolor("#FFFFFF")
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 58)
    ax.axis("off")

    ax.text(50, 55.2, "Reduced Automaton of RTM Process States with WATCHING(ABORT?) Preemption",
            ha="center", va="center", fontfamily=SERIF, fontsize=9.8, fontweight="bold", color=INK)

    nodes = {
        "READY": (29, 36),
        "RUN": (57, 36),
        "WAIT_Q": (84, 43),
        "WAIT_FLAG": (84, 25),
        "DELAY": (57, 11),
        "POLL": (29, 11),
        "TERM": (8.5, 24),
    }
    R = 5.2

    for name, (x, y) in nodes.items():
        fc = LIGHT if name == "TERM" else "#FFFFFF"
        circ = patches.Circle((x, y), R, facecolor=fc, edgecolor=INK, linewidth=1.1)
        ax.add_patch(circ)
        if name == "TERM":
            circ2 = patches.Circle((x, y), R - 0.8, facecolor="none", edgecolor=INK, linewidth=0.8)
            ax.add_patch(circ2)
        ax.text(x, y, name, ha="center", va="center", fontfamily=MONO, fontsize=7.0, fontweight="bold", color=INK)

    def edge(u, v, label, *, rad=0.18, lx_off=0.0, ly_off=0.0, ls="-"):
        x1, y1 = nodes[u]
        x2, y2 = nodes[v]
        dx, dy = x2 - x1, y2 - y1
        dist = math.hypot(dx, dy)
        sx, sy = x1 + dx / dist * R, y1 + dy / dist * R
        ex, ey = x2 - dx / dist * R, y2 - dy / dist * R
        _arrow(ax, sx, sy, ex, ey, rad=rad, lw=0.95, ls=ls)
        mx, my = (sx + ex) / 2 + lx_off, (sy + ey) / 2 + ly_off
        ax.text(mx, my, label, ha="center", va="center", fontfamily=MONO, fontsize=6.4, color=INK,
                bbox=dict(boxstyle="square,pad=0.12", fc="#FFFFFF", ec="none"))

    # Top teardrop self-loop on RUN (60 Hz tick without preemption)
    loop = FancyArrowPatch((54.8, 40.9), (59.2, 40.9), connectionstyle="arc3,rad=-1.8",
                           arrowstyle="-|>,head_length=4.5,head_width=2.8", color=INK, linewidth=0.95)
    ax.add_patch(loop)
    ax.text(57, 46.8, "TICK? / stay!", ha="center", va="center", fontfamily=MONO, fontsize=6.3, color=INK)

    # Paired READY <-> RUN
    edge("READY", "RUN", "DISPATCH? / prio!", rad=-0.22, ly_off=3.6)
    edge("RUN", "READY", "PREEMPT? / yield!", rad=-0.22, ly_off=-3.6)

    # RUN -> WAIT_Q, WAIT_FLAG, DELAY, POLL
    edge("RUN", "WAIT_Q", "Q_READ? / blk!", rad=-0.14, lx_off=-1.0, ly_off=2.8)
    edge("WAIT_Q", "READY", "Q_WRITE? / wake!", rad=-0.38, lx_off=15.0, ly_off=12.4)

    edge("RUN", "WAIT_FLAG", "WAITFLG? / blk!", rad=0.14, lx_off=-2.0, ly_off=-3.3)

    edge("RUN", "DELAY", "P_DELAY? / ticks!", rad=-0.18, lx_off=7.2, ly_off=0.0)
    edge("DELAY", "READY", "TICK0? / wake!", rad=0.18, lx_off=0.0, ly_off=-3.2)

    edge("RUN", "POLL", "VC_DYN? / hold!", rad=0.10, lx_off=3.5, ly_off=1.2)
    edge("POLL", "READY", "VC_SW? / wake!", rad=-0.18, lx_off=-3.2, ly_off=-1.0)

    # WATCHING(ABORT?) preemption -> TERM
    edge("READY", "TERM", "ABORT? / rlsmx!", rad=0.18, lx_off=-3.2, ly_off=4.0, ls="--")
    edge("POLL", "TERM", "ABORT? / free!", rad=-0.18, lx_off=-3.0, ly_off=-4.0, ls="--")

    # Note box for WAIT_FLAG wake
    ax.text(84, 14.5, "DEV_SETFLAG? /\nwake -> READY", ha="center", va="center", fontfamily=MONO, fontsize=6.2, color=INK,
            bbox=dict(boxstyle="square,pad=0.25", fc="#FFFFFF", ec=INK, lw=0.8, ls="--"))
    _arrow(ax, 84, 19.8, 84, 17.6, lw=0.8)

    fig.tight_layout(pad=0.3)
    fig.savefig(OUT_DIR / "fig3_rtm_automaton.png", dpi=300)
    plt.close(fig)


def fig4_empirical_syscalls() -> None:
    """Fig. 4: Monochrome dual-panel empirical analysis of SYSDAT INT E0h & Disk 2 .CMD corpus."""
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.2, 3.2), dpi=300)
    fig.patch.set_facecolor("#FFFFFF")

    # Panel (a): Implemented INT E0h slots per kernel module (SYSDAT+00A0h)
    mods = ["BDOS", "CIO", "RTM", "SUP", "MEM", "NET*"]
    counts = [44, 20, 18, 13, 9, 6]
    hatches = ["", "///", "...", "xxx", "\\\\\\", "+++"]
    bars = ax1.bar(mods, counts, color="#FFFFFF", edgecolor=INK, linewidth=1.0, width=0.58)
    for b, h in zip(bars, hatches):
        b.set_hatch(h)
    for b, c in zip(bars, counts):
        ax1.text(b.get_x() + b.get_width() / 2, c + 1.2, str(c), ha="center", va="bottom", fontfamily=MONO, fontsize=7.5, color=INK)
    ax1.set_ylim(0, 52)
    ax1.set_ylabel("SYSDAT Routed Calls", fontfamily=SERIF, fontsize=8.5, color=INK)
    ax1.set_title("(a) INT E0h Routing Table (110 Active / 256)", fontfamily=SERIF, fontsize=8.8, fontweight="bold", color=INK, pad=8)
    ax1.tick_params(axis="both", labelsize=7.5, colors=INK)
    for s in ("top", "right"):
        ax1.spines[s].set_visible(False)
    for s in ("left", "bottom"):
        ax1.spines[s].set_color(INK)
    ax1.text(0.98, 0.88, "*NET masked\n(SYSDAT+46h=043Fh)", transform=ax1.transAxes, ha="right", va="top",
             fontfamily=MONO, fontsize=6.4, color=INK, bbox=dict(fc="#FFFFFF", ec=INK, lw=0.7))

    # Panel (b): Memory footprint vs 128 KiB boot floor & 256 KiB manual floor (Theorem T7)
    labels = ["CCPM.SYS\nFixed", "128 KiB\nBoot TPA", "ASM86.CMD\nMin RAM", "256 KiB\nManual TPA"]
    kb_vals = [95264 / 1024, 35808 / 1024, 36784 / 1024, 166880 / 1024]
    b2 = ax2.bar(labels, kb_vals, color=["#EAEAEA", "#FFFFFF", "#FFFFFF", "#FFFFFF"], edgecolor=INK, linewidth=1.0, width=0.54)
    b2[2].set_hatch("///")
    for b, v in zip(b2, kb_vals):
        ax2.text(b.get_x() + b.get_width() / 2, v + 3.5, f"{v:.1f} KiB", ha="center", va="bottom", fontfamily=MONO, fontsize=7.0, color=INK)
    ax2.axhline(35808 / 1024, color=INK, linestyle="--", linewidth=0.8)
    ax2.set_ylim(0, 192)
    ax2.set_ylabel("Memory Footprint (KiB)", fontfamily=SERIF, fontsize=8.5, color=INK)
    ax2.set_title("(b) Boot Floor vs ASM86 TPA Bound (T7)", fontfamily=SERIF, fontsize=8.8, fontweight="bold", color=INK, pad=8)
    ax2.tick_params(axis="both", labelsize=7.0, colors=INK)
    for s in ("top", "right"):
        ax2.spines[s].set_visible(False)
    for s in ("left", "bottom"):
        ax2.spines[s].set_color(INK)

    fig.tight_layout(pad=0.6)
    fig.savefig(OUT_DIR / "fig4_empirical_syscalls.png", dpi=300)
    plt.close(fig)


def main() -> int:
    fig1_architecture()
    fig2_assert_c_wrapper()
    fig3_rtm_automaton()
    fig4_empirical_syscalls()
    print(f"FIGURES_GENERATED_OK | dir={OUT_DIR}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
