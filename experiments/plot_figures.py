from __future__ import annotations

import argparse
import csv
import json
import math
from collections import defaultdict
from pathlib import Path
from statistics import mean, median

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch, Rectangle
from matplotlib.ticker import FixedLocator, FixedFormatter, MaxNLocator, MultipleLocator, PercentFormatter

NAVY = "#0B4F8A"
CRIMSON = "#B8292F"
TEAL = "#117A65"
OCHRE = "#C7670A"
SLATE = "#3D4852"
PLUM = "#6C468C"
LIGHT_NAVY = "#EBF3FA"
LIGHT_TEAL = "#EAF6F2"
LIGHT_AMBER = "#FEF5E7"
LIGHT_GRAY = "#F4F6F7"
INK = "#1B2631"


def apply_tpds_rc():
    plt.rcParams.update({
        "font.family": "serif",
        "font.serif": ["Times New Roman", "Liberation Serif", "DejaVu Serif"],
        "mathtext.fontset": "stix",
        "font.size": 8.2,
        "axes.titlesize": 8.4,
        "axes.labelsize": 8.2,
        "xtick.labelsize": 7.8,
        "ytick.labelsize": 7.8,
        "legend.fontsize": 7.6,
        "axes.spines.top": True,
        "axes.spines.right": True,
        "axes.linewidth": 0.65,
        "axes.edgecolor": "#222222",
        "xtick.direction": "in",
        "ytick.direction": "in",
        "xtick.major.size": 2.8,
        "ytick.major.size": 2.8,
        "xtick.major.width": 0.6,
        "ytick.major.width": 0.6,
        "grid.color": "#CCCCCC",
        "grid.linestyle": ":",
        "grid.linewidth": 0.55,
        "pdf.fonttype": 42,
        "pdf.compression": 9,
    })


def save_pdf(fig, path: Path, title: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path, metadata={"Title": title, "Creator": None, "Producer": None, "CreationDate": None})
    plt.close(fig)


def style_ax(ax, xlabel="", ylabel="", grid_axis="both"):
    if xlabel:
        ax.set_xlabel(xlabel, labelpad=2.5)
    if ylabel:
        ax.set_ylabel(ylabel, labelpad=2.5)
    ax.set_axisbelow(True)
    ax.grid(axis=grid_axis)
    ax.tick_params(pad=2.2)


def read_csv(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))


def plot_cohort_concept(out: Path):
    fig = plt.figure(figsize=(3.45, 1.88))
    ax = fig.add_axes((0.01, 0.01, 0.98, 0.98), xlim=(0, 1), ylim=(0, 1))
    ax.set_axis_off()

    def box(x, y, w, h, txt, fc, ec, bold=False, fs=7.5):
        ax.add_patch(FancyBboxPatch(
            (x, y), w, h, boxstyle="round,pad=0.012,rounding_size=0.025",
            facecolor=fc, edgecolor=ec, linewidth=0.8
        ))
        ax.text(x + w / 2, y + h / 2, txt, ha="center", va="center",
                fontsize=fs, color=INK, fontweight="bold" if bold else "normal", linespacing=1.12)

    def arr(p0, p1, col=INK):
        ax.add_patch(FancyArrowPatch(p0, p1, arrowstyle="-|>", mutation_scale=7.5,
                                     color=col, linewidth=0.85, shrinkA=0, shrinkB=0))

    box(0.16, 0.77, 0.68, 0.19, "Sealed prefix $\\mathcal{E}_t$: explicit signed sets $(A_1..A_t, Z_1..Z_t)$", LIGHT_NAVY, NAVY, bold=True)
    box(0.03, 0.48, 0.43, 0.19, "Hypothesis $b = 0$\nFeasible histories covering $A_k$", LIGHT_GRAY, SLATE)
    box(0.54, 0.48, 0.43, 0.19, "Hypothesis $b = 1$\nFeasible histories covering $Z_k$", LIGHT_GRAY, SLATE)
    box(0.11, 0.22, 0.78, 0.17, "Suffix-pair oracle: choose $L \\leq s$ outsiders outside $U \\cup V$", LIGHT_AMBER, OCHRE, bold=True)
    box(0.14, 0.02, 0.72, 0.14, "Any feasible complete reply eliminates $\\geq 1$ hypothesis", LIGHT_TEAL, TEAL, bold=True)

    arr((0.36, 0.77), (0.25, 0.67))
    arr((0.64, 0.77), (0.75, 0.67))
    arr((0.25, 0.48), (0.36, 0.39))
    arr((0.75, 0.48), (0.64, 0.39))
    arr((0.50, 0.22), (0.50, 0.16), TEAL)
    save_pdf(fig, out / "tpds_cohort_concept.pdf", "Suffix-pair separation step")


def exact_caps(f, c):
    return (2 * f + 1, (4 * f + 2 * c) // 3 + 1, (6 * f + 4 * c) // 5 + 1, f + c + 1)


def plot_exact_frontiers(out: Path):
    fig, axes = plt.subplots(1, 3, figsize=(7.1, 2.05))
    fig.subplots_adjust(left=0.068, right=0.988, bottom=0.22, top=0.84, wspace=0.31)

    ax = axes[0]
    xs = (1, 2, 3, 4)
    caps = exact_caps(20, 1)
    ax.axhspan(18, 21.5, facecolor="#F5E6E6", edgecolor="none", zorder=0)
    ax.text(2.5, 19.6, "Infeasible for all $T$", ha="center", va="center", fontsize=7.1, color=CRIMSON)
    ax.plot(xs, [41, 41, 41, 41], color=CRIMSON, linestyle="--", marker="s", markersize=3.8,
            markerfacecolor="white", linewidth=1.1, label="Predetermined")
    ax.plot(xs, caps, color=NAVY, linestyle="-", marker="o", markersize=4.0,
            markerfacecolor="white", linewidth=1.2, label="Adaptive optimum")
    ax.scatter([4], [22], color=TEAL, marker="D", s=34, zorder=5, label="O-TBC worst case")
    for x, y in zip(xs, caps):
        dy = -10 if x == 1 else (5 if x < 4 else 6)
        ax.annotate(str(y), (x, y), xytext=(0, dy), textcoords="offset points",
                    ha="center", fontsize=7.3, color=NAVY)
    ax.set_xticks(xs, ("1", "2", "3", "4+"))
    ax.set_xlim(0.75, 4.25)
    ax.set_ylim(18, 45.0)
    style_ax(ax, "Allowed epochs $T$", "Minimum cap $s$")
    ax.set_title("(a) Adaptive vs. fixed ($n=42$)", loc="left", pad=4, fontweight="bold")
    ax.legend(loc="center right", bbox_to_anchor=(0.985, 0.65), frameon=True, facecolor="white",
              edgecolor="#CCCCCC", fontsize=6.7, handlelength=1.5, borderpad=0.25)

    ax = axes[1]
    styles = [
        (1, NAVY, "o", "-"),
        (4, OCHRE, "s", "--"),
        (8, TEAL, "D", "-."),
        (12, PLUM, "^", ":"),
    ]
    for c, col, mk, ls in styles:
        vals = [v / 41.0 for v in exact_caps(20, c)]
        ax.plot(xs, vals, color=col, marker=mk, linestyle=ls, markersize=3.7,
                markerfacecolor="white", linewidth=1.1, label=f"$c/f={c/20:g}$")
    ax.set_xticks(xs, ("1", "2", "3", "4+"))
    ax.set_xlim(0.75, 4.25)
    ax.set_ylim(0.42, 1.05)
    ax.yaxis.set_major_formatter(PercentFormatter(xmax=1, decimals=0))
    style_ax(ax, "Allowed epochs $T$", "Cap / $(2f+1)$")
    ax.set_title("(b) Mobility ratio ($f=20$)", loc="left", pad=4, fontweight="bold")
    ax.legend(loc="lower left", frameon=True, facecolor="white", edgecolor="#CCCCCC",
              fontsize=6.7, handlelength=1.5, borderpad=0.25, ncol=2, columnspacing=0.6)

    ax = axes[2]
    ax.axvspan(39.6, 41.5, facecolor="#F5E6E6", zorder=0)
    ax.axvline(41.5, color=CRIMSON, linestyle=":", linewidth=0.75, zorder=1)
    ax.text(40.55, 39.5, "Infeasible\nin $s\\leq 2f$", ha="center", va="center", fontsize=6.7, color=CRIMSON)
    ns_sub = [42, 43, 44, 45]
    min_caps_sub = [28, 22, 22, 22]
    opt_works_sub = [55, 43, 43, 43]
    ax.plot(ns_sub, opt_works_sub, color=CRIMSON, marker="s", linestyle="--", markersize=4.0,
            markerfacecolor="white", linewidth=1.1, label="$W_2^*$ at min. $s\\leq 2f$")
    ax.plot(ns_sub, min_caps_sub, color=NAVY, marker="o", linestyle="-", markersize=4.0,
            markerfacecolor="white", linewidth=1.1, label="Min. cap $s\\leq 2f$")
    ax.annotate("55", (42, 55), xytext=(0, 4.5), textcoords="offset points", ha="center", fontsize=7.2, color=CRIMSON)
    ax.annotate("43", (43, 43), xytext=(0, 4.5), textcoords="offset points", ha="center", fontsize=7.2, color=CRIMSON)
    ax.annotate("28", (42, 28), xytext=(0, -10), textcoords="offset points", ha="center", fontsize=7.2, color=NAVY)
    ax.annotate("22", (43, 22), xytext=(0, -10), textcoords="offset points", ha="center", fontsize=7.2, color=NAVY)
    ax.set_xticks([40, 41, 42, 43, 44, 45])
    ax.set_xlim(39.6, 45.4)
    ax.set_ylim(14.5, 65)
    style_ax(ax, "Eligible population $n$", "Identities or jobs")
    ax.set_title("(c) Two-epoch ($c{=}1, s{\\leq}2f$)", loc="left", pad=4, fontweight="bold")
    ax.legend(loc="upper right", frameon=True, facecolor="white", edgecolor="#CCCCCC",
              fontsize=6.4, handlelength=1.4, borderpad=0.25)

    save_pdf(fig, out / "tpds_exact_frontiers.pdf", "Exact certification resource frontiers")


def plot_unified_architecture(out: Path):
    fig = plt.figure(figsize=(7.1, 2.28))
    ax = fig.add_axes((0.005, 0.01, 0.99, 0.98), xlim=(0, 1), ylim=(0, 1))
    ax.set_axis_off()

    def zone(x, y, w, h, title, subtitle, fc, ec, ls="-"):
        ax.add_patch(FancyBboxPatch(
            (x, y), w, h, boxstyle="round,pad=0.006,rounding_size=0.018",
            facecolor=fc, edgecolor=ec, linewidth=0.85, linestyle=ls
        ))
        ax.text(x + 0.012, y + h - 0.022, title, ha="left", va="top",
                fontsize=7.6, fontweight="bold", color=ec)
        if subtitle:
            ax.text(x + w - 0.012, y + h - 0.022, subtitle, ha="right", va="top",
                    fontsize=6.9, color=SLATE, style="italic")

    def node(x, y, w, h, txt, fc, ec):
        ax.add_patch(FancyBboxPatch(
            (x, y), w, h, boxstyle="round,pad=0.004,rounding_size=0.015",
            facecolor=fc, edgecolor=ec, linewidth=0.8
        ))
        ax.text(x + w / 2, y + h / 2, txt, ha="center", va="center",
                fontsize=7.3, color=INK, linespacing=1.15)

    def arr(p0, p1, col=INK, style="-|>", ls="-"):
        ax.add_patch(FancyArrowPatch(
            p0, p1, arrowstyle=style, mutation_scale=7.2, color=col,
            linewidth=0.85, linestyle=ls, shrinkA=0, shrinkB=0
        ))

    zone(0.01, 0.56, 0.72, 0.41, "Trusted Control & Evidence Plane", "No plaintext batch or release key (API-isolated)", LIGHT_NAVY, NAVY)
    node(0.025, 0.61, 0.175, 0.24, "Scheduler\n(O-TBC / Oracle)\nShared RPC slots", "white", NAVY)
    node(0.245, 0.61, 0.220, 0.24, "Admission Gate\nPer-attempt cap $s$\nEd25519 tickets (SQLite)", "white", NAVY)
    node(0.510, 0.61, 0.205, 0.24, "Closure Authority\nMonotonic clock $D_t$\nMerkle seal chain (WAL)", "white", NAVY)

    zone(0.01, 0.08, 0.72, 0.36, "Protected-Input Execution Plane", "", LIGHT_TEAL, TEAL)
    ax.text(0.718, 0.095, "Local site (Site A) + Remote mTLS site (Site B)", ha="right", va="bottom",
            fontsize=6.6, color=SLATE, style="italic")
    node(0.025, 0.155, 0.175, 0.215, "Data Owner /\nProducer\nCommits digest, grants", "white", TEAL)
    node(0.245, 0.155, 0.220, 0.215, "Local Workers (Site A)\nVerify ticket & replay\nML-DSA-65 check + sign", "white", TEAL)
    node(0.510, 0.155, 0.205, 0.215, "Remote Workers (Site B)\nPersistent mTLS gateway\nDurable start claim", "white", TEAL)

    zone(0.755, 0.08, 0.235, 0.89, "Verification & Commit", "", LIGHT_AMBER, OCHRE, ls="--")
    ax.text(0.872, 0.885, "(Untrusted transport)", ha="center", va="top", fontsize=6.7, color=SLATE, style="italic")
    node(0.772, 0.56, 0.201, 0.27, "Independent Consumer\n(Remote / Site B)\nVerifies full or compact\nsigned transcript", "white", OCHRE)
    node(0.772, 0.15, 0.201, 0.28, "Optional Ordering\n(CometBFT ABCI 2.0)\nExternal-validity check\nAgreement & finality", "white", OCHRE)

    arr((0.200, 0.73), (0.245, 0.73), NAVY)
    ax.text(0.222, 0.748, "cohort", ha="center", va="bottom", fontsize=6.5, color=NAVY)
    arr((0.465, 0.73), (0.510, 0.73), NAVY)
    ax.text(0.487, 0.748, "plan", ha="center", va="bottom", fontsize=6.5, color=NAVY)

    ax.plot([0.612, 0.612, 0.112, 0.112], [0.85, 0.895, 0.895, 0.85], color=NAVY, linewidth=0.8)
    arr((0.112, 0.875), (0.112, 0.85), NAVY)
    ax.text(0.362, 0.901, "sealed epoch transcript $(A_t, Z_t)$", ha="center", va="bottom", fontsize=6.6, color=NAVY)

    arr((0.112, 0.37), (0.112, 0.61), SLATE, ls="--")
    ax.text(0.119, 0.50, "digest &\ncontext", ha="left", va="center", fontsize=6.3, color=SLATE)

    arr((0.200, 0.262), (0.245, 0.262), TEAL)
    ax.text(0.222, 0.278, "input*", ha="center", va="bottom", fontsize=6.5, color=TEAL)
    arr((0.465, 0.262), (0.510, 0.262), TEAL)
    ax.text(0.487, 0.278, "mTLS", ha="center", va="bottom", fontsize=6.5, color=TEAL)

    arr((0.355, 0.61), (0.355, 0.37), CRIMSON)
    ax.text(0.348, 0.50, "tickets ($\\leq s$)", ha="right", va="center", fontsize=6.4, color=CRIMSON)
    ax.plot([0.355, 0.560, 0.560], [0.50, 0.50, 0.37], color=CRIMSON, linewidth=0.8)
    arr((0.560, 0.395), (0.560, 0.37), CRIMSON)

    arr((0.640, 0.37), (0.640, 0.61), NAVY)
    ax.text(0.648, 0.50, "signed\nreports", ha="left", va="center", fontsize=6.4, color=NAVY)
    ax.plot([0.425, 0.425, 0.640], [0.37, 0.465, 0.465], color=NAVY, linewidth=0.8)

    arr((0.715, 0.725), (0.772, 0.725), OCHRE)
    ax.text(0.743, 0.745, "cert.", ha="center", va="bottom", fontsize=6.5, color=OCHRE)
    arr((0.872, 0.56), (0.872, 0.43), OCHRE, ls="--")
    ax.text(0.880, 0.495, "tx + cert", ha="left", va="center", fontsize=6.4, color=OCHRE)

    ax.text(0.012, 0.015, "*Prototype testbeds carry the task batch in the worker RPC; confidential-space input isolation is an external release boundary.",
            ha="left", va="bottom", fontsize=6.4, color=SLATE, style="italic")

    save_pdf(fig, out / "tpds_architecture.pdf", "Unified O-TBC architecture and trust boundaries")


def plot_e01_pop43(e01_dir: Path, out: Path):
    blocks = read_csv(e01_dir / "blocks.csv")
    by_key = defaultdict(list)
    for r in blocks:
        by_key[(r["arm"], r["scenario"])].append(r)

    scenarios = [("honest", "Honest"), ("concentrated", "Conc.\n(20/1)"),
                 ("balanced", "Balanced\n(11/10)"), ("adverse4", "Worst-case\n4-epoch")]
    arms = [
        ("O-TBC-42", "O-TBC ($n{=}42$)", NAVY, "o"),
        ("Disjoint-43", "Disjoint-43 ($n{=}43$)", CRIMSON, "s"),
        ("L4-42", "L4 ($n{=}42$)", SLATE, "^"),
    ]
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.1, 2.12))
    fig.subplots_adjust(left=0.075, right=0.988, bottom=0.25, top=0.77, wspace=0.25)

    x_base = list(range(len(scenarios)))
    width = 0.25
    for idx, (arm, lbl, col, mk) in enumerate(arms):
        offs = [x + (idx - 1) * width for x in x_base]
        gp_med, gp_lo, gp_hi = [], [], []
        jb_med = []
        for sc, _ in scenarios:
            rows = by_key[(arm, sc)]
            gps = [float(r["goodput"]) for r in rows]
            m = median(gps)
            gp_med.append(m)
            gp_lo.append(m - min(gps))
            gp_hi.append(max(gps) - m)
            jb_med.append(median(float(r["median_jobs"]) for r in rows))
        ax1.bar(offs, gp_med, width=width * 0.92, color=col, alpha=0.88, edgecolor=INK, linewidth=0.5, label=lbl, zorder=3)
        ax1.errorbar(offs, gp_med, yerr=[gp_lo, gp_hi], fmt="none", ecolor=INK, elinewidth=0.7, capsize=2.0, zorder=4)
        ax2.bar(offs, jb_med, width=width * 0.92, color=col, alpha=0.88, edgecolor=INK, linewidth=0.5, zorder=3)
        for x0, jv in zip(offs, jb_med):
            ax2.text(x0, jv + 1.5, f"{jv:.0f}", ha="center", va="bottom", fontsize=6.7, color=INK)

    ax1.set_xticks(x_base, [s[1] for s in scenarios])
    ax2.set_xticks(x_base, [s[1] for s in scenarios])
    ax2.set_ylim(0, 98)
    style_ax(ax1, "Complete-label history regime", "Goodput (decisions/s)", grid_axis="y")
    style_ax(ax2, "Complete-label history regime", "Jobs / decision", grid_axis="y")
    ax1.set_title("(a) Goodput at $f{=}20, c{=}1, s{=}22$", loc="left", pad=4, fontweight="bold")
    ax2.set_title("(b) Work per decision (all peaks $\\leq 22$)", loc="left", pad=4, fontweight="bold")
    handles, labels = ax1.get_legend_handles_labels()
    fig.legend(handles, labels, loc="upper center", ncol=3, frameon=True, facecolor="white",
               edgecolor="#CCCCCC", bbox_to_anchor=(0.53, 0.99), columnspacing=1.5)
    save_pdf(fig, out / "tpds_e01_pop43.pdf", "E01 Population 42 vs 43 comparison")


def plot_e03_oracle(e03_dir: Path, out: Path):
    blocks = read_csv(e03_dir / "blocks.csv")
    by_key = defaultdict(list)
    for r in blocks:
        by_key[(r["policy"], r["scenario"])].append(r)

    scenarios = [
        ("exog_random", "Random"),
        ("exog_balanced", "Balanced"),
        ("exog_asymmetric", "Asymm."),
        ("exog_mixed", "Mixed"),
        ("adapt_20_1", "Conc.\n(20/1)"),
        ("adapt_4epoch", "Worst\n4-Ep."),
    ]
    arms = [
        ("O-TBC", "O-TBC (full = 1-suffix)", NAVY),
        ("O-TBC-NoOracle", "O-TBC (no oracle)", CRIMSON),
        ("L4", "L4 ($s{=}22$ ref.)", SLATE),
    ]
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.1, 2.20))
    fig.subplots_adjust(left=0.072, right=0.988, bottom=0.24, top=0.77, wspace=0.24)

    x_base = list(range(len(scenarios)))
    w = 0.25
    for idx, (pol, lbl, col) in enumerate(arms):
        offs = [x + (idx - 1.0) * w for x in x_base]
        gp_m, gp_lo, gp_hi, jb_m = [], [], [], []
        for sc, _ in scenarios:
            rows = by_key[(pol, sc)]
            gps = [float(r["goodput"]) for r in rows]
            m = median(gps)
            gp_m.append(m)
            gp_lo.append(m - min(gps))
            gp_hi.append(max(gps) - m)
            jb_m.append(median(float(r["mean_jobs"]) for r in rows))
        ax1.bar(offs, gp_m, width=w * 0.90, color=col, alpha=0.88, edgecolor=INK, linewidth=0.45, label=lbl, zorder=3)
        ax1.errorbar(offs, gp_m, yerr=[gp_lo, gp_hi], fmt="none", ecolor=INK, elinewidth=0.65, capsize=1.6, zorder=4)
        ax2.bar(offs, jb_m, width=w * 0.90, color=col, alpha=0.88, edgecolor=INK, linewidth=0.45, zorder=3)

    for ax in (ax1, ax2):
        ax.axvline(3.5, color=SLATE, linestyle="--", linewidth=0.75)
        ax.set_xticks(x_base, [s[1] for s in scenarios], fontsize=7.0)
    ax1.set_ylim(0, 23.8)
    ax2.set_ylim(0, 102)
    ax1.text(1.5, 22.3, "Exogenous traces", ha="center", va="top", fontsize=6.7, color=SLATE, style="italic")
    ax1.text(4.5, 22.3, "Adaptive", ha="center", va="top", fontsize=6.7, color=SLATE, style="italic")
    ax2.text(1.5, 97, "Exogenous traces", ha="center", va="top", fontsize=6.7, color=SLATE, style="italic")
    ax2.text(4.5, 97, "Adaptive", ha="center", va="top", fontsize=6.7, color=SLATE, style="italic")
    style_ax(ax1, "", "Goodput (decisions/s)", grid_axis="y")
    style_ax(ax2, "", "Mean jobs / decision", grid_axis="y")
    ax1.set_title("(a) Goodput (volatile storage, $s{=}22$)", loc="left", pad=4, fontweight="bold")
    ax2.set_title("(b) Mean work per decision", loc="left", pad=4, fontweight="bold")
    handles, labels = ax1.get_legend_handles_labels()
    fig.legend(handles, labels, loc="upper center", ncol=3, frameon=True, facecolor="white",
               edgecolor="#CCCCCC", bbox_to_anchor=(0.53, 0.99), columnspacing=1.2, fontsize=7.3)
    save_pdf(fig, out / "tpds_e03_oracle.pdf", "Oracle ablation across exogenous and adaptive complete-label histories")


def plot_e04_state(e04_dur_dir: Path, out: Path):
    part_a = read_csv(e04_dur_dir / "part_a_durable_blocks.csv")
    part_b = read_csv(e04_dur_dir / "part_b_durable_sweep.csv")

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.1, 2.15))
    fig.subplots_adjust(left=0.075, right=0.915, bottom=0.22, top=0.80, wspace=0.28)

    for arm, lbl, col, mk, ls in [
        ("unindexed_ext4", "Unindexed table scan (durable ext4)", CRIMSON, "s", "-"),
        ("indexed_ext4", "Indexed active-epoch lookup (durable ext4)", NAVY, "o", "-"),
    ]:
        rows = sorted([r for r in part_a if r["arm"] == arm], key=lambda r: int(r["block"]))
        xs = [int(r["closed_epochs"]) for r in rows]
        ticks_us = [float(r["tick_ms_med"]) * 1000.0 for r in rows]
        ax1.plot(xs, ticks_us, color=col, marker=mk, linestyle=ls, markersize=3.5,
                 markerfacecolor="white", linewidth=1.15, label=lbl)
    ax1.set_ylim(0, 22)
    style_ax(ax1, "Closed epochs / authority (0–24 MB DB)", "Median expiry scan ($\\mu$s)")
    ax1.set_title("(a) Active-epoch expiry scan (durable ext4)", loc="left", pad=4, fontweight="bold")
    ax1.legend(loc="upper left", frameon=True, facecolor="white", edgecolor="#CCCCCC", fontsize=6.6, borderpad=0.3)

    by_pc = defaultdict(list)
    for r in part_b:
        by_pc[(r["policy"], int(r["clients"]))].append(r)
    clients = sorted({int(r["clients"]) for r in part_b})
    ax2_r = ax2.twinx()
    ax2_r.spines["top"].set_visible(True)
    ax2_r.tick_params(direction="in", labelsize=7.5)
    for pol, col, mk in [("O-TBC", NAVY, "o"), ("L4", SLATE, "^")]:
        gps = [median(float(r["goodput"]) for r in by_pc[(pol, c)]) for c in clients]
        p95s = [median(float(r["p95_ms"]) for r in by_pc[(pol, c)]) / 1000.0 for c in clients]
        ax2.plot(clients, gps, color=col, marker=mk, linestyle="-", markersize=3.8,
                 markerfacecolor="white", linewidth=1.15, label=f"{pol} goodput")
        ax2_r.plot(clients, p95s, color=col, marker=mk, linestyle="--", markersize=3.4,
                   markerfacecolor=col, linewidth=0.95, alpha=0.82, label=f"{pol} p95 (s)")
    ax2.set_xticks(clients)
    ax2.set_ylim(0.5, 2.35)
    ax2_r.set_ylim(0, 13.5)
    style_ax(ax2, "Concurrent clients $C$ (4 RPC slots)", "Goodput (decisions/s)")
    ax2_r.set_ylabel("Block p95 latency (s)", labelpad=4, fontsize=8.0, color=SLATE)
    ax2.set_title("(b) Durable ext4 load (0/384 unresolved)", loc="left", pad=4, fontweight="bold")
    h1, l1 = ax2.get_legend_handles_labels()
    h2, l2 = ax2_r.get_legend_handles_labels()
    ax2.legend(h1 + h2, l1 + l2, loc="upper left", frameon=True, facecolor="white",
               edgecolor="#CCCCCC", fontsize=6.3, ncol=2, columnspacing=0.8, borderpad=0.25)
    save_pdf(fig, out / "tpds_e04_state.pdf", "Durable ext4 expiry-scan indexing and sustained closed-loop load")


def plot_e02_and_e06(e02_dir: Path, e07_dir: Path, e06_dir: Path, out: Path):
    e02_blocks = read_csv(e02_dir / "blocks.csv")
    e02_by = defaultdict(list)
    for r in e02_blocks:
        e02_by[(r["arm"], r["scenario"])].append(r)

    sc_list = [
        ("omit1_e1_honest", "1 omit\nE1 hon."),
        ("omit1_e1_mobile", "1 omit\nE1 mob."),
        ("omit_later", "Omit\nE2"),
        ("omit_multi", "Multi\nomit"),
        ("straggler_deadline", "Honest\nstrag."),
    ]
    e02_arms = [
        ("O-TBC-Abort", "Abort", CRIMSON),
        ("O-TBC-Cont", "Cont ($s{=}22$)", NAVY),
        ("DM", "DM ($s{=}41$)", TEAL),
        ("ES-S", "ES-S ($s{=}41$)", PLUM),
    ]

    fig, (ax1, ax2, ax3) = plt.subplots(1, 3, figsize=(7.1, 2.15), gridspec_kw={"width_ratios": [1.32, 0.92, 1.08]})
    fig.subplots_adjust(left=0.065, right=0.990, bottom=0.25, top=0.80, wspace=0.31)

    x_b = list(range(len(sc_list)))
    w = 0.20
    for idx, (arm, lbl, col) in enumerate(e02_arms):
        offs = [x + (idx - 1.5) * w for x in x_b]
        rates = []
        for sc, _ in sc_list:
            rows = e02_by[(arm, sc)]
            ok = sum(int(r["correct"]) for r in rows)
            tot = sum(int(r["attempts"]) for r in rows)
            rates.append(100.0 * ok / tot if tot else 0.0)
        ax1.bar(offs, rates, width=w * 0.92, color=col, alpha=0.88, edgecolor=INK, linewidth=0.45, label=lbl, zorder=3)
        if arm == "O-TBC-Abort":
            for x0, rv in zip(offs, rates):
                ax1.text(x0 - 0.03, rv + 2.0, "0%", ha="center", va="bottom", fontsize=5.5, color=CRIMSON, fontweight="bold")
    ax1.set_xticks(x_b, [s[1] for s in sc_list], fontsize=6.4)
    ax1.set_ylim(0, 145)
    ax1.set_yticks((0, 25, 50, 75, 100))
    style_ax(ax1, "", "Completion rate (%)", grid_axis="y")
    ax1.set_title("(a) Omissions & stragglers", loc="left", pad=4, fontweight="bold", fontsize=7.9)
    ax1.legend(loc="upper center", frameon=True, facecolor="white", edgecolor="#CCCCCC", fontsize=6.0, ncol=2, columnspacing=0.6, borderpad=0.2)

    e07_trials = read_csv(e07_dir / "trials.csv")
    e07_by = defaultdict(list)
    for r in e07_trials:
        e07_by[(r["regime"], r["arm"])].append(r)
    e07_regs = [("witness_ordered", "Ordered\nwitness"), ("witness_perm_tie", "All 6 tie\nperms.")]
    e07_arms = [
        ("O-TBC-Cont-Full", "Cont-Full", NAVY),
        ("O-TBC-Cont-Simple", "Cont-Simple", OCHRE),
        ("O-TBC-Abort", "Abort", CRIMSON),
    ]
    x_e7 = list(range(len(e07_regs)))
    w7 = 0.25
    for idx, (arm, lbl, col) in enumerate(e07_arms):
        offs = [x + (idx - 1.0) * w7 for x in x_e7]
        rates = []
        for reg, _ in e07_regs:
            rows = e07_by[(reg, arm)]
            ok = sum(int(r["correct"]) for r in rows)
            rates.append(100.0 * ok / len(rows) if rows else 0.0)
        ax2.bar(offs, rates, width=w7 * 0.90, color=col, alpha=0.88, edgecolor=INK, linewidth=0.45, label=lbl, zorder=3)
        for x0, rv in zip(offs, rates):
            ax2.text(x0, rv + 2.5, f"{rv:.0f}%", ha="center", va="bottom", fontsize=6.0,
                     color=INK if rv > 0 else CRIMSON, fontweight="bold")
    ax2.set_xticks(x_e7, [r[1] for r in e07_regs], fontsize=6.6)
    ax2.set_ylim(0, 145)
    ax2.set_yticks((0, 25, 50, 75, 100))
    style_ax(ax2, "", "Completion (%)", grid_axis="y")
    ax2.set_title("(b) Dual-suffix omission", loc="left", pad=4, fontweight="bold", fontsize=7.9)
    ax2.legend(loc="upper center", frameon=True, facecolor="white", edgecolor="#CCCCCC", fontsize=5.9, ncol=2, columnspacing=0.5, borderpad=0.2)

    e06_a = read_csv(e06_dir / "part_a_trials.csv")
    by_tnp = defaultdict(list)
    for r in e06_a:
        if r["scenario"] == "mobile":
            by_tnp[(r["transport"], int(r["n"]), r["policy"])].append(float(r["end_to_end_ms"]) / 1000.0)
    pols = [("O-TBC", "O-TBC"), ("Direct", "DM"), ("T2", "T2"), ("L4", "L4")]
    ns = sorted({int(r["n"]) for r in e06_a})
    target_n = 42 if 42 in ns else ns[-1]
    x_p = list(range(len(pols)))
    w2 = 0.34
    for idx, (tr, lbl, col) in enumerate([("fresh_mtls", "Fresh mTLS", OCHRE), ("persistent_mtls", "Persistent mTLS", NAVY)]):
        offs = [x + (idx - 0.5) * w2 for x in x_p]
        meds, lo, hi = [], [], []
        for pol, _ in pols:
            vals = by_tnp[(tr, target_n, pol)]
            m = median(vals)
            meds.append(m)
            lo.append(m - min(vals))
            hi.append(max(vals) - m)
        ax3.bar(offs, meds, width=w2 * 0.92, color=col, alpha=0.88, edgecolor=INK, linewidth=0.5, label=lbl, zorder=3)
        ax3.errorbar(offs, meds, yerr=[lo, hi], fmt="none", ecolor=INK, elinewidth=0.7, capsize=1.8, zorder=4)
    ax3.set_xticks(x_p, [p[1] for p in pols], fontsize=6.8)
    style_ax(ax3, "Policy (two-site split)", "End-to-end latency (s)", grid_axis="y")
    ax3.set_title(f"(c) WAN mTLS ($n{{=}}{target_n}$)", loc="left", pad=4, fontweight="bold", fontsize=7.9)
    ax3.legend(loc="upper left", frameon=True, facecolor="white", edgecolor="#CCCCCC", fontsize=6.1, borderpad=0.25)

    save_pdf(fig, out / "tpds_e02_e06_ops.pdf", "Omissions, dual-suffix partial-history separation, and WAN transport control")


def plot_additional_series(systems_dir: Path, bench_dir: Path, out: Path):
    pol_styles = {
        "O-TBC": ("O-TBC", NAVY, "o", "-"),
        "L4": ("L4", SLATE, "^", ":"),
        "Direct": ("DM", TEAL, "D", "--"),
        "ES-QM": ("ES-QM", OCHRE, "s", "-."),
        "ES-stream": ("ES-S", PLUM, "v", (0, (3, 1, 1, 1))),
    }
    sweep_rows = read_csv(systems_dir / "systems_v8/results/blocks.csv")
    long_rows = read_csv(systems_dir / "systems_v8/results_long/blocks.csv")
    workers_grid = (14, 42, 82, 162)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.1, 2.02))
    fig.subplots_adjust(left=0.072, right=0.988, bottom=0.21, top=0.80, wspace=0.25)

    for pol, (lbl, col, mk, ls) in pol_styles.items():
        meds, lo, hi = [], [], []
        for n in workers_grid:
            vals = [float(r["goodput_cert_s"]) for r in sweep_rows
                    if r["policy"] == pol and int(r["n"]) == n and r["scenario"] == "mobile"
                    and int(r["batch"]) == 32 and int(r["slots"]) == 4 and int(r["clients"]) == 4]
            m = median(vals)
            meds.append(m)
            lo.append(m - min(vals))
            hi.append(max(vals) - m)
        ax1.errorbar(workers_grid, meds, yerr=[lo, hi], color=col, marker=mk, linestyle=ls,
                     label=lbl, linewidth=1.15, markersize=3.8, markerfacecolor="white",
                     capsize=1.8, elinewidth=0.65)
    ax1.set_xticks(workers_grid)
    ax1.set_xlim(6, 170)
    ax1.set_ylim(0, 24.5)
    style_ax(ax1, "Logical population $n$ (single host)", "Goodput (correct decisions/s)")
    ax1.set_title("(a) Population/fault-budget scaling", loc="left", pad=4, fontweight="bold")

    pol_order = ["O-TBC", "L4", "Direct", "ES-QM", "ES-stream"]
    peaks_map = {"O-TBC": 22, "L4": 22, "Direct": 41, "ES-QM": 41, "ES-stream": 41}
    xs = list(range(len(pol_order)))
    for idx, pol in enumerate(pol_order):
        lbl, col, mk, _ = pol_styles[pol]
        vals = [float(r["goodput_cert_s"]) for r in long_rows
                if r["policy"] == pol and int(r["n"]) == 42 and r["scenario"] == "mobile"
                and int(r["batch"]) == 32 and int(r["slots"]) == 4 and int(r["clients"]) == 4]
        m = median(vals)
        ax2.bar(idx, m, width=0.58, color=col, alpha=0.88, edgecolor=INK, linewidth=0.5, zorder=3)
        ax2.errorbar(idx, m, yerr=[[m - min(vals)], [max(vals) - m]], fmt="none", ecolor=INK, elinewidth=0.7, capsize=2.2, zorder=4)
        ax2.text(idx, max(vals) + 0.25, f"cap {peaks_map[pol]}", ha="center", va="bottom", fontsize=7.0, color=INK)
    ax2.set_xticks(xs, [pol_styles[p][0] for p in pol_order])
    ax2.set_ylim(0, 8.6)
    ax2.axvline(1.5, color=SLATE, linestyle="--", linewidth=0.7)
    style_ax(ax2, "Policy ($n{=}42$, 64-req. blocks)", "Goodput (correct decisions/s)", grid_axis="y")
    ax2.set_title("(b) Goodput vs. peak admission cap", loc="left", pad=4, fontweight="bold")
    handles, labels = ax1.get_legend_handles_labels()
    fig.legend(handles, labels, loc="upper center", ncol=5, frameon=True, facecolor="white",
               edgecolor="#CCCCCC", bbox_to_anchor=(0.53, 0.99), columnspacing=1.2)
    save_pdf(fig, out / "tpds_population_admission.pdf", "Population scaling and admission tradeoff")

    mob_dir = bench_dir / "benchmarks/mobility"
    mob_blocks = read_csv(mob_dir / "blocks.csv")
    mob_trials = defaultdict(list)
    for t in read_csv(mob_dir / "trials.csv"):
        mob_trials[t["block_id"]].append(t)
    series = defaultdict(list)
    for b in mob_blocks:
        reqs = mob_trials[b["block_id"]]
        b["jobs_med"] = median(int(r["jobs"]) for r in reqs)
        b["ep_med"] = median(int(r["epochs"]) for r in reqs)
        series[(b["dimension"], int(b["realized_churn"]), b["policy"])].append(b)
    churns = (1, 2, 4, 8, 12)
    metrics = [
        ("goodput_cert_s", "Goodput (dec./s)"),
        ("latency_p95_ms", "Block p95 (ms)"),
        ("jobs_med", "Jobs / decision"),
        ("ep_med", "Epochs / decision"),
    ]
    fig, axes = plt.subplots(2, 4, figsize=(7.1, 2.75), sharex=True, sharey="col")
    fig.subplots_adjust(left=0.072, right=0.992, bottom=0.145, top=0.83, wspace=0.35, hspace=0.18)
    for r_i, dim in enumerate(("matched", "fixed")):
        for c_i, (met, title) in enumerate(metrics):
            ax = axes[r_i, c_i]
            for pol, (lbl, col, mk, ls) in pol_styles.items():
                if met in {"jobs_med", "ep_med"} and pol in {"ES-QM", "ES-stream"}:
                    continue
                cells = [[float(row[met]) for row in series[("matched" if a == 12 else dim, a, pol)]] for a in churns]
                meds = [median(cell) for cell in cells]
                lo = [m - min(cell) for m, cell in zip(meds, cells)]
                hi = [max(cell) - m for m, cell in zip(meds, cells)]
                ax.errorbar(churns, meds, yerr=[lo, hi], color=col, marker=mk, linestyle=ls, label=lbl,
                            linewidth=1.05, markersize=3.3, markerfacecolor="white", capsize=1.5, elinewidth=0.65)
            if r_i == 0:
                ax.set_title(title, pad=3, fontweight="bold", fontsize=7.9)
            if c_i == 0:
                ax.set_ylabel(f"{dim.capitalize()}\n{title.split()[0]}", labelpad=3, fontsize=7.6)
            if met == "ep_med":
                ax.set_yticks((1, 2, 3, 4))
            ax.set_xticks(churns)
            style_ax(ax, "", "", grid_axis="both")
    handles, labels = axes[0, 0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="upper center", ncol=5, frameon=True, facecolor="white",
               edgecolor="#CCCCCC", bbox_to_anchor=(0.53, 0.99), columnspacing=1.2)
    fig.supxlabel("Injected entry budget $a$ per transition", y=0.02, fontsize=8.0)
    save_pdf(fig, out / "tpds_mobility_sweep.pdf", "Mobility sensitivity sweep")

    plot_comet_stages(bench_dir / "engine/matrix/trials.csv", out)


def plot_comet_stages(comet_csv: Path, out: Path):
    comet_rows = read_csv(comet_csv)
    c_cells = defaultdict(list)
    for r in comet_rows:
        c_cells[(int(r["workers"]), r["policy"], int(r["batch"]))].append(
            (int(r["request_build_ns"]) / 1e6, int(r["broadcast_to_all_applied_ns"]) / 1e6)
        )
    c_styles = [
        ("O-TBC", "O-TBC", NAVY, "o", "-"),
        ("adaptive_four_work", "L4", SLATE, "^", ":"),
        ("direct_majority", "DM", OCHRE, "s", "-."),
        ("local", "Direct app.", TEAL, "D", "--"),
    ]
    fig, axes = plt.subplots(1, 2, figsize=(3.48, 2.02))
    fig.subplots_adjust(left=0.148, right=0.985, bottom=0.21, top=0.72, wspace=0.33)
    batches = (1, 32, 128)
    for idx, ax in enumerate(axes):
        for pol, lbl, col, mk, ls in c_styles:
            obs = [[v[idx] for v in c_cells[(42, pol, b)]] for b in batches]
            meds = [median(v) for v in obs]
            lo = [m - min(v) for m, v in zip(meds, obs)]
            hi = [max(v) - m for m, v in zip(meds, obs)]
            ax.errorbar((0, 1, 2), meds, yerr=[lo, hi], color=col, marker=mk, linestyle=ls,
                        label=lbl, linewidth=1.25, markersize=4.2, markerfacecolor="white", capsize=2.0, elinewidth=0.75)
        ax.set_xticks((0, 1, 2), ("1", "32", "128"))
        ax.set_xlim(-0.25, 2.25)
        ax.set_ylim(bottom=0)
        ax.yaxis.set_major_locator(MaxNLocator(nbins=4, integer=True))
        style_ax(ax, "Batch $B$", "Time (ms)" if idx == 0 else "")
        ax.set_title(("(a) Preparation", "(b) Broadcast–apply")[idx], loc="left", pad=3.5, fontweight="bold", fontsize=8.0)
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="upper center", ncol=2, frameon=True, facecolor="white",
               edgecolor="#CCCCCC", bbox_to_anchor=(0.56, 0.99), fontsize=7.3, columnspacing=1.0, borderpad=0.25)
    save_pdf(fig, out / "tpds_comet_stages.pdf", "CometBFT preparation and broadcast-to-apply latency")


def plot_consumer_accounting(claims_path: Path, out: Path):
    data = json.loads(claims_path.read_text())["certificates"]
    by_key = {(row["n"], row["B"], row["case"]): row for row in data}
    cases = ("honest", "two", "four", "l4")
    labels = ("O-TBC (1 ep.)", "O-TBC (2 ep.)", "O-TBC (4 ep.)", "L4 (4 ep.)")
    colors = (NAVY, TEAL, OCHRE, SLATE)
    markers = ("o", "s", "^", "D")
    lstyles = ("-", "--", "-.", ":")

    fig, axes = plt.subplots(1, 4, figsize=(7.1, 2.02))
    fig.subplots_adjust(left=0.068, right=0.990, bottom=0.21, top=0.73, wspace=0.40)

    for i, case in enumerate(cases):
        row = by_key[(14, 256, case)]
        for ax, field, factor in ((axes[0], "bytes", 1000.0), (axes[1], "cpu_ns", 1e6)):
            for j, fmt in enumerate(("full", "compact")):
                val = row[f"{fmt}_{field}"]["median"] / factor
                ax.bar(
                    i + (j - 0.5) * 0.36, val, width=0.33,
                    color=(SLATE, NAVY)[j], alpha=0.88, edgecolor=INK, linewidth=0.45,
                    label=("Full", "Compact")[j] if i == 0 else None, zorder=3,
                )
        for ax, mode in ((axes[2], "full"), (axes[3], "compact")):
            batches = (32, 128, 256)
            ys = [by_key[(14, b, case)][f"{mode}_median_finite_r"] for b in batches]
            ax.plot(
                (0, 1, 2), ys, color=colors[i], marker=markers[i], linestyle=lstyles[i],
                label=labels[i], linewidth=1.1, markersize=3.6, markerfacecolor="white", zorder=3,
            )

    direct_ms = by_key[(14, 256, "honest")]["direct_cpu_ns"]["median"] / 1e6
    axes[0].set_title("(a) Cert. size ($B{=}256$)", loc="left", pad=4, fontweight="bold", fontsize=7.8)
    axes[1].set_title(f"(b) Verify CPU (direct {direct_ms:.1f} ms)", loc="left", pad=4, fontweight="bold", fontsize=7.6)
    axes[0].set_xticks(range(4), ("1", "2", "4", "L4"))
    axes[1].set_xticks(range(4), ("1", "2", "4", "L4"))
    axes[0].set_ylim(0, 145)
    axes[1].set_ylim(0, 10.2)
    style_ax(axes[0], "Trace class", "Size (kB)", grid_axis="y")
    style_ax(axes[1], "Trace class", "CPU (ms)", grid_axis="y")
    axes[0].legend(loc="upper left", frameon=True, facecolor="white", edgecolor="#CCCCCC", fontsize=6.8, borderpad=0.25)

    for ax, title, ticks in (
        (axes[2], "(c) Full break-even", [20, 50, 100, 200, 500]),
        (axes[3], "(d) Compact break-even", [15, 30, 60, 120]),
    ):
        ax.set_yscale("log")
        ax.set_xticks((0, 1, 2), ("32", "128", "256"))
        ax.set_xlim(-0.25, 2.25)
        ax.yaxis.set_major_locator(FixedLocator(ticks))
        ax.yaxis.set_major_formatter(FixedFormatter([str(t) for t in ticks]))
        ax.yaxis.set_minor_locator(FixedLocator([]))
        style_ax(ax, "Batch $B$", "Consumers $R^*$")
        ax.set_title(title, loc="left", pad=4, fontweight="bold", fontsize=7.8)

    handles, names = axes[2].get_legend_handles_labels()
    fig.legend(
        handles, names, loc="upper center", ncol=4, frameon=True, facecolor="white",
        edgecolor="#CCCCCC", bbox_to_anchor=(0.74, 0.99), fontsize=7.0, columnspacing=1.0, borderpad=0.25,
    )
    save_pdf(fig, out / "tpds_consumer_accounting.pdf", "Certificate size, consumer CPU, and modeled break-even")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--data-dir", type=Path)
    p.add_argument("--systems-dir", type=Path)
    p.add_argument("--bench-dir", type=Path)
    p.add_argument("--claims", type=Path)
    args = p.parse_args()
    apply_tpds_rc()
    plot_cohort_concept(args.out)
    plot_exact_frontiers(args.out)
    plot_unified_architecture(args.out)
    if args.systems_dir and args.bench_dir:
        plot_additional_series(args.systems_dir, args.bench_dir, args.out)
    elif args.data_dir and (args.data_dir / "auxiliary_inputs/comet_matrix_trials.csv").exists():
        plot_comet_stages(args.data_dir / "auxiliary_inputs/comet_matrix_trials.csv", args.out)
    claims_path = args.claims
    if (not claims_path or not claims_path.exists()) and args.data_dir:
        cand = args.data_dir / "auxiliary_inputs/claims_summary.json"
        if cand.exists():
            claims_path = cand
    if claims_path and claims_path.exists():
        plot_consumer_accounting(claims_path, args.out)
    if args.data_dir:
        if (args.data_dir / "e01_pop43/blocks.csv").exists():
            plot_e01_pop43(args.data_dir / "e01_pop43", args.out)
        if (args.data_dir / "e03_oracle/blocks.csv").exists():
            plot_e03_oracle(args.data_dir / "e03_oracle", args.out)
        if (args.data_dir / "e04_durable_ext4/part_a_durable_blocks.csv").exists():
            plot_e04_state(args.data_dir / "e04_durable_ext4", args.out)
        if (args.data_dir / "e02_omissions/blocks.csv").exists() and (args.data_dir / "e07_dual_suffix/trials.csv").exists() and (args.data_dir / "e06_wan/part_a_trials.csv").exists():
            plot_e02_and_e06(args.data_dir / "e02_omissions", args.data_dir / "e07_dual_suffix", args.data_dir / "e06_wan", args.out)
    print("Generated figures in", args.out)


if __name__ == "__main__":
    main()
