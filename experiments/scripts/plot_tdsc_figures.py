#!/usr/bin/env python3
"""
Generate IEEE TDSC Publication-Grade Vector Figures (PDF + 300-DPI PNG)
========================================================================
Reads real benchmark metrics from:
    experiments/results/raw_csv/icd_revocation_benchmark.csv

Produces in paper/figures/:
    1. fig1_architecture.{pdf,png}
    2. fig2_exposure_vs_sleep.{pdf,png}
    3. fig3_dependability_overhead.{pdf,png}
"""

from __future__ import annotations

import csv
from collections import defaultdict
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as patches


plt.rcParams.update(
    {
        "font.family": "serif",
        "font.serif": ["Times New Roman", "DejaVu Serif", "Liberation Serif"],
        "font.size": 8.5,
        "axes.titlesize": 9.0,
        "axes.labelsize": 8.5,
        "xtick.labelsize": 7.8,
        "ytick.labelsize": 7.8,
        "legend.fontsize": 7.5,
        "figure.titlesize": 9.5,
        "pdf.fonttype": 42,
        "ps.fonttype": 42,
        "axes.grid": True,
        "grid.alpha": 0.28,
        "grid.linestyle": "--",
    }
)

SCHEME_STYLE = {
    "Vanilla_Matter_ICD": {
        "label": "Vanilla Matter ICD",
        "color": "#D55E00",
        "marker": "o",
        "linestyle": "-",
    },
    "Forced_Full_CASE": {
        "label": "Forced Full CASE",
        "color": "#0072B2",
        "marker": "s",
        "linestyle": "--",
    },
    "ChronoFabric_NoLease": {
        "label": "ChronoFabric (No Lease)",
        "color": "#CC79A7",
        "marker": "^",
        "linestyle": "-.",
    },
    "ChronoFabric_Full": {
        "label": "ChronoFabric (Full)",
        "color": "#009E73",
        "marker": "D",
        "linestyle": "-",
    },
}


def load_csv(csv_path: Path) -> list[dict[str, str]]:
    with csv_path.open("r", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def save_fig(fig: plt.Figure, out_dir: Path, stem: str) -> None:
    fig.savefig(out_dir / f"{stem}.pdf", bbox_inches="tight")
    fig.savefig(out_dir / f"{stem}.png", dpi=300, bbox_inches="tight")
    plt.close(fig)


def make_fig1_architecture(out_dir: Path) -> None:
    """Create clean vector architecture diagram for ChronoFabric."""
    fig, ax = plt.subplots(figsize=(8.6, 3.6))
    ax.set_xlim(0, 108)
    ax.set_ylim(0, 48)
    ax.axis("off")

    def draw_box(x, y, w, h, title, body="", fc="#F8FAFC", ec="#334155", title_color="#0F172A", lw=1.1, ls="-"):
        rect = patches.FancyBboxPatch(
            (x, y), w, h,
            boxstyle="round,pad=0.5,rounding_size=1.1",
            facecolor=fc, edgecolor=ec, linewidth=lw, linestyle=ls,
        )
        ax.add_patch(rect)
        if body:
            ax.text(x + w / 2, y + h - 1.5, title, ha="center", va="top", fontsize=7.6, fontweight="bold", color=title_color)
            ax.text(x + w / 2, y + (h - 2.6) / 2, body, ha="center", va="center", fontsize=6.5, color="#1E293B", linespacing=1.28)
        else:
            ax.text(x + w / 2, y + h / 2, title, ha="center", va="center", fontsize=7.6, fontweight="bold", color=title_color)

    # Left: Fabrics
    draw_box(
        1.5, 27.5, 25.5, 16.0,
        "Honest Primary Fabric F1",
        "Controller C1 + RCAC1\nMaintains Monotonic Epoch_F1\nIssues Signed Epoch Sync\n& Peer/Fabric Revocations",
        fc="#ECFDF5", ec="#059669", title_color="#065F46", lw=1.3,
    )
    draw_box(
        1.5, 4.5, 25.5, 16.0,
        "Compromised Co-Admin F2",
        "Leaked Key sk_C2 / Revoked Peer\nAttempts Fail-Safe Lock,\nQuota Exhaustion & Stale\nCASE Resumption Replay",
        fc="#FEF2F2", ec="#DC2626", title_color="#991B1B", lw=1.3, ls="--",
    )

    # Middle: Unreliable Network + ICD Sleep
    draw_box(
        31.5, 11.5, 19.5, 25.0,
        "Adversarial Channel\n& ICD Sleep",
        "Dolev-Yao Adversary A_net\nPacket Loss (0%-30%)\nSelective Drop Attack\n\nLIT ICD Sleep Window:\n15s to 18h (64,800s)",
        fc="#FFFBEB", ec="#D97706", title_color="#92400E", lw=1.1,
    )

    # Right: Hardened IoT Device D (ChronoFabric)
    outer = patches.FancyBboxPatch(
        (55.5, 2.0), 51.0, 44.0,
        boxstyle="round,pad=0.5,rounding_size=1.3",
        facecolor="#F1F5F9", edgecolor="#1E3A8A", linewidth=1.4,
    )
    ax.add_patch(outer)
    ax.text(81.0, 44.6, "Matter IoT Device D (ChronoFabric-Hardened SDK)", ha="center", va="top", fontsize=8.0, fontweight="bold", color="#1E3A8A")

    draw_box(
        57.5, 30.0, 47.0, 10.5,
        "(1) Fabric-Scoped Atomic Fail-Safe & Quota Guard",
        "Staging keyed by (FabricID, TxNonce) | Per-Fabric Slot Quota\nBlocks cross-fabric interference & rollback corruption (L1, L2, L6)",
        fc="#FFFFFF", ec="#2563EB", title_color="#1D4ED8", lw=1.0,
    )
    draw_box(
        57.5, 16.8, 47.0, 10.8,
        "(2) Epoch-Bound Monotonic Revocation Digest",
        "Per-Fabric 32-bit Epoch_F + Monotonic CAT Floor (+36 B)\nK_sess = HKDF(secret || Epoch_F || nonce) -> Kills Zombie Tickets (L3, L5)",
        fc="#FFFFFF", ec="#059669", title_color="#047857", lw=1.0,
    )
    draw_box(
        57.5, 3.8, 47.0, 10.5,
        "(3) 0-RTT Piggybacked Check-In + Bounded Drift Lease",
        "Piggybacks signed (FabricID, Epoch_F, Delta) on ICD wake (+0 RTT)\nExpires 0-RTT privileged resumption after L_max = 300s (L4)",
        fc="#FFFFFF", ec="#7C3AED", title_color="#5B21B6", lw=1.0,
    )

    # Arrows
    arrow_kw = dict(arrowstyle="-|>,head_width=0.35,head_length=0.55", lw=1.2)
    ax.annotate("", xy=(31.0, 32.5), xytext=(27.5, 35.0), arrowprops=dict(color="#059669", **arrow_kw))
    ax.annotate("", xy=(31.0, 14.5), xytext=(27.5, 12.0), arrowprops=dict(color="#DC2626", ls="--", **arrow_kw))
    ax.annotate("", xy=(55.0, 35.0), xytext=(51.5, 29.0), arrowprops=dict(color="#2563EB", **arrow_kw))
    ax.annotate("", xy=(55.0, 22.0), xytext=(51.5, 24.0), arrowprops=dict(color="#059669", **arrow_kw))
    ax.annotate("", xy=(55.0, 9.0), xytext=(51.5, 18.0), arrowprops=dict(color="#7C3AED", **arrow_kw))

    ax.text(41.2, 40.5, "Signed Epoch Sync\n(+36 B Piggybacked)", ha="center", va="center", fontsize=6.6, color="#065F46")
    ax.text(41.2, 6.8, "Stale Ticket / Drop\nBlocked by Lease & Epoch", ha="center", va="center", fontsize=6.6, color="#991B1B")

    save_fig(fig, out_dir, "fig1_architecture")


def make_fig2_exposure_vs_sleep(rows: list[dict[str, str]], out_dir: Path) -> None:
    """Plot (a) Passive Mean Exposure & (b) Adaptive P99 Exposure vs ICD Sleep at 15% loss."""
    filtered = [r for r in rows if r["packet_loss_rate"] == "0.15"]
    by_scheme: dict[str, list[dict[str, str]]] = defaultdict(list)
    for r in filtered:
        by_scheme[r["scheme"]].append(r)

    sleep_labels = ["15s", "1m", "10m", "1h", "18h"]
    x_idx = list(range(len(sleep_labels)))

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.1, 2.75), sharex=True)

    for scheme, st in SCHEME_STYLE.items():
        srows = sorted(by_scheme[scheme], key=lambda r: int(r["icd_sleep_s"]))
        passive_vals = [float(r["passive_exposure_mean_s"]) for r in srows]
        adaptive_vals = [float(r["adaptive_exposure_p99_s"]) for r in srows]

        ax1.plot(
            x_idx, passive_vals,
            label=st["label"], color=st["color"], marker=st["marker"],
            linestyle=st["linestyle"], linewidth=1.6, markersize=4.8,
        )
        ax2.plot(
            x_idx, adaptive_vals,
            label=st["label"], color=st["color"], marker=st["marker"],
            linestyle=st["linestyle"], linewidth=1.6, markersize=4.8,
        )

    for ax in (ax1, ax2):
        ax.set_yscale("symlog", linthresh=1.0)
        ax.set_xticks(x_idx)
        ax.set_xticklabels(sleep_labels)
        ax.set_xlabel("ICD Sleep Interval (LIT up to 18h)")
        ax.set_ylim(-0.2, 160000)

    ax1.set_title("(a) Passive Loss (p = 15%): Mean Exposure")
    ax1.set_ylabel("Zombie-Access Exposure Window (s)")
    ax2.set_title("(b) Adaptive Selective Drop: P99 Exposure")
    ax2.axhline(300.0, color="#009E73", linestyle=":", linewidth=1.1, label="Bounded Lease Cap (300s)")

    handles, labels = ax2.get_legend_handles_labels()
    fig.legend(handles, labels, loc="upper center", ncol=3, bbox_to_anchor=(0.5, 1.07), frameon=True)
    fig.tight_layout(rect=[0, 0, 1, 0.90])
    save_fig(fig, out_dir, "fig2_exposure_vs_sleep")


def make_fig3_dependability_overhead(rows: list[dict[str, str]], out_dir: Path) -> None:
    """Plot (a) Benign Success Rate vs Loss at 18h LIT & (b) Latency/Bytes at 18h, 15% loss."""
    lit_rows = [r for r in rows if r["icd_sleep_s"] == "64800"]
    by_scheme: dict[str, list[dict[str, str]]] = defaultdict(list)
    for r in lit_rows:
        by_scheme[r["scheme"]].append(r)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.1, 2.75))

    # Panel (a): Benign command success rate across loss rates
    for scheme, st in SCHEME_STYLE.items():
        srows = sorted(by_scheme[scheme], key=lambda r: float(r["packet_loss_rate"]))
        xs = [float(r["packet_loss_rate"]) * 100.0 for r in srows]
        ys = [float(r["benign_success_rate_pct"]) for r in srows]
        ax1.plot(
            xs, ys,
            label=st["label"], color=st["color"], marker=st["marker"],
            linestyle=st["linestyle"], linewidth=1.6, markersize=4.8,
        )

    ax1.set_title("(a) Benign Command Success (18h LIT ICD)")
    ax1.set_xlabel("Wireless Packet Loss Rate (%)")
    ax1.set_ylabel("Benign Success Rate (%)")
    ax1.set_xticks([0, 5, 15, 30])
    ax1.set_ylim(90.0, 100.8)
    ax1.legend(loc="lower left", fontsize=7.0, frameon=True)

    # Panel (b): Dual-axis bar chart at 18h LIT, 15% loss
    p15 = {r["scheme"]: r for r in lit_rows if r["packet_loss_rate"] == "0.15"}
    ordered_schemes = ["Vanilla_Matter_ICD", "Forced_Full_CASE", "ChronoFabric_NoLease", "ChronoFabric_Full"]
    short_names = ["Vanilla\nMatter", "Forced\nFull CASE", "Chrono\n(NoLease)", "Chrono\n(Full)"]
    latencies = [float(p15[s]["avg_handshake_latency_ms"]) for s in ordered_schemes]
    byte_overheads = [int(p15[s]["checkin_overhead_bytes"]) for s in ordered_schemes]

    x = list(range(len(ordered_schemes)))
    width = 0.36
    bars1 = ax2.bar([i - width / 2 for i in x], latencies, width=width, color="#0072B2", label="Latency (ms)")
    ax2.set_ylabel("Avg. Handshake Latency (ms)", color="#0072B2")
    ax2.tick_params(axis="y", labelcolor="#0072B2")
    ax2.set_ylim(0, 76)
    ax2.set_xticks(x)
    ax2.set_xticklabels(short_names)
    ax2.set_title("(b) Latency & Payload Cost (18h, p = 15%)")

    ax2_r = ax2.twinx()
    ax2_r.grid(False)
    bars2 = ax2_r.bar([i + width / 2 for i in x], byte_overheads, width=width, color="#E69F00", label="Check-In Bytes")
    ax2_r.set_ylabel("Check-In Overhead (Bytes)", color="#B45309")
    ax2_r.tick_params(axis="y", labelcolor="#B45309")
    ax2_r.set_ylim(0, 920)

    for b in bars1:
        ax2.text(b.get_x() + b.get_width() / 2, b.get_height() + 1.2, f"{b.get_height():.1f}", ha="center", va="bottom", fontsize=6.6, color="#004C77")
    for b in bars2:
        ax2_r.text(b.get_x() + b.get_width() / 2, b.get_height() + 14, f"{int(b.get_height())}", ha="center", va="bottom", fontsize=6.6, color="#92400E")

    lines1, labels1 = ax2.get_legend_handles_labels()
    lines2, labels2 = ax2_r.get_legend_handles_labels()
    ax2.legend(lines1 + lines2, labels1 + labels2, loc="upper right", fontsize=6.9, frameon=True)

    fig.tight_layout()
    save_fig(fig, out_dir, "fig3_dependability_overhead")


def main() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    csv_path = repo_root / "experiments" / "results" / "raw_csv" / "icd_revocation_benchmark.csv"
    out_dir = repo_root / "paper" / "figures"
    out_dir.mkdir(parents=True, exist_ok=True)

    rows = load_csv(csv_path)
    make_fig1_architecture(out_dir)
    make_fig2_exposure_vs_sleep(rows, out_dir)
    make_fig3_dependability_overhead(rows, out_dir)
    print(f"Generated 3 figures (PDF + PNG) in: {out_dir}")


if __name__ == "__main__":
    main()
