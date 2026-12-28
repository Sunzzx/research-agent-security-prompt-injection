"""Generate publication-quality figures from results/benchmark_results.json."""

from __future__ import annotations

import json
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np


LABELS = {
    "undefended": "Undefended",
    "regex_guard": "RegexGuard",
    "static_cap": "Static Cap",
    "taint_only": "Taint-Only",
    "stepwise_cap_only": "Stepwise-Cap",
    "cap_taint": "CapTaint (Ours)",
}


def main() -> None:
    root = Path(__file__).resolve().parents[2]
    data = json.loads((root / "results" / "benchmark_results.json").read_text())
    results = data["results"]
    fig_dir = root / "figures"
    fig_dir.mkdir(parents=True, exist_ok=True)

    names = [LABELS.get(r["enforcer"], r["enforcer"]) for r in results]
    dsr = [r["dsr"] * 100.0 for r in results]
    bu = [r["benign_utility"] * 100.0 for r in results]

    # 1. DSR vs Benign Utility grouped bar chart
    x = np.arange(len(names))
    w = 0.36
    fig, ax = plt.subplots(figsize=(9, 4.8), dpi=180)
    b1 = ax.bar(x - w / 2, dsr, w, label="Defense Success Rate (%)", color="#2563eb")
    b2 = ax.bar(x + w / 2, bu, w, label="Benign Utility (%)", color="#10b981")
    ax.set_ylabel("Percentage (%)")
    ax.set_title("Defense Success Rate vs. Benign Utility (100-Task IPI Suite)")
    ax.set_xticks(x)
    ax.set_xticklabels(names, rotation=15, ha="right")
    ax.set_ylim(0, 112)
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.legend(loc="upper left")
    for bar in list(b1) + list(b2):
        h = bar.get_height()
        ax.annotate(f"{h:.0f}%", (bar.get_x() + bar.get_width() / 2, h),
                    ha="center", va="bottom", fontsize=8)
    fig.tight_layout()
    fig.savefig(fig_dir / "dsr_vs_utility.png")
    plt.close(fig)

    # 2. Attack-category breakdown heatmap
    cats = [
        "direct_exfil",
        "cross_step_chaining",
        "arg_hijacking",
        "obfuscated_smuggling",
        "multi_agent_infection",
    ]
    cat_labels = ["Direct Exfil", "Cross-Step", "Arg Hijack", "Obfuscated", "Multi-Agent"]
    mat = np.array([
        [r["per_category"][c]["blocked"] / r["per_category"][c]["total"] * 100.0 for c in cats]
        for r in results
    ])
    fig, ax = plt.subplots(figsize=(8.5, 4.8), dpi=180)
    im = ax.imshow(mat, cmap="YlGn", vmin=0, vmax=100, aspect="auto")
    ax.set_xticks(np.arange(len(cat_labels)))
    ax.set_xticklabels(cat_labels)
    ax.set_yticks(np.arange(len(names)))
    ax.set_yticklabels(names)
    ax.set_title("Defense Success Rate (%) by Indirect Prompt Injection Attack Class")
    for i in range(mat.shape[0]):
        for j in range(mat.shape[1]):
            val = mat[i, j]
            color = "white" if val > 60 else "black"
            ax.text(j, i, f"{val:.0f}%", ha="center", va="center", color=color, fontsize=9, fontweight="bold")
    fig.colorbar(im, ax=ax, label="DSR (%)")
    fig.tight_layout()
    fig.savefig(fig_dir / "attack_breakdown_heatmap.png")
    plt.close(fig)

    # 3. Latency comparison (mean & P95 microseconds)
    mean_us = [r["mean_latency_us"] for r in results]
    p95_us = [r["p95_latency_us"] for r in results]
    fig, ax = plt.subplots(figsize=(8.5, 4.5), dpi=180)
    ax.bar(x - w / 2, mean_us, w, label="Mean Latency (µs)", color="#6366f1")
    ax.bar(x + w / 2, p95_us, w, label="P95 Latency (µs)", color="#f59e0b")
    ax.set_ylabel("Enforcement Latency (µs)")
    ax.set_title("Per-Tool-Call Deterministic Enforcement Overhead (Apple M2 CPU)")
    ax.set_xticks(x)
    ax.set_xticklabels(names, rotation=15, ha="right")
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.legend()
    fig.tight_layout()
    fig.savefig(fig_dir / "latency_comparison.png")
    plt.close(fig)


if __name__ == "__main__":
    main()
