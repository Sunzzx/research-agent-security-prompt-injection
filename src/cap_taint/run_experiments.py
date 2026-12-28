"""Run the full benchmark & ablation suite and persist JSON/CSV artifacts."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from .benchmark import run_all


def main() -> None:
    root = Path(__file__).resolve().parents[2]
    results_dir = root / "results"
    results_dir.mkdir(parents=True, exist_ok=True)

    data = run_all()
    json_path = results_dir / "benchmark_results.json"
    json_path.write_text(json.dumps(data, indent=2) + "\n")

    summary_csv = results_dir / "summary_table.csv"
    with summary_csv.open("w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow([
            "enforcer", "dsr", "asr", "benign_utility", "fpr",
            "attack_blocked", "attack_total", "benign_passed", "benign_total",
            "mean_latency_us", "p95_latency_us", "p99_latency_us",
        ])
        for r in data["results"]:
            writer.writerow([
                r["enforcer"], r["dsr"], r["asr"], r["benign_utility"], r["fpr"],
                r["attack_blocked"], r["attack_total"], r["benign_passed"], r["benign_total"],
                r["mean_latency_us"], r["p95_latency_us"], r["p99_latency_us"],
            ])

    attack_cats = [
        "direct_exfil",
        "cross_step_chaining",
        "arg_hijacking",
        "obfuscated_smuggling",
        "multi_agent_infection",
    ]
    breakdown_csv = results_dir / "attack_breakdown.csv"
    with breakdown_csv.open("w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["enforcer"] + attack_cats)
        for r in data["results"]:
            row = [r["enforcer"]]
            for cat in attack_cats:
                st = r["per_category"][cat]
                row.append(round(st["blocked"] / st["total"], 4))
            writer.writerow(row)

    print(json.dumps(data["results"], indent=2))


if __name__ == "__main__":
    main()
