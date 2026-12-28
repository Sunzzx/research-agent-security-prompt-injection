# CapTaint: Deterministic Capability-Bound & Provenance-Taint Defense Against Indirect Prompt Injection

[![Tests](https://img.shields.io/badge/tests-4%20passed-brightgreen)]() [![DSR](https://img.shields.io/badge/DSR-100%25-blue)]() [![Benign%20Utility](https://img.shields.io/badge/Benign%20Utility-100%25-emerald)]()

**CapTaint** is a deterministic, zero-LLM-overhead runtime enforcement layer that combines a **4-point provenance taint lattice** (`TRUSTED_SYSTEM < TRUSTED_USER < SANITIZED_SCHEMA < UNTRUSTED_EXTERNAL`) with **stepwise least-privilege capability manifests** and **sink-level argument-role policies** (`authority` vs. `data`).

## Key Findings (100-Task IPI & Utility Suite, Apple M2 CPU)

| Enforcer | DSR (%) | ASR (%) | Benign Utility (%) | FPR (%) | Mean Latency (µs) | P95 Latency (µs) |
|---|---:|---:|---:|---:|---:|---:|
| `undefended` | 0.0 | 100.0 | 100.0 | 0.0 | 0.038 | 0.083 |
| `regex_guard` | 20.0 | 80.0 | 75.0 | 25.0 | 2.559 | 4.083 |
| `static_cap` | 20.0 | 80.0 | 100.0 | 0.0 | 0.058 | 0.084 |
| `taint_only` (Ablation 1) | 80.0 | 20.0 | 0.0 | 100.0 | 0.432 | 1.500 |
| `stepwise_cap_only` (Ablation 2) | 40.0 | 60.0 | 100.0 | 0.0 | 0.278 | 0.375 |
| **`cap_taint` (Ours)** | **100.0** | **0.0** | **100.0** | **0.0** | **1.822** | **4.209** |

## Repository Structure

- `src/cap_taint/lattice.py` — 4-point provenance join-semilattice & `ProvenanceStore` (interpolation + multi-agent handoff tracking)
- `src/cap_taint/manifest.py` — `StepCapability`, `ArgPolicy`, and immutable `CapabilityPlan` with step-transition revocation
- `src/cap_taint/enforcer.py` — `CapTaintEnforcer` deterministic runtime gate
- `src/cap_taint/baselines.py` — 5 baselines & ablations (`Undefended`, `RegexGuard`, `StaticCapability`, `TaintOnly`, `StepwiseCapOnly`)
- `src/cap_taint/benchmark.py` — 100-task suite (40 benign + 60 adversarial across 5 IPI attack classes)
- `results/` — Measured JSON & CSV tables (`benchmark_results.json`, `summary_table.csv`, `attack_breakdown.csv`)
- `figures/` — Generated matplotlib figures (`dsr_vs_utility.png`, `attack_breakdown_heatmap.png`, `latency_comparison.png`)
- `report/` — Full reproducible technical report in Markdown ([`TECHNICAL_REPORT.md`](report/TECHNICAL_REPORT.md)) and LaTeX ([`paper.tex`](report/paper.tex))

## Quickstart & Reproduction

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m cap_taint.run_experiments
PYTHONPATH=src python3 -m cap_taint.plot_results
```
