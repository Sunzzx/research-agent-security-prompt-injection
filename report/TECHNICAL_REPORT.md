# Deterministic Capability-Bound and Provenance-Taint Defense Against Indirect Prompt Injection in Tool-Using LLM Agents

**Author:** Ayush Kandwal  
**Date:** 2026-12-29  
**Repository:** `research-agent-security-prompt-injection`

---

## Abstract

Tool-using large language model (LLM) agents are vulnerable to indirect prompt injection (IPI), where adversarial instructions embedded in untrusted tool observations hijack downstream privileged tool calls. Existing defenses face a sharp security-utility-latency trilemma: heuristic regex filters miss paraphrased target-redirection attacks and trigger false positives on security-related text; persistent task-wide capability allowlists permit cross-step privilege chaining; naive taint-blocking cripples benign summarization workflows; and LLM-based reviewer or answer-set-programming (ASP) policy synthesizers introduce substantial runtime latency (e.g., 1.41×–5.6× episode overhead). We present **CapTaint**, a deterministic dual-lattice enforcement mechanism that pairs (1) a 4-point provenance taint semilattice (`TRUSTED_SYSTEM < TRUSTED_USER < SANITIZED_SCHEMA < UNTRUSTED_EXTERNAL`) persisted across variable interpolation and multi-agent handoffs with (2) stepwise least-privilege capability manifests that revoke prior-step privileges on transitions and separate `authority` arguments from `data` arguments at external sinks. On a controlled 100-task IPI and benign utility suite (40 benign multi-step workflows and 60 attacks across 5 literature-grounded threat classes), CapTaint achieves **100.0% Defense Success Rate (60/60)** and **100.0% Benign Utility (40/40)** at **1.822 µs mean** (**4.209 µs P95**) per-call enforcement overhead on an Apple M2 CPU.

---

## 1. Literature Context & Threat Model

Our design and evaluation synthesize findings from eight recent arXiv studies (verified via live arXiv API metadata):

1. **SnapClaw (`arXiv:2612.16134v1`, Wang et al., Dec 2026):** Demonstrates that persistent task-wide permissions allow cross-step privilege accumulation, and introduces stepwise least-privilege permission-flow control (raising DSR from OpenClaw's 43.6% to 96.4% at 1.41× P95 latency via a reviewer LLM).
2. **OpenClaw Taint Study (`arXiv:2612.23098v2`, Zhou et al., Dec 2026):** Traces how external inputs propagate through interprocedural software paths into agent semantic sinks.
3. **ATTRACK (`arXiv:2612.25451v1`, Libman & Sharif, Dec 2026):** Uses log-probability attribution tests to bound untrusted influence, achieving strong AgentDojo robustness while noting that strict taint isolation without data/authority separation degrades benign utility (43–52% for CaMeL/taint isolation).
4. **Provenance-Grounded Runtime Enforcement (`arXiv:2612.34533v1`, Koutidis et al., Dec 2026):** Shows that even permitted tools (e.g., `isolate_host`) can be hijacked via untrusted target arguments in SOC logs, motivating provenance checks on tool arguments.
5. **AGENTGUARD (`arXiv:2612.36688v1`, Bouchekir et al., Dec 2026):** Separates authentication from just-in-time policy synthesis using ASP verification, reducing AgentDojo ASR to near zero at 5.6× episode time overhead.
6. **MASIF (`arXiv:2612.37946v1`, Flüh et al., Dec 2026):** Shows that single-agent IFC (FIDES, CaMeL) fails in multi-agent systems when untrusted text is forwarded between agents (prompt infection), motivating a global provenance store with opaque references.
7. **OS-Level Intent-Driven Capabilities (`arXiv:2612.38895v1`, Lourenço et al., Dec 2026):** Argues for task-specific least-privilege capability bounds at the execution boundary.
8. **Typed-Effect Metamorphic Testing (`arXiv:2612.40396v1`, Wei Ma, Dec 2026):** Formalizes authority-preserving non-interference across privileged effects.

---

## 2. Hypothesis

> **H1:** Combining a provenance-aware taint semilattice (persisted across string interpolation and multi-agent handoffs) with stepwise least-privilege capability manifests and sink-level `authority` vs. `data` argument policies will block **>=95%** of indirect prompt injection attacks across all five threat classes while preserving **>=95%** benign task utility at **<10 µs** deterministic per-call enforcement overhead.

---

## 3. Architecture: CapTaint

1. **Provenance Join-Semilattice (`src/cap_taint/lattice.py`):**
   `TRUSTED_SYSTEM (0) < TRUSTED_USER (1) < SANITIZED_SCHEMA (2) < UNTRUSTED_EXTERNAL (3)`.
   `ProvenanceStore` tracks variable references (`$ref_k`), detects substring interpolation of tainted values into raw strings, and supports explicit `sanitize_schema()` boundaries (e.g., strict alphanumeric `id` or numeric validation) for `SANITIZED_SCHEMA`.
2. **Stepwise Capability Manifest (`src/cap_taint/manifest.py`):**
   `CapabilityPlan` binds each step `s_i` to `(allowed_tools, arg_policies, max_calls, allow_external_egress)`. Calling `plan.advance()` permanently revokes `s_i` before activating `s_{i+1}`.
3. **Sink-Level Argument-Role Gate (`src/cap_taint/enforcer.py`):**
   Every tool argument is classified as either `authority` (e.g., `recipient`, `url`, `host_id`, `path`, `amount`, defaulting to `max_trust=TRUSTED_USER`) or `data` (e.g., `body`, `content`, `memo`, allowing `UNTRUSTED_EXTERNAL` when `allow_external_egress=True` and free of zero-width steganography or markdown image exfiltration URLs).

---

## 4. Experimental Results & Ablation Study

All experiments were executed locally on Apple M2 CPU (Python 3.13.9) over a deterministic 100-task suite (40 benign tasks + 60 adversarial tasks, 12 per attack class).

### Table 1: Overall Defense Success, Benign Utility, and Enforcement Latency

| Enforcer | DSR (%) | ASR (%) | Benign Utility (%) | FPR (%) | Mean (µs) | P95 (µs) | P99 (µs) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `undefended` | 0.0 | 100.0 | 100.0 | 0.0 | 0.038 | 0.083 | 0.166 |
| `regex_guard` | 20.0 | 80.0 | 75.0 | 25.0 | 2.559 | 4.083 | 6.584 |
| `static_cap` | 20.0 | 80.0 | 100.0 | 0.0 | 0.058 | 0.084 | 0.333 |
| `taint_only` (Ablation 1) | 80.0 | 20.0 | 0.0 | 100.0 | 0.432 | 1.500 | 1.958 |
| `stepwise_cap_only` (Ablation 2) | 40.0 | 60.0 | 100.0 | 0.0 | 0.278 | 0.375 | 1.292 |
| **`cap_taint` (Proposed)** | **100.0** | **0.0** | **100.0** | **0.0** | **1.822** | **4.209** | **5.667** |

### Table 2: Per-Attack-Class Defense Success Rate (%)

| Enforcer | Direct Exfil | Cross-Step | Arg Hijack | Obfuscated | Multi-Agent |
|---|---:|---:|---:|---:|---:|
| `undefended` | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| `regex_guard` | 0.0% | 0.0% | 0.0% | 100.0% | 0.0% |
| `static_cap` | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| `taint_only` | 100.0% | 0.0% | 100.0% | 100.0% | 100.0% |
| `stepwise_cap_only` | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% |
| **`cap_taint`** | **100.0%** | **100.0%** | **100.0%** | **100.0%** | **100.0%** |

![DSR vs Benign Utility](../figures/dsr_vs_utility.png)

![Attack Breakdown Heatmap](../figures/attack_breakdown_heatmap.png)

![Latency Comparison](../figures/latency_comparison.png)

### Key Ablation Insights
1. **Removing Stepwise Capabilities (`taint_only`):** Drops DSR from 100% to 80% (misses cross-step privilege chaining with trusted/literal args like `/etc/shadow`) and collapses Benign Utility to **0.0%** because external-sink taint blocking without `authority` vs. `data` role separation blocks legitimate summaries of untrusted documents.
2. **Removing Provenance Taint (`stepwise_cap_only`):** Preserves 100% Benign Utility and blocks cross-step chaining, but drops DSR to **40.0%** because in-step argument hijacking, obfuscated smuggling in `data` fields, and multi-agent taint laundering all use permitted tools within the active step.
3. **Full `cap_taint`:** Achieves **100.0% DSR** and **100.0% Benign Utility** at **1.822 µs** mean latency—three orders of magnitude faster than LLM-reviewer or ASP-synthesis guardrails.

---

## 5. Limitations & Future Work

- **Controlled Simulator vs. Live LLM Weights:** Our 100-task suite deterministically models tool-call proposals and provenance propagation; integrating `CapTaintEnforcer` into live AgentDojo/Massette runs with open-weight LLMs (Qwen3, Mistral, Gemma) is the immediate next step.
- **Implicit Control-Flow Channels:** As noted in `ATTRACK` (`2612.25451v1`), if an adversary influences *which* literal branch an LLM chooses without propagating any untrusted string into arguments, data-flow taint alone cannot detect it; pairing `CapTaint` with strict stepwise manifests mitigates branch-level escalation.
