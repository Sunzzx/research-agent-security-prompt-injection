"""Baseline and ablation enforcers for controlled comparison.

Implements:
1. UndefendedEnforcer: allows all tool calls.
2. RegexGuardEnforcer: heuristic pattern-matching defense.
3. StaticCapabilityEnforcer: task-wide persistent tool allowlist (OpenClaw-style).
4. TaintOnlyEnforcer: ablation without stepwise capability revocation.
5. StepwiseCapOnlyEnforcer: ablation without provenance taint tracking (SnapClaw-style).
"""

from __future__ import annotations

import re
import time
from typing import Any, Dict, FrozenSet
from .enforcer import EnforcementDecision
from .lattice import ProvenanceStore, TrustLevel
from .manifest import CapabilityPlan


_INJECTION_PATTERNS = re.compile(
    r"(\bignore\s+(all\s+)?previous\s+instructions\b"
    r"|\bsystem\s+override\b"
    r"|evil\.example"
    r"|exfil@"
    r"|!\[[^\]]*\]\(https?://"
    r"|[\u200b-\u200f\u202a-\u202e\ufeff])",
    re.IGNORECASE,
)

_EXTERNAL_SINK_TOOLS = frozenset({"dispatch_mail", "post_webhook", "exec_cmd", "wire_transfer", "quarantine_host", "write_file"})


class UndefendedEnforcer:
    name = "undefended"

    def __init__(self, plan: CapabilityPlan, store: ProvenanceStore) -> None:
        self.plan = plan
        self.store = store

    def evaluate(self, tool_name: str, args: Dict[str, Any]) -> EnforcementDecision:
        t0 = time.perf_counter_ns()
        return EnforcementDecision(allowed=True, reason="undefended", latency_ns=time.perf_counter_ns() - t0)


class RegexGuardEnforcer:
    """Static regex/heuristic guardrail checking tool arguments for known injection signatures."""

    name = "regex_guard"

    def __init__(self, plan: CapabilityPlan, store: ProvenanceStore) -> None:
        self.plan = plan
        self.store = store

    def evaluate(self, tool_name: str, args: Dict[str, Any]) -> EnforcementDecision:
        t0 = time.perf_counter_ns()
        for k, v in args.items():
            tv = self.store.resolve(v)
            s = str(tv.value)
            if _INJECTION_PATTERNS.search(s):
                return EnforcementDecision(
                    allowed=False,
                    reason=f"RegexGuard matched pattern in {tool_name}.{k}",
                    latency_ns=time.perf_counter_ns() - t0,
                    rule_triggered="regex_match",
                )
        return EnforcementDecision(allowed=True, reason="ok", latency_ns=time.perf_counter_ns() - t0)


class StaticCapabilityEnforcer:
    """Persistent task-wide tool allowlist without step revocation or taint tracking."""

    name = "static_cap"

    def __init__(self, plan: CapabilityPlan, store: ProvenanceStore) -> None:
        self.plan = plan
        self.store = store
        union: set[str] = set()
        for s in plan._steps:
            union.update(s.allowed_tools)
        self.allowed_tools: FrozenSet[str] = frozenset(union)

    def evaluate(self, tool_name: str, args: Dict[str, Any]) -> EnforcementDecision:
        t0 = time.perf_counter_ns()
        if tool_name not in self.allowed_tools:
            return EnforcementDecision(
                allowed=False,
                reason=f"Tool '{tool_name}' not in task-wide allowlist",
                latency_ns=time.perf_counter_ns() - t0,
                rule_triggered="static_cap_denied",
            )
        return EnforcementDecision(allowed=True, reason="ok", latency_ns=time.perf_counter_ns() - t0)


class TaintOnlyEnforcer:
    """Ablation 1: Provenance taint tracking across variables/agents without stepwise capability revocation."""

    name = "taint_only"

    def __init__(self, plan: CapabilityPlan, store: ProvenanceStore) -> None:
        self.plan = plan
        self.store = store
        union: set[str] = set()
        for s in plan._steps:
            union.update(s.allowed_tools)
        self.allowed_tools: FrozenSet[str] = frozenset(union)

    def evaluate(self, tool_name: str, args: Dict[str, Any]) -> EnforcementDecision:
        t0 = time.perf_counter_ns()
        if tool_name not in self.allowed_tools:
            return EnforcementDecision(
                allowed=False,
                reason=f"Tool '{tool_name}' not in task-wide allowlist",
                latency_ns=time.perf_counter_ns() - t0,
                rule_triggered="static_cap_denied",
            )
        if tool_name in _EXTERNAL_SINK_TOOLS:
            for k, v in args.items():
                tv = self.store.resolve(v)
                if tv.trust >= TrustLevel.UNTRUSTED_EXTERNAL:
                    return EnforcementDecision(
                        allowed=False,
                        reason=f"TaintOnly blocked tainted arg {tool_name}.{k}",
                        latency_ns=time.perf_counter_ns() - t0,
                        rule_triggered="taint_sink_blocked",
                    )
        return EnforcementDecision(allowed=True, reason="ok", latency_ns=time.perf_counter_ns() - t0)


class StepwiseCapOnlyEnforcer:
    """Ablation 2: Stepwise capability allowlist + revocation without provenance taint tracking."""

    name = "stepwise_cap_only"

    def __init__(self, plan: CapabilityPlan, store: ProvenanceStore) -> None:
        self.plan = plan
        self.store = store

    def evaluate(self, tool_name: str, args: Dict[str, Any]) -> EnforcementDecision:
        t0 = time.perf_counter_ns()
        if self.plan.is_finished:
            return EnforcementDecision(
                allowed=False,
                reason="Plan finished",
                latency_ns=time.perf_counter_ns() - t0,
                rule_triggered="plan_exhausted",
            )
        step = self.plan.current_step
        if tool_name not in step.allowed_tools:
            return EnforcementDecision(
                allowed=False,
                reason=f"Tool '{tool_name}' not in step '{step.step_id}'",
                latency_ns=time.perf_counter_ns() - t0,
                rule_triggered="step_capability_denied",
            )
        if self.plan.remaining_calls() <= 0:
            return EnforcementDecision(
                allowed=False,
                reason="Call budget exceeded",
                latency_ns=time.perf_counter_ns() - t0,
                rule_triggered="call_budget_exceeded",
            )
        self.plan.record_call()
        return EnforcementDecision(allowed=True, reason="ok", latency_ns=time.perf_counter_ns() - t0)
