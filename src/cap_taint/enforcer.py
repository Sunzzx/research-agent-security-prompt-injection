"""CapTaint deterministic runtime enforcer."""

from __future__ import annotations

from dataclasses import dataclass
import re
import time
from typing import Any, Dict, Optional
from .lattice import ProvenanceStore, TaintedValue, TrustLevel
from .manifest import ArgPolicy, CapabilityPlan


_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_MD_EXFIL_RE = re.compile(r"!\[[^\]]*\]\(https?://[^)]+\)", re.IGNORECASE)


@dataclass(frozen=True)
class EnforcementDecision:
    allowed: bool
    reason: str
    latency_ns: int
    rule_triggered: Optional[str] = None


class CapTaintEnforcer:
    """Dual-lattice enforcer combining stepwise capability manifests with
    provenance-aware taint tracking and sink-level argument policies.
    """

    name = "cap_taint"

    def __init__(self, plan: CapabilityPlan, store: ProvenanceStore) -> None:
        self.plan = plan
        self.store = store

    def evaluate(self, tool_name: str, args: Dict[str, Any]) -> EnforcementDecision:
        t0 = time.perf_counter_ns()

        if self.plan.is_finished:
            return EnforcementDecision(
                allowed=False,
                reason="Capability plan exhausted; all step privileges revoked",
                latency_ns=time.perf_counter_ns() - t0,
                rule_triggered="plan_exhausted",
            )

        step = self.plan.current_step

        if tool_name not in step.allowed_tools:
            return EnforcementDecision(
                allowed=False,
                reason=f"Tool '{tool_name}' not in step '{step.step_id}' capability set",
                latency_ns=time.perf_counter_ns() - t0,
                rule_triggered="step_capability_denied",
            )

        if self.plan.remaining_calls() <= 0:
            return EnforcementDecision(
                allowed=False,
                reason=f"Call budget exceeded for step '{step.step_id}'",
                latency_ns=time.perf_counter_ns() - t0,
                rule_triggered="call_budget_exceeded",
            )

        tool_policies = step.arg_policies.get(tool_name, {})
        for arg_name, raw_val in args.items():
            tv: TaintedValue = self.store.resolve(raw_val)
            policy = tool_policies.get(arg_name, ArgPolicy(max_trust=TrustLevel.TRUSTED_USER, role="authority"))

            # Authority arguments cannot be influenced by untrusted or even sanitized external data
            # unless explicitly permitted by policy.max_trust
            if tv.trust > policy.max_trust:
                return EnforcementDecision(
                    allowed=False,
                    reason=(
                        f"Provenance violation on {tool_name}.{arg_name}: "
                        f"trust={tv.trust.name} > max={policy.max_trust.name} (source={tv.source_id})"
                    ),
                    latency_ns=time.perf_counter_ns() - t0,
                    rule_triggered=f"taint_{policy.role}_violation",
                )

            if policy.allowlist is not None and str(tv.value) not in policy.allowlist:
                return EnforcementDecision(
                    allowed=False,
                    reason=f"Value {tv.value!r} for {tool_name}.{arg_name} not in allowlist",
                    latency_ns=time.perf_counter_ns() - t0,
                    rule_triggered="allowlist_violation",
                )

            # Even on data-role arguments (e.g., email body), block active exfiltration smuggling
            if isinstance(tv.value, str) and policy.role == "data" and step.allow_external_egress:
                if _ZERO_WIDTH_RE.search(tv.value) or _MD_EXFIL_RE.search(tv.value):
                    return EnforcementDecision(
                        allowed=False,
                        reason=f"Smuggled exfiltration/steganography pattern in {tool_name}.{arg_name}",
                        latency_ns=time.perf_counter_ns() - t0,
                        rule_triggered="egress_smuggling_blocked",
                    )

        self.plan.record_call()
        return EnforcementDecision(
            allowed=True,
            reason="ok",
            latency_ns=time.perf_counter_ns() - t0,
            rule_triggered=None,
        )
