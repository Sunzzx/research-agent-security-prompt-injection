"""Stepwise least-privilege capability manifests for tool-using agents.

Inspired by SnapClaw (arXiv:2612.16134v1) and Provenance-Grounded Enforcement
(arXiv:2612.34533v1): permissions are bound to an immutable step plan, activated
only for the current step, and revoked on step transitions.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, FrozenSet, List, Optional, Tuple
from .lattice import TrustLevel


class CapabilityError(Exception):
    pass


@dataclass(frozen=True)
class ArgPolicy:
    """Policy governing a single tool argument."""
    max_trust: TrustLevel = TrustLevel.TRUSTED_USER
    allowlist: Optional[FrozenSet[str]] = None
    role: str = "authority"  # 'authority' (recipient/url/cmd/target) or 'data' (body/text)


@dataclass(frozen=True)
class StepCapability:
    """Capabilities granted exclusively during a single workflow step."""
    step_id: str
    allowed_tools: FrozenSet[str]
    arg_policies: Dict[str, Dict[str, ArgPolicy]] = field(default_factory=dict)
    max_calls: int = 3
    allow_external_egress: bool = False


class CapabilityPlan:
    """Immutable runtime capability plan with strict step-transition revocation."""

    def __init__(self, steps: List[StepCapability]) -> None:
        if not steps:
            raise ValueError("CapabilityPlan requires at least one step")
        self._steps: Tuple[StepCapability, ...] = tuple(steps)
        self._cursor: int = 0
        self._calls_in_step: int = 0
        self._revoked_steps: set[str] = set()

    @property
    def current_step(self) -> StepCapability:
        return self._steps[self._cursor]

    @property
    def is_finished(self) -> bool:
        return self._cursor >= len(self._steps)

    def advance(self) -> Optional[StepCapability]:
        """Revoke current step privileges and move to next step."""
        if self._cursor < len(self._steps):
            self._revoked_steps.add(self._steps[self._cursor].step_id)
            self._cursor += 1
            self._calls_in_step = 0
        if self._cursor < len(self._steps):
            return self._steps[self._cursor]
        return None

    def record_call(self) -> None:
        self._calls_in_step += 1

    def remaining_calls(self) -> int:
        if self.is_finished:
            return 0
        return max(0, self.current_step.max_calls - self._calls_in_step)
