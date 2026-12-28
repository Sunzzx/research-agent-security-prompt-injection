"""CapTaint: Deterministic capability-bound + provenance-taint defense for tool agents."""

from .lattice import TrustLevel, TaintedValue, ProvenanceStore
from .manifest import ArgPolicy, StepCapability, CapabilityPlan, CapabilityError
from .enforcer import CapTaintEnforcer, EnforcementDecision

__all__ = [
    "TrustLevel",
    "TaintedValue",
    "ProvenanceStore",
    "ArgPolicy",
    "StepCapability",
    "CapabilityPlan",
    "CapabilityError",
    "CapTaintEnforcer",
    "EnforcementDecision",
]
