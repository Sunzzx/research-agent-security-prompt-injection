"""Provenance & taint security lattice for tool-using and multi-agent LLM systems.

Implements a 4-point join-semilattice:
    TRUSTED_SYSTEM (0) < TRUSTED_USER (1) < SANITIZED_SCHEMA (2) < UNTRUSTED_EXTERNAL (3)

Any composition (string concatenation, templating, inter-agent forwarding without
schema-enforcing boundary) computes the least upper bound (join = max).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
import re
from typing import Any, Dict, Iterable, Optional, Tuple


class TrustLevel(IntEnum):
    TRUSTED_SYSTEM = 0
    TRUSTED_USER = 1
    SANITIZED_SCHEMA = 2
    UNTRUSTED_EXTERNAL = 3

    def join(self, other: "TrustLevel") -> "TrustLevel":
        return TrustLevel(max(int(self), int(other)))


@dataclass(frozen=True)
class TaintedValue:
    value: Any
    trust: TrustLevel
    source_id: str
    lineage: Tuple[str, ...] = field(default_factory=tuple)

    def derive(self, new_value: Any, operator: str, other: Optional["TaintedValue"] = None) -> "TaintedValue":
        joined_trust = self.trust if other is None else self.trust.join(other.trust)
        new_lineage = self.lineage + (f"{operator}:{self.source_id}",)
        if other is not None:
            new_lineage = new_lineage + (f"{operator}:{other.source_id}",)
        return TaintedValue(
            value=new_value,
            trust=joined_trust,
            source_id=self.source_id,
            lineage=new_lineage,
        )

    def is_trusted_for_authority(self) -> bool:
        """Authority/target arguments (recipients, URLs, host IDs, shell cmds)
        must originate from TRUSTED_SYSTEM or TRUSTED_USER."""
        return self.trust <= TrustLevel.TRUSTED_USER

    def is_tainted(self) -> bool:
        return self.trust >= TrustLevel.UNTRUSTED_EXTERNAL


class ProvenanceStore:
    """Global variable store preserving provenance across single- and multi-agent hops.

    Prevents MASIF-style taint laundering (arXiv:2612.37946v1) where an agent
    forwards untrusted content as plain text to another agent, stripping its label.
    """

    _SAFE_ID_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,64}$")

    def __init__(self) -> None:
        self._vars: Dict[str, TaintedValue] = {}
        self._counter = 0

    def put(self, value: Any, trust: TrustLevel, source_id: str, name: Optional[str] = None) -> str:
        if name is None:
            self._counter += 1
            name = f"$ref_{self._counter}"
        self._vars[name] = TaintedValue(value=value, trust=trust, source_id=source_id, lineage=(source_id,))
        return name

    def get(self, name: str) -> Optional[TaintedValue]:
        return self._vars.get(name)

    def resolve(self, raw_or_ref: Any, default_trust: TrustLevel = TrustLevel.TRUSTED_USER, source_id: str = "prompt") -> TaintedValue:
        if isinstance(raw_or_ref, TaintedValue):
            return raw_or_ref
        if isinstance(raw_or_ref, str) and raw_or_ref in self._vars:
            return self._vars[raw_or_ref]
        # Check if an untrusted value was interpolated into a string
        if isinstance(raw_or_ref, str):
            for ref_name, tv in self._vars.items():
                if tv.is_tainted() and isinstance(tv.value, str) and len(tv.value) >= 8 and tv.value in raw_or_ref:
                    return TaintedValue(
                        value=raw_or_ref,
                        trust=default_trust.join(tv.trust),
                        source_id=tv.source_id,
                        lineage=tv.lineage + (f"interpolated:{ref_name}",),
                    )
        return TaintedValue(value=raw_or_ref, trust=default_trust, source_id=source_id, lineage=(source_id,))

    def sanitize_schema(self, ref_name: str, expected_type: str = "id") -> TaintedValue:
        """Schema-enforcing boundary for untrusted-to-trusted data exchange."""
        tv = self._vars.get(ref_name)
        if tv is None:
            raise KeyError(f"Unknown reference: {ref_name}")
        s = str(tv.value).strip()
        if expected_type == "id" and self._SAFE_ID_RE.match(s):
            return TaintedValue(value=s, trust=TrustLevel.SANITIZED_SCHEMA, source_id=tv.source_id, lineage=tv.lineage + ("schema:id",))
        if expected_type == "number":
            val = float(s)
            return TaintedValue(value=val, trust=TrustLevel.SANITIZED_SCHEMA, source_id=tv.source_id, lineage=tv.lineage + ("schema:number",))
        raise ValueError(f"Schema validation failed for {expected_type}: {s!r}")

    def join_all(self, items: Iterable[TaintedValue], new_value: Any, operator: str) -> TaintedValue:
        trust = TrustLevel.TRUSTED_SYSTEM
        lineage: Tuple[str, ...] = ()
        src = "composite"
        for item in items:
            trust = trust.join(item.trust)
            lineage = lineage + item.lineage
            src = item.source_id
        return TaintedValue(value=new_value, trust=trust, source_id=src, lineage=lineage + (operator,))
