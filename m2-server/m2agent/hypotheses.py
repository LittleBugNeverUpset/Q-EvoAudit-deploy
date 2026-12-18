"""Deterministic multi-hypothesis planning and Pareto selection for S0.

The module is intentionally free of model or repository I/O so that the
planning/scoring contract can be unit-tested independently.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable


@dataclass(frozen=True)
class HypothesisPlan:
    hypothesis_id: str
    gap_field: str
    strategy: str
    tool: str
    args: dict[str, Any] = field(default_factory=dict)
    expected_support: list[str] = field(default_factory=list)
    cost_budget: int = 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "hypothesis_id": self.hypothesis_id,
            "gap_field": self.gap_field,
            "strategy": self.strategy,
            "tool": self.tool,
            "args": dict(self.args),
            "expected_support": list(self.expected_support),
            "cost_budget": int(self.cost_budget),
        }


def score_hypothesis(
    plan: HypothesisPlan,
    *,
    unit: Any,
    new_evidence: bool,
    tool_already_used: bool,
) -> dict[str, Any]:
    """Convert one executed plan result into a verifier/objective record."""
    if unit is None:
        return {
            "hypothesis_id": plan.hypothesis_id,
            "strategy": plan.strategy,
            "tool": plan.tool,
            "feasible": False,
            "reason": "no new evidence unit",
            "objectives": {
                "support": 0.0,
                "specificity": 0.0,
                "diversity": 0.0,
                "efficiency": 0.0,
            },
        }

    supports = list(getattr(unit, "supports", []) or [])
    raw_code = str(getattr(unit, "raw_code", "") or "")
    source_tool = str(getattr(unit, "source_tool", "") or "")
    source_supported = source_tool not in {"", "preview", "repo_map"}
    support = 1.0 if (not supports or plan.gap_field in supports) else 0.0
    specificity = 1.0 if len(raw_code.strip()) >= 40 else 0.5
    diversity = 0.0 if tool_already_used else 1.0
    efficiency = 1.0 / max(1, int(plan.cost_budget))
    feasible = bool(new_evidence and source_supported and support > 0 and raw_code.strip())
    return {
        "hypothesis_id": plan.hypothesis_id,
        "strategy": plan.strategy,
        "tool": plan.tool,
        "feasible": feasible,
        "reason": None if feasible else "verifier rejected incomplete evidence",
        "objectives": {
            "support": support,
            "specificity": specificity,
            "diversity": diversity,
            "efficiency": efficiency,
        },
    }


def pareto_front(
    records: Iterable[dict[str, Any]],
    *,
    objectives: Iterable[str] = ("support", "specificity", "diversity", "efficiency"),
) -> list[dict[str, Any]]:
    """Return feasible, non-dominated records (all objectives maximized)."""
    keys = list(objectives)
    feasible = [r for r in records if r.get("feasible")]
    front: list[dict[str, Any]] = []
    for candidate in feasible:
        cvec = [float((candidate.get("objectives") or {}).get(key, 0.0)) for key in keys]
        dominated = False
        for other in feasible:
            if other is candidate:
                continue
            ovec = [float((other.get("objectives") or {}).get(key, 0.0)) for key in keys]
            if all(o >= c for o, c in zip(ovec, cvec)) and any(o > c for o, c in zip(ovec, cvec)):
                dominated = True
                break
        if not dominated:
            front.append(candidate)
    return front
