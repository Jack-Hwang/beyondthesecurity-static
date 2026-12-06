"""prover_guard.capabilities -- machine-readable capability flags for the
health/capability endpoint family (PG1-AC-5).

The abstract interpreter is a pure-engine guard: it needs NO external engine
(no Souffle, no z3, no clang) and has NO LLM/agent lane.  That is a documented
deviation from the usual guard shape, recorded here and in README.md.
"""
from __future__ import annotations

from typing import Any, Dict

from .domain import WIDENING_THRESHOLDS

CAPABILITIES_SCHEMA = "bts-prover-capabilities-v1"


def capabilities() -> Dict[str, Any]:
    thresholds = list(WIDENING_THRESHOLDS)
    return {
        "schema": CAPABILITIES_SCHEMA,
        "prover": {
            "domain": "Interval x Congruence (reduced product)",
            "domain_components": ["Interval", "Congruence", "AbsValue", "AbsState"],
            "widening": "threshold widening with bounded narrowing",
            "widening_thresholds": thresholds,
            "widening_threshold_count": len(thresholds),
            "convergence_bound_iterations": 25,
            "narrowing": True,
            "worklist": "CFG worklist, DFS back-edge loop heads, FIFO order",
            "colors": ["green", "orange", "red", "gray"],
            "check_kinds": ["obai", "zdv", "niv", "ovfl", "assert"],
            "green_evidence_contract": "every green verdict stores a domain-state evidence snapshot",
            "niv_tracking": "uninit_always/uninit_maybe side-channel (orange-source tracking)",
            "llm_required": False,
            "agent_lane": None,
        },
        "engines": {
            "external_required": [],
            "pure_python": True,
            "stdlib_only": True,
            "notes": "abstract interpreter runs standalone; absence of "
                     "Souffle/z3/clang never blocks a prover_guard run",
        },
    }


__all__ = ["CAPABILITIES_SCHEMA", "capabilities"]
