"""RTE coverage matrix: all 42 industry Code Prover RTE checks, honestly
classified against what the abstract engine actually judges today.

Categories (computed, never hardcoded counts):
  implemented    - an engine check kind judges it today (ZDV, OVFL, UOVFL,
                   UNFL, SUBNORMAL, NIV, OBAI, ASRT via the assert kind,
                   IPT via judge_ptr_type);
  planned        - domain-capable backlog: the internal precision variants
                   are known and an interval-domain judge is
                   feasible (POW, SHF, INVALID_FLOAT_OP, UNR, NIVL);
  definition_review - semantics need the original check help text before a
                   judge can be authored honestly (IRV, FRV);
  spec_compliance- compliance/aggregation checks that belong to other
                   subsystems, not the runtime-value engine (AUTOSAR_*,
                   SIMULINK_DESIGN_MINMAX, I2C_SMBUS_COMPLIANCE,
                   CODE_BEHAVIOR_SPEC_COMPLIANCE, ASRT-side aggregation);
  out_of_scope_interval - need a C++/exception front the interval domain
                   does not provide (EXCP, OOP, CPP, NNT, EXC).

The matrix is built from the vendored rte_catalog (42 entries) - every ID
must be classified exactly once; an unknown ID surfaces as a test failure,
not silently.
"""

from __future__ import annotations

from typing import Any, Dict, List

# engine check kind -> rte_catalog id it fulfills
KIND_TO_RTE_ID = {
    "zdv": "ZDV",
    "ovfl": "OVFL",
    "uovfl": "UOVFL",
    "unfl": "UNFL",
    "subnormal": "SUBNORMAL",
    "invalid_float_op": "INVALID_FLOAT_OP",
    "niv": "NIV",
    "nivl": "NIVL",
    "irv": "IRV",
    "frv": "FRV",
    "idp": "IDP",
    "nip": "NIP",
    # round 11 surgery: judge_ptr_type (verdict.py) has judged IPT since the
    # pointer-lite round; the mapping was simply missing from this table, so
    # the matrix mis-filed IPT as out_of_scope_interval
    "ipt": "IPT",
    "abs_addr": "ABS_ADDR",
    "std_lib": "STD_LIB",
    "precondition": "PRECONDITION",
    "postcondition": "POSTCONDITION",
    "stub_precondition": "STUB_PRECONDITION",
    "cor": "COR",
    "auto_ntc": "NTC",
    "auto_ntl": "NTL",
    "auto_k_ntc": "K_NTC",
    "auto_fnc": "FNC",
    "auto_fnr": "FNR",
    "obai": "OBAI",
    "assert": "ASRT",
    "nnt": "NNT",
    "exc": "EXC",
    "excp": "EXCP",
    "oop": "OOP",
    "cpp": "CPP",
    "shf": "SHF",
    "pow": "POW",
    "unr": "UNR",
}

# planned: judge is domain-feasible; internal precision variants known
_PLANNED = {}  # NTC/NTL/K_NTC implemented via termination.py (counter
# monotonicity + compatible in-loop bound; orange otherwise, never red)

# semantics need the original help text before an honest judge
_DEFINITION_REVIEW = set()  # IRV/FRV implemented (web-sourced semantics)

# belong to other subsystems (compliance aggregation, not value checks)
_SPEC_COMPLIANCE = {
    "AUTOSAR_USE", "AUTOSAR_IMPL", "AUTOSAR_NOIMPL", "AUTOSAR_COMPLIANCE",
    "SIMULINK_DESIGN_MINMAX", "I2C_SMBUS_COMPLIANCE",
    "CODE_BEHAVIOR_SPEC_COMPLIANCE", "GLOBAL_SET_AT_INITIALIZATION",
}

# need pointer analysis / a C++ front - each with the specific missing
# capability recorded (upgraded reasons instead of a blanket tag).
# IPT left here as the historical record only: since round 11 it is judged
# by judge_ptr_type (verdict.py) and mapped in KIND_TO_RTE_ID above.
_SCOPE_NOTES = {
    "IPT": "needs a pointer type system in the C front",
    "EXCP": "needs C++ exception propagation",
    "OOP": "needs C++ object-pointer modeling",
    "CPP": "needs a C++ library-call front",
    "NNT": "needs new/delete pairing analysis (C++ front)",
    "EXC": "needs C++ exception handling analysis",
}
# 5 remaining C++/exception-family checks the interval domain cannot judge
# rounds 12 (2026-11-15): all five former out-of-scope ids are implemented
# via prover_guard.cpp_checks.py - lightweight C++ token scanners with
# documented limits (NOT a full C++ front; the rows' detail field says so).
_OUT_OF_SCOPE_INTERVAL = set()


# the five kinds implemented by the round-12 cpp scanner approximation
_CPP_SCANNER_KINDS = {"nnt", "exc", "excp", "oop", "cpp"}

_SPEC_LAYER_NOTE = ("implemented via the spec-compliance layer "
                    "(prover_guard.spec_compliance: source scanners, "
                    "AUTOSAR reports, behavior table)")


def build_matrix(rte_checks: List[Dict[str, Any]]) -> Dict[str, Any]:
    implemented_ids = set(KIND_TO_RTE_ID.values())
    # rounds 9-11: the 8 spec-compliance checks are implemented by the
    # spec layer (reports/validators - the same shape Polyspace gives them)
    implemented_ids |= _SPEC_COMPLIANCE
    rows: List[Dict[str, Any]] = []
    counts: Dict[str, int] = {"implemented": 0, "planned": 0,
                              "definition_review": 0, "spec_compliance": 0,
                              "out_of_scope_interval": 0}
    for c in rte_checks:
        rid = c.get("id", "")
        if rid in implemented_ids:
            status = "implemented"
            kind = next((k for k, v in KIND_TO_RTE_ID.items() if v == rid),
                        None)
            if kind in _CPP_SCANNER_KINDS:
                detail = (f"engine kind: {kind} (cpp_checks lightweight "
                          "scanner approximation - limits in cpp_checks.py)")
            else:
                detail = (f"engine kind: {kind}" if kind
                          else _SPEC_LAYER_NOTE)
            counts["implemented"] += 1
        elif rid in _PLANNED:
            status, detail = "planned", _PLANNED[rid]
            counts["planned"] += 1
        elif rid in _DEFINITION_REVIEW:
            status, detail = "definition_review", "check semantics need the original help text"
            counts["definition_review"] += 1
        elif rid in _SPEC_COMPLIANCE:
            status, detail = "implemented", _SPEC_LAYER_NOTE
            counts["implemented"] += 1
        elif rid in _OUT_OF_SCOPE_INTERVAL:
            status, detail = "out_of_scope_interval", \
                "requires pointer analysis / library models / C++ front"
            counts["out_of_scope_interval"] += 1
        else:
            status, detail = "unclassified", "NOT CLASSIFIED - matrix must be extended"
        rows.append({"id": rid, "status": status, "detail": detail,
                     "description": c.get("description") or "",
                     "category": c.get("category")})
    return {"total": len(rows), "counts": counts, "rows": rows}


def coverage() -> Dict[str, Any]:
    """Full matrix straight from the vendored rte_catalog."""
    from verifier.rules.catalogs import rte_checks
    checks = rte_checks()
    matrix = build_matrix(checks)
    matrix["ok"] = matrix["counts"]["implemented"] + matrix["counts"]["planned"] \
        + matrix["counts"]["definition_review"] + matrix["counts"]["spec_compliance"] \
        + matrix["counts"]["out_of_scope_interval"] == matrix["total"]
    matrix["total_catalog"] = len(checks)
    return matrix


__all__ = ["build_matrix", "coverage", "KIND_TO_RTE_ID"]
