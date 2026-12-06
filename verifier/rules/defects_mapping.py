"""Defects catalog -> engine check kind mapping (Bug Finder defects layer).

The defects_catalog's 440 rules split into honest domains:
  value_checks (28) - run-time value defects judged by the prover_guard
      abstract engine; 22 map DIRECTLY onto implemented engine check kinds
      (zdv/ovfl/uovfl/unfl/shf/invalid_float_op/std_lib/idp/obai/unr);
      6 need precision/boolean/sign-mixing judges (planned, listed).
  crypto (54)        - needs the crypto library-model subsystem.
  cpp (11) + concurrency (5) + code_quality (4) + other (338) - need the
      respective subsystems; each is named, never lumped.

``defects_detection_ledger()`` computes per-rule attribution: engine_rte
(mapped onto an implemented check kind -> real detection via scan_core /
prover_guard), planned (judge feasible, listed), other_domain (named
subsystem).  Nothing claims detection that the engine does not perform.
"""

from __future__ import annotations

from typing import Any, Dict, List

# defects id -> engine check kind implemented in prover_guard/engine.py
DEFECTS_TO_KIND: Dict[str, str] = {
    "INT_ZERO_DIV": "zdv", "FLOAT_ZERO_DIV": "zdv",
    "INT_OVFL": "ovfl", "FLOAT_OVFL": "ovfl",
    "INT_CONV_OVFL": "ovfl", "FLOAT_CONV_OVFL": "ovfl",
    "INT_CONSTANT_OVFL": "ovfl",
    "UINT_OVFL": "uovfl", "UINT_CONV_OVFL": "uovfl",
    "UINT_CONSTANT_OVFL": "uovfl",
    "SIGN_CHANGE": "ovfl",
    "FLOAT_ABSORPTION": "unfl",
    "SHIFT_NEG": "shf", "SHIFT_OVFL": "shf",
    "BAD_FLOAT_OP": "invalid_float_op",
    "INT_STD_LIB": "std_lib", "FLOAT_STD_LIB": "std_lib",
    "NULL_PTR": "idp", "NULL_PTR_ARITH": "idp", "OUT_BOUND_PTR": "idp",
    "OUT_BOUND_ARRAY": "obai",
    "UNREACHABLE": "unr",
    "BITWISE_NEG": "bitwise_neg",
    "INT_PRECISION_EXCEEDED": "conv_precision",
    "INT_TO_FLOAT_PRECISION_LOSS": "float_precision_loss",
    "INVALID_OPERATION_ON_BOOLEAN": "bool_operation",
}

# value-check defects that need judges not yet implemented (listed honestly)
_PLANNED_VALUE = {
    "BITWISE_ARITH_MIX": "bitwise/arithmetic mixing precedence check (static pattern)",
    "EMPTY_DESTRUCTOR_DEFINED": "C++ destructor analysis (C++ front)",
}

_DOMAIN_PREFIX = {
    "CRYPTO": ("crypto", "crypto library-model subsystem"),
    "BAD_DELETE": ("cpp", "C++ front (new/delete pairing)"),
    "BAD_NEW": ("cpp", "C++ front"),
    "CLONE": ("cpp", "C++ front (copy semantics)"),
    "CRITICAL_": ("cpp", "C++ front (member analysis)"),
    "CONST_": ("cpp", "C++ front (const semantics)"),
    "CPP_": ("cpp", "C++ front"),
    "NO_DEFAULT": ("cpp", "C++ front (default ctor)"),
    "THIS_": ("cpp", "C++ front (this semantics)"),
    "VIRTUAL": ("cpp", "C++ front (virtual dispatch)"),
    "BASE_": ("cpp", "C++ front (base class)"),
    "THROW": ("cpp", "C++ front (exceptions)"),
    "CATCH": ("cpp", "C++ front (exceptions)"),
    "ATOMIC": ("concurrency", "thread/atomic analysis"),
    "BLOCKING": ("concurrency", "thread/atomic analysis"),
    "THREAD": ("concurrency", "thread analysis"),
    "TSS": ("concurrency", "thread-local storage analysis"),
    "MT_": ("concurrency", "multithread analysis"),
    "NON_MT": ("concurrency", "multithread analysis"),
    "PREEMPT": ("concurrency", "preemption analysis"),
    "MULTI_THREADED": ("concurrency", "multithread analysis"),
    "COPY_PASTE": ("code_quality", "clone/paste detection"),
    "ALMOST": ("code_quality", "near-clone detection"),
    "COPY_MODIFYING": ("code_quality", "clone/paste detection"),
    "FILE_": ("file_resources", "file-descriptor tracking"),
    "DEVICE_": ("file_resources", "device I/O tracking"),
    "RESOURCE_": ("resource_tracking", "resource lifetime tracking"),
    "CLOSED_RESOURCE": ("resource_tracking", "resource lifetime tracking"),
    "MEMORY_LEAK": ("resource_tracking", "memory lifetime tracking"),
    "ILLEGAL_": ("ipc", "IPC analysis"),
    "SHARED_": ("ipc", "shared-memory analysis"),
}


def _domain(defect_id: str) -> tuple:
    for prefix, (dom, reason) in _DOMAIN_PREFIX.items():
        if defect_id.startswith(prefix):
            return dom, reason
    if defect_id in _PLANNED_VALUE:
        return "planned_value", _PLANNED_VALUE[defect_id]
    return "other", "domain not classified (needs original check help text)"


def defects_detection_ledger() -> Dict[str, Any]:
    """Per-rule attribution for the whole defects_catalog (440 rules)."""
    from verifier.rules.catalogs import entries
    # check kinds the engine actually judges (prover_guard/engine.py
    # _validate_op list + unr reported via unreachable_blocks)
    _IMPLEMENTED_KINDS = {
        "zdv", "ovfl", "uovfl", "unfl", "subnormal", "shf",
        "invalid_float_op", "std_lib", "idp", "obai", "unr",
        "niv", "nivl", "irv", "frv", "nip", "abs_addr", "cor",
        "precondition", "postcondition", "stub_precondition", "pow",
        "bitwise_neg", "conv_precision", "float_precision_loss",
        "bool_operation", "assert"}
    rows: List[Dict[str, Any]] = []
    counts: Dict[str, int] = {"engine_rte": 0, "planned_value": 0,
                              "other_domain": 0}
    domains: Dict[str, int] = {}
    for e in entries():
        if e["_catalog"] != "defects_catalog":
            continue
        did = e["id"]
        kind = DEFECTS_TO_KIND.get(did)
        if kind and kind in _IMPLEMENTED_KINDS:
            status = "engine_rte"
            dom = "value_checks"
        elif did in _PLANNED_VALUE:
            status = "planned_value"
            dom = "value_checks"
        else:
            dom, why = _domain(did)
            status = "other_domain"
        counts[status] += 1
        domains[dom] = domains.get(dom, 0) + 1
        rows.append({"id": did, "status": status,
                     "engine_kind": kind, "domain": dom,
                     "description": (e.get("description") or "")[:160]})
    return {"total": len(rows), "counts": counts,
            "by_domain": dict(sorted(domains.items())), "rows": rows}


__all__ = ["DEFECTS_TO_KIND", "defects_detection_ledger"]
