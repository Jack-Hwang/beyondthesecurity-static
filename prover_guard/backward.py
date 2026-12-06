"""prover_guard.backward — orange-condition back-derivation (STEP D, 02§9.2).

For an ORANGE check the analysis could not exclude the failure; this module
derives the GUARD CONDITION whose establishment WOULD exclude it (the
``Conditions_Analysis_Results`` role of the original engine, 02§9.2).  The
derivation is exact for the four v0.1 check kinds because the failing part of
the abstract state is fully described by the interval that crosses the safe
range:

  ZDV  divisor [lo,hi] with 0 inside  ->  ``divisor != 0``
       (the exact exclusion is divisor in [hi+eps, +inf) U (-inf, lo-eps))
  OBAI index [lo,hi] vs [0, N]        ->  ``0 <= idx && idx <= N``
       (per-side: idx >= 0 excludes negatives; idx <= N excludes overshoot)
  OVFL value [lo,hi] vs type range    ->  lo >= TYP_MIN && hi <= TYP_MAX
  NIV  maybe-uninitialized            ->  "initialize <var> on every path"

``condition_would_fix`` is consumed by the workflow that inserts a guard and
re-runs: the re-run turns the orange green when (and only when) the derived
condition was established — the orange->green transition the directive
requires, provable from stored snapshots rather than asserted.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from .domain import AbsState

_INT_MIN, _INT_MAX = -(2 ** 31 - 1), (2 ** 31 - 1)


def derive_for_check(op: dict, state: Optional[AbsState],
                     fstate: Optional[Dict[str, Any]] = None,
                     fcfg: Optional[Any] = None) -> Optional[Dict[str, Any]]:
    """Derive the guard condition for one (currently orange) check site.
    Returns {"condition": str, "kind": ..., "assumptions": [...]} or None when
    the check is not orange / no guard can exclude it."""
    if state is None:
        return None
    kind = op["kind"]

    if kind == "zdv":
        div = op["divisor"]
        fexpr = fcfg is not None and _is_fexpr(div, fcfg)
        if fexpr:
            fiv = _eval_f(div, fstate, fcfg)
            if fiv.contains_zero():
                return {"condition": f"{_text(div)} != 0",
                        "internal_ids": ["FLOAT_ZDV"],
                        "excludes": "divisor == 0 (incl. underflow to zero)"}
            return None
        iv = _eval_i(div, state)
        if iv.lo <= 0 <= iv.hi:
            return {"condition": f"{_text(div)} != 0",
                    "internal_ids": ["INT_ZDV"],
                    "excludes": "divisor == 0"}
        return None

    if kind == "obai":
        idx = op["index"]
        hi = int(op["high"])
        iv = _eval_i(idx, state)
        parts: List[str] = []
        if iv.lo < 0:
            parts.append(f"0 <= {_text(idx)}")
        if iv.hi > hi:
            parts.append(f"{_text(idx)} <= {hi}")
        if not parts:
            return None
        return {"condition": " && ".join(parts),
                "internal_ids": ["OBAI"],
                "excludes": "index outside [0, %d]" % hi}

    if kind == "ovfl":
        e = op["expr"]
        bits = int(op.get("bits", 32))
        signed = bool(op.get("signed", True))
        iv = _eval_i(e, state)
        tmin = -(2 ** (bits - 1)) if signed else 0
        tmax = (2 ** (bits - 1)) - 1 if signed else (2 ** bits) - 1
        parts: List[str] = []
        if iv.lo < tmin:
            parts.append(f"{_text(e)} >= {tmin}")
        if iv.hi > tmax:
            parts.append(f"{_text(e)} <= {tmax}")
        if not parts:
            return None
        return {"condition": " && ".join(parts), "internal_ids": ["INT_OVFL"],
                "excludes": "value outside the type range"}

    if kind == "niv":
        var = op.get("var", "")
        return {"condition": f"initialize '{var}' on every reaching path",
                "internal_ids": ["NIV"],
                "excludes": "read of a possibly-uninitialized variable"}

    return None


def condition_would_fix(check_verdict_color: str, derived: Optional[Dict[str, Any]]) -> bool:
    """A derived condition is actionable only for an orange verdict."""
    return check_verdict_color == "orange" and derived is not None


# -- helpers -----------------------------------------------------------------
def _is_fexpr(expr: dict, fcfg: Any) -> bool:
    if expr.get("expr") in ("fconst", "fbinop", "fcast"):
        return True
    if expr.get("expr") == "var" and fcfg is not None:
        return fcfg.is_float_var(expr.get("name", ""))
    return False


def _eval_f(expr: dict, fstate: Optional[Dict[str, Any]], fcfg: Any):
    from .engine import eval_fexpr
    return eval_fexpr(fstate or {}, fcfg, expr)


def _eval_i(expr: dict, state: AbsState):
    from .engine import eval_expr
    return eval_expr(state, expr).interval


def _text(e: dict) -> str:
    k = e.get("expr")
    if k == "const":
        return str(e["value"])
    if k == "var":
        return e.get("name", "?")
    if k == "fconst":
        return str(e["value"])
    if k == "binop":
        return f"({_text(e['left'])} {e['opr']} {_text(e['right'])})"
    return "?"


__all__ = ["derive_for_check", "condition_would_fix"]
