"""prover_guard.behavior_report -- CODE_BEHAVIOR_SPEC_COMPLIANCE report.

Polyspace-style "code behavior specifications compliance" report: a table
that buckets every 4-color verdict and, when a behavior specification is
declared, flags the verdicts that exceed the color ceiling the spec allows
for their check kind.

Input verdicts are plain dicts shaped like the engine's serialized checks::

    {"kind": "ovfl", "color": "red", "location": "main.c:42"}

A behavior specification maps check kinds to obligations::

    spec = {"ovfl": {"required": True, "max_color": "green"}}

  * ``max_color``  -- the worst color the spec tolerates for the kind;
    any verdict colored strictly worse is a spec violation candidate.
    Color severity order: red (2) > orange (1) > green (0) = gray (0).
    Gray never violates: an unreachable check site cannot breach a runtime
    behavior obligation.
  * ``required``   -- optional (defaults to True). A kind marked required
    False is advisory: exceeding its ceiling is reported through the color
    buckets only, never as a violation entry, and it does not lower
    ``compliance_pct``.

Honesty contract (PG1-AC-3): red/orange are spec-violation *candidates*,
not confirmed defects -- the verdicts come from a static interval
approximation.  ``compliance_pct`` is None whenever there is nothing to
measure (no declared spec, or no verdicts): claiming 0% or 100% compliance
without either a spec or evidence would fabricate a number.
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional

CHECK_ID = "CODE_BEHAVIOR_SPEC_COMPLIANCE"

HONESTY = "red/orange는 명세 위반 후보 — 정적 근사 판정"

# severity ranking used for max_color ceilings; gray ranks with green
# (an unreachable site cannot violate a runtime behavior specification)
_COLOR_RANK: Dict[str, int] = {"green": 0, "gray": 0, "orange": 1, "red": 2}

_BUCKET_ORDER = ("red", "orange", "green", "gray")


def _bucket_skeleton() -> Dict[str, int]:
    return {"red": 0, "orange": 0, "green": 0, "gray": 0}


def _normalise_verdict(v: Any) -> Dict[str, Any]:
    if not isinstance(v, dict):
        raise TypeError(f"verdict must be a dict, got {type(v).__name__}")
    color = v.get("color")
    if color not in _COLOR_RANK:
        raise ValueError(f"unknown verdict color: {color!r}")
    return {"kind": v.get("kind"), "color": color, "location": v.get("location")}


def _ceiling(entry: Any) -> str:
    if not isinstance(entry, dict):
        return "green"
    mc = entry.get("max_color", "green")
    if mc not in _COLOR_RANK:
        raise ValueError(f"unknown spec max_color: {mc!r}")
    return mc


def _pct(compliant: int, total: int) -> Optional[float]:
    """Compliance percentage over the whole verdict set; None when there is
    nothing honest to measure (no verdicts)."""
    if total <= 0:
        return None
    return round(100.0 * compliant / total, 1)


def compliance_table(verdicts: Iterable[Dict[str, Any]],
                     spec: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """One CODE_BEHAVIOR_SPEC_COMPLIANCE table for a list of verdicts.

    With ``spec`` declared (non-empty dict of {kind: {required, max_color}}),
    verdicts whose color is strictly worse than their kind's ``max_color``
    ceiling are listed as violations.  Without a spec the table is the
    overall verdict summary (all four buckets, no violations, and
    ``compliance_pct`` is None -- there is no declared specification to
    comply with).
    """
    buckets = _bucket_skeleton()
    violations: List[Dict[str, Any]] = []
    rows = [_normalise_verdict(v) for v in verdicts]
    spec_declared = bool(spec)
    for row in rows:
        buckets[row["color"]] += 1
        if not spec_declared:
            continue
        entry = spec.get(row["kind"])
        if entry is None:
            continue                      # kind not regulated by the spec
        if isinstance(entry, dict) and entry.get("required") is False:
            continue                      # advisory kind: buckets only
        if _COLOR_RANK[row["color"]] > _COLOR_RANK[_ceiling(entry)]:
            violations.append({"kind": row["kind"], "location": row["location"],
                               "color": row["color"]})
    total = len(rows)
    compliant = total - len(violations)
    return {
        "check_id": CHECK_ID,
        "spec_declared": spec_declared,
        "buckets": buckets,
        "violations": violations,
        "compliance_pct": _pct(compliant, total) if spec_declared else None,
        "honesty": HONESTY,
    }


def summary_table(rows: Iterable[Any]) -> Dict[str, Any]:
    """Aggregate verdicts from several files into one table.

    ``rows`` mixes two element shapes, both accepted:

    * verdict dicts ({kind, color, location}) -- raw verdicts, aggregated
      like an undeclared-spec summary;
    * per-file tables as returned by :func:`compliance_table` -- buckets are
      summed elementwise and violation lists concatenated.

    The merged table recomputes ``compliance_pct`` over the summed buckets
    minus the merged violations (None when no merged table declared a spec
    or nothing was aggregated).
    """
    buckets = _bucket_skeleton()
    violations: List[Dict[str, Any]] = []
    raw: List[Dict[str, Any]] = []
    spec_declared = False
    for row in rows:
        if isinstance(row, dict) and "buckets" in row:
            for color in _BUCKET_ORDER:
                buckets[color] += int(row["buckets"].get(color, 0))
            violations.extend(row.get("violations") or [])
            if row.get("spec_declared"):
                spec_declared = True
        else:
            raw.append(_normalise_verdict(row))
    for v in raw:
        buckets[v["color"]] += 1
    # the merged population is the summed buckets: each per-file table
    # contributes its verdict counts, not one row
    total = sum(buckets.values())
    compliant = total - len(violations)
    return {
        "check_id": CHECK_ID,
        "spec_declared": spec_declared,
        "buckets": buckets,
        "violations": violations,
        "compliance_pct": _pct(compliant, total) if spec_declared else None,
        "honesty": HONESTY,
    }


__all__ = ["CHECK_ID", "HONESTY", "compliance_table", "summary_table"]
