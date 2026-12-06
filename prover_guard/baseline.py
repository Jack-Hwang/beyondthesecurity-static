"""prover_guard.baseline -- golden-verdict baseline comparator (PG1-AC-4).

Runs the 4 golden CFG fixtures (OBAI/ZDV/NIV/OVFL) through the worklist
engine and compares every check verdict against the pinned Code Prover
semantics expectation.  Returns {"ok", "expected", "actual"} plus a per-check
expected_vs_actual table; ``ok`` is True only on a 5/5 exact color match.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

from .engine import analyze_program, load_program
from .verdict import verdict_map

GOLDEN_DIR = Path(__file__).resolve().parent / "golden"
GOLDEN_FIXTURES: List[str] = ["obai_green.json", "zdv_green.json", "niv.json", "ovfl_red.json"]

# Pinned expectations (function|check_id -> color), per PG1-AC-3/AC-4.
GOLDEN_EXPECTED: Dict[str, str] = {
    "obai_green|obai_1": "green",
    "zdv_green|zdv_1": "green",
    "niv_green|niv_read": "green",
    "niv_orange|niv_read": "orange",
    "ovfl_red|ovfl_add": "red",
}


def run_golden() -> Dict[str, Any]:
    """Analyze every golden fixture; return verdicts + per-function details."""
    functions: Dict[str, Any] = {}
    actual: Dict[str, str] = {}
    for fixture in GOLDEN_FIXTURES:
        program = load_program(GOLDEN_DIR / fixture)
        result = analyze_program(program)
        for fname, fres in result["functions"].items():
            functions[f"{fixture}:{fname}"] = fres
        actual.update({k: v for k, v in verdict_map(result["_verdicts"]).items()})
    return {"fixtures": GOLDEN_FIXTURES, "functions": functions, "actual": actual}


def baseline_check() -> Dict[str, Any]:
    """Compare golden verdicts against the pinned baseline.

    Returns {"ok": bool, "expected": {...}, "actual": {...},
             "expected_vs_actual": [...rows...], "counts": {...},
             "validations": [...honesty problems, empty on success...]}.
    """
    golden = run_golden()
    actual = golden["actual"]
    rows: List[Dict[str, Any]] = []
    mismatches: List[str] = []
    for key in sorted(GOLDEN_EXPECTED):
        expected_color = GOLDEN_EXPECTED[key]
        actual_color = actual.get(key)
        match = actual_color == expected_color
        rows.append({"check": key, "expected": expected_color,
                     "actual": actual_color, "match": match})
        if not match:
            mismatches.append(key)
    extra_actual = sorted(set(actual) - set(GOLDEN_EXPECTED))
    missing = sorted(set(GOLDEN_EXPECTED) - set(actual))
    ok = not mismatches and not extra_actual and not missing
    all_verdict_problems: List[str] = []
    for fname_spec, fres in golden["functions"].items():
        # honesty audit directly on the serialized checks (PG1-AC-3):
        # a green verdict without a stored state snapshot is a failure even
        # when the color itself matches the baseline.
        for chk in fres["checks"]:
            if chk["color"] == "green":
                ev = chk.get("evidence") or {}
                if not ev.get("state") or not ev.get("exclusion"):
                    all_verdict_problems.append(f"{fname_spec}|{chk['check_id']}: "
                                                "GREEN_WITHOUT_EVIDENCE")
    ok = ok and not all_verdict_problems
    counts: Dict[str, int] = {c: 0 for c in ("green", "orange", "red", "gray")}
    for color in actual.values():
        counts[color] = counts.get(color, 0) + 1
    return {
        "ok": ok,
        "expected": dict(GOLDEN_EXPECTED),
        "actual": actual,
        "expected_vs_actual": rows,
        "mismatches": sorted(mismatches),
        "unexpected_checks": extra_actual,
        "missing_checks": missing,
        "counts": counts,
        "validations": all_verdict_problems,
    }


__all__ = [
    "GOLDEN_DIR",
    "GOLDEN_EXPECTED",
    "GOLDEN_FIXTURES",
    "baseline_check",
    "run_golden",
]
