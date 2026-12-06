"""prover_guard.front.analyze_c — one-call C analysis pipeline (STEP C/D glue).

parse_c_source -> ProgramCFG -> per-function fixpoint -> 4-color verdicts ->
gray regions -> backward derivations (orange guards) -> contract refinements
(STEP D orange->green).
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from ..backward import derive_for_check
from ..contracts import Contract
from ..engine import analyze_function  # noqa: F401 (pipeline stage)
from ..verdict import CheckVerdict as CV
from ..verdict import summarize
from .parse_c import parse_c_source


def analyze_c_source(text: str, name: str = "program",
                     contracts: Optional[Dict[str, List[Contract]]] = None
                     ) -> Dict[str, Any]:
    """Analyze a C-subset source string end-to-end.

    Returns {program, verdicts, counts, gray_regions, derivations, skips,
    analysis_modes}.  Per-function ``analysis_mode`` is "analyzed" or
    "skipped:<reason>" (honesty contract)."""
    parsed = parse_c_source(text, name=name)
    skip_records = parsed["skip_records"]
    from ..engine import parse_program as _pp
    program = _pp(parsed["program"], "<c-source>")

    verdicts: List[CV] = []
    functions: Dict[str, Any] = {}
    gray_regions: List[Dict[str, Any]] = []
    derivations: List[Dict[str, Any]] = []
    analysis_modes: Dict[str, str] = {}

    for fname in sorted(program.functions):
        fcfg = program.functions[fname]
        res = analyze_function(fcfg)
        analysis_modes[fname] = "analyzed"

        checks: List[CV] = list(res.checks)
        # gray regions -> synthetic verdicts (02§9.2 Deadness lattice output).
        # Uses judging_dead_blocks (dstore fold during the judging pass), NOT
        # block_states (which reflect the unfolded main-loop states).
        dead_blocks = sorted(res.judging_dead_blocks)
        if dead_blocks:
            gray_regions.append({"function": fname, "blocks": dead_blocks})
            checks.append(CV(check_id="unreachable_region", kind="gray",
                             function=fname, color="gray",
                             reason="code region provably unreachable "
                                    "(bottom abstract state)",
                             evidence={"blocks": dead_blocks,
                                       "method": "difference-constraint "
                                                 "refinement to bottom"}))
        # backward derivations for orange verdicts (STEP D)
        {
            bid: b.ops for bid, b in fcfg.blocks.items()}
        state_by_check: Dict[str, Any] = {}
        for bid in sorted(fcfg.blocks):
            st = res.block_states.get(bid)
            for op in fcfg.blocks[bid].ops:
                if op.get("op") == "check":
                    state_by_check[f"{fname}|{op['id']}"] = (op, st)
        for v in checks:
            key = f"{fname}|{v.check_id}"
            op, st = state_by_check.get(key, (None, None))
            if op is None or v.color != "orange":
                continue
            d = derive_for_check(op, st, fstate=None, fcfg=fcfg)
            if d is not None:
                derivations.append({"check": v.check_id, "function": fname,
                                    **d})

        verdicts.extend(checks)
        functions[fname] = dict(res.to_json(),
                                analysis_mode=analysis_modes[fname],
                                checks=checks and [c.to_json() for c in checks])

    for fname, reason in skip_records.items():
        analysis_modes[fname] = f"skipped:{reason}"

    return {
        "program": name,
        "functions": functions,
        "verdicts": verdicts,
        "counts": summarize(verdicts),
        "gray_regions": gray_regions,
        "derivations": derivations,
        "skips": dict(skip_records),
        "analysis_modes": analysis_modes,
    }


def analyze_c_file(path: str, name: str = "") -> Dict[str, Any]:
    p = Path(path)
    text = p.read_text(encoding="utf-8", errors="replace")
    return analyze_c_source(text, name or p.stem)


__all__ = ["analyze_c_source", "analyze_c_file"]
