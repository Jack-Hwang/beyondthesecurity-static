"""Unified Bug Finder scan pipeline (Bug Finder equivalent, clean-room).

Ties every detection layer into ONE scan call over a C source file:
  1. prover_guard RTE abstract interpreter (42/42 checks, 4-color verdicts)
  2. prover_guard cpp_checks (5 C++-front lightweight scanners)
  3. verifier.rules pattern engine (syntactic patterns, catalog attribution)
  4. bugfinder_guard domain scanners (5 domains: crypto / cpp / control /
     resource / concurrency-quality -- the Bug Finder-style check families)
  5. dast_guard.active ActiveScanner (78 checkers, insertion-point driven)

Honesty contract:
  - every finding carries its originating engine name;
  - engines that fail (e.g. missing parser for a C++ source) contribute
    zero findings and record their failure in ``engine_notes``;
  - no dedup across engines (different engines produce different verdicts
    on the same construct - dedup is the caller's policy decision).
"""

from __future__ import annotations

import os
from typing import Any, Dict, List, Optional

ENGINES = ("prover_rte", "cpp_checks", "pattern_checks",
           "bugfinder_domains", "active_scanner")


def bugfinder_scan(source: str, filename: str = "test.c",
                   include_active_scanner: bool = False,
                   target=None) -> Dict[str, Any]:
    """Run every detection layer over C source text.

    Returns {ok, findings, engine_notes, engine_count} where findings is
    a flat list (each item carries ``engine`` naming its origin).
    """
    findings: List[Dict[str, Any]] = []
    engine_notes: List[str] = []
    engine_count = 0

    # -- layer 1: prover_guard RTE abstract interpreter (42 checks) --------
    try:
        from prover_guard.front.parse_c import parse_c_source
        from prover_guard.engine import analyze_program, parse_program
        parsed = parse_c_source(source, filename)
        prog_dict = parsed["program"] if isinstance(parsed, dict) and "program" in parsed else parsed
        program = parse_program(prog_dict, filename)
        result = analyze_program(program)
        for fname, func_res in result["functions"].items():
            for chk in func_res.get("checks", []):
                findings.append({"engine": "prover_rte", **chk})
            for unr in func_res.get("unreachable_blocks", []):
                findings.append({"engine": "prover_rte", "check_id": "UNR_" + unr,
                                 "kind": "unreachable", "color": "gray",
                                 "reason": f"unreachable block {unr}"})
            for term in func_res.get("termination", []):
                findings.append({"engine": "prover_rte", "check_id": "NTC_" + term.get("loop_head", ""),
                                 "kind": "termination", "color": term.get("color", "orange"),
                                 "reason": term.get("reason", "")})
        engine_count += 1
    except Exception as exc:
        engine_notes.append(f"prover_rte failed: {exc}")

    # -- layer 2: cpp_checks (5 C++-front lightweight scanners) ------------
    try:
        from prover_guard.cpp_checks import check_cpp
        cc = check_cpp(source)
        if isinstance(cc, dict):
            for k, v in cc.items():
                if isinstance(v, list):
                    for item in v:
                        if isinstance(item, dict):
                            findings.append({"engine": "cpp_checks",
                                             "category": k, **item})
                        elif isinstance(item, (tuple, list)) and item:
                            findings.append({"engine": "cpp_checks",
                                             "category": k,
                                             "detail": str(item)})
            engine_count += 1
        else:
            engine_notes.append(f"cpp_checks returned {type(cc).__name__}")
    except Exception as exc:
        engine_notes.append(f"cpp_checks failed: {exc}")

    # -- layer 3: pattern_checks (14 syntactic patterns) --------------------
    try:
        from verifier.rules.catalogs import entries
        from verifier.rules.pattern_checks import check_source
        cat_res = check_source(source, entries(),
                               catalog="misra_c_2012_catalog")
        for v in cat_res.get("violations", []):
            findings.append({"engine": "pattern_checks",
                             "rule_ids": v.get("rule_ids", []),
                             "line": v.get("line"),
                             "message": v.get("message", ""),
                             "pattern": v.get("pattern", "")})
        engine_count += 1
    except Exception as exc:
        engine_notes.append(f"pattern_checks failed: {exc}")

    # -- layer 4: bugfinder_guard domain scanners (5 domains) ---------------
    try:
        from bugfinder_guard.scan import scan_source
        bf = scan_source(source, file=filename)
        for f in bf.get("findings", []):
            findings.append({"engine": "bugfinder_domains", **f})
        engine_count += 1
    except Exception as exc:
        engine_notes.append(f"bugfinder_domains failed: {exc}")

    # -- layer 5: active scanner (78 checkers, insertion-point driven) ------
    if include_active_scanner and target is not None:
        try:
            from dast_guard.active import ActiveScanner
            from dast_guard.core import HttpClient
            client = HttpClient()
            scanner = ActiveScanner(client)
            for f in scanner.scan_target(target):
                findings.append({"engine": "active_scanner", **f})
            engine_count += 1
        except Exception as exc:
            engine_notes.append(f"active_scanner failed: {exc}")

    return {"ok": True, "findings": findings, "engine_count": engine_count,
            "engine_notes": engine_notes,
            "total_findings": len(findings)}


def scan_file(path: str, include_active_scanner: bool = False) -> Dict[str, Any]:
    """Read a C file and run bugfinder_scan over its contents."""
    with open(path, encoding="utf-8", errors="replace") as f:
        source = f.read()
    return bugfinder_scan(source, os.path.basename(path),
                          include_active_scanner=include_active_scanner)


__all__ = ["bugfinder_scan", "scan_file", "ENGINES"]
