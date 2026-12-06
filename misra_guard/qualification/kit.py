"""
Tool-qualification evidence generator.

Assembles the artifacts a functional-safety tool qualification (ISO 26262-8 §11 /
DO-330 TQL) argues from — WITHOUT claiming to grant qualification (that needs an
accredited assessor). Everything here is deterministic and derived from the tool's
actual behavior, not asserted.
"""
import os
import json
import hashlib
import platform
from typing import Any, Dict, List, Callable, Optional


def result_digest(violations: List[Any]) -> str:
    """A stable content hash of a violation set — identity independent of list order
    or transient fields. Two runs that agree here are reproducible."""
    rows = sorted(
        f"{os.path.basename(str(getattr(v, 'file', '')))}|{getattr(v, 'line', '')}|"
        f"{getattr(v, 'standard', '')}|{getattr(v, 'rule_id', '')}|"
        f"{getattr(v, 'finding_type', '')}"
        for v in violations
    )
    return hashlib.sha256("\n".join(rows).encode("utf-8")).hexdigest()


def determinism_evidence(source_path: str, runs: int = 2,
                         analyze: Optional[Callable] = None) -> Dict[str, Any]:
    """Run the DETERMINISTIC analysis `runs` times and prove identical output.

    Tool qualification requires reproducible behavior; this produces the evidence
    (same input → same digest every run). Uses the offline pipeline (verify=False),
    so no LLM nondeterminism is involved."""
    if analyze is None:
        from misra_guard import analyze as _analyze
        analyze = _analyze
    digests, counts = [], []
    for _ in range(max(2, runs)):
        res = analyze(source_path, verify=False)
        digests.append(result_digest(res.violations))
        counts.append(len(res.violations))
    deterministic = len(set(digests)) == 1
    return {
        "runs": runs,
        "deterministic": deterministic,
        "digest": digests[0] if deterministic else None,
        "all_digests": digests,
        "violation_counts": counts,
        "statement": ("Identical output across all runs — reproducible."
                      if deterministic else
                      "NON-DETERMINISM DETECTED — outputs differ across runs."),
    }


# Requirements → detector → validating-test traceability. Each row ties a standard
# (the requirement source) to the engine that detects it and the benchmark that
# validates that detection — the spine of a qualification's tool-requirements +
# validation argument. References real benchmarks in this repo.
_TRACE_ROWS = [
    {"requirement": "MISRA C:2012 rules", "detector": "cppcheck (misra addon) + std-lexical",
     "validation": "benchmark/standards/, benchmark/misra_firstclass/"},
    {"requirement": "MISRA C++:2023 rules", "detector": "clang-tidy (mapped) + misra_cpp_lexical + ast-lite",
     "validation": "benchmark/misra_cpp/, benchmark/standards/"},
    {"requirement": "AUTOSAR C++14 rules", "detector": "std-lexical + ast-lite (cross-standard merge)",
     "validation": "benchmark/standards/"},
    {"requirement": "CWE security weaknesses", "detector": "flawfinder + builtin-security + taint",
     "validation": "benchmark/run_benchmark.py, benchmark/juliet/"},
    {"requirement": "Interprocedural dataflow defects", "detector": "clang-sa / CodeChecker (when installed)",
     "validation": "benchmark/run_benchmark.py (engine-gated)"},
    {"requirement": "Cross-engine dedup + provenance", "detector": "misra_guard/dedup.py",
     "validation": "benchmark/misra_firstclass/"},
    {"requirement": "CI quality gate + suppression", "detector": "misra_guard/governance.py",
     "validation": "benchmark/misra_firstclass/"},
]


def traceability_matrix() -> List[Dict[str, str]]:
    """Requirement → detector → validating-test rows."""
    return list(_TRACE_ROWS)


def tool_manifest() -> Dict[str, Any]:
    """Pinned tool + environment identity (engine versions/availability, platform).
    Reproducibility of a qualification depends on recording exactly what ran."""
    from misra_guard.tools.cppcheck_runner import CppcheckRunner
    from misra_guard.tools.clang_tidy_runner import ClangTidyRunner
    from misra_guard.tools.clang_sa_runner import ClangSARunner
    from misra_guard.tools.security_runner import SecurityRunner

    cppcheck = CppcheckRunner()
    clang_tidy = ClangTidyRunner()
    clang_sa = ClangSARunner()
    security = SecurityRunner()
    engines = {
        "cppcheck": cppcheck.check_installed(),
        "clang-tidy": clang_tidy.check_installed(),
        "clang-sa": clang_sa.check_installed(),
        "flawfinder": security._available(security.flawfinder),
        "semgrep": security._available(security.semgrep),
        "builtin-security": True,
        "std-lexical": True,
        "ast-lite": True,
    }
    return {
        "platform": platform.platform(),
        "python": platform.python_version(),
        "engines_available": engines,
        "engines_active": [k for k, v in engines.items() if v],
        "engines_absent": [k for k, v in engines.items() if not v],
    }


def limitations() -> List[str]:
    """Documented known limitations — a qualification MUST state the tool's
    boundaries (TCL/TD classification depends on knowing what it cannot do)."""
    return [
        "Detection coverage depends on installed engines; absent engines are skipped "
        "and recorded in the manifest, never simulated — coverage is REDUCED, not faked.",
        "Built-in lexical/AST-lite detectors remain pattern/heuristic based and complement "
        "the dataflow engines; they are not compiler-complete semantic checkers.",
        "The built-in inclusion-based points-to tier resolves function pointers, callback "
        "arguments, pointer copies, dereference store/load, fields, allocation sites, and "
        "offset ranges. Its separate final-state tier strong-updates only unconditional "
        "singleton non-heap objects; the conservative may-alias set is never erased. A "
        "recursive allocation-site SCC shape summaries and automatic-destructor unwind "
        "edges are implemented. Explicit function-template specialization identity, standard "
        "concept fallbacks, multiple-inheritance cross-casts and symbolic adjustments are modeled. "
        "When Clang is installed, actual user-concept/SFINAE-selected overloads and target-specific "
        "record/base/virtual-base byte layouts are imported as compiler evidence. Full ownership "
        "escape/lifetime and a compiler-complete whole-program flow model remain incomplete.",
        "Function summaries use a bounded SQLite and memory LRU cache with deterministic "
        "fingerprints and transitive caller invalidation. Cache reuse changes performance, "
        "not the emitted finding semantics.",
        "Built-in project taint covers selected direct, callback, and merged C++ virtual "
        "flows across translation units with file provenance; compiler-accurate cross-TU "
        "memory defects still require a valid compilation database and CodeChecker/Clang.",
        "Project ownership links owned returns, borrowed aliases, free/consume effects, "
        "global or heap-field escapes and parameter dereferences across translation units. "
        "The C++ resource tier additionally models shared control-block copies, aliasing "
        "owners, ownership cycles, enable_shared_from_this contracts, invalidated get()/"
        "unique_ptr-container aliases, ranges/span/string_view/node-handle borrowed lifetime, "
        "STL iterator/reference families, allocator_traits/stateful deleter/pool/PMR lifetime, "
        "must/may cross-TU reset effects with caller guards, release-before-throw leaks, and "
        "branch-complete raw-resource joins across callee throws, catch cleanup, and rethrow exits. "
        "Branch-complete shared reference counting, general allocator equality and compiler-complete "
        "exception type semantics remain outside its proof boundary.",
        "Project concurrency models direct and bounded wrapper-created pthread/C11/C++/RTOS "
        "entries, locksets, allocation-site heap fields passed as thread arguments, join, direct "
        "release/acquire and release/acquire-fence publication, and condition-wait lock/predicate "
        "protocols. Condition notification identity, arbitrary container-stored thread callbacks, "
        "full lock-free modification order, and the complete C++ memory model remain outside the "
        "current proof boundary.",
        "Benchmark corpora are finite and partly self-tuned; measured precision/recall "
        "are not equivalent to full NIST Juliet results (see benchmark/juliet/).",
        "This kit generates qualification EVIDENCE; it does not itself constitute tool "
        "qualification, which requires assessment by an accredited body.",
    ]


def generate_qualification_report(source_path: str, runs: int = 2,
                                  analyze: Optional[Callable] = None) -> Dict[str, Any]:
    """Assemble the full qualification evidence package for a given analysis target."""
    det = determinism_evidence(source_path, runs=runs, analyze=analyze)
    manifest = tool_manifest()
    return {
        "target": source_path,
        "determinism": det,
        "traceability": traceability_matrix(),
        "tool_manifest": manifest,
        "limitations": limitations(),
        "qualified": False,   # HONEST: evidence only, not a certification
        "note": "Evidence package to support tool qualification (ISO 26262-8 §11 / "
                "DO-330). Not a certification; requires accredited assessment.",
    }


def to_markdown(report: Dict[str, Any]) -> str:
    """Render the evidence package as a human-readable qualification report."""
    d = report["determinism"]
    m = report["tool_manifest"]
    lines = [
        "# AutoGuard MISRA Guard — Tool Qualification Evidence",
        "",
        f"**Target:** `{report['target']}`",
        f"**Qualified:** {report['qualified']} — {report['note']}",
        "",
        "## 1. Determinism / Reproducibility",
        f"- Runs: {d['runs']}",
        f"- Deterministic: **{d['deterministic']}**",
        f"- Digest: `{d['digest']}`",
        f"- {d['statement']}",
        "",
        "## 2. Requirements Traceability (requirement → detector → validation)",
        "| Requirement | Detector | Validation |",
        "|---|---|---|",
    ]
    for row in report["traceability"]:
        lines.append(f"| {row['requirement']} | {row['detector']} | {row['validation']} |")
    lines += [
        "",
        "## 3. Tool Manifest",
        f"- Platform: {m['platform']}  Python {m['python']}",
        f"- Engines active: {', '.join(m['engines_active'])}",
        f"- Engines absent (skipped, not mocked): {', '.join(m['engines_absent']) or 'none'}",
        "",
        "## 4. Documented Limitations",
    ]
    for lim in report["limitations"]:
        lines.append(f"- {lim}")
    return "\n".join(lines)
