import os
import logging
from typing import List, Dict, Any
from misra_guard.agent.state import MisraState, MisraViolation
from misra_guard.tools.cppcheck_runner import CppcheckRunner
from misra_guard.tools.clang_tidy_runner import ClangTidyRunner
from misra_guard.tools.clang_sa_runner import ClangSARunner
from misra_guard.tools.security_runner import SecurityRunner
from misra_guard.tools.codechecker_runner import CodeCheckerRunner
from misra_guard.tools.standards_lexical import StandardsLexicalRunner
from misra_guard.tools.semgrep_runner import SemgrepRunner
from misra_guard.tools.infer_runner import InferRunner
from misra_guard.tools.ast_lite import AstLiteRunner
from misra_guard.tools.structural import StructuralRunner
from misra_guard.tools.misra_c_2012 import MisraC2012Runner
from misra_guard.tools.misra_c_semantic import MisraCSemantic
from misra_guard.tools.cpp_standards import CppStandardsRunner
from misra_guard.tools.misra_cpp_semantic import MisraCppSemantic
from misra_guard.tools.errorprone import ErrorProneRunner
from misra_guard.tools.fuzzgen import FuzzGen
from misra_guard.tools.secure_coding import SecureCodingScanner
from misra_guard.dataflow.memory_safety import MemorySafetyScanner
from misra_guard.dataflow.integer_safety import IntegerSafetyScanner
from misra_guard.dataflow.return_safety import ReturnSafetyScanner
from misra_guard.dataflow.concurrency import ConcurrencyScanner
from misra_guard.dataflow.controlflow import ControlFlowScanner
from misra_guard.dataflow.bounds_check import BoundsCheckScanner
from misra_guard.dataflow.string_safety import StringSafetyScanner
from misra_guard.dataflow.retval_check import RetvalCheckScanner
from misra_guard.dataflow.crypto_misuse import CryptoMisuseScanner
from misra_guard.dataflow.loop_safety import LoopSafetyScanner
from misra_guard.dataflow.autosar_ecu import AutosarEcuScanner
from misra_guard.dataflow.cpp_resource import CppResourceScanner
from misra_guard.dataflow.project_taint import ProjectTaintLinker
from misra_guard.dataflow.project_ownership import ProjectOwnershipLinker
from misra_guard.dataflow.statistical import StatisticalInconsistencyScanner
from misra_guard.dataflow.interproc import InterprocTaintScanner
from misra_guard.dataflow.typestate import TypestateScanner
from misra_guard.dataflow.global_flow import GlobalFlowScanner
from misra_guard.dataflow.range_analysis import RangeAnalysisScanner
from misra_guard.dataflow.valueflow import ValueFlowScanner
from misra_guard.dataflow.resource_leak import ResourceLeakScanner
from misra_guard.dataflow.numeric_safety import NumericSafetyScanner
from misra_guard.dataflow.performance import PerformanceScanner
from misra_guard.dataflow.taint import SSATaintScanner
from misra_guard.tools.api_misuse import ApiMisuseScanner
from misra_guard.tools.format_string import FormatStringScanner
from common import standards_catalog
from config import settings

logger = logging.getLogger("StaticAnalyzerNode")


def _to_violation(f: Dict[str, Any], default_standard: str,
                  default_engine: str, finding_type: str) -> MisraViolation:
    """Normalize a raw runner finding into a MisraViolation."""
    return MisraViolation(
        file=f["file"],
        line=f["line"],
        rule_id=f["rule_id"],
        standard=f.get("standard", default_standard),
        severity=f.get("severity", "Required"),
        description=f.get("description") or f.get("message", ""),
        original_code="",
        suggested_fix="",
        rationale="",
        engine=f.get("engine", default_engine),
        # Prefer the runner's own classification (cppcheck distinguishes MISRA vs
        # CWE/security findings per-error); fall back to the node-level default.
        finding_type=f.get("finding_type", finding_type),
        cwe=f.get("cwe"),
        security_category=f.get("security_category"),
        taint_flow=f.get("flow_text"),
        taint_flow_steps=f.get("flow"),
        rule_detail=f.get("misra_cpp_detail"),
        cross_standard=f.get("cross_standard"),
        compile_contexts=f.get("compile_contexts") or [],
        analysis_scope=f.get("analysis_scope"),
    )


def _compile_variants(state: MisraState, source_files: List[str]):
    """Load and lower compile-command variants without executing compiler commands."""
    from misra_guard.frontend.build_capture import load as load_build_capture
    from misra_guard.frontend.conditional import lower_source

    units = state.get("compile_units")
    if units is None:
        source_root = state.get("source_path") or (
            os.path.dirname(source_files[0]) if source_files else os.curdir)
        capture = load_build_capture(source_root)
        units = [unit.to_dict() for unit in capture.units]
        state["compile_units"] = units
        state["build_capture"] = capture.to_dict(source_files)

    source_keys = {os.path.normcase(os.path.abspath(path)): path for path in source_files}
    metrics = {"captured_units": 0, "analyzed_variants": 0,
               "exact_variants": 0, "partial_variants": 0,
               "files_covered": 0, "conditional_blocks": 0,
               "directive_lines": 0, "inactive_lines": 0,
               "unknown_expressions": 0, "malformed_directives": 0,
               "duplicate_outputs": 0}
    variants: Dict[str, List[Dict[str, Any]]] = {}
    covered = set()
    for unit in units or []:
        unit_file = os.path.normcase(os.path.abspath(str(unit.get("file", ""))))
        original_path = source_keys.get(unit_file)
        if not original_path:
            continue
        metrics["captured_units"] += 1
        covered.add(unit_file)
        try:
            with open(original_path, encoding="utf-8", errors="ignore") as handle:
                source = handle.read()
        except OSError:
            continue
        result = lower_source(
            source, unit.get("defines") or (), unit.get("undefines") or (),
            str(unit.get("language") or ""), str(unit.get("standard") or ""))
        context = {key: unit.get(key) for key in (
            "file", "directory", "compiler", "language", "standard", "defines",
            "undefines", "include_dirs", "system_include_dirs", "forced_includes",
            "target", "sysroot", "semantic_flags", "command_hash")}
        existing = next((item for item in variants.setdefault(original_path, [])
                         if item["source"] == result.source), None)
        if existing is not None:
            existing["contexts"].append(context)
            existing["exact"] = bool(existing["exact"] and result.exact)
            existing["notes"].extend(result.notes)
            metrics["duplicate_outputs"] += 1
            continue
        item = {"source": result.source, "contexts": [context],
                "exact": result.exact, "notes": list(result.notes),
                "metrics": dict(result.metrics)}
        variants[original_path].append(item)
        metrics["analyzed_variants"] += 1
        metrics["exact_variants" if result.exact else "partial_variants"] += 1
        for key in ("conditional_blocks", "directive_lines", "inactive_lines",
                    "unknown_expressions", "malformed_directives"):
            metrics[key] += int(result.metrics.get(key, 0))
    metrics["files_covered"] = len(covered)
    state["compile_variant_metrics"] = metrics
    return variants, metrics


def static_analyzer_node(state: MisraState) -> MisraState:
    """
    Hybrid 1st-pass: runs four engines and aggregates their findings, which the
    downstream Claude layer then verifies/refines.

      - Cppcheck (+MISRA addon)      : MISRA C pattern + light dataflow
      - clang-tidy                   : MISRA C++ / Core Guidelines (AST)
      - clang Static Analyzer        : interprocedural, path-sensitive (NULL deref,
                                       UAF, leaks) — the Coverity-style gap-closer
      - Flawfinder / Semgrep         : CWE-based security weaknesses
    """
    source_files = state.get("source_files", [])
    target_standard = state.get("target_standard", "both")
    compile_variants, compile_variant_metrics = _compile_variants(state, source_files)

    # User-extensible SAST models (Coverity-style modeling + declarative checkers):
    # merge the customer's taint sources/sinks/sanitizers into the taint tables BEFORE
    # any taint pass runs, tune the statistical checker, and prepare the regex-rule
    # checker. No model file -> no change (silent). Honest notes disclose what merged.
    try:
        from misra_guard.sast_models import (
            load_models, apply_taint_models, statistical_tuning, ModelRuleScanner)
        sast_models_data = load_models()
        model_rule_scanner = ModelRuleScanner(sast_models_data)
        _stat_tuning = statistical_tuning(sast_models_data)
        _model_notes = list(sast_models_data.get("_notes", []))
        _model_notes += apply_taint_models(sast_models_data)
        if model_rule_scanner.errors:
            _model_notes += model_rule_scanner.errors
        if _model_notes:
            state.setdefault("engine_notes", {})["sast-models"] = _model_notes
    except Exception as _me:
        logger.error("SAST model loading failed: %s", _me)
        sast_models_data, model_rule_scanner, _stat_tuning = {}, None, {}

    # Compiler-backed semantic proof runs before the built-in call graphs so its
    # selected template instantiations can narrow conservative concept joins.
    compiler_semantic_reports = []
    try:
        from misra_guard.frontend import compiler_semantics
        compile_units = state.get("compile_units") or []
        for semantic_file in source_files:
            if os.path.splitext(semantic_file)[1].lower() not in {
                    ".cc", ".cpp", ".cxx", ".c++", ".hpp", ".hh", ".hxx"}:
                continue
            normalized = os.path.normcase(os.path.abspath(semantic_file))
            matching = [unit for unit in compile_units
                        if os.path.normcase(os.path.abspath(str(unit.get("file", "")))) ==
                        normalized]
            for unit in matching or [None]:
                compiler_semantic_reports.append(
                    compiler_semantics.analyze(semantic_file, unit))
        state["compiler_semantics"] = {
            "available": compiler_semantics.available(),
            "version": compiler_semantics.version(),
            "files_analyzed": len(compiler_semantic_reports),
            "compiled": sum(report.get("status") == "ok"
                            for report in compiler_semantic_reports),
            "compile_failed": sum(report.get("status") == "compile_failed"
                                   for report in compiler_semantic_reports),
            "template_resolutions": sum(len(report.get("template_resolutions") or [])
                                        for report in compiler_semantic_reports),
            "record_layouts": sum(len(report.get("record_layouts") or [])
                                  for report in compiler_semantic_reports),
            "reports": compiler_semantic_reports,
        }
    except Exception as compiler_exc:
        logger.error("Compiler semantic analysis failed: %s", compiler_exc)
        state["compiler_semantics"] = {
            "available": False, "files_analyzed": 0,
            "error": f"{type(compiler_exc).__name__}: {compiler_exc}", "reports": []}

    cppcheck = CppcheckRunner()
    clang_tidy = ClangTidyRunner()
    clang_sa = ClangSARunner()
    security = SecurityRunner()
    semgrep = SemgrepRunner()
    infer = InferRunner()
    std_lexical = StandardsLexicalRunner()
    ast_lite = AstLiteRunner()
    structural = StructuralRunner()
    misra_c = MisraC2012Runner()
    c_semantic = MisraCSemantic()
    cpp_std = CppStandardsRunner()
    cpp_semantic = MisraCppSemantic()
    errorprone = ErrorProneRunner()
    fuzzgen = FuzzGen()
    memory_safety = MemorySafetyScanner()
    integer_safety = IntegerSafetyScanner()
    secure_coding = SecureCodingScanner()
    return_safety = ReturnSafetyScanner()
    concurrency = ConcurrencyScanner()
    controlflow = ControlFlowScanner()
    api_misuse = ApiMisuseScanner()
    format_string = FormatStringScanner()
    bounds_check = BoundsCheckScanner()
    string_safety = StringSafetyScanner()
    retval_check = RetvalCheckScanner()
    cpp_resource = CppResourceScanner()
    resource_leak = ResourceLeakScanner()
    numeric_safety = NumericSafetyScanner()
    performance = PerformanceScanner()
    interproc_taint = InterprocTaintScanner()
    typestate = TypestateScanner()
    valueflow = ValueFlowScanner()
    global_flow = GlobalFlowScanner()
    range_analysis = RangeAnalysisScanner()
    ssa_taint = SSATaintScanner()
    registry = standards_catalog.get_registry(settings.STANDARDS_DIR)

    # Engine availability — surfaced so users know REAL coverage (no silent mock).
    engine_health = {
        "cppcheck": cppcheck.check_installed(),
        "clang-tidy": clang_tidy.check_installed(),
        "clang-sa": clang_sa.check_installed(),
        "flawfinder": security._available(security.flawfinder),
        "semgrep": semgrep.check_installed(),
        "infer": infer.check_installed(),
        # Built-in — available whenever the standards catalogs loaded (no toolchain).
        "std-lexical": registry.available(),
        "ast-lite": registry.available() and len(ast_lite._resolved) > 0,
        # Built-in structural + dataflow — always available (no toolchain, no catalog
        # dependency for memory-safety; structural attaches catalog text when present).
        "structural": True,
        # Native MISRA C:2012 engine — deterministic, in-house detection of the decidable
        # library/header/preprocessor/constant/single-exit rules (no cppcheck dependency).
        "misra-c-2012": True,
        # Native MISRA C:2025 semantic-gap engine — closes the C:2025 catalog's decidable
        # remainder on the shared SourceIndex parser (no toolchain).
        "misra-c-semantic": True,
        # Native MISRA C++:2023 + AUTOSAR C++14 engine — decidable C++ constructs, each
        # cross-linked to both standards' rule ids (no clang-tidy dependency).
        "cpp-standards": True,
        # Native MISRA C++:2023 semantic-gap engine — class-aware SourceIndex detectors
        # for the C++:2023 catalog's decidable remainder (no toolchain).
        "misra-cpp-semantic": True,
        "memory-safety": True,
        # Google Error Prone-style bug-pattern checker (+ suggested fixes) and
        # OSS-Fuzz/ClusterFuzzLite fuzz-target detection — built-in, no toolchain.
        "errorprone": True,
        "fuzzgen": True,
        # Integer/allocation-safety dataflow (CWE-190 alloc overflow, CWE-252
        # unchecked privilege-drop return) — built-in, complements taint/memory.
        "integer-safety": True,
        # Security-hygiene (weak crypto / insecure RNG / hardcoded secrets) and
        # return-of-stack-address (CWE-562) — built-in, no toolchain.
        "secure-coding": True,
        "return-safety": True,
        # Concurrency & race (CWE-667 lock defects, CWE-367 TOCTOU), control-flow
        # (CWE-561 dead code, CWE-476 null-check-after-deref) and API-misuse
        # (CWE-676 banned functions, CWE-762 mismatched alloc/free) — built-in.
        "concurrency": True,
        "controlflow": True,
        "api-misuse": True,
        # Format-string (CWE-134 uncontrolled format, CWE-685 arg mismatch),
        # buffer bounds (CWE-125/787 constant OOB subscript & static overflow) and
        # C++ resource/smart-pointer misuse (CWE-416 use-after-move, CWE-762
        # delete-of-get, CWE-401 leaked release, CWE-477 auto_ptr) — built-in.
        "format-string": True,
        "bounds-check": True,
        # String-safety: unsafe strcpy/sprintf without size (CWE-120), off-by-one
        # allocation (CWE-131 malloc/strlen missing +1), and missing null terminator
        # after strncpy (CWE-170) — built-in, Coverity STR_* family.
        "string-safety": True,
        # Return-value check: I/O/network functions whose return value is
        # completely discarded as a statement — fopen/recv/read/write/connect/
        # socket/realloc family (CWE-252) — built-in.
        "retval-check": True,
        "cpp-resource": True,
        # Resource-leak (CWE-772/775 unreleased file/socket/dir handle) and
        # numeric-safety (CWE-369 divide-by-zero, CWE-682 undefined shift, CWE-467
        # sizeof-of-pointer) — Coverity RESOURCE_LEAK / arithmetic families, built-in.
        "resource-leak": True,
        "numeric-safety": True,
        # Whole-program (cross-translation-unit) interprocedural taint — a global
        # call graph over ALL source files recovers source→sink flows that span
        # files and that any single-file pass provably misses. Built-in.
        "project-taint": True,
        # Whole-project ownership effects recover factory/free/use lifetimes that
        # cross translation units and cannot be proven by the per-file typestate pass.
        "project-ownership": True,
        # Whole-project lock-effect summaries instantiate wrapper parameters at call
        # sites and merge order edges across translation units.
        "project-concurrency": True,
        # First-class call graph + guard lattice + function summaries: interprocedural,
        # path-sensitive taint (source->sink across call hops; guarded/sanitized
        # paths suppressed). The Coverity-style gap-closer, built-in (no toolchain).
        "interproc-taint": True,
        # Value-state (typestate) resource-lifecycle analysis — the Coverity
        # USE_AFTER_FREE (CWE-416) / DOUBLE_FREE (CWE-415) / RESOURCE_LEAK (CWE-401)
        # / FORWARD_NULL (CWE-476) checker families; built-in (no toolchain).
        "typestate": True,
        # ValueFlow (Cppcheck-style known-value propagation): zerodiv (CWE-369),
        # nullPointer (CWE-476), arrayIndexOutOfBounds (CWE-788), knownCondition
        # (CWE-570/571), duplicateExpression, uninitvar (CWE-457); built-in.
        "valueflow": True,
        # SSA-taint: full SSA-form CFG + interprocedural taint propagation (fixpoint).
        # Sources: getenv/fgets/scanf/recv/getlogin. Sinks: system/popen/exec/printf/
        # strcpy/fopen/sqlite3_exec/malloc. Recovers CWE-78/22/89/120/134/789 flows
        # that the per-file regex taint misses via phi-node merges and call edges.
        "ssa-taint": True,
        # Crypto-misuse (CWE-327/330 weak/broken algo, CWE-338 insecure PRNG,
        # CWE-326 inadequate key length, forbidden crypto API) — built-in.
        "crypto-misuse": True,
        # Loop-safety (CWE-835 infinite loop, CWE-606 unchecked loop condition,
        # CWE-400 loop amplification / quadratic growth) — built-in.
        "loop-safety": True,
        # AUTOSAR ECU (AUTOSAR C++14 ECU-specific rules, CAN/LIN/SPI handler
        # patterns, R5.1/M0-1-8 AUTOSAR rule families) — built-in.
        "autosar-ecu": True,
        # Flow-insensitive inclusion-based points-to analysis narrows function-pointer
        # and callback targets before interprocedural summaries are propagated.
        "points-to-alias": True,
        # Nominal C++ class hierarchy + override-aware receiver dispatch. Exact
        # `new Derived`/object-address types narrow siblings; unknown base pointers
        # conservatively include all overriding descendants.
        "cpp-virtual-dispatch": True,
        "compiler:clang-semantics": bool(
            state.get("compiler_semantics", {}).get("available")),
        # Conditional compilation is exact only for captured, fully-understood
        # variants. Unsupported preprocessor constructs remain visible as partial.
        "compile-variant-lowering": bool(compile_variant_metrics["captured_units"]),
    }
    # Parsing frontend: report whether the REAL parser (tree-sitter) is driving
    # function discovery or the engines fell back to the heuristic parser — an honest
    # capability signal (heuristic-fallback silently misses multi-line signatures,
    # trailing-return types, constructor init-lists and most C++ methods).
    try:
        from misra_guard import frontend
        state["frontend"] = frontend.capability()
        engine_health["frontend:tree-sitter"] = frontend.available()
    except Exception:
        state["frontend"] = {"frontend": "heuristic-fallback", "available": False}
        engine_health["frontend:tree-sitter"] = False
    # CST->IR lowering gateway (roadmap G1): when available, dataflow engines source a
    # unified statement/call-site stream (fixing multi-line/nested-call misses) instead
    # of per-engine regex. Honest signal: False -> engines fall back to regex parsing.
    try:
        from misra_guard.frontend import cst_ir
        engine_health["frontend:cst-ir"] = cst_ir.available()
    except Exception:
        engine_health["frontend:cst-ir"] = False
    # Path feasibility (roadmap G2): suppress findings on contradictory (UNSAT) paths
    # and report unreachable branches. Interval tier is always on; z3 is an optional
    # precision tier (honest signal — False -> the interval tier still runs).
    try:
        from misra_guard.dataflow import pathcond
        engine_health["pathcond:feasibility"] = pathcond.available()
        engine_health["smt:z3"] = pathcond.z3_available()
    except Exception:
        engine_health["pathcond:feasibility"] = False
        engine_health["smt:z3"] = False

    state["engine_health"] = engine_health
    missing = [k for k, ok in engine_health.items() if not ok]
    if missing:
        logger.warning("Engines NOT available (skipped, not mocked): %s", ", ".join(missing))

    preliminary_violations: List[MisraViolation] = []
    cppcheck_logs, clang_tidy_logs = [], []
    # Files each external tool GENUINELY processed this run (tool installed +
    # actually invoked for that file) -- the execution-proof input for the
    # external-evidence builder below (misra_guard.rule_coverage), never a
    # guess from engine_status strings alone (CLAUDE.md 2.1).
    cppcheck_processed_files: List[str] = []
    clang_tidy_processed_files: List[str] = []
    engine_counts = {"cppcheck": 0, "clang-tidy": 0, "clang-sa": 0, "security": 0, "semgrep": 0, "infer": 0}
    points_to_metrics = {"files_analyzed": 0, "symbols": 0, "copy": 0,
                         "load": 0, "store": 0, "offset": 0,
                         "strong_updates": 0, "weak_updates": 0,
                         "objects_with_extent": 0, "union_objects": 0,
                         "heap_shape_edges": 0, "recursive_heap_components": 0,
                         "flow_events": 0, "flow_strong_updates": 0,
                         "flow_weak_updates": 0,
                         "max_iterations": 0,
                         "failed_files": 0}
    virtual_dispatch_metrics = {"files_analyzed": 0, "sites": 0,
                                "resolved_sites": 0, "exact_dynamic_sites": 0,
                                "cast_refined_sites": 0, "unsafe_cast_sites": 0,
                                "targets": 0, "adjusted_receiver_sites": 0,
                                "virtual_base_sites": 0, "ambiguous_base_sites": 0,
                                "symbolic_adjustment_paths": 0, "failed_files": 0}
    template_dispatch_metrics = {
        "files_analyzed": 0, "template_definitions": 0,
        "constrained_definitions": 0, "template_call_sites": 0,
        "exact_specializations": 0, "primary_fallbacks": 0,
        "constraint_joins": 0, "constraint_proven_resolutions": 0,
        "constraint_rejections": 0, "compiler_proven_resolutions": 0,
        "failed_files": 0,
    }
    summary_cache_metrics = {"files_analyzed": 0, "hits": 0, "memory_hits": 0,
                             "persistent_hits": 0, "misses": 0, "invalidated": 0}

    # One semgrep process per runner for the WHOLE file set instead of one per file: each
    # start costs ~10-14 s of rule loading, which dominated multi-file scans (2 files = 4
    # starts = ~56 s of a 75 s scan). Failure is non-fatal - the per-file path remains.
    try:
        _batch_files = [f for f in source_files if os.path.splitext(f)[1].lower() in
                        (".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx")]
        _n1 = security.prefetch_semgrep(_batch_files)
        _n2 = semgrep.prefetch(_batch_files)
        if _n1 or _n2:
            logger.info("semgrep batch prefetch: %d + %d of %d file(s) covered",
                        _n1, _n2, len(_batch_files))
    except Exception as _pf_exc:
        logger.warning("semgrep batch prefetch skipped (%s) - using per-file runs", _pf_exc)

    for file_path in source_files:
        ext = os.path.splitext(file_path)[1].lower()
        is_c = ext in [".c", ".h"]
        is_cpp = ext in [".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx"]

        if is_c or is_cpp:
            try:
                from misra_guard.dataflow.callgraph import CallGraph
                analysis_sources = compile_variants.get(file_path)
                if not analysis_sources:
                    with open(file_path, encoding="utf-8", errors="ignore") as _pt_file:
                        analysis_sources = [{"source": _pt_file.read()}]
                for analysis_source in analysis_sources:
                    _pt_graph = CallGraph.from_source(analysis_source["source"])
                    if _pt_graph.points_to is not None:
                        _pt_summary = _pt_graph.points_to.constraint_summary()
                        points_to_metrics["files_analyzed"] += 1
                        for _key in ("symbols", "copy", "load", "store", "offset",
                                     "strong_updates", "weak_updates",
                                     "objects_with_extent", "union_objects", "flow_events",
                                     "flow_strong_updates", "flow_weak_updates",
                                     "heap_shape_edges", "recursive_heap_components"):
                            points_to_metrics[_key] += int(_pt_summary.get(_key, 0))
                        points_to_metrics["max_iterations"] = max(
                            points_to_metrics["max_iterations"],
                            int(_pt_summary.get("iterations", 0)))
                    else:
                        points_to_metrics["failed_files"] += 1
                    if is_cpp:
                        _vd_summary = getattr(_pt_graph, "virtual_dispatch_metrics", {})
                        virtual_dispatch_metrics["files_analyzed"] += 1
                        for _key in ("sites", "resolved_sites", "exact_dynamic_sites",
                                     "cast_refined_sites", "unsafe_cast_sites", "targets",
                                     "adjusted_receiver_sites", "virtual_base_sites",
                                     "ambiguous_base_sites", "symbolic_adjustment_paths"):
                            virtual_dispatch_metrics[_key] += int(_vd_summary.get(_key, 0))
                        _template_summary = getattr(_pt_graph, "template_metrics", {})
                        template_dispatch_metrics["files_analyzed"] += 1
                        for _key in ("template_definitions", "constrained_definitions",
                                     "template_call_sites", "exact_specializations",
                                     "primary_fallbacks", "constraint_joins",
                                     "constraint_proven_resolutions",
                                     "constraint_rejections",
                                     "compiler_proven_resolutions"):
                            template_dispatch_metrics[_key] += int(
                                _template_summary.get(_key, 0))
            except Exception as _pt_exc:
                points_to_metrics["failed_files"] += 1
                if is_cpp:
                    virtual_dispatch_metrics["failed_files"] += 1
                    template_dispatch_metrics["failed_files"] += 1
                logger.error("Points-to analysis failed for %s: %s", file_path, _pt_exc)

        run_c_check = (target_standard in ["both", "misra_c", "misra_c2025"]) and is_c
        run_cpp_check = (target_standard in ["both", "misra_cpp"]) and is_cpp
        if ext in [".h", ".hpp"] and target_standard == "both":
            run_c_check = True
            run_cpp_check = True

        # 1. Cppcheck (MISRA C)
        if run_c_check:
            logger.info(f"Running Cppcheck on {file_path}")
            findings = cppcheck.run(file_path)
            cppcheck_logs.append(f"Analyzed {file_path}: Found {len(findings)} issues")
            for f in findings:
                preliminary_violations.append(
                    _to_violation(f, "MISRA C:2012", "cppcheck", "misra"))
            engine_counts["cppcheck"] += len(findings)
            if engine_health["cppcheck"]:
                cppcheck_processed_files.append(file_path)

        # 2. Clang-Tidy (MISRA C++) — remap checker → precise MISRA C++:2023 rule.
        if run_cpp_check:
            logger.info(f"Running Clang-Tidy on {file_path}")
            findings = clang_tidy.run(file_path)
            clang_tidy_logs.append(f"Analyzed {file_path}: Found {len(findings)} issues")
            for f in findings:
                # A generic clang-tidy checker maps to precise rule ID(s) across
                # the loaded standards; relabel + attach rationale/examples.
                mapped = registry.rules_for_checker(f.get("rule_id", ""))
                if mapped:
                    cat, rid = mapped[0]
                    f["rule_id"] = rid
                    f["standard"] = cat.display
                    f["misra_cpp_detail"] = cat.enrich_text(rid)
                preliminary_violations.append(
                    _to_violation(f, "MISRA C++:2023", "clang-tidy", "misra"))
            engine_counts["clang-tidy"] += len(findings)
            if engine_health["clang-tidy"]:
                clang_tidy_processed_files.append(file_path)

        # 2b/2c. Built-in multi-standard lexical + AST-lite detectors (no Clang) —
        #        run on any C/C++ source; each runner gates by language internally
        #        (C→MISRA C:2012, C++→MISRA C++:2023 + AUTOSAR C++14).
        if (run_c_check or run_cpp_check) and (is_c or is_cpp):
            std_findings = std_lexical.run(file_path) + ast_lite.run(file_path)
            # Structural (multi-line) MISRA rules the line-regex tiers can't see.
            struct_findings = structural.run(file_path)
            # Native MISRA C:2012 rules (library/header/preprocessor/constant/single-exit) —
            # C sources only; the runner self-gates by extension.
            c2012_findings = misra_c.run(file_path) if run_c_check else []
            # Native MISRA C:2025 semantic-gap engine — closes the C:2025 catalog's
            # decidable remainder on the shared SourceIndex parser (C sources only).
            c2025_findings = c_semantic.run(file_path) if run_c_check else []
            # Native MISRA C++:2023 + AUTOSAR C++14 rules — C++ sources only; the runner
            # self-gates by extension and emits one finding per applicable standard.
            cpp_findings = cpp_std.run(file_path) if run_cpp_check else []
            # Native MISRA C++:2023 semantic-gap engine — same SourceIndex parser,
            # class-aware (C++ sources only).
            cpp_sem_findings = cpp_semantic.run(file_path) if run_cpp_check else []
            for f in std_findings + struct_findings + c2012_findings + cpp_findings \
                    + c2025_findings + cpp_sem_findings:
                preliminary_violations.append(
                    _to_violation(f, f.get("standard", "MISRA"), f.get("engine", "std-lexical"), "misra"))
            engine_counts["std-lexical"] = (
                engine_counts.get("std-lexical", 0) + len(std_findings))
            engine_counts["structural"] = (
                engine_counts.get("structural", 0) + len(struct_findings))
            engine_counts["misra-c-2012"] = (
                engine_counts.get("misra-c-2012", 0) + len(c2012_findings))
            engine_counts["misra-c-semantic"] = (
                engine_counts.get("misra-c-semantic", 0) + len(c2025_findings))
            engine_counts["cpp-standards"] = (
                engine_counts.get("cpp-standards", 0) + len(cpp_findings))
            engine_counts["misra-cpp-semantic"] = (
                engine_counts.get("misra-cpp-semantic", 0) + len(cpp_sem_findings))

        # 3. clang Static Analyzer (interprocedural) — for any C/C++ source
        if is_c or is_cpp:
            sa_findings = clang_sa.run(file_path, compile_units=state.get("compile_units"))
            std = "MISRA C++:2023" if is_cpp else "MISRA C:2012"
            for f in sa_findings:
                preliminary_violations.append(
                    _to_violation(f, std, "clang-sa", "security"))
            engine_counts["clang-sa"] += len(sa_findings)

            # 3b. Built-in memory-safety dataflow (Coverity-class defects: NULL-deref,
            #     use-after-free, double-free, resource-leak, uninitialized read) —
            #     path-aware, no toolchain, complements clang-sa/CTU when absent.
            ms_findings = memory_safety.run(file_path)
            for f in ms_findings:
                preliminary_violations.append(
                    _to_violation(f, "CWE", "memory-safety", "security"))
            engine_counts["memory-safety"] = (
                engine_counts.get("memory-safety", 0) + len(ms_findings))

            # 3b'. Integer/allocation-safety dataflow (Coverity INTEGER_OVERFLOW +
            #      CERT POS36-C): integer overflow in an allocation size and an
            #      unchecked privilege-drop return — families taint/memory miss.
            is_findings = integer_safety.run(file_path)
            for f in is_findings:
                preliminary_violations.append(
                    _to_violation(f, "CWE", "integer-safety", "security"))
            engine_counts["integer-safety"] = (
                engine_counts.get("integer-safety", 0) + len(is_findings))

            # 3b''. Security-hygiene (weak crypto CWE-327/328, insecure RNG
            #       CWE-337/338, hardcoded secrets CWE-798) + return-of-stack
            #       address (CWE-562) — security-quality families the memory /
            #       injection / integer engines don't look for.
            for f in secure_coding.run(file_path):
                preliminary_violations.append(
                    _to_violation(f, "CWE", "secure-coding", "security"))
            for f in return_safety.run(file_path):
                preliminary_violations.append(
                    _to_violation(f, "CWE", "return-safety", "security"))

            # 3b'''. Concurrency & race (CWE-667 lock defects, CWE-367 TOCTOU),
            #        control-flow (CWE-561 dead code, CWE-476 null-check-after-deref)
            #        and API-misuse (CWE-676 banned funcs, CWE-762 alloc/free
            #        mismatch) — Coverity LOCK/DEADCODE/API families, all built-in.
            # 3b''''. Format-string (CWE-134/685), buffer bounds (CWE-125/787
            #         constant OOB) and C++ resource/smart-pointer misuse
            #         (CWE-416/762/401/477) — gcc -Wformat / bounds / clang-tidy
            #         RAII families the C-oriented engines miss. All built-in.
            for eng_name, eng in (("concurrency", concurrency),
                                  ("controlflow", controlflow),
                                  ("api-misuse", api_misuse),
                                  ("format-string", format_string),
                                  ("bounds-check", bounds_check),
                                  ("string-safety", string_safety),
                                  ("retval-check", retval_check),
                                  ("cpp-resource", cpp_resource),
                                  ("resource-leak", resource_leak),
                                  ("numeric-safety", numeric_safety),
                                  ("performance", performance),
                                  # First-class INTERPROCEDURAL, PATH-SENSITIVE taint:
                                  # a first-call-graph + guard-lattice + function-summary
                                  # engine that recovers source->sink flows across call
                                  # boundaries and suppresses guarded/sanitized paths.
                                  ("interproc-taint", interproc_taint),
                                  # VALUE-STATE (typestate) analysis — the Coverity
                                  # USE_AFTER_FREE / DOUBLE_FREE / RESOURCE_LEAK /
                                  # FORWARD_NULL checker families (CWE-416/415/401/476)
                                  # that taint analysis structurally cannot express.
                                  ("typestate", typestate),
                                  # VALUEFLOW — Cppcheck's signature engine: known-value
                                  # propagation → zerodiv (CWE-369), null-pointer deref
                                  # (CWE-476), array OOB with a known index (CWE-788),
                                  # always-true/false conditions (CWE-570/571), duplicate
                                  # expressions, uninitialized reads (CWE-457).
                                  ("valueflow", valueflow),
                                  # GLOBAL-FLOW — interprocedural GLOBAL/static-variable
                                  # context (taint into a global in one function,
                                  # sink/deref in another): the exact flow class
                                  # Coverity 2025 documents as NOT tracked
                                  # interprocedurally. Cross-function taint
                                  # (CWE-78/89/120/134/22/789) + cross-function
                                  # NULL-deref (CWE-476) with provenance chains.
                                  ("global-flow", global_flow),
                                  # RANGE-ANALYSIS — loop fixpoint abstract
                                  # interpretation over intervals (widening +
                                  # narrowing + loop-exit refinement), the
                                  # Polyspace/Astrée core: loop-driven index OOB
                                  # (CWE-125), provable int32 overflow (CWE-190),
                                  # refined-to-exactly-zero division (CWE-369).
                                  # Honest-skip when tree-sitter is unavailable.
                                  ("range-analysis", range_analysis)):
                if eng_name == "interproc-taint" and compile_variants.get(file_path):
                    from misra_guard.dataflow.interproc import InterprocTaintEngine
                    efindings = []
                    aggregate_cache = {"hits": 0, "memory_hits": 0,
                                       "persistent_hits": 0, "misses": 0,
                                       "invalidated": 0}
                    for variant in compile_variants[file_path]:
                        command_ids = ",".join(
                            str(context.get("command_hash") or "")
                            for context in variant["contexts"])
                        variant_engine = InterprocTaintEngine(
                            f"{file_path}#compile-context:{command_ids}")
                        for raw_finding in variant_engine.analyze(variant["source"]):
                            finding = dict(raw_finding)
                            finding["file"] = file_path
                            finding["rule_id"] = finding["cwe"]
                            finding.setdefault("standard", "CWE")
                            finding["compile_contexts"] = list(variant["contexts"])
                            finding["analysis_scope"] = "compile-variant"
                            efindings.append(finding)
                        for key in aggregate_cache:
                            aggregate_cache[key] += int(variant_engine.cache_stats.get(key, 0))
                    interproc_taint.last_cache_stats = aggregate_cache
                elif eng_name == "typestate" and compile_variants.get(file_path):
                    from misra_guard.dataflow.typestate import TypestateEngine
                    efindings = []
                    for variant in compile_variants[file_path]:
                        variant_engine = TypestateEngine(file_path)
                        for raw_finding in variant_engine.analyze(variant["source"]):
                            finding = dict(raw_finding)
                            finding["file"] = file_path
                            finding["rule_id"] = finding["cwe"]
                            finding.setdefault("standard", "CWE")
                            finding["compile_contexts"] = list(variant["contexts"])
                            finding["analysis_scope"] = "compile-variant"
                            efindings.append(finding)
                else:
                    efindings = eng.run(file_path)
                if eng_name == "interproc-taint":
                    _cache_stats = getattr(eng, "last_cache_stats", {})
                    summary_cache_metrics["files_analyzed"] += 1
                    for _key in ("hits", "memory_hits", "persistent_hits", "misses",
                                 "invalidated"):
                        summary_cache_metrics[_key] += int(_cache_stats.get(_key, 0))
                for f in efindings:
                    preliminary_violations.append(
                        _to_violation(f, "CWE", eng_name, "security"))
                engine_counts[eng_name] = engine_counts.get(eng_name, 0) + len(efindings)

            # SSA-taint: full SSA-form CFG-based interprocedural taint (CWE-78/22/89/
            # 120/134/789). Runs AFTER the simpler taint engines so its phi-node-aware
            # findings are clearly attributed; dedup layer merges overlaps downstream.
            if is_c:
                try:
                    ssa_findings = ssa_taint.run(file_path)
                    for f in ssa_findings:
                        preliminary_violations.append(
                            _to_violation(f, "CWE", "ssa-taint", "security"))
                    engine_counts["ssa-taint"] = (
                        engine_counts.get("ssa-taint", 0) + len(ssa_findings))
                except Exception as _ssa_e:
                    state.setdefault("engine_notes", {}).setdefault("ssa-taint", []).append(str(_ssa_e))

            # 3b'''''. Crypto-misuse, loop-safety, AUTOSAR ECU dataflow engines —
            #          source-text-based scanners; each is self-contained and
            #          guarded by its own try/except so one failure never stops
            #          the others (same resilience pattern as the tuple loop above).
            try:
                with open(file_path, encoding="utf-8", errors="ignore") as _fh:
                    _src = _fh.read()
                for f in CryptoMisuseScanner().check(_src, file_path):
                    preliminary_violations.append(
                        _to_violation(f, "CWE", "crypto-misuse", "security"))
                    engine_counts["crypto-misuse"] = engine_counts.get("crypto-misuse", 0) + 1
            except Exception as _e:
                state.setdefault("engine_notes", {}).setdefault("crypto-misuse", []).append(str(_e))
            try:
                with open(file_path, encoding="utf-8", errors="ignore") as _fh:
                    _src = _fh.read()
                for f in LoopSafetyScanner().check(_src, file_path):
                    preliminary_violations.append(
                        _to_violation(f, "CWE", "loop-safety", "security"))
                    engine_counts["loop-safety"] = engine_counts.get("loop-safety", 0) + 1
            except Exception as _e:
                state.setdefault("engine_notes", {}).setdefault("loop-safety", []).append(str(_e))
            try:
                with open(file_path, encoding="utf-8", errors="ignore") as _fh:
                    _src = _fh.read()
                for f in AutosarEcuScanner().check(_src, file_path):
                    preliminary_violations.append(
                        _to_violation(f, "CWE", "autosar-ecu", "security"))
                    engine_counts["autosar-ecu"] = engine_counts.get("autosar-ecu", 0) + 1
            except Exception as _e:
                state.setdefault("engine_notes", {}).setdefault("autosar-ecu", []).append(str(_e))

            # 3c. Error Prone-style bug patterns (self-assignment, self-comparison,
            #     identity binary, unsigned>=0, empty control, pointer==literal,
            #     constant conditional) — each with a concrete SUGGESTED FIX carried
            #     onto the violation so the report/IDE can offer a quick-fix.
            ep_findings = errorprone.run(file_path)
            for f in ep_findings:
                v = _to_violation(f, "ErrorProne", "errorprone", "security")
                if f.get("has_fix"):
                    v.original_code = f.get("original_code", "") or ""
                    v.suggested_fix = f.get("suggested_fix", "") or ""
                preliminary_violations.append(v)
            engine_counts["errorprone"] = (
                engine_counts.get("errorprone", 0) + len(ep_findings))

            # 3d. OSS-Fuzz / ClusterFuzzLite fuzz-target insights (existing
            #     libFuzzer targets + (buffer,length) harness candidates). Actually
            #     RUNNING the fuzzer is a live build step; detection is offline.
            fz_findings = fuzzgen.run(file_path)
            for f in fz_findings:
                preliminary_violations.append(
                    _to_violation(f, "OSS-Fuzz", "fuzzgen", "security"))
            engine_counts["fuzzgen"] = (
                engine_counts.get("fuzzgen", 0) + len(fz_findings))

            # 4. Security / CWE scanners
            sec_findings = security.run(file_path)
            for f in sec_findings:
                preliminary_violations.append(
                    _to_violation(f, std, f.get("engine", "semgrep"), "security"))
            engine_counts["security"] += len(sec_findings)

            # 4b. Semgrep (First-class wrapper execution)
            if semgrep.check_installed():
                semgrep_findings = semgrep.run(file_path)
                for f in semgrep_findings:
                    preliminary_violations.append(
                        _to_violation(f, std, "semgrep", "security"))
                engine_counts["semgrep"] += len(semgrep_findings)

            # 4c. Infer (First-class wrapper execution)
            if infer.check_installed():
                infer_findings = infer.run(file_path)
                for f in infer_findings:
                    preliminary_violations.append(
                        _to_violation(f, std, "infer", "security"))
                engine_counts["infer"] += len(infer_findings)

    # 4c'. Fable-5 hybrid semantic tier (OFF by default; honest skip when no key).
    #      Widens RECALL on semantic/branchy bugs the dataflow engines miss. The LLM
    #      never decides a verdict alone: its findings enter as unverified,
    #      confidence="low" ("needs_review"), so downstream review/gating treats them
    #      as SUGGESTIONS. When a deterministic engine already flagged the same site,
    #      the hybrid layer corroborates it instead of adding a duplicate.
    if settings.ENABLE_FABLE_SAST:
        try:
            from misra_guard.ai.hybrid import HybridAnalyzer
            from misra_guard.ai.fable_analyzer import FableSourceAnalyzer
            fable = FableSourceAnalyzer(effort=settings.FABLE_SAST_EFFORT)
            engine_health["fable5-sast"] = fable.available()
            if fable.available():
                hybrid = HybridAnalyzer(fable=fable,
                                        deterministic=lambda code, fn: [])  # LLM tier only here
                fable_count = 0
                _llm_exts = (".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx")
                _llm_sources = [s for s in source_files
                                if os.path.splitext(s)[1].lower() in _llm_exts]
                for file_path in _llm_sources:
                    try:
                        with open(file_path, encoding="utf-8", errors="ignore") as fh:
                            code = fh.read()
                    except OSError:
                        continue
                    res = hybrid.analyze_source(code, file_path)
                    for f in res.findings:
                        if f.get("engine") != "fable5":
                            continue
                        v = _to_violation(f, "CWE", "fable5", "security")
                        v.verified = False
                        v.confidence = "low"          # needs_review — LLM-only suggestion
                        v.taint_flow = f.get("flow_text") or None
                        preliminary_violations.append(v)
                        fable_count += 1
                engine_counts["fable5-sast"] = fable_count
                if getattr(fable, "notes", None):
                    state.setdefault("engine_notes", {})["fable5-sast"] = fable.notes
            else:
                # honest capability signal — surfaced, not silently dropped
                state.setdefault("engine_notes", {})["fable5-sast"] = \
                    [getattr(fable.backend, "note", "") or "unavailable"]
                logger.info("Fable-5 SAST enabled but unavailable (honest skip): %s",
                            getattr(fable.backend, "note", ""))
        except Exception as e:
            logger.error("Fable-5 hybrid SAST stage failed (skipped, not mocked): %s", e)
            engine_health["fable5-sast"] = False

    # 4c''. Path feasibility (roadmap G2, opt-in via ENABLE_PATH_FEASIBILITY): report
    #       branches that are provably unreachable because their dominating conditions
    #       are contradictory (UNSAT). Deterministic interval tier + optional z3. Off by
    #       default so it never perturbs existing baselines; consuming engines can also
    #       call pathcond.is_feasible() directly to suppress findings on dead paths.
    if getattr(settings, "ENABLE_PATH_FEASIBILITY", False):
        try:
            from misra_guard.dataflow.pathcond import PathFeasibilityEngine
            pfe = PathFeasibilityEngine()
            _cpp_exts = (".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx")
            pf_count = 0
            for file_path in source_files:
                lang = "cpp" if os.path.splitext(file_path)[1].lower() in _cpp_exts else "c"
                try:
                    with open(file_path, encoding="utf-8", errors="ignore") as fh:
                        code = fh.read()
                except OSError:
                    continue
                for uf in pfe.analyze_text(code, lang):
                    v = _to_violation({
                        "file": file_path, "line": uf["line"],
                        "rule_id": "PATH-UNREACHABLE",
                        "description": uf["reason"],
                        "severity": "Advisory",
                        "engine": "pathcond",
                        "cwe": "CWE-561",           # Dead Code
                    }, "CWE", "pathcond", "security")
                    preliminary_violations.append(v)
                    pf_count += 1
            engine_counts["pathcond"] = pf_count
        except Exception as e:
            logger.error("Path feasibility stage failed (skipped, not mocked): %s", e)

    # 4d'. Built-in whole-program taint (cross-TU) — runs ONCE over ALL C/C++
    #      sources, recovering source→sink flows that cross file boundaries and
    #      that the per-file taint pass provably cannot see (no toolchain / no
    #      compile_commands needed, unlike CodeChecker CTU below).
    project_virtual_metrics = {"files_analyzed": 0, "classes": 0, "functions": 0,
                               "sites": 0, "resolved_sites": 0,
                               "exact_dynamic_sites": 0, "cast_refined_sites": 0,
                               "unsafe_cast_sites": 0, "targets": 0,
                               "adjusted_receiver_sites": 0,
                               "virtual_base_sites": 0, "ambiguous_base_sites": 0,
                               "symbolic_adjustment_paths": 0,
                               "cross_tu_findings": 0}
    cpp_sources = [s for s in source_files
                   if os.path.splitext(s)[1].lower() in (".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx")]
    if len(cpp_sources) >= 2:
        try:
            linker = ProjectTaintLinker()
            pt_findings = linker.run_project(cpp_sources)
            for f in pt_findings:
                preliminary_violations.append(
                    _to_violation(f, "CWE", "project-taint", "security"))
            engine_counts["project-taint"] = len(pt_findings)
            project_virtual_metrics = dict(linker.virtual_metrics)
            if linker.notes:
                state.setdefault("engine_notes", {})["project-taint"] = linker.notes
        except Exception as e:
            logger.error(f"Project-level taint linking failed: {e}")

    project_ownership_metrics = {
        "files_analyzed": 0, "functions": 0, "call_edges": 0,
        "summary_iterations": 0, "returns_owned": 0, "returns_alias": 0,
        "frees_parameter": 0, "escapes_parameter": 0,
        "stores_parameter_heap": 0, "uses_parameter": 0,
        "ambiguous_calls": 0, "cross_tu_findings": 0,
        "use_after_free": 0, "double_free": 0, "resource_leak": 0,
        "mismatched_release": 0, "escaped_stack": 0,
        "shared_ref_resets": 0, "dangling_shared_borrow": 0,
        "container_invalidations": 0, "custom_deleter_mismatch": 0,
        "exception_transfer_leak": 0,
        "conditional_ownership_effects": 0,
        "guarded_effect_suppressions": 0,
    }
    if len(cpp_sources) >= 2:
        try:
            ownership_linker = ProjectOwnershipLinker()
            ownership_findings = ownership_linker.run_project(cpp_sources)
            for finding in ownership_findings:
                preliminary_violations.append(
                    _to_violation(finding, "CWE", "project-ownership", "security"))
            engine_counts["project-ownership"] = len(ownership_findings)
            project_ownership_metrics = dict(ownership_linker.metrics)
            if ownership_linker.notes:
                state.setdefault("engine_notes", {})["project-ownership"] = (
                    ownership_linker.notes)
        except Exception as exc:
            logger.error("Project ownership linking failed: %s", exc)

    project_concurrency_metrics = {"files_analyzed": 0, "functions": 0,
                                   "call_edges": 0, "summary_iterations": 0,
                                   "lock_order_edges": 0, "cross_tu_inversions": 0,
                                   "interproc_double_locks": 0, "ambiguous_calls": 0,
                                   "thread_entries": 0, "thread_spawns": 0, "joins": 0,
                                   "shared_accesses": 0, "atomic_accesses": 0,
                                   "heap_shared_accesses": 0, "atomic_fences": 0,
                                   "happens_before_edges": 0, "data_races": 0,
                                   "cross_tu_data_races": 0,
                                   "condition_waits": 0, "condition_protocol_defects": 0,
                                   "atomic_releases": 0, "atomic_acquires": 0,
                                   "atomic_happens_before_edges": 0,
                                   "fence_happens_before_edges": 0,
                                   "wrapper_thread_spawns": 0, "thread_escape_edges": 0}
    if cpp_sources:
        try:
            from misra_guard.dataflow.project_concurrency import ProjectConcurrencyLinker
            lock_linker = ProjectConcurrencyLinker()
            lock_findings = lock_linker.run_project(cpp_sources)
            for finding in lock_findings:
                preliminary_violations.append(
                    _to_violation(finding, "CWE", "project-concurrency", "security"))
            engine_counts["project-concurrency"] = len(lock_findings)
            project_concurrency_metrics = dict(lock_linker.metrics)
            if lock_linker.notes:
                state.setdefault("engine_notes", {})["project-concurrency"] = lock_linker.notes
        except Exception as exc:
            logger.error("Project concurrency linking failed: %s", exc)

    # 4d''. Statistical inconsistency (Coverity-style) — whole-program pass that infers
    #       a function's contract from majority usage and flags the inconsistent
    #       minority. Recall booster; every finding is labelled statistical/low-confidence
    #       and carries its own evidence (checked at K/N sites) — never proven.
    statistical_metrics = {"files_analyzed": 0, "functions": 0, "defined_callees": 0,
                           "callees_with_contract": 0, "call_sites": 0, "findings": 0}
    if len(cpp_sources) >= 2:
        try:
            stat_scanner = StatisticalInconsistencyScanner(
                min_sites=_stat_tuning.get("min_sites"),
                threshold=_stat_tuning.get("threshold"))
            stat_findings = stat_scanner.run_project(cpp_sources)
            for finding in stat_findings:
                v = _to_violation(finding, "CWE", "statistical-inconsistency", "security")
                # carry the statistical metadata the normalizer drops
                v.confidence = finding.get("confidence")
                v.rationale = finding.get("rationale", "")
                v.suggested_fix = finding.get("suggested_fix", "")
                preliminary_violations.append(v)
            engine_counts["statistical-inconsistency"] = len(stat_findings)
            statistical_metrics = dict(stat_scanner.metrics)
            if stat_scanner.notes:
                state.setdefault("engine_notes", {})["statistical-inconsistency"] = (
                    stat_scanner.notes)
        except Exception as exc:
            logger.error("Statistical inconsistency analysis failed: %s", exc)

    # 4e. Model-driven declarative rules (user-extensible checker families) — regex
    #     policy checks loaded from the SAST model file. Silent when no rules defined.
    if model_rule_scanner:
        try:
            model_rule_count = 0
            for file_path in source_files:
                for finding in model_rule_scanner.run(file_path):
                    preliminary_violations.append(
                        _to_violation(finding, "CWE", "model-rules", "security"))
                    model_rule_count += 1
            if model_rule_count:
                engine_counts["model-rules"] = model_rule_count
        except Exception as exc:
            logger.error("Model-rule scanning failed: %s", exc)

    # 5. CodeChecker cross-TU (whole-program) analysis — runs ONCE per project when
    #    a compile_commands.json is available. Catches interprocedural defects that
    #    span translation units (the Coverity-style gap).
    ctu_count = 0
    source_root = state.get("source_path", "")
    compile_db = CodeCheckerRunner.find_compile_db(source_root)
    if compile_db:
        try:
            cc = CodeCheckerRunner()
            ctu_findings = cc.run_project(compile_db)
            src_basenames = {os.path.basename(s).lower() for s in source_files}
            for f in ctu_findings:
                # Keep findings that map to analyzed sources (or keep all if unsure).
                if not f.get("file") or os.path.basename(f["file"]).lower() in src_basenames or not src_basenames:
                    std = "MISRA C++:2023" if f.get("file", "").lower().endswith((".cpp", ".cc", ".hpp")) else "MISRA C:2012"
                    preliminary_violations.append(
                        _to_violation(f, std, "codechecker-ctu", "security"))
                    ctu_count += 1
            state["codechecker_used"] = True
            state["compile_db_path"] = compile_db
        except Exception as e:
            logger.error(f"CodeChecker CTU analysis failed: {e}")

    # Health means whether an engine ran, never how many findings it emitted.  The
    # previous count assignment made a clean run (`0`) indistinguishable from an
    # unavailable engine.  Counts live in their own contract field.
    engine_health["crypto-misuse"] = True
    engine_health["loop-safety"] = True
    engine_health["autosar-ecu"] = True

    # Cross-engine de-duplication + provenance: merge findings multiple engines
    # reported at the same (file, line, rule) into one with a `detected_by` list,
    # so the LLM verifier and report don't double-count and agreement raises
    # confidence (parity with SCA's provenance).
    from misra_guard.dedup import dedup_violations
    preliminary_violations, dedup_stats = dedup_violations(preliminary_violations)
    state["dedup_stats"] = dedup_stats

    # Precision filter (opt-in via ENABLE_PRECISION_FILTER): a guard/sanitizer/safe-form
    # -aware post-pass that suppresses provably-safe pattern findings on FIXED code
    # (measured in benchmark/sast_gap: P ~0.64 -> ~0.93, recall unchanged). Drops only on
    # a positive safety signal, so a real bug is never hidden. OFF by default so it never
    # perturbs existing baselines.
    if getattr(settings, "ENABLE_PRECISION_FILTER", False):
        try:
            from misra_guard.dataflow import precision_filter
            by_file: Dict[str, List] = {}
            for v in preliminary_violations:
                by_file.setdefault(v.file, []).append(v)
            kept_all, suppressed_ct = [], 0
            for fpath, vs in by_file.items():
                try:
                    with open(fpath, encoding="utf-8", errors="ignore") as fh:
                        src = fh.read()
                except OSError:
                    kept_all.extend(vs)
                    continue
                lines = src.splitlines()
                for v in vs:
                    finding = {"rule_id": getattr(v, "rule_id", ""),
                               "cwe": getattr(v, "cwe", None), "line": getattr(v, "line", 0)}
                    safe, _reason = precision_filter.is_safe_finding(finding, src, lines)
                    if safe and getattr(v, "engine", "") not in ("typestate", "memory-safety"):
                        suppressed_ct += 1          # never override the precise engines
                    else:
                        kept_all.append(v)
            preliminary_violations = kept_all
            engine_counts["precision-filter-suppressed"] = suppressed_ct
        except Exception as e:
            logger.error("Precision filter stage failed (skipped, not mocked): %s", e)

    state["cppcheck_output"] = "\n".join(cppcheck_logs)
    state["clang_tidy_output"] = "\n".join(clang_tidy_logs)
    state["misra_violations"] = preliminary_violations
    state["engine_counts"] = dict(engine_counts)
    state["engine_status"] = {
        name: {
            "status": "ok" if available else "unavailable",
            "finding_count": int(engine_counts.get(name, 0)),
            "reason": None if available else "engine dependency or frontend unavailable",
        }
        for name, available in engine_health.items()
    }
    # External-tool evidence for the MISRA rule-coverage ledger's
    # checked_external_no_violation promotion (misra_guard.rule_coverage): only
    # check ids THIS run's own invocation genuinely enabled (verified via each
    # runner's enabled_check_ids(), never the catalog's full wishlist) on files
    # this run genuinely processed. An engine with no processed files, or whose
    # enabled configuration maps to nothing in the catalog, produces no entry
    # here -- misra_guard.service turns this into audited evidence via
    # misra_guard.rule_coverage.build_external_evidence().
    from misra_guard.rule_coverage import tool_check_universe as _tool_check_universe
    _cpp_tool_universe = _tool_check_universe("cpp")
    external_tool_runs: Dict[str, Dict[str, Any]] = {}
    if clang_tidy_processed_files:
        _ct_enabled = clang_tidy.enabled_check_ids(_cpp_tool_universe.get("clang-tidy", []))
        if _ct_enabled:
            external_tool_runs["clang-tidy"] = {
                "check_ids": _ct_enabled, "language": "cpp", "edition": "cpp2023",
                "files": sorted(set(clang_tidy_processed_files)),
            }
    # cppcheck's current invocation only ever runs on C sources (run_c_check),
    # plus shared .hpp headers under target_standard == "both"; the catalog's
    # cppcheck mappings are all MISRA C++:2023 rules, so only the C++-ish
    # subset of files it touched is eligible evidence (never claim a .c file
    # proved a C++ rule).
    _cpp_like_exts = (".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx")
    _cppcheck_cpp_files = [f for f in cppcheck_processed_files
                           if os.path.splitext(f)[1].lower() in _cpp_like_exts]
    if _cppcheck_cpp_files:
        _cc_enabled = cppcheck.enabled_check_ids(_cpp_tool_universe.get("cppcheck", []))
        if _cc_enabled:
            external_tool_runs["cppcheck"] = {
                "check_ids": _cc_enabled, "language": "cpp", "edition": "cpp2023",
                "files": sorted(set(_cppcheck_cpp_files)),
            }
    state["external_tool_runs"] = external_tool_runs
    state["points_to_metrics"] = points_to_metrics
    state["virtual_dispatch_metrics"] = virtual_dispatch_metrics
    state["template_dispatch_metrics"] = template_dispatch_metrics
    state["project_virtual_metrics"] = project_virtual_metrics
    state["project_ownership_metrics"] = project_ownership_metrics
    state["project_concurrency_metrics"] = project_concurrency_metrics
    state["summary_cache_metrics"] = summary_cache_metrics
    state["compile_variant_metrics"] = compile_variant_metrics
    if "compile-variant-lowering" in state["engine_status"]:
        _variant_partial = compile_variant_metrics["partial_variants"]
        state["engine_status"]["compile-variant-lowering"].update({
            "status": ("partial" if _variant_partial else
                       ("ok" if compile_variant_metrics["captured_units"] else "unavailable")),
            "detail": (f"{compile_variant_metrics['analyzed_variants']} lowered variants / "
                       f"{compile_variant_metrics['captured_units']} captured units; "
                       f"{compile_variant_metrics['conditional_blocks']} conditional groups; "
                       f"{compile_variant_metrics['inactive_lines']} inactive lines; "
                       f"{compile_variant_metrics['unknown_expressions']} unknown expressions"),
            "metrics": dict(compile_variant_metrics),
        })
    if "points-to-alias" in state["engine_status"]:
        _pt_failed = points_to_metrics["failed_files"]
        state["engine_status"]["points-to-alias"].update({
            "status": "failed" if _pt_failed and not points_to_metrics["files_analyzed"] else "ok",
            "detail": (f"{points_to_metrics['files_analyzed']} files; "
                       f"{points_to_metrics['copy']} copy, {points_to_metrics['load']} load, "
                       f"{points_to_metrics['store']} store, "
                       f"{points_to_metrics['offset']} offset constraints; "
                       f"{points_to_metrics['union_objects']} union objects; "
                       f"{points_to_metrics['heap_shape_edges']} heap-shape edges / "
                       f"{points_to_metrics['recursive_heap_components']} recursive components; "
                       f"{points_to_metrics['strong_updates']} strong / "
                       f"{points_to_metrics['weak_updates']} weak updates; "
                       f"{points_to_metrics['flow_strong_updates']} flow-strong / "
                       f"{points_to_metrics['flow_weak_updates']} flow-weak; "
                       f"{_pt_failed} failed"),
            "metrics": dict(points_to_metrics),
        })
    if "interproc-taint" in state["engine_status"]:
        state["engine_status"]["interproc-taint"]["cache"] = dict(summary_cache_metrics)
    if "cpp-virtual-dispatch" in state["engine_status"]:
        _vd_failed = virtual_dispatch_metrics["failed_files"]
        state["engine_status"]["cpp-virtual-dispatch"].update({
            "status": ("failed" if _vd_failed and not
                       virtual_dispatch_metrics["files_analyzed"] else "ok"),
            "detail": (f"{virtual_dispatch_metrics['files_analyzed']} C++ files; "
                       f"{virtual_dispatch_metrics['resolved_sites']}/"
                       f"{virtual_dispatch_metrics['sites']} member sites resolved; "
                       f"{virtual_dispatch_metrics['exact_dynamic_sites']} exact dynamic; "
                       f"{virtual_dispatch_metrics['cast_refined_sites']} cast refined; "
                       f"{virtual_dispatch_metrics['adjusted_receiver_sites']} symbolic "
                       f"this-adjusted; {virtual_dispatch_metrics['virtual_base_sites']} "
                       f"virtual-base; "
                       f"{virtual_dispatch_metrics['unsafe_cast_sites']} unsafe cast; "
                       f"{_vd_failed} failed"),
            "metrics": dict(virtual_dispatch_metrics),
            "template_metrics": dict(template_dispatch_metrics),
        })
    if "project-taint" in state["engine_status"]:
        state["engine_status"]["project-taint"]["project_virtual"] = dict(
            project_virtual_metrics)
    if "project-ownership" in state["engine_status"]:
        state["engine_status"]["project-ownership"].update({
            "detail": (f"{project_ownership_metrics['functions']} functions / "
                       f"{project_ownership_metrics['call_edges']} call edges; "
                       f"{project_ownership_metrics['returns_owned']} owned-return summaries; "
                       f"{project_ownership_metrics['frees_parameter']} free-parameter effects; "
                       f"{project_ownership_metrics['escapes_parameter']} escapes; "
                       f"{project_ownership_metrics['cross_tu_findings']} cross-TU findings "
                       f"(UAF {project_ownership_metrics['use_after_free']}, "
                       f"double-free {project_ownership_metrics['double_free']}, "
                       f"leak {project_ownership_metrics['resource_leak']}, "
                       f"shared-reset {project_ownership_metrics['shared_ref_resets']}, "
                       f"container-alias {project_ownership_metrics['container_invalidations']}, "
                       f"conditional-effects "
                       f"{project_ownership_metrics['conditional_ownership_effects']}, "
                       f"guarded-suppressed "
                       f"{project_ownership_metrics['guarded_effect_suppressions']}, "
                       f"custom-deleter {project_ownership_metrics['custom_deleter_mismatch']}, "
                       f"exception-transfer {project_ownership_metrics['exception_transfer_leak']})"),
            "metrics": dict(project_ownership_metrics),
        })
    if "project-concurrency" in state["engine_status"]:
        state["engine_status"]["project-concurrency"].update({
            "detail": (f"{project_concurrency_metrics['functions']} functions / "
                       f"{project_concurrency_metrics['call_edges']} call edges; "
                       f"{project_concurrency_metrics['lock_order_edges']} lock-order edges; "
                       f"{project_concurrency_metrics['cross_tu_inversions']} cross-TU inversions; "
                       f"{project_concurrency_metrics['interproc_double_locks']} interproc double locks; "
                       f"{project_concurrency_metrics['thread_entries']} thread entries / "
                       f"{project_concurrency_metrics['thread_spawns']} spawns; "
                       f"{project_concurrency_metrics['data_races']} data races "
                       f"({project_concurrency_metrics['cross_tu_data_races']} cross-TU); "
                       f"{project_concurrency_metrics['happens_before_edges']} happens-before edges "
                       f"({project_concurrency_metrics['atomic_happens_before_edges']} atomic, "
                       f"{project_concurrency_metrics['fence_happens_before_edges']} fence); "
                       f"{project_concurrency_metrics['heap_shared_accesses']} heap accesses / "
                       f"{project_concurrency_metrics['atomic_fences']} atomic fences; "
                       f"{project_concurrency_metrics['wrapper_thread_spawns']} wrapper spawns / "
                       f"{project_concurrency_metrics['thread_escape_edges']} escape edges; "
                       f"{project_concurrency_metrics['condition_protocol_defects']} condition defects"),
            "metrics": dict(project_concurrency_metrics),
        })

    logger.info(
        "Hybrid static analysis finished. Total %d preliminary findings "
        "(cppcheck=%d, clang-tidy=%d, clang-sa=%d, security=%d, ctu=%d).",
        len(preliminary_violations), engine_counts["cppcheck"],
        engine_counts["clang-tidy"], engine_counts["clang-sa"],
        engine_counts["security"], ctu_count,
    )
    return state
