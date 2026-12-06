from typing import TypedDict, List, Dict, Any, Optional
from pydantic import BaseModel

class MisraViolation(BaseModel):
    file: str
    line: int
    rule_id: str               # e.g., "Rule 8.4" or a checker/CWE id
    standard: str              # "MISRA C:2025" | "MISRA C++:2023"
    severity: str              # "Mandatory" | "Required" | "Advisory"
    description: str
    original_code: str
    suggested_fix: str
    rationale: str
    false_positive: bool = False

    # --- Hybrid-engine metadata (multi-tool + LLM verification) ---
    engine: str = "cppcheck"   # cppcheck | clang-tidy | clang-sa | flawfinder | semgrep
    finding_type: str = "misra"  # misra | security
    cwe: Optional[str] = None  # e.g., "CWE-476" (security findings)
    security_category: Optional[str] = None
    # Interprocedural taint flow trace (source→...→sink), when the taint engine
    # produced this finding — Coverity-style explainable event path for the report.
    taint_flow: Optional[str] = None
    # Structured flow steps [{"line": int, "desc": str}, ...] used to emit SARIF
    # codeFlows/threadFlows (clickable navigable paths in IDEs / GitHub scanning).
    taint_flow_steps: Optional[List[Dict[str, Any]]] = None
    # Coding-standard catalog enrichment (rationale + compliant/non-compliant
    # examples) attached to lexical/AST-lite findings and remapped clang-tidy hits.
    rule_detail: Optional[str] = None
    # Cross-standard equivalents for the SAME construct (guide §12), e.g. a
    # reinterpret_cast is [{MISRA C++:2023, Rule 8.2.5}, {AUTOSAR C++14, A5-2-4}].
    cross_standard: Optional[List[Dict[str, str]]] = None
    verified: bool = False     # confirmed real by the Claude verification layer
    confidence: Optional[str] = None  # high | medium | low (LLM verdict)
    vote_detail: Optional[str] = None  # multi-vote tally (e.g. "2/3 confirmed real")
    is_new: bool = False       # not present in the saved baseline (CI gate signal)
    # Every engine that independently reported this finding (cross-engine
    # corroboration — parity with SCA's component/CVE provenance). ≥2 engines
    # agreeing raises confidence.
    detected_by: List[str] = []
    # Persistent suppression (a documented deviation carried across runs).
    suppressed: bool = False
    suppression_reason: Optional[str] = None
    # Compilation context(s) that made this path active.  Multiple contexts are
    # retained when distinct compile commands lower to identical source text.
    compile_contexts: List[Dict[str, Any]] = []
    analysis_scope: Optional[str] = None

class MisraState(TypedDict, total=False):
    source_type: str           # "local" | "git"
    source_path: str
    target_standard: str       # "both" | "misra_c" | "misra_cpp"
    source_files: List[str]
    cppcheck_output: str
    clang_tidy_output: str
    misra_violations: List[MisraViolation]
    summary: Dict[str, Any]
    report_path: str

    # --- Hybrid / commercial-grade static analysis outputs ---
    codechecker_used: bool             # whether cross-TU analysis ran
    compile_db_path: str               # compile_commands.json used (if any)
    compile_units: List[Dict[str, Any]]  # safe, non-executed compile contexts
    build_capture: Dict[str, Any]
    compile_variant_metrics: Dict[str, Any]
    compiler_semantics: Dict[str, Any]  # Clang-selected templates + target ABI layouts
    sarif_path: str                    # exported SARIF 2.1.0 path
    baseline_name: str                 # baseline to diff against (set by caller)
    baseline_diff: Dict[str, Any]      # new/existing/fixed counts vs baseline
    security_summary: Dict[str, Any]   # CWE / Top25 / taint counts
    engine_health: Dict[str, bool]     # compatibility view: engine availability/execution
    engine_status: Dict[str, Dict[str, Any]]  # structured status/count/reason per engine
    engine_counts: Dict[str, int]      # findings emitted per engine (never health)
    points_to_metrics: Dict[str, Any]  # alias/callback constraint coverage
    virtual_dispatch_metrics: Dict[str, Any]  # C++ hierarchy/override resolution
    project_virtual_metrics: Dict[str, Any]  # merged cross-TU C++ dispatch/taint
    project_ownership_metrics: Dict[str, Any]  # cross-TU ownership/escape/lifetime
    project_concurrency_metrics: Dict[str, Any]  # interproc/cross-TU lock summaries
    summary_cache_metrics: Dict[str, Any]  # function-summary cache reuse/invalidation
    dedup_stats: Dict[str, Any]        # cross-engine dedup counts
    gate_result: Dict[str, Any]        # CI quality-gate decision (pass/fail)
