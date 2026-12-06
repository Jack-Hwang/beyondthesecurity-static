"""
First-class MISRA Guard service API.

Brings coding-standard analysis to the same first-class status as SCA: a clean,
library-callable entry point that runs the pipeline and returns a self-contained,
structured result — decoupled from Streamlit and the HTML report, so MISRA/AUTOSAR
compliance can be driven from a CI gate, a test, or another service:

    from misra_guard import analyze
    res = analyze("src/")
    if not res.gate["passed"]:
        sys.exit(1)
    res.to_sarif("misra.sarif")          # GitHub/GitLab code scanning
    print(res.counts)                    # {'total': .., 'true': .., 'by_severity': {...}}

By default it runs the DETERMINISTIC pipeline (load → static engines → cross-engine
dedup → suppression → baseline diff → quality gate → compliance) and SKIPS the LLM
verification stage, so a call needs no API key and is reproducible offline. Pass
`verify=True` to add the Claude adversarial verification pass.

The pipeline degrades honestly: an engine that isn't installed is skipped and
recorded in `engine_health`, never mocked.
"""
import os
import logging
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from misra_guard.agent.state import MisraState, MisraViolation
from misra_guard.agent.nodes.code_loader import code_loader_node
from misra_guard.agent.nodes.static_analyzer import static_analyzer_node
from misra_guard import dedup as dedup_mod
from misra_guard import governance as gov
from misra_guard import baseline as baseline_mod
from misra_guard import compliance as compliance_mod
from common import sarif as sarif_mod

logger = logging.getLogger("MisraService")


class MisraResult(BaseModel):
    source_path: str
    target_standard: str
    violations: List[MisraViolation] = []
    engine_health: Dict[str, bool] = Field(default_factory=dict)
    engine_status: Dict[str, Dict[str, Any]] = Field(default_factory=dict)
    analysis_contract: Dict[str, Any] = Field(default_factory=dict)
    capabilities: Dict[str, Any] = Field(default_factory=dict)
    rule_coverage: Dict[str, Any] = Field(default_factory=dict)
    build_capture: Dict[str, Any] = Field(default_factory=dict)
    compile_variant_metrics: Dict[str, Any] = Field(default_factory=dict)
    compiler_semantics: Dict[str, Any] = Field(default_factory=dict)
    points_to_metrics: Dict[str, Any] = Field(default_factory=dict)
    virtual_dispatch_metrics: Dict[str, Any] = Field(default_factory=dict)
    project_virtual_metrics: Dict[str, Any] = Field(default_factory=dict)
    project_ownership_metrics: Dict[str, Any] = Field(default_factory=dict)
    project_concurrency_metrics: Dict[str, Any] = Field(default_factory=dict)
    summary_cache_metrics: Dict[str, Any] = Field(default_factory=dict)
    dedup_stats: Dict[str, Any] = Field(default_factory=dict)
    baseline_diff: Dict[str, Any] = Field(default_factory=dict)
    gate: Dict[str, Any] = Field(default_factory=dict)
    compliance: Dict[str, Any] = Field(default_factory=dict)
    incremental_diff: Dict[str, Any] = Field(default_factory=dict)
    history: Dict[str, Any] = Field(default_factory=dict)
    engine_notes: List[str] = Field(default_factory=list)
    report_path: Optional[str] = None
    # Cppcheck (external engine) findings. Kept OUT of `violations` and
    # the MISRA rule
    # ledger: this engine's findings are an external-engine attribution view
    # (see misra_guard.cppcheck_integration) with its own payload section.
    cppcheck: Dict[str, Any] = Field(default_factory=dict)
    sarif_path: Optional[str] = None

    @property
    def counts(self) -> Dict[str, Any]:
        true_v = [v for v in self.violations if not v.false_positive]
        # Use explicit per-severity sums so that an unknown severity value never
        # silently adds a fourth key to by_sev (which would confuse callers that
        # iterate over exactly three expected keys).
        by_sev = {
            "Mandatory": sum(1 for v in true_v if str(v.severity).title() == "Mandatory"),
            "Required":  sum(1 for v in true_v if str(v.severity).title() == "Required"),
            "Advisory":  sum(1 for v in true_v if str(v.severity).title() == "Advisory"),
        }
        return {
            "total": len(self.violations),
            "true": len(true_v),
            "false_positive": sum(1 for v in self.violations if v.false_positive),
            "suppressed": sum(1 for v in self.violations if getattr(v, "suppressed", False)),
            "security": sum(1 for v in true_v if v.finding_type == "security"),
            "new_vs_baseline": sum(1 for v in true_v if getattr(v, "is_new", False)),
            "by_severity": by_sev,
        }

    def to_dict(self) -> Dict[str, Any]:
        return self.model_dump()

    def to_sarif(self, out_path: Optional[str] = None) -> str:
        path = sarif_mod.export_sarif(self.violations, out_path=out_path)
        self.sarif_path = path
        return path


def _run(node, state, notes, label):
    try:
        return node(state)
    except Exception as e:
        # logger.exception() captures the full traceback (not just str(e)) so the
        # real failure site is diagnosable from logs, without changing the honest
        # "stage failed, continue degraded" behavior below.
        logger.exception("MISRA stage '%s' failed: %s", label, e)
        notes.append(f"{label}: skipped ({e})")
        return state


_STANDARD_ALIASES = {
    "both": "both",
    "misra_c": "misra_c2025",
    "misra_c2025": "misra_c2025",
    "misra_c_2025": "misra_c2025",
    "misra c:2025": "misra_c2025",
    "misra_cpp": "misra_cpp",
    "misra_cpp2023": "misra_cpp",
    "misra_cpp_2023": "misra_cpp",
    "misra c++:2023": "misra_cpp",
}


def _normalize_standard(value: str) -> str:
    key = str(value or "both").strip().lower()
    if key not in _STANDARD_ALIASES:
        raise ValueError(
            f"unsupported target_standard {value!r}; expected both | misra_c2025 | misra_cpp")
    return _STANDARD_ALIASES[key]


def analyze(source_path: str,
            source_type: str = "local",
            target_standard: str = "both",
            baseline_name: Optional[str] = None,
            apply_suppressions: bool = True,
            incremental: bool = False,
            repo_dir: Optional[str] = None,
            track_run: Optional[str] = None,
            verify: bool = False,
            include_report: bool = False,
            policy: Optional[Dict[str, Any]] = None) -> MisraResult:
    """
    Run the MISRA/AUTOSAR pipeline on a file, directory, or git repo and return a
    structured, first-class MisraResult.

    verify=True adds the Claude verification pass (needs an API key). Left False,
    the call is deterministic and offline-safe.

    incremental=True restricts the reported violations to git-diff CHANGED LINES
    (PR / merge-request mode — the gate then judges only what this change touched).
    `repo_dir` overrides the git work-tree (defaults to source_path). If the target
    is not a git repo, the full scan is retained and a note is recorded — never a
    silent empty result.

    track_run=<id> records this run in the persistent findings history and stamps
    each violation's is_new flag (new since the last run), surfacing a
    new/existing/resolved trend in `result.history`.
    """
    target_standard = _normalize_standard(target_standard)
    notes: List[str] = []
    state: MisraState = {
        "source_type": source_type,
        "source_path": source_path,
        "target_standard": target_standard,
    }

    state = code_loader_node(state)
    # P1-ST1 product wiring (2026-10-03 handoff): the scan path runs the
    # capture ADAPTERS (compile_commands + @response-file expansion, ninja
    # compdb, wrapper-interception log drain) - the side-effect-free subset;
    # the CMake configure exporter stays on the explicit fix-verify path.
    # The compile_commands DB loader remains the first adapter inside.
    from misra_guard.frontend.capture_adapters import capture_for_scan
    report = capture_for_scan(source_path)
    capture = report.to_build_capture()
    state["compile_units"] = [unit.to_dict() for unit in capture.units]
    build_capture = capture.to_dict(state.get("source_files", []))
    build_capture["adapters"] = [a.as_dict() for a in report.adapters]
    build_capture["skipped"] = list(report.skipped)
    state["build_capture"] = build_capture

    state = _run(static_analyzer_node, state, notes, "static_analyzer")
    build_capture = state.get("build_capture", build_capture)
    adapter_summary = "; ".join(
        "%s=%s" % (a["name"], a["status"])
        for a in build_capture.get("adapters", []))
    state.setdefault("engine_status", {})["build-capture"] = {
        "status": build_capture["status"],
        "finding_count": 0,
        "detail": (build_capture.get("reason") or
                   f"{build_capture['covered_source_units']}/"
                   f"{build_capture['source_units']} source units"
                   + (f" [{adapter_summary}]" if adapter_summary else "")),
    }

    # Optional LLM verification (off by default → offline/deterministic).
    if verify:
        try:
            from misra_guard.agent.nodes.misra_analyzer import misra_analyzer_node
            state = _run(misra_analyzer_node, state, notes, "misra_analyzer")
        except Exception as e:
            notes.append(f"verify: skipped ({e})")

    violations = state.get("misra_violations", []) or []

    # Cross-engine dedup + provenance.
    violations, dstats = dedup_mod.dedup_violations(violations)

    # MISRA C:2025 target — the C:2012 native engine detects the decidable C rules
    # that carry over identically into C:2025 (C:2012 + AMD1-4 rollup). Relabel those
    # C findings to the edition the user selected so the report + rule-help resolve
    # against the C:2025 catalog. (Honest: this covers the shared decidable C rules,
    # not the AMD-new rules the C:2012 engine does not detect — noted below.)
    if target_standard == "misra_c2025":
        legacy = sum(1 for v in violations
                     if getattr(v, "standard", "") == "MISRA C:2012")
        notes.append(
            f"MISRA C:2025 profile: {legacy} finding(s) came from shared/legacy C:2012 "
            "detectors and retain that provenance; edition-new rule coverage is partial.")

    # Persistent documented deviations (suppression store).
    if apply_suppressions:
        try:
            gov.apply_suppressions(violations)
        except Exception as e:
            notes.append(f"suppressions: skipped ({e})")

    # Incremental / PR mode: keep only findings on git-diff changed lines. Reuses
    # the tested common.incremental filter, which returns the FULL set (no-op) when
    # the target isn't a git work-tree — so an offline/non-git run is never silently
    # emptied. Applied before the gate so CI judges exactly what the change touched.
    incremental_diff: Dict[str, Any] = {}
    if incremental:
        try:
            from common import incremental as inc
            repo = repo_dir or source_path
            before = len(violations)
            payload = [{"file": v.file, "line": v.line, "_ref": v} for v in violations]
            kept = inc.filter_findings_to_diff(payload, repo)
            is_git = inc.get_git_diff_modified_lines(repo) is not None
            if is_git:
                violations = [f["_ref"] for f in kept]
                incremental_diff = {"mode": "changed-lines", "repo": repo,
                                    "before": before, "after": len(violations)}
                notes.append(f"incremental: {before} → {len(violations)} on changed lines")
            else:
                incremental_diff = {"mode": "full-scan", "repo": repo,
                                    "reason": "not a git work-tree", "after": before}
                notes.append("incremental: not a git repo — full scan retained")
        except Exception as e:
            notes.append(f"incremental: skipped ({e})")

    # Persistent findings history: stamp is_new + record a new/existing/resolved
    # trend across runs. Opt-in (needs a run id); persists to a local SQLite store.
    history: Dict[str, Any] = {}
    if track_run:
        try:
            from common import findings_store
            payload = [{"file": v.file, "line": v.line, "rule_id": v.rule_id,
                        "description": v.description, "engine": v.engine,
                        "finding_type": v.finding_type, "cwe": v.cwe,
                        "severity": v.severity, "_ref": v} for v in violations]
            scanned = sorted({v.file for v in violations})
            annotated = findings_store.track_findings(track_run, payload, scanned)
            new_c = existing_c = resolved_c = 0
            for a in annotated:
                st = a.get("status")
                if st == "resolved":
                    resolved_c += 1
                    continue
                ref = a.get("_ref")
                if ref is not None:
                    ref.is_new = bool(a.get("is_new"))
                new_c += (st == "new")
                existing_c += (st == "existing")
            history = {"run_id": track_run, "new": new_c,
                       "existing": existing_c, "resolved": resolved_c}
            notes.append(f"history: run {track_run} — {new_c} new, "
                         f"{existing_c} existing, {resolved_c} resolved")
        except Exception as e:
            notes.append(f"history: skipped ({e})")

    # Baseline diff (stamps is_new) — only when a baseline name is given.
    bdiff: Dict[str, Any] = {}
    if baseline_name:
        try:
            bdiff = baseline_mod.diff_against_baseline(baseline_name, violations)
        except Exception as e:
            notes.append(f"baseline: skipped ({e})")

    # Quality gate + compliance matrix.
    try:
        gate = gov.evaluate_gate(violations, bdiff, policy)
    except Exception as e:
        gate = {"passed": False, "status": "ERROR", "error": str(e),
                "violations": [], "reason": "quality gate evaluation failed (fail closed)"}
        notes.append(f"gate: failed closed ({e})")
    try:
        compliance = compliance_mod.build_compliance_matrix(violations)
    except Exception as e:
        compliance = {}
        notes.append(f"compliance: skipped ({e})")

    state["misra_violations"] = violations
    state["dedup_stats"] = dstats
    state["baseline_diff"] = bdiff
    state["gate_result"] = gate

    report_path = None
    if include_report:
        try:
            from misra_guard.agent.nodes.report_generator import report_generator_node
            state = _run(report_generator_node, state, notes, "report_generator")
            report_path = state.get("report_path")
        except Exception as e:
            notes.append(f"report: skipped ({e})")

    from common.analysis_contract import build_contract
    from misra_guard.capabilities import capability_report
    engine_status = state.get("engine_status", {}) or {
        name: {"status": "ok" if ok else "unavailable"}
        for name, ok in (state.get("engine_health", {}) or {}).items()
    }
    active_findings = [v for v in violations
                       if not v.false_positive and not getattr(v, "suppressed", False)]
    contract = build_contract(
        "sast", engine_status, finding_count=len(active_findings),
        blocking=not bool(gate.get("passed", False)), minimum_coverage=60.0,
        required_engines=("build-capture", "frontend:cst-ir", "interproc-taint", "typestate"),
        forced_verdict=("INCONCLUSIVE" if gate.get("status") == "ERROR" else None),
        reason=(gate.get("reason", "") if gate.get("status") == "ERROR" else ""),
    )
    from misra_guard.rule_coverage import (
        build_rule_coverage, native_rule_engine_names, build_external_evidence)
    # v2 ledger wiring: the execution proof for an ok in-house rule engine is
    # the TU inventory it actually scanned this run (state["source_files"]);
    # a status string alone is never evidence. Engines outside the rule ledger
    # (memory-safety, taint, bookkeeping such as build-capture) stay as-is.
    source_tus = [str(f) for f in (state.get("source_files") or [])]
    if source_tus:
        rule_engines = native_rule_engine_names()
        for name, entry in engine_status.items():
            if (name in rule_engines
                    and str((entry or {}).get("status", "")).lower()
                    in {"ok", "complete"}):
                entry.setdefault("processed_files", list(source_tus))
    # External-tool (clang-tidy / cppcheck) audited evidence: static_analyzer_node
    # already filtered each tool's catalog-mapped check ids down to the ones its
    # OWN invocation genuinely enabled, on files it genuinely processed
    # (state["external_tool_runs"]); turn that into the evidence shape
    # audit_external_mapping requires. A tool that never ran, or ran with no
    # catalog-mapped check genuinely enabled, contributes nothing here -- so
    # checked_external_no_violation is only ever reachable by a real run.
    external_evidence = build_external_evidence(state.get("external_tool_runs"))
    rule_coverage = build_rule_coverage(
        target_standard, engine_status, violations, external_evidence=external_evidence)

    # Cppcheck (external engine subprocess bridge): an ATTRIBUTION view
    # over the loaded TU inventory. Its findings live in
    # MisraResult.cppcheck -- deliberately
    # separate from `violations` and from the native MISRA rule ledger.
    cppcheck_payload: Dict[str, Any] = {}
    if source_tus and not os.environ.get("ECU_SENTINEL_CPPCHECK_DISABLE"):
        try:
            from misra_guard import cppcheck_integration as _cppcheck
            _libs = [s.strip() for s in os.environ.get(
                "ECU_SENTINEL_CPPCHECK_LIBRARIES", "").split(",") if s.strip()]
            _cc = _cppcheck.analyze_files(
                source_tus, std=target_standard,
                libraries=(_libs or None),
                platform=(os.environ.get("ECU_SENTINEL_CPPCHECK_PLATFORM")
                          or None),
                inconclusive=os.environ.get(
                    "ECU_SENTINEL_CPPCHECK_INCONCLUSIVE") == "1")
            cppcheck_payload = _cc.to_payload()
            engine_status["cppcheck"] = {
                "status": "ok" if not _cc.errors else "unavailable",
                "finding_count": int(cppcheck_payload.get("summary", {})
                                     .get("total_findings", 0)),
                "detail": ("Cppcheck "
                           + str(cppcheck_payload.get("summary", {})
                                 .get("engine_version") or "?")),
            }
        except Exception as e:                      # fail honest, never fake
            cppcheck_payload = {"errors": [f"cppcheck integration failed: {e}"]}
            engine_status["cppcheck"] = {
                "status": "unavailable", "reason": str(e)[:200]}
            notes.append(f"cppcheck: skipped ({e})")
    elif os.environ.get("ECU_SENTINEL_CPPCHECK_DISABLE"):
        engine_status["cppcheck"] = {
            "status": "unavailable", "reason": "disabled by ECU_SENTINEL_CPPCHECK_DISABLE"}
    else:
        engine_status["cppcheck"] = {
            "status": "unavailable", "reason": "no source files loaded"}

    return MisraResult(
        source_path=source_path,
        target_standard=target_standard,
        violations=violations,
        engine_health=state.get("engine_health", {}) or {},
        engine_status=engine_status,
        analysis_contract=contract,
        capabilities=capability_report(),
        rule_coverage=rule_coverage,
        build_capture=build_capture,
        compile_variant_metrics=state.get("compile_variant_metrics", {}) or {},
        compiler_semantics=state.get("compiler_semantics", {}) or {},
        points_to_metrics=state.get("points_to_metrics", {}) or {},
        virtual_dispatch_metrics=state.get("virtual_dispatch_metrics", {}) or {},
        project_virtual_metrics=state.get("project_virtual_metrics", {}) or {},
        project_ownership_metrics=state.get("project_ownership_metrics", {}) or {},
        project_concurrency_metrics=state.get("project_concurrency_metrics", {}) or {},
        summary_cache_metrics=state.get("summary_cache_metrics", {}) or {},
        dedup_stats=dstats,
        baseline_diff=bdiff,
        gate=gate,
        compliance=compliance,
        incremental_diff=incremental_diff,
        history=history,
        engine_notes=notes,
        cppcheck=cppcheck_payload,
        report_path=report_path,
    )
