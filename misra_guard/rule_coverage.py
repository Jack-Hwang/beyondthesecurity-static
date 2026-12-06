"""Auditable per-rule MISRA automation coverage (v2: execution-record based).

v1 weakness (fixed here): an engine's bare ``{"status": "ok"}`` promoted every
rule that engine claimed to ``checked_no_violation``, and a mapped external
analyzer's bare presence promoted every ``tool_mappings`` rule to
``checked_external_no_violation`` -- even when the detector had processed ZERO
translation units, so an empty report silently read as "all rules checked".

v2 contract: promotion to any ``checked_*`` status requires an EXECUTION RECORD
-- rule -> detector -> translation unit -- supplied via ``detector_runs``
(or per-engine ``processed_files`` embedded in ``engine_status``). A rule whose
claiming detector has no successful record stays ``not_run``. External mappings
are audited per rule (check id, active configuration, language, edition, TU file
coverage) by ``audit_external_mapping`` before external credit is granted. TU
failures (parse error, timeout), uncaptured TUs, TU caveats and missing engines
are reported as explicit limitation fields so a zero-finding report can never be
mistaken for proof of analysis, and ``manual_required`` / ``automation_gap`` /
``not_run`` rows carry ``compliance_evidence: false`` -- they are never
compliance indications.
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

from common import misra_catalog
from misra_guard.tools.cpp_standards import native_rule_ids as cpp_native_ids
from misra_guard.tools.misra_c_2012 import native_rule_ids as c_native_ids
from misra_guard.tools.misra_c_semantic import native_rule_ids as c_semantic_ids
from misra_guard.tools.misra_cpp_semantic import native_rule_ids as cpp_semantic_ids


_TARGETS = {
    "misra_c2025": ["c2025"],
    "misra_c": ["c2025"],
    "misra_cpp": ["cpp"],
    "both": ["c2025", "cpp"],
}
_DISPLAY = {"c2025": "MISRA C:2025", "cpp": "MISRA C++:2023"}

# Valid run statuses for a detector execution record. Anything "ok" means the
# detector processed that TU; everything else is a recorded failure and never
# counts as execution evidence.
RUN_STATUSES = ("ok", "parse_error", "timeout", "failed")

# Statuses that constitute compliance evidence (ask item 5: everything else is
# a scope/process category and is never a compliance indication).
_COMPLIANCE_EVIDENCE = frozenset({
    "non_compliant", "checked_no_violation", "checked_external_no_violation"})


def _claims_for(standard_key: str) -> Dict[str, frozenset]:
    """{detector engine: rule ids it can execute} for the standard.

    A rule counts as natively checked only when one of THESE engines produced a
    successful execution record for a TU: misra-c-2012 (library / header /
    preprocessor / constant rules), misra-c-semantic (C:2025 gap suite on the
    shared SourceIndex parser), cpp-standards (+ the lexical / ast-lite /
    structural helpers), misra-cpp-semantic (C++:2023 gap suite).
    """
    if standard_key == "c2025":
        return {"misra-c-2012": frozenset(c_native_ids()),
                "misra-c-semantic": frozenset(c_semantic_ids())}
    return {"cpp-standards": frozenset(cpp_native_ids()),
            "std-lexical": frozenset(cpp_native_ids()),
            "ast-lite": frozenset(cpp_native_ids()),
            "structural": frozenset(cpp_native_ids()),
            "misra-cpp-semantic": frozenset(cpp_semantic_ids())}


def _native_ids_for(standard_key: str) -> frozenset:
    """Union of every in-house engine's claimed rule ids (inventory only)."""
    out: set = set()
    for claimed in _claims_for(standard_key).values():
        out |= claimed
    return frozenset(out)


# ---------------------------------------------------------------------------
# Execution records: rule -> detector -> TU
# ---------------------------------------------------------------------------

def record_detector_run(engine: str, file: str,
                        rule_ids: Optional[Iterable[str]] = None,
                        *, status: str = "ok",
                        error: Optional[str] = None,
                        limitation: Optional[str] = None) -> Dict[str, Any]:
    """Build one detector execution record (one detector over one TU).

    ``rule_ids=None`` means the detector evaluated its whole claimed rule set on
    that TU (the runners' normal behaviour); pass an explicit set when the run
    covered only some rules (e.g. disabled checks). ``status`` is one of
    ``RUN_STATUSES`` -- anything besides "ok" records a TU the detector FAILED
    to process (parse error, timeout, ...) and is never execution evidence.
    ``limitation`` records a TU that was processed only with caveats (e.g.
    macro/preprocessor lowering limits).
    """
    if not str(engine or "").strip():
        raise ValueError("detector run record requires the engine name")
    if not str(file or "").strip():
        raise ValueError("detector run record requires the translation unit (file)")
    if status not in RUN_STATUSES:
        raise ValueError(f"unknown run status {status!r}; expected one of {RUN_STATUSES}")
    return {
        "engine": str(engine).strip(),
        "file": str(file).strip(),
        "rule_ids": (sorted({str(r) for r in rule_ids})
                     if rule_ids is not None else None),
        "status": status,
        "error": (error if status == "ok" or error else
                  f"detector reported status {status!r} without detail"),
        "limitation": limitation,
    }


def _normalize_run(item: Mapping[str, Any]) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Normalize one raw record; returns (record, reason) -- exactly one is None."""
    engine = item.get("engine")
    file = item.get("file")
    if not str(engine or "").strip():
        return None, "missing engine name"
    if not str(file or "").strip():
        return None, "missing translation unit (file)"
    status = str(item.get("status") or "ok")
    if status not in RUN_STATUSES:
        return {"engine": str(engine).strip(), "file": str(file).strip(),
                "rule_ids": None, "status": "failed",
                "error": f"unknown run status {status!r}",
                "limitation": item.get("limitation")}, None
    return record_detector_run(engine, file, item.get("rule_ids"), status=status,
                               error=item.get("error"),
                               limitation=item.get("limitation")), None


def _collect_run_records(detector_runs: Optional[Iterable[Any]],
                         engine_status: Mapping[str, Mapping[str, Any]]
                         ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Merge explicit ``detector_runs`` with per-engine ``processed_files``
    embedded in ``engine_status`` (the minimal product wiring surface: an engine
    that processed TUs lists them; a status string alone is never evidence).
    Returns (records, malformed)."""
    records: List[Dict[str, Any]] = []
    malformed: List[Dict[str, Any]] = []
    for item in detector_runs or []:
        if isinstance(item, Mapping):
            rec, reason = _normalize_run(item)
            if rec is None:
                malformed.append({"record": dict(item), "reason": reason})
            else:
                records.append(rec)
        else:
            malformed.append({"record": repr(item), "reason": "run record must be a mapping"})
    for engine, entry in (engine_status or {}).items():
        files = (entry or {}).get("processed_files")
        if not files:
            continue
        if isinstance(files, str):
            files = [files]
        if not isinstance(files, (list, tuple, set)):
            malformed.append({"record": {"engine": engine},
                              "reason": "processed_files must be a list of TU paths"})
            continue
        rule_ids = (entry or {}).get("rule_ids")
        for f in files:
            try:
                records.append(record_detector_run(engine, f, rule_ids))
            except ValueError as exc:
                malformed.append({"record": {"engine": engine, "file": f},
                                  "reason": str(exc)})
    return records, malformed


# ---------------------------------------------------------------------------
# External mapping audit (ask item 3)
# ---------------------------------------------------------------------------

_TOOL_CANON = {"clang_tidy": "clang-tidy", "clang-tidy": "clang-tidy",
               "clang_sa": "clang-sa", "clang-sa": "clang-sa",
               "cppcheck": "cppcheck"}


def _canon_tool(name: Any) -> str:
    key = str(name or "").strip().lower()
    return _TOOL_CANON.get(key, key)


_EDITION_ALIASES = {
    "c2025": {"c2025", "c", "misra c:2025", "c:2025", "c 2025",
              "misra_c2025", "misra-c-2025"},
    "cpp": {"cpp", "c++", "cpp2023", "c++2023", "misra c++:2023",
            "misra_cpp", "misra-c++-2023"},
}


def _canon_edition(value: Any) -> Optional[str]:
    key = str(value or "").strip().lower()
    for canon, aliases in _EDITION_ALIASES.items():
        if key in aliases:
            return canon
    return None


def tool_check_universe(standard_key: str) -> Dict[str, set]:
    """All check ids ANY rule's ``tool_mappings`` reference for this catalog,
    grouped by canonical tool name -- the closed, catalog-derived universe a
    runner's ``enabled_check_ids()`` filter may honestly be applied to (never
    an invented id). Used by the product wiring to ask each external runner
    "of everything the catalog maps to you, which did THIS run genuinely
    activate" before any evidence is built.
    """
    universe: Dict[str, set] = {}
    for rule in misra_catalog.list_rules(standard_key):
        detail = misra_catalog.get_rule(standard_key, str(rule.get("id") or "")) or {}
        for tool, ids in (detail.get("tool_mappings") or {}).items():
            universe.setdefault(_canon_tool(tool), set()).update(
                str(i) for i in (ids or []))
    return universe


def build_external_evidence(tool_runs: Optional[Mapping[str, Mapping[str, Any]]]
                            ) -> List[Dict[str, Any]]:
    """Turn the real per-engine facts the product captured while an external
    tool actually ran -- which check ids were genuinely ENABLED (already
    filtered through that runner's own ``enabled_check_ids()``), which files
    were genuinely processed, in which language/edition -- into the evidence
    shape ``audit_external_mapping`` expects.

    ``tool_runs`` is keyed by canonical tool name (e.g. "clang-tidy",
    "cppcheck") -> ``{"check_ids": [...], "language": "cpp"|"c",
    "edition": ..., "files": [...]}``. A tool entry with no processed files or
    no genuinely-enabled check ids produces NO evidence record -- an engine
    that ran but whose enabled configuration maps to nothing, or that never
    touched a file, proves nothing and must never be fabricated into evidence.
    """
    evidence: List[Dict[str, Any]] = []
    for engine, info in (tool_runs or {}).items():
        info = info or {}
        files = sorted({str(f) for f in (info.get("files") or [])})
        check_ids = sorted({str(c) for c in (info.get("check_ids") or [])})
        if not files or not check_ids:
            continue
        evidence.append({
            "engine": _canon_tool(engine),
            "check_ids": check_ids,
            "language": info.get("language"),
            "edition": info.get("edition"),
            "files": files,
        })
    return evidence


def audit_external_mapping(rule_id: str,
                           tool_mapping: Optional[Mapping[str, Any]],
                           evidence: Any,
                           standard_key: str) -> Dict[str, Any]:
    """Audit whether external-engine evidence proves ``rule_id`` was checked.

    ALL five gates must hold for at least one mapped tool, otherwise the rule is
    refused promotion (``audited: False`` with reasons):
      1. check ID -- the catalog's mapped checker id for that tool;
      2. active configuration -- the id appears in the ENABLED/executed check
         list of the run, not merely in the installed tool;
      3. language -- evidence language matches the standard (c vs cpp);
      4. edition -- evidence edition matches the standard edition;
      5. TU file coverage -- the run lists the TUs it actually analyzed.

    ``evidence`` is one mapping or a list of mappings:
    ``{"engine", "check_ids", "language", "edition", "files"}``.
    """
    result: Dict[str, Any] = {"rule_id": rule_id, "audited": False, "engine": None,
                              "check_ids": [], "files": 0, "reasons": []}
    mapping = {str(k): list(v or []) for k, v in (tool_mapping or {}).items()}
    if not mapping:
        result["reasons"] = ["rule carries no external tool mapping"]
        return result
    ev_items = [evidence] if isinstance(evidence, Mapping) else list(evidence or [])
    if not ev_items:
        result["reasons"] = ["no external execution evidence provided"]
        return result
    want_language = "cpp" if standard_key == "cpp" else "c"
    reasons: List[str] = []
    for tool, check_ids in mapping.items():
        tool_canon = _canon_tool(tool)
        needed = {str(c) for c in check_ids}
        if not needed:
            reasons.append(f"{tool_canon}: mapping lists no check id")
            continue
        for ev in ev_items:
            if not isinstance(ev, Mapping) or _canon_tool(ev.get("engine")) != tool_canon:
                continue
            enabled = {str(c) for c in (ev.get("check_ids") or [])}
            active = sorted(needed & enabled)
            if not active:
                reasons.append(f"{tool_canon}: mapped check id(s) {sorted(needed)} "
                               f"not in the enabled/executed check list")
                continue
            if str(ev.get("language", "")).strip().lower() != want_language:
                reasons.append(f"{tool_canon}: evidence language "
                               f"{ev.get('language')!r} != {want_language!r}")
                continue
            edition = _canon_edition(ev.get("edition"))
            if edition is None:
                reasons.append(f"{tool_canon}: evidence states no edition")
                continue
            if edition != standard_key:
                reasons.append(f"{tool_canon}: evidence edition "
                               f"{ev.get('edition')!r} != {standard_key!r}")
                continue
            files = list(ev.get("files") or [])
            if not files:
                reasons.append(f"{tool_canon}: evidence lists no analyzed TU files")
                continue
            result.update({"audited": True, "engine": tool_canon,
                           "check_ids": active, "files": len(files), "reasons": []})
            return result
    result["reasons"] = reasons or ["no evidence matched any mapped tool"]
    return result


# ---------------------------------------------------------------------------
# Ledger
# ---------------------------------------------------------------------------

def native_rule_engine_names() -> set:
    """Engines whose inventories the ledger credits as native rule detectors.

    Product wiring (misra_guard.service) uses this to decide which ok engine
    entries may carry ``processed_files`` execution proof; everything else
    (external tools, dataflow engines, bookkeeping) is ignored by the ledger.
    """
    names: set = set()
    catalog_keys: set = set()
    for keys in _TARGETS.values():
        catalog_keys |= set(keys)
    for standard_key in catalog_keys:
        names |= set(_claims_for(standard_key))
    return names


def build_rule_coverage(target_standard: str,
                        engine_status: Mapping[str, Mapping[str, Any]],
                        violations: Iterable[Any],
                        detector_runs: Optional[Iterable[Any]] = None,
                        target_tus: Optional[Iterable[str]] = None,
                        external_evidence: Optional[Iterable[Any]] = None
                        ) -> Dict[str, Any]:
    """Per-rule automation ledger with execution-proof requirements.

    Promotion rules (v2):
      violated finding                          -> non_compliant
      claiming detector ran the TU (record)     -> checked_no_violation
      directive / non-decidable guideline       -> manual_required   (never evidence)
      audited external mapping                  -> checked_external_no_violation
      claiming detector, no successful record   -> not_run           (never evidence)
      no detector and no audited mapping        -> automation_gap    (never evidence)
    """
    violation_keys = set()
    violation_engines: Dict[Tuple[str, str], set] = {}
    for item in violations:
        value = item.model_dump() if hasattr(item, "model_dump") else dict(item)
        std, rid = str(value.get("standard", "")), str(value.get("rule_id", ""))
        violation_keys.add((std, rid))
        eng = str(value.get("engine") or "")
        if eng:
            violation_engines.setdefault((std, rid), set()).add(eng)
        # C:2012 findings carry the same rule ID into the C:2025 rollup.
        if std == "MISRA C:2012":
            violation_keys.add(("MISRA C:2025", rid))
            if eng:
                violation_engines.setdefault(("MISRA C:2025", rid), set()).add(eng)

    run_records, malformed = _collect_run_records(detector_runs, engine_status)
    ext_ev_list = list(external_evidence or [])

    # -- TU-level ledger (explicit limitation fields; 0 findings != analysis) --
    ok_files = sorted({r["file"] for r in run_records if r["status"] == "ok"})
    failed_runs = [r for r in run_records if r["status"] != "ok"]
    parse_failed = sorted({r["file"] for r in failed_runs if r["status"] == "parse_error"})
    timed_out = sorted({r["file"] for r in failed_runs if r["status"] == "timeout"})
    other_failed = sorted({r["file"] for r in failed_runs
                           if r["status"] not in ("parse_error", "timeout")})
    tu_caveats = [{"engine": r["engine"], "file": r["file"], "limitation": r["limitation"]}
                  for r in run_records if r["status"] == "ok" and r.get("limitation")]
    target_set = ({str(t) for t in target_tus} if target_tus is not None else None)
    uncaptured = (sorted(target_set - set(ok_files))
                  if target_set is not None else None)

    keys = _TARGETS.get(target_standard, _TARGETS["both"])

    # Engines the ledger knows about (native claimants + mapped external tools):
    # an explicitly non-ok status is reported as a missing/limited engine.
    relevant_engines: set = set()
    for standard_key in keys:
        relevant_engines |= set(_claims_for(standard_key))
        for rule in misra_catalog.list_rules(standard_key):
            detail = misra_catalog.get_rule(standard_key, str(rule.get("id") or "")) or {}
            for tool in (detail.get("tool_mappings") or {}):
                relevant_engines.add(_canon_tool(tool))
    missing_engines: List[Dict[str, Any]] = []
    for engine in sorted(relevant_engines):
        entry = engine_status.get(engine) or {}
        st = str(entry.get("status", "")).lower()
        if st and st not in {"ok", "complete"}:
            missing_engines.append({
                "engine": engine,
                "reason": entry.get("reason") or f"status {st!r}"})

    rows: List[Dict[str, Any]] = []
    for standard_key in keys:
        display = _DISPLAY[standard_key]
        claims = _claims_for(standard_key)
        native_union = _native_ids_for(standard_key)
        for rule in misra_catalog.list_rules(standard_key):
            rule_id = str(rule.get("id") or "")
            detail = misra_catalog.get_rule(standard_key, rule_id) or {}
            violated = (display, rule_id) in violation_keys
            claiming = sorted(e for e, ids in claims.items() if rule_id in ids)
            ok_rule_runs = [r for r in run_records
                            if r["engine"] in claiming and r["status"] == "ok"
                            and (r["rule_ids"] is None or rule_id in r["rule_ids"])]
            failed_rule_runs = [r for r in run_records
                                if r["engine"] in claiming and r["status"] != "ok"
                                and (r["rule_ids"] is None or rule_id in r["rule_ids"])]
            tus_ok = len({r["file"] for r in ok_rule_runs})
            ext_audit = None
            ext_audit = None
            if detail.get("tool_mappings"):
                ext_audit = audit_external_mapping(rule_id, detail.get("tool_mappings"),
                                                   ext_ev_list, standard_key)
            # The health gate controls the verdict: audited external evidence
            # from an engine the health gate marks non-ok is refused (fail
            # closed). No status entry at all defers to the audited evidence.
            ext_health_refused = False
            if ext_audit is not None and ext_audit["audited"]:
                ext_health = str((engine_status.get(ext_audit["engine"]) or {})
                                 .get("status", "")).strip().lower()
                ext_health_refused = ext_health not in {"", "ok", "complete"}

            if violated:
                status = "non_compliant"
                evidence = "one or more findings emitted"
            elif tus_ok:
                status = "checked_no_violation"
                engines_ran = sorted({r["engine"] for r in ok_rule_runs})
                evidence = (f"native detector executed on {tus_ok} TU(s): "
                            + ", ".join(engines_ran))
            elif rule.get("kind") == "Dir" or not rule.get("detectable"):
                status = "manual_required"
                evidence = "process/directive or non-decidable guideline"
            elif (ext_audit is not None and ext_audit["audited"]
                  and not ext_health_refused):
                status = "checked_external_no_violation"
                evidence = (f"external mapping audited: {ext_audit['engine']} "
                            f"check_ids={ext_audit['check_ids']} over "
                            f"{ext_audit['files']} TU(s)")
            elif rule_id in native_union:
                # A claiming detector exists but produced no successful record:
                # catalog presence and engine status strings are NOT evidence.
                status = "not_run"
                if failed_rule_runs:
                    fails = sorted({(r["file"], r["status"]) for r in failed_rule_runs})
                    evidence = ("detector attempted but processed 0 TU(s) "
                                "successfully; failures: "
                                + ", ".join(f"{f} [{s}]" for f, s in fails))
                else:
                    evidence = ("no execution record for the claiming detector(s) ("
                                + ", ".join(claiming)
                                + "); engine status alone is not execution evidence")
                if ext_health_refused:
                    evidence += (f"; audited external evidence refused: engine "
                                 f"{ext_audit['engine']} is not healthy per the "
                                 f"health gate")
                elif ext_audit is not None and not ext_audit["audited"]:
                    evidence += ("; external mapping unaudited: "
                                 + (ext_audit["reasons"][0] if ext_audit["reasons"]
                                    else "rejected"))
            else:
                status = "automation_gap"
                evidence = "no executed detector with rule-specific evidence"
                if ext_health_refused:
                    evidence += (f"; audited external evidence refused: engine "
                                 f"{ext_audit['engine']} is not healthy per the "
                                 f"health gate")
                elif ext_audit is not None and not ext_audit["audited"] and ext_audit["reasons"]:
                    evidence += ("; external mapping unaudited: "
                                 + ext_audit["reasons"][0])
            rows.append({
                "standard": display, "rule_id": rule_id,
                "category": rule.get("category"), "kind": rule.get("kind"),
                "detectable_metadata": bool(rule.get("detectable")),
                "status": status, "evidence": evidence,
                "checked_by_engines": (
                    sorted(violation_engines.get((display, rule_id), set()))
                    if status == "non_compliant"
                    else sorted({r["engine"] for r in ok_rule_runs})),
                "tus_processed": tus_ok,
                "tus_failed": len({r["file"] for r in failed_rule_runs}),
                "compliance_evidence": status in _COMPLIANCE_EVIDENCE,
                "external_audit": ext_audit,
            })

    counts = {name: sum(row["status"] == name for row in rows) for name in (
        "non_compliant", "checked_no_violation", "checked_external_no_violation",
        "manual_required", "automation_gap", "not_run")}
    automated = (counts["non_compliant"] + counts["checked_no_violation"]
                 + counts["checked_external_no_violation"])
    automatable = len(rows) - counts["manual_required"]
    zero_findings_is_evidence = bool(
        counts["not_run"] == 0 and ok_files and not failed_runs and not tu_caveats
        and not missing_engines and uncaptured == [])
    return {
        "schema": "ecu-sentinel-misra-rule-coverage-v2",
        "target_standard": target_standard,
        "total_rules": len(rows), "automatable_rules": automatable,
        "automated_rules": automated,
        "automated_coverage_pct": round(100.0 * automated / automatable, 1)
        if automatable else 0.0,
        "counts": counts,
        "complete": counts["automation_gap"] == 0,
        "execution_complete": counts["not_run"] == 0,
        "execution_evidence": {
            "run_records": len(run_records),
            "tus_processed": len(ok_files),
            "tus_failed": len({r["file"] for r in failed_runs}),
            "engines": sorted({r["engine"] for r in run_records}),
            "malformed_records": malformed,
        },
        "tu_coverage": {
            "target_tus": sorted(target_set) if target_set is not None else None,
            "processed_tus": ok_files,
            "uncaptured_tus": uncaptured,
            "failures": failed_runs,
        },
        "limitations": {
            "parse_failed_tus": parse_failed,
            "timed_out_tus": timed_out,
            "failed_tus": other_failed,
            "tu_caveats": tu_caveats,
            "uncaptured_tus": uncaptured,
            "missing_engines": missing_engines,
        },
        "zero_findings_is_evidence": zero_findings_is_evidence,
        "rows": rows,
        "claim": ("Only checked rows are compliance evidence. manual_required, "
                  "automation_gap and not_run are never compliance evidence; a "
                  "zero-finding report is evidence only when "
                  "zero_findings_is_evidence is true."),
    }


__all__ = ["build_rule_coverage", "record_detector_run", "audit_external_mapping",
           "RUN_STATUSES", "tool_check_universe", "build_external_evidence"]
