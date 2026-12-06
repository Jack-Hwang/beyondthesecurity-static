"""ISO 26262-style MISRA compliance summary (deviation-aware, honesty-first).

Builds the per-rule compliance table a functional-safety assessor asks for
AFTER the plain violation report exists:

    rule_id -> status in {COMPLIANT, VIOLATION, DEVIATION_APPROVED,
                          DEVIATION_PENDING, MANUAL_REVIEW_REQUIRED,
                          NOT_ANALYZED}

Reuse, not duplication: deviation matching/scoping and the shipped rule
catalog come from ``misra_guard.deviation`` (``apply_deviations``,
``load_rule_catalog``, ``DeviationRecord``/``DeviationStore``).  This module
adds the status derivation, the aggregate verdict and the HTML/JSON render.

Honesty rules of the house (enforced here, pinned by tests):
  * a rule the analyzer did NOT cover is NOT_ANALYZED - never COMPLIANT;
  * a deviation claim is DEVIATION_APPROVED only when a recorded human
    approval exists.  Approval references come ONLY from the deviation
    approval store (``DeviationStore``, whose records require a valid human
    approver) or from deviation records embedded in the scan result in the
    exact ``DeviationRecord.as_dict()`` shape - and even those are
    re-validated here (machine approvers / bad roles / expired records
    never approve anything).  References are never invented;
  * a mandatory-rule violation BLOCKS the summary verdict;
  * the summary covers the ANALYZED scope only and says so.

Scan-result input shape (the shape misra_guard pipelines emit; a bare list
of violations is also accepted)::

    {
      "project": "VCU-A",
      "violations": [ {"rule_id": "Rule 15.5", "file": "src/main.c",
                       "line": 3, "message": "...",
                       "severity": "required", "standard": "MISRA C:2012",
                       "false_positive": false, "manual_review": false,
                       "deviation_id": ""} ],
      "analyzed_rules": ["Rule 15.5", ...],   # rules the detector covered
      "target_rules":   ["Rule 15.5", ...],   # declared compliance scope
      "deviations":     [ {DeviationRecord.as_dict() shape} ]  # optional
    }

Aliases accepted for the violation list: ``violations`` /
``misra_violations`` / ``findings``.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from typing import Any, Dict, List, Optional

from misra_guard.deviation import (DeviationRecord, DeviationStore,
                                   apply_deviations, load_rule_catalog)

__all__ = ["STATUS_COMPLIANT", "STATUS_VIOLATION", "STATUS_DEVIATION_APPROVED",
           "STATUS_DEVIATION_PENDING", "STATUS_MANUAL_REVIEW_REQUIRED",
           "STATUS_NOT_ANALYZED", "ALL_STATUSES", "VERDICT_READY",
           "VERDICT_BLOCKED", "VERDICT_NOT_READY", "HONESTY_FOOTER",
           "SUMMARY_SCHEMA", "load_scan_result", "deviations_from_scan",
           "load_deviations_from_store", "build_compliance_summary",
           "render_summary_html", "render_summary_text", "write_outputs"]

STATUS_COMPLIANT = "COMPLIANT"
STATUS_VIOLATION = "VIOLATION"
STATUS_DEVIATION_APPROVED = "DEVIATION_APPROVED"
STATUS_DEVIATION_PENDING = "DEVIATION_PENDING"
STATUS_MANUAL_REVIEW_REQUIRED = "MANUAL_REVIEW_REQUIRED"
STATUS_NOT_ANALYZED = "NOT_ANALYZED"

ALL_STATUSES = (STATUS_COMPLIANT, STATUS_VIOLATION, STATUS_DEVIATION_APPROVED,
                STATUS_DEVIATION_PENDING, STATUS_MANUAL_REVIEW_REQUIRED,
                STATUS_NOT_ANALYZED)

VERDICT_READY = "COMPLIANCE_SUMMARY_READY"
VERDICT_BLOCKED = "BLOCKED"
VERDICT_NOT_READY = "NOT_READY"

SUMMARY_SCHEMA = "ecu-sentinel-misra-compliance-summary-v1"

_MAX_EVIDENCE_REFS = 5

HONESTY_FOOTER = (
    "Honesty: this summary covers the ANALYZED scope only. Rules the detector "
    "did not cover are NOT_ANALYZED - never COMPLIANT. Approval references "
    "come only from recorded human deviation approvals; none are invented.")


# ------------------------------------------------------------ scan-result IO
def load_scan_result(path: str) -> Dict[str, Any]:
    """Load + shape-check a scan-result JSON file. Raises FileNotFoundError
    or ValueError with an operator-readable ASCII message - never a guess."""
    if not path or not os.path.isfile(path):
        raise FileNotFoundError("scan result not found: %s" % path)
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError) as exc:
        raise ValueError("scan result is not readable JSON (%s): %s"
                         % (path, exc)) from exc
    return normalize_scan_result(doc)


def normalize_scan_result(doc: Any) -> Dict[str, Any]:
    """Accept the documented shapes, return the canonical dict. Raises
    ValueError when nothing recognizable is present (fail closed)."""
    if isinstance(doc, list):
        doc = {"violations": doc}
    if not isinstance(doc, dict):
        raise ValueError("scan result must be an object or a violation list")
    raw = None
    for key in ("violations", "misra_violations", "findings"):
        if key in doc:
            raw = doc.get(key)
            break
    if raw is None:
        raise ValueError("scan result has no violations list "
                         "(expected one of: violations, misra_violations, findings)")
    if not isinstance(raw, list):
        raise ValueError("scan result violations must be a list")
    out = dict(doc)
    out["violations"] = [_norm_violation(v) for v in raw]
    return out


def _norm_violation(v: Any) -> Dict[str, Any]:
    if not isinstance(v, dict):
        raise ValueError("violation entries must be objects, got %s"
                         % type(v).__name__)
    rule = str(v.get("rule_id", v.get("rule", "")) or "").strip()
    sev = str(v.get("severity", "") or "").strip()
    return {
        "rule_id": rule,
        "file": str(v.get("file", v.get("path", "")) or ""),
        "line": v.get("line", 0) or 0,
        "message": str(v.get("message", v.get("description", "")) or "")[:300],
        "severity": sev,
        "standard": str(v.get("standard", "") or ""),
        # a deviation CLAIM is what the scan says, an APPROVAL is what the
        # store says - the two are never conflated
        "false_positive": bool(v.get("false_positive", False)),
        "manual_review": bool(v.get("manual_review",
                                    v.get("needs_manual_review", False))),
        "deviation_id": str(v.get("deviation_id", "") or "").strip(),
    }


def _canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, default=str)


def artifact_digest(scan_result: Dict[str, Any]) -> str:
    """Stable digest of the scan-result artifact the summary is built from
    (the evidence reference every rule row carries)."""
    return hashlib.sha256(_canonical(scan_result).encode()).hexdigest()


# ------------------------------------------------------------ approval input
def deviations_from_scan(scan_result: Dict[str, Any]) -> List[DeviationRecord]:
    """Deviation records embedded in the scan result (exact
    DeviationRecord.as_dict() shape). Malformed entries are DROPPED, never
    repaired - a dropped entry can never approve anything."""
    out: List[DeviationRecord] = []
    for d in scan_result.get("deviations") or []:
        if not isinstance(d, dict):
            continue
        appr = d.get("approved_by") or {}
        if not isinstance(appr, dict):
            continue
        out.append(DeviationRecord(
            deviation_id=str(d.get("deviation_id", "") or ""),
            rule_id=str(d.get("rule_id", "") or ""),
            scope=str(d.get("scope", "global") or "global"),
            rationale=str(d.get("rationale", "") or ""),
            task_ref=str(d.get("task_ref", "") or ""),
            mitigation=str(d.get("mitigation", "") or ""),
            approved_by=(str(appr.get("actor", "") or ""),
                         str(appr.get("role", "") or "")),
            created_at=str(d.get("created_at", "") or ""),
            expires_at=str(d.get("expires_at", "") or "")))
    return out


def load_deviations_from_store(db_path: str) -> List[DeviationRecord]:
    """Approval records straight from the deviation approval store (the only
    authoritative source; its records require a valid human approver)."""
    if not db_path or not os.path.isfile(db_path):
        raise FileNotFoundError("deviation approval store not found: %s"
                                % db_path)
    return DeviationStore(db_path).load()


# ------------------------------------------------------------ status engine
def _is_mandatory(category: str, violations: List[Dict[str, Any]]) -> bool:
    if str(category or "").strip().lower().startswith("mandatory"):
        return True
    return any(str(v.get("severity", "")).lower() == "mandatory"
               for v in violations)


def _evidence_refs(violations: List[Dict[str, Any]]) -> List[str]:
    refs = []
    for v in violations:
        refs.append("%s:%s" % (v.get("file") or "(no file)",
                               v.get("line", 0) or 0))
    return refs[:_MAX_EVIDENCE_REFS]


def build_compliance_summary(scan_result: Dict[str, Any],
                             deviations: Optional[List[DeviationRecord]] = None,
                             catalog: Optional[Dict[str, Dict[str, Any]]] = None,
                             project: str = "", now: Optional[float] = None,
                             artifact_path: str = "") -> Dict[str, Any]:
    """Build the compliance summary dict (never renders, never guesses).

    ``deviations`` are the approval records considered; when omitted, the
    scan result's embedded ``deviations`` section is used. Records that are
    not valid human approvals or are expired are counted as ignored - they
    can never turn a claim into DEVIATION_APPROVED."""
    scan_result = normalize_scan_result(scan_result)
    catalog = catalog if catalog is not None else load_rule_catalog()
    now = time.time() if now is None else now
    if deviations is None:
        deviations = deviations_from_scan(scan_result)

    valid = [d for d in (deviations or []) if d.is_valid()]
    expired = [d for d in valid if d.is_expired(now)]
    invalid = [d for d in (deviations or []) if not d.is_valid()]
    active = [d for d in valid if not d.is_expired(now)]

    violations: List[Dict[str, Any]] = scan_result["violations"]
    analyzed = {str(r) for r in (scan_result.get("analyzed_rules") or [])}
    targets = {str(r) for r in (scan_result.get("target_rules") or [])}

    # Reuse the audited deviation matcher (scope-aware, expiry-aware).
    split = apply_deviations(violations, active, now=now)
    deviated = split["deviated"]          # carry deviation_id + rationale
    open_items = split["open"]

    universe = targets | analyzed
    universe |= {str(v.get("rule_id", "")) for v in violations}
    universe |= {d.rule_id for d in (deviations or [])}
    universe.discard("")
    rule_universe = sorted(universe)

    claims_by_rule: Dict[str, List[Dict[str, Any]]] = {}
    open_by_rule: Dict[str, List[Dict[str, Any]]] = {}
    manual_by_rule: Dict[str, List[Dict[str, Any]]] = {}
    for v in open_items:
        if v.get("manual_review"):
            bucket: Dict[str, List[Dict[str, Any]]] = manual_by_rule
        elif v.get("false_positive") or v.get("deviation_id"):
            bucket = claims_by_rule
        else:
            bucket = open_by_rule
        bucket.setdefault(str(v.get("rule_id", "")), []).append(v)
    approved_by_rule: Dict[str, List[Dict[str, Any]]] = {}
    for v in deviated:
        approved_by_rule.setdefault(str(v.get("rule_id", "")), []).append(v)

    approvals_on_record = {(d.rule_id, d.deviation_id): d for d in active}

    per_rule: List[Dict[str, Any]] = []
    counts = {s: 0 for s in ALL_STATUSES}
    mandatory_blocked: List[str] = []
    digest = artifact_digest(scan_result)

    for rid in rule_universe:
        if not rid:
            continue
        o_v = open_by_rule.get(rid, [])
        c_v = claims_by_rule.get(rid, [])
        a_v = approved_by_rule.get(rid, [])
        m_v = manual_by_rule.get(rid, [])
        rule_all = [v for v in violations if str(v.get("rule_id", "")) == rid]
        meta = catalog.get(rid) or {}
        category = str(meta.get("category", "") or "Unclassified")

        if o_v:                                   # nothing suppresses these
            status = STATUS_VIOLATION
        elif m_v:                                 # a human must look first
            status = STATUS_MANUAL_REVIEW_REQUIRED
        elif c_v:                                 # claims without approval
            status = STATUS_DEVIATION_PENDING
        elif a_v:
            status = STATUS_DEVIATION_APPROVED
        elif rid in analyzed:
            status = STATUS_COMPLIANT
        else:
            status = STATUS_NOT_ANALYZED          # never COMPLIANT by default

        blocking = status == STATUS_VIOLATION and _is_mandatory(category, rule_all)
        if blocking:
            mandatory_blocked.append(rid)
        counts[status] += 1
        approvals = []
        for v in a_v:
            rec = approvals_on_record.get((rid, str(v.get("deviation_id", ""))))
            if rec is None:
                continue
            approvals.append({"deviation_id": rec.deviation_id,
                              "approved_by": {"actor": rec.approved_by[0],
                                              "role": rec.approved_by[1]},
                              "expires_at": rec.expires_at,
                              "task_ref": rec.task_ref})
        per_rule.append({
            "rule_id": rid,
            "title": str(meta.get("title", "") or ""),
            "category": category,
            "standard": str(meta.get("standard", "") or ""),
            "status": status,
            "violations_total": len(rule_all),
            "open": len(o_v),
            "deviation_claims": len(c_v),
            "deviated_approved": len(a_v),
            "manual_review": len(m_v),
            "blocking": blocking,
            "approvals": approvals,
            "evidence": {"artifact_digest": digest,
                         "artifact_path": artifact_path,
                         "refs": _evidence_refs(rule_all)},
        })

    not_analyzed = sorted(r["rule_id"] for r in per_rule
                          if r["status"] == STATUS_NOT_ANALYZED)
    pending = sorted(r["rule_id"] for r in per_rule
                     if r["status"] == STATUS_DEVIATION_PENDING)
    manual = sorted(r["rule_id"] for r in per_rule
                    if r["status"] == STATUS_MANUAL_REVIEW_REQUIRED)
    open_rules = sorted(r["rule_id"] for r in per_rule
                        if r["status"] == STATUS_VIOLATION)

    verdict, ready, reasons = _aggregate_verdict(
        counts, mandatory_blocked, not_analyzed, pending, manual, open_rules)

    return {
        "schema": SUMMARY_SCHEMA,
        "project": project or str(scan_result.get("project", "") or ""),
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        "artifact": {"path": artifact_path, "digest": digest},
        "approval_source": {
            "kind": _approval_source_kind(deviations),
            "records_considered": len(deviations or []),
            "valid_active": len(active),
            "invalid_ignored": len(invalid),
            "expired_ignored": len(expired),
            "note": "approval references come only from recorded human "
                    "deviation approvals (DeviationStore records or embedded "
                    "records re-validated here); none are invented",
        },
        "scope": {"analyzed_rules": len(analyzed), "target_rules": len(targets),
                  "rules_total": len([r for r in per_rule])},
        "summary": {
            "status_counts": counts,
            "open_violation_rules": open_rules,
            "mandatory_violations": mandatory_blocked,
            "deviations_pending": pending,
            "manual_review_rules": manual,
            "not_analyzed_rules": not_analyzed,
        },
        "verdict": {"verdict": verdict, "ready": ready, "reasons": reasons},
        "per_rule": per_rule,
        "honesty_note": HONESTY_FOOTER,
    }


def _approval_source_kind(deviations: Optional[List[DeviationRecord]]) -> str:
    if deviations is None:
        return "none"
    return "deviation-records" if deviations else "none"


def _aggregate_verdict(counts: Dict[str, int], mandatory: List[str],
                       not_analyzed: List[str], pending: List[str],
                       manual: List[str], open_rules: List[str]
                       ) -> Any:
    """BLOCKED on mandatory violations; COMPLIANCE_SUMMARY_READY only when
    every rule is accounted for AND every deviation carries an approval
    reference AND nothing is left open for a human."""
    if mandatory:
        return (VERDICT_BLOCKED, False,
                ["mandatory rule(s) in VIOLATION: %s" % ", ".join(mandatory)])
    reasons: List[str] = []
    if not_analyzed:
        reasons.append("rules NOT_ANALYZED (detector did not cover them): %s"
                       % ", ".join(not_analyzed))
    if pending:
        reasons.append("deviation(s) without an approval reference: %s"
                       % ", ".join(pending))
    if manual:
        reasons.append("rule(s) awaiting MANUAL_REVIEW_REQUIRED: %s"
                       % ", ".join(manual))
    if open_rules:
        reasons.append("open VIOLATION rule(s): %s" % ", ".join(open_rules))
    if reasons:
        return VERDICT_NOT_READY, False, reasons
    return VERDICT_READY, True, []


# ---------------------------------------------------------------- rendering
def _esc(s: Any) -> str:
    import html
    return html.escape(str(s), quote=True)


_STATUS_CLASS = {STATUS_COMPLIANT: "st-ok",
                 STATUS_VIOLATION: "st-non",
                 STATUS_DEVIATION_APPROVED: "st-ok",
                 STATUS_DEVIATION_PENDING: "st-warn",
                 STATUS_MANUAL_REVIEW_REQUIRED: "st-warn",
                 STATUS_NOT_ANALYZED: "st-unknown"}


def render_summary_html(summary: Dict[str, Any]) -> str:
    """Self-contained ASCII-safe HTML: verdict badge, per-rule table with
    counts + evidence digest, honesty footer. Every text field is escaped."""
    v = summary.get("verdict", {})
    verdict = str(v.get("verdict", ""))
    rows = summary.get("per_rule", [])
    counts = summary.get("summary", {}).get("status_counts", {})

    out: List[str] = [
        "<!DOCTYPE html>", "<html lang=\"en\">", "<head><meta charset=\"UTF-8\">",
        "<title>MISRA Compliance Summary (ISO 26262-style)</title>", "<style>",
        "body{font-family:Arial,sans-serif;margin:2rem;color:#111}",
        "table{border-collapse:collapse;width:100%;font-size:.85rem}",
        "th,td{border:1px solid #bbb;padding:.4rem .5rem;text-align:left}",
        "th{background:#f0f2f5}",
        ".st-ok{color:#137333;font-weight:700}",
        ".st-non{color:#c5221f;font-weight:700}",
        ".st-warn{color:#a06a00;font-weight:700}",
        ".st-unknown{color:#555;font-weight:700}",
        ".verdict{display:inline-block;padding:.3rem .8rem;border-radius:4px;"
        "font-weight:700}",
        ".v-ready{background:#e6f4ea;color:#137333}",
        ".v-blocked{background:#fce8e6;color:#c5221f}",
        ".v-not{background:#fef7e0;color:#a06a00}",
        ".honesty{margin-top:2rem;border-top:1px solid #ddd;padding-top:1rem;"
        "font-size:.8rem;color:#444}",
        "</style></head><body>",
        "<h1>MISRA Compliance Summary</h1>",
        "<p>Project: %s | Generated: %s | Standard framing: ISO 26262-style"
        "</p>" % (_esc(summary.get("project") or "(unnamed)"),
                  _esc(summary.get("generated_at", ""))),
        "<p>Verdict: <span class=\"verdict %s\">%s</span></p>" % (
            {"%s" % VERDICT_READY: "v-ready",
             "%s" % VERDICT_BLOCKED: "v-blocked"}.get(verdict, "v-not"),
            _esc(verdict)),
        "<p>Status counts: %s</p>" % _esc(_canonical(counts)),
        "<table><thead><tr><th>Rule</th><th>Category</th><th>Status</th>"
        "<th>Violations</th><th>Open</th><th>Deviations approved</th>"
        "<th>Deviation claims pending</th><th>Manual review</th>"
        "<th>Evidence (artifact digest)</th></tr></thead><tbody>"]
    for r in rows:
        st = str(r.get("status", ""))
        out.append(
            "<tr><td>%s<br><small>%s</small></td><td>%s</td>"
            "<td class=\"%s\">%s</td><td>%d</td><td>%d</td><td>%d</td>"
            "<td>%d</td><td>%d</td><td><small>%s</small></td></tr>" % (
                _esc(r.get("rule_id", "")), _esc(r.get("title", "")[:90]),
                _esc(r.get("category", "")),
                _STATUS_CLASS.get(st, "st-unknown"), _esc(st),
                r.get("violations_total", 0), r.get("open", 0),
                r.get("deviated_approved", 0), r.get("deviation_claims", 0),
                r.get("manual_review", 0),
                _esc(r.get("evidence", {}).get("artifact_digest", "")[:16])))
    out.append("</tbody></table>")
    if v.get("reasons"):
        out.append("<p>Reasons: %s</p>" % _esc("; ".join(v["reasons"])))
    appr = summary.get("approval_source", {})
    out.append("<p>Approval source: %s (records considered: %s, invalid "
               "ignored: %s, expired ignored: %s)</p>"
               % (_esc(appr.get("kind", "none")),
                  _esc(appr.get("records_considered", 0)),
                  _esc(appr.get("invalid_ignored", 0)),
                  _esc(appr.get("expired_ignored", 0))))
    out.append("<p class=\"honesty\">%s</p>" % _esc(HONESTY_FOOTER))
    out.append("</body></html>")
    return "\n".join(out)


def render_summary_text(summary: Dict[str, Any]) -> str:
    """ASCII text rendering (submission bundles / diff-friendly review)."""
    v = summary.get("verdict", {})
    counts = summary.get("summary", {}).get("status_counts", {})
    lines = ["MISRA Compliance Summary",
             "Project: %s" % (summary.get("project") or "(unnamed)"),
             "Generated: %s" % summary.get("generated_at", ""),
             "Verdict: %s" % v.get("verdict", ""),
             ""]
    for reason in v.get("reasons", []):
        lines.append("  reason: %s" % reason)
    lines.append("")
    lines.append("Status counts:")
    for st in ALL_STATUSES:
        lines.append("  %-24s %d" % (st, counts.get(st, 0)))
    lines.append("")
    lines.append("Per rule:")
    for r in summary.get("per_rule", []):
        lines.append("  %-10s %-14s %-24s open=%d approved=%d pending=%d"
                     % (r["rule_id"], r["category"], r["status"],
                        r.get("open", 0), r.get("deviated_approved", 0),
                        r.get("deviation_claims", 0)))
    lines.append("")
    lines.append("Method: %s" % summary.get("honesty_note", ""))
    return "\n".join(lines)


def write_outputs(summary: Dict[str, Any],
                  out_dir: str) -> Dict[str, str]:
    """Write compliance_summary.json + compliance_summary.html into
    ``out_dir`` (created when missing). Returns their paths."""
    os.makedirs(out_dir, exist_ok=True)
    json_path = os.path.join(out_dir, "compliance_summary.json")
    html_path = os.path.join(out_dir, "compliance_summary.html")
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2, ensure_ascii=True, default=str)
    with open(html_path, "w", encoding="utf-8") as fh:
        fh.write(render_summary_html(summary))
    return {"json_path": json_path, "html_path": html_path}
