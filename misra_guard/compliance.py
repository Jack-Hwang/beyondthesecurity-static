"""
MISRA Compliance Report generator (SPEC 13장: MISRA Compliance Report, ISO 21434 감사용).

Produces an audit-oriented compliance summary from MISRA analysis results:
a per-rule compliance matrix, documented deviations (false positives with
rationale), and an overall compliance verdict suitable for ISO 21434 /
functional-safety cybersecurity assurance evidence.

Public API:
    generate_misra_compliance_report(state) -> {"html_path": ..., "json_path": ...}
"""
import importlib
import json
import logging
import os
import time
from typing import Any, Dict, List, Optional

from config import settings

logger = logging.getLogger("MisraCompliance")


def _to_dict(v: Any) -> Dict[str, Any]:
    if hasattr(v, "model_dump"):
        return v.model_dump()
    return dict(v)


def build_compliance_matrix(violations: List[Any]) -> Dict[str, Any]:
    """Aggregate violations by rule into a compliance matrix + deviations list."""
    rules: Dict[str, Dict[str, Any]] = {}
    deviations: List[Dict[str, Any]] = []

    for raw in violations:
        v = _to_dict(raw)
        rule_id = v.get("rule_id", "Unknown")
        standard = v.get("standard", "")
        category = v.get("severity", "Required")
        key = f"{standard}|{rule_id}"

        entry = rules.setdefault(key, {
            "rule_id": rule_id,
            "standard": standard,
            "category": category,
            "violation_count": 0,
            "deviation_count": 0,
        })

        if v.get("false_positive"):
            entry["deviation_count"] += 1
            deviations.append({
                "rule_id": rule_id,
                "standard": standard,
                "file": os.path.basename(v.get("file", "")),
                "line": v.get("line", 0),
                "rationale": v.get("rationale", "") or "오탐(False Positive)으로 판정 — 문서화된 일탈.",
            })
        else:
            entry["violation_count"] += 1

    # Derive per-rule status
    matrix = []
    for entry in rules.values():
        if entry["violation_count"] > 0:
            entry["status"] = "Non-compliant"
        elif entry["deviation_count"] > 0:
            entry["status"] = "Compliant with deviations"
        else:
            entry["status"] = "Compliant"
        matrix.append(entry)

    matrix.sort(key=lambda e: (e["status"] != "Non-compliant", e["rule_id"]))

    non_compliant = sum(1 for e in matrix if e["status"] == "Non-compliant")
    with_dev = sum(1 for e in matrix if e["status"] == "Compliant with deviations")

    verdict = "Compliant"
    if non_compliant > 0:
        verdict = "Non-compliant"
    elif with_dev > 0:
        verdict = "Compliant with deviations"

    return {
        "matrix": matrix,
        "deviations": deviations,
        "rules_evaluated": len(matrix),
        "non_compliant_rules": non_compliant,
        "rules_with_deviations": with_dev,
        "verdict": verdict,
    }


_COMPLIANCE_HTML = """
<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="UTF-8">
<title>MISRA Compliance Report (ISO 21434)</title>
<style>
    body { font-family: "Segoe UI", Arial, sans-serif; color:#1a1a1a; background:#ffffff; margin:0; padding:2.5rem; }
    .doc { max-width: 1000px; margin: 0 auto; }
    h1 { font-size: 1.6rem; border-bottom: 3px solid #2c5aa0; padding-bottom: .5rem; }
    .meta { color:#555; font-size:.85rem; margin-bottom:1.5rem; }
    .meta strong { color:#222; }
    .verdict { display:inline-block; padding:.4rem .9rem; border-radius:4px; font-weight:700; }
    .verdict.compliant { background:#e6f4ea; color:#137333; }
    .verdict.deviations { background:#fef7e0; color:#a06a00; }
    .verdict.non { background:#fce8e6; color:#c5221f; }
    table { width:100%; border-collapse:collapse; margin:1rem 0 2rem; font-size:.85rem; }
    th,td { border:1px solid #c4c4c4; padding:.5rem .6rem; text-align:left; }
    th { background:#f1f3f4; }
    .st-non { color:#c5221f; font-weight:700; }
    .st-dev { color:#a06a00; font-weight:700; }
    .st-ok  { color:#137333; font-weight:700; }
    .section { font-size:1.2rem; margin-top:2rem; border-left:4px solid #2c5aa0; padding-left:.6rem; }
    .grid { display:grid; grid-template-columns:repeat(4,1fr); gap:1rem; margin:1rem 0; }
    .stat { border:1px solid #c4c4c4; border-radius:6px; padding:1rem; text-align:center; }
    .stat .v { font-size:1.8rem; font-weight:700; color:#2c5aa0; }
    .stat .l { font-size:.75rem; color:#666; text-transform:uppercase; }
    .note { font-size:.8rem; color:#666; margin-top:2rem; border-top:1px solid #ddd; padding-top:1rem; }
</style>
</head>
<body>
<div class="doc">
    <h1>MISRA 규격 준수 보고서 (Compliance Report)</h1>
    <div class="meta">
        <strong>표준 기준:</strong> {{ target_standard }} &nbsp;|&nbsp;
        <strong>대상:</strong> {{ source_path }} &nbsp;|&nbsp;
        <strong>생성:</strong> {{ timestamp }}<br>
        <strong>준거 프레임워크:</strong> ISO/SAE 21434 (Road vehicles — Cybersecurity engineering) 감사 증빙용
    </div>

    <p>전체 판정:
        <span class="verdict {{ verdict_class }}">{{ verdict }}</span>
    </p>

    <div class="grid">
        <div class="stat"><div class="v">{{ summary.total_files }}</div><div class="l">분석 파일</div></div>
        <div class="stat"><div class="v">{{ rules_evaluated }}</div><div class="l">평가 규칙</div></div>
        <div class="stat"><div class="v">{{ non_compliant_rules }}</div><div class="l">미준수 규칙</div></div>
        <div class="stat"><div class="v">{{ rules_with_deviations }}</div><div class="l">일탈 규칙</div></div>
    </div>

    <div class="section">규칙별 준수 매트릭스</div>
    <table>
        <thead><tr><th>규칙 ID</th><th>표준</th><th>분류</th><th>위반 수</th><th>일탈 수</th><th>상태</th></tr></thead>
        <tbody>
        {% for r in matrix %}
            <tr>
                <td><strong>{{ r.rule_id }}</strong></td>
                <td>{{ r.standard }}</td>
                <td>{{ r.category }}</td>
                <td>{{ r.violation_count }}</td>
                <td>{{ r.deviation_count }}</td>
                <td class="{% if r.status == 'Non-compliant' %}st-non{% elif r.status == 'Compliant with deviations' %}st-dev{% else %}st-ok{% endif %}">{{ r.status }}</td>
            </tr>
        {% endfor %}
        </tbody>
    </table>

    <div class="section">문서화된 일탈 (Documented Deviations)</div>
    {% if deviations %}
    <table>
        <thead><tr><th>규칙 ID</th><th>파일</th><th>라인</th><th>일탈 근거 (Rationale)</th></tr></thead>
        <tbody>
        {% for d in deviations %}
            <tr><td>{{ d.rule_id }}</td><td>{{ d.file }}</td><td>{{ d.line }}</td><td>{{ d.rationale }}</td></tr>
        {% endfor %}
        </tbody>
    </table>
    {% else %}
    <p>문서화된 일탈이 없습니다.</p>
    {% endif %}

    <div class="note">
        본 보고서는 자동 생성된 컴플라이언스 증빙 초안입니다. ISO 21434 감사 제출 전 담당 엔지니어의
        검토 및 승인이 필요하며, 모든 일탈은 deviation record로 정식 승인되어야 합니다.
    </div>
</div>
</body>
</html>
"""


def generate_misra_compliance_report(state: Dict[str, Any]) -> Dict[str, str]:
    """Generate ISO 21434 compliance HTML + JSON from a MISRA result state."""
    from jinja2 import Template

    violations = state.get("misra_violations", []) or []
    summary = dict(state.get("summary", {}) or {})
    source_path = state.get("source_path", "")
    target_standard = state.get("target_standard", "both")

    # When called standalone (not via the pipeline node that sets state["summary"]),
    # compute the total_files count from the violations so the template doesn't
    # render an empty stat tile.
    if "total_files" not in summary:
        distinct_files = {_to_dict(r).get("file", "") for r in violations}
        summary["total_files"] = len(distinct_files - {""})

    compliance = build_compliance_matrix(violations)

    verdict_class = {
        "Compliant": "compliant",
        "Compliant with deviations": "deviations",
        "Non-compliant": "non",
    }.get(compliance["verdict"], "deviations")

    timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
    fname = f"{time.strftime('%Y%m%d_%H%M%S')}_misra_compliance"
    out_dir = os.path.join(settings.REPORTS_DIR, "misra")
    os.makedirs(out_dir, exist_ok=True)
    html_path = os.path.join(out_dir, f"{fname}.html")
    json_path = os.path.join(out_dir, f"{fname}.json")

    json_data = {
        "timestamp": timestamp,
        "framework": "ISO/SAE 21434",
        "target_standard": target_standard,
        "source_path": source_path,
        "summary": summary,
        **compliance,
    }
    try:
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(json_data, f, indent=2, ensure_ascii=False)
    except Exception as e:
        logger.error(f"Failed to write compliance JSON: {e}")

    try:
        html = Template(_COMPLIANCE_HTML).render(
            timestamp=timestamp,
            target_standard=target_standard,
            source_path=source_path,
            summary=summary,
            verdict=compliance["verdict"],
            verdict_class=verdict_class,
            matrix=compliance["matrix"],
            deviations=compliance["deviations"],
            rules_evaluated=compliance["rules_evaluated"],
            non_compliant_rules=compliance["non_compliant_rules"],
            rules_with_deviations=compliance["rules_with_deviations"],
        )
        with open(html_path, "w", encoding="utf-8") as f:
            f.write(html)
        logger.info(f"Saved MISRA compliance report to {html_path}")
    except Exception as e:
        logger.error(f"Failed to write compliance HTML: {e}")

    return {"html_path": html_path, "json_path": json_path, "verdict": compliance["verdict"]}


# ---------------------------------------------------------------------------
# BTS round 14 (PG3): standards 1:N bindings + security profiles
#
# Technique (ported as a method, not as data): a small set of internal checkers
# is multiplied across standards by a mapping table (1 checker -> N standard
# rules); security profiles are named subsets of that table with gate
# thresholds, so supporting a new standard or profile is a data change, not an
# engine change.
#
# Data: misra_guard/data/standards_bindings.json — re-authored from PUBLIC
# standard names (MISRA C:2012, MISRA C++:2008/2023, CERT C, ISO/IEC 17961,
# JSF AV C++, AUTOSAR C++14) and anchored on the platform's own checker
# catalogs. Every checker_id must exist in a real platform catalog (validated
# below); no invented checkers.
# ---------------------------------------------------------------------------

DEFAULT_BINDINGS_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "data", "standards_bindings.json")

# Real platform checker sources: label -> (module, attribute yielding ids).
# Attributes may be dict-like catalogs or zero-arg callables returning ids.
CHECKER_SOURCES: Dict[str, Any] = {
    "cwe_catalog": ("misra_guard.cwe_catalog", "CWE_CATALOG"),
    "clang_sa": ("misra_guard.clang_sa", "CHECKER_CWE_MAP"),
    "misra_c_native": ("misra_guard.tools.misra_c_2012", "native_rule_ids"),
}


def default_bindings_path() -> str:
    """Path of the shipped standards bindings data file."""
    return DEFAULT_BINDINGS_PATH


def platform_checker_ids() -> Dict[str, Any]:
    """Enumerate the platform's REAL checker ids from its own catalogs.

    Returns {"sources": {label: sorted([ids])}, "problems": [str]}. A source
    that cannot be imported is reported as a problem instead of being skipped
    silently, so coverage claims stay honest.
    """
    sources: Dict[str, List[str]] = {}
    problems: List[str] = []
    for label, (module, attr) in CHECKER_SOURCES.items():
        try:
            mod = importlib.import_module(module)
            holder = getattr(mod, attr)
            ids = set(holder()) if callable(holder) else set(holder.keys())
            sources[label] = sorted(str(i) for i in ids)
        except Exception as exc:  # honest availability record, never a guess
            problems.append(f"checker source '{label}' unavailable ({module}.{attr}): {exc}")
    return {"sources": sources, "problems": problems}


def load_bindings(path: Optional[str] = None) -> Dict[str, Any]:
    """Load and schema-validate a standards binding file (PG3-AC-1).

    Returns a model: {"path", "schema_version", "checkers", "profiles",
    "problems", "summary"} — 1 checker -> 1..N standards, each standard ->
    1..N rules. Validation problems (missing file, schema violations, unknown
    checker ids, invalid profile references) are collected honestly in
    "problems" instead of being swallowed or silently repaired.
    """
    path = path or DEFAULT_BINDINGS_PATH
    problems: List[str] = []
    model: Dict[str, Any] = {
        "path": path,
        "schema_version": None,
        "checkers": [],
        "profiles": {},
        "problems": problems,
        "summary": {},
    }

    try:
        with open(path, encoding="utf-8") as f:
            raw = json.load(f)
    except FileNotFoundError:
        problems.append(f"bindings file not found: {path}")
        return model
    except (OSError, ValueError) as exc:
        problems.append(f"bindings file unreadable: {exc}")
        return model

    if not isinstance(raw, dict):
        problems.append("bindings document root must be an object")
        return model

    model["schema_version"] = raw.get("schema_version")
    if model["schema_version"] != 1:
        problems.append(f"unsupported schema_version: {model['schema_version']!r} (expected 1)")

    platform = platform_checker_ids()
    problems.extend(platform["problems"])
    known_ids: set = set()
    for ids in platform["sources"].values():
        known_ids.update(ids)
    model["summary"]["platform_checker_count"] = len(known_ids)
    model["summary"]["platform_sources"] = {k: len(v) for k, v in platform["sources"].items()}

    # ---- checkers schema -----------------------------------------------------
    seen: set = set()
    for entry in raw.get("checkers", []) or []:
        if not isinstance(entry, dict):
            problems.append(f"checker entry is not an object: {entry!r}")
            continue
        cid = entry.get("checker_id")
        if not isinstance(cid, str) or not cid.strip():
            problems.append(f"checker entry missing checker_id: {entry!r}")
            continue
        if cid in seen:
            problems.append(f"duplicate checker_id: {cid}")
            continue
        seen.add(cid)
        stds = entry.get("standards")
        if not isinstance(stds, list) or not stds:
            problems.append(f"{cid}: 'standards' must be a non-empty list")
            continue
        for std in stds:
            if not isinstance(std, dict) or not str(std.get("standard", "")).strip():
                problems.append(f"{cid}: standards entry missing 'standard' name")
                continue
            rules = std.get("rules")
            if not isinstance(rules, list) or not rules or \
                    not all(isinstance(r, str) and r.strip() for r in rules):
                problems.append(f"{cid}: '{std.get('standard')}' must list >= 1 rule string")
                continue
        if cid not in known_ids:
            problems.append(f"checker_id not in any platform catalog: {cid} (invented checker?)")
        model["checkers"].append({
            "checker_id": cid,
            "title": str(entry.get("title", "")),
            "standards": stds if isinstance(stds, list) else [],
        })

    # ---- profiles schema -----------------------------------------------------
    for pname, prof in (raw.get("profiles") or {}).items():
        if not isinstance(prof, dict):
            problems.append(f"profile '{pname}' must be an object")
            continue
        required = prof.get("required_checkers")
        if not isinstance(required, list) or not required or \
                not all(isinstance(r, str) and r.strip() for r in required):
            problems.append(f"profile '{pname}': 'required_checkers' must be a non-empty list")
            continue
        gate_cfg = prof.get("gate") or {}
        threshold = gate_cfg.get("min_checker_coverage")
        if not isinstance(threshold, (int, float)) or isinstance(threshold, bool) or \
                not 0 <= threshold <= 100:
            problems.append(
                f"profile '{pname}': gate.min_checker_coverage must be a number in [0, 100]")
        for rc in required:
            if rc not in seen:
                problems.append(f"profile '{pname}' requires unbound checker: {rc}")
        model["profiles"][pname] = {
            "description": str(prof.get("description", "")),
            "required_checkers": [str(r) for r in required],
            "gate": dict(gate_cfg),
        }

    if not model["profiles"]:
        problems.append("no profiles defined")
    elif "default" not in model["profiles"]:
        problems.append("no 'default' profile defined")

    bound_rules = sum(len(s.get("rules", [])) for c in model["checkers"] for s in c["standards"])
    model["summary"].update({
        "checkers": len(model["checkers"]),
        "bindings": bound_rules,
        "standards": sorted({s["standard"] for c in model["checkers"]
                             for s in c["standards"] if isinstance(s, dict) and s.get("standard")}),
        "profiles": sorted(model["profiles"]),
        "unbound_platform_checkers": sorted(known_ids - seen),
    })
    return model


def profile_report(profile_name: str, model: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Resolve a security profile against the platform catalog (PG3-AC-3).

    Shows required vs present/absent checkers (present = referenced by the
    bindings AND actually in a platform catalog), the coverage %, and the
    platform checkers that carry no binding (surfaced honestly).
    """
    model = model or load_bindings()
    profile = model["profiles"].get(profile_name)
    if profile is None:
        return {
            "profile": profile_name,
            "resolved": False,
            "error": "unknown profile; available: "
                     + (", ".join(sorted(model["profiles"])) or "<none>"),
        }

    platform_ids: set = set()
    platform = platform_checker_ids()
    for ids in platform["sources"].values():
        platform_ids.update(ids)

    bound_ids = {c["checker_id"] for c in model["checkers"]}
    required = profile["required_checkers"]
    present = sorted(rc for rc in required if rc in bound_ids and rc in platform_ids)
    absent = sorted(rc for rc in required if rc not in present)
    coverage = round(100.0 * len(present) / len(required), 1) if required else 0.0
    return {
        "profile": profile_name,
        "resolved": True,
        "description": profile["description"],
        "gate": profile["gate"],
        "required": required,
        "present": present,
        "absent": absent,
        "coverage_pct": coverage,
        "bound_checkers": len(bound_ids),
        "unmapped_checkers": sorted(platform_ids - bound_ids),
        "problems": model["problems"],
    }


def _checker_to_rules(model: Dict[str, Any]) -> Dict[str, List[str]]:
    """checker_id → 바인딩된 표준 룰 ID 목록 (deviation 후보 산출용)."""
    out: Dict[str, List[str]] = {}
    for c in model.get("checkers", []):
        cid = str(c.get("checker_id", "") or "")
        if not cid:
            continue
        rules: List[str] = []
        for s in c.get("standards", []):
            if isinstance(s, dict):
                rules.extend(str(r) for r in s.get("rules", []) or [])
        out[cid] = rules
    return out


def evaluate_findings(scan_findings: List[Any],
                      profile_name: str,
                      model: Optional[Dict[str, Any]] = None,
                      deviations: Optional[List[Any]] = None,
                      now: Optional[float] = None) -> Dict[str, Any]:
    """finding-레벨 게이팅 (PG3-AC-2 잔여분 — "not implemented in this round"
    주석을 해소하는 후속 라운드).

    판정 규칙:
      - 프로파일 required_checkers에 해당하는 체커의 위반만 블로킹 후보다
      - 위반이 블로킹되지 않으려면 **사람 승인·만료되지 않은 deviation**이
        대상 파일 스코프를 덮어야 한다 (misra_guard.deviation 재사용 —
        별도 판정 로직을 만들지 않는다). deviation 후보는 바인딩된 표준 룰
        ID + 체커 ID 자체다
      - required 밖 위반은 집계만 하고 블로킹하지 않는다
      - checker/rule ID를 못 읽은 finding은 unevaluated로 집계 — 판정도
        블로킹도 하지 않는다 (추측 금지)
    """
    from misra_guard.deviation import DeviationRecord, apply_deviations

    model = model or load_bindings()
    profile = model["profiles"].get(profile_name)
    if profile is None:
        return {
            "profile": profile_name, "evaluated": False,
            "error": "unknown profile; available: "
                     + (", ".join(sorted(model["profiles"])) or "<none>"),
        }

    # 사람 승인(is_valid)을 통과한 deviation만 인정한다 — apply_deviations는
    # 만료만 보므로 유효성 필터는 이 계층의 책임이다. 기계/무승인 레코드는
    # rejected로 집계해 조용히 버려지지 않게 한다.
    recs: List[Any] = []
    rejected_deviations = 0
    fields = set(DeviationRecord.__dataclass_fields__)
    for d in deviations or []:
        if isinstance(d, DeviationRecord):
            recs.append(d)
        elif isinstance(d, dict):
            try:
                recs.append(DeviationRecord(
                    **{k: v for k, v in d.items() if k in fields}))
            except Exception:
                rejected_deviations += 1
        else:
            rejected_deviations += 1
    valid_deviations = [d for d in recs if d.is_valid()]
    rejected_deviations += len(recs) - len(valid_deviations)

    required = set(profile["required_checkers"])
    checker_rules = _checker_to_rules(model)
    required_viol: List[Dict[str, Any]] = []
    non_required = 0
    unevaluated: List[Dict[str, Any]] = []
    for i, raw in enumerate(scan_findings or []):
        v = raw if isinstance(raw, dict) else {"message": str(raw)}
        cid = str(v.get("checker_id") or v.get("checker")
                  or v.get("rule_id") or v.get("rule") or "")
        if not cid:
            unevaluated.append({"index": i, "reason": "no checker/rule id"})
            continue
        if cid in required:
            row = dict(v)
            row["checker_id"] = cid
            required_viol.append(row)
        else:
            non_required += 1

    deviations = valid_deviations
    open_v: List[Dict[str, Any]] = []
    deviated: List[Dict[str, Any]] = []
    for v in required_viol:
        candidates = [v["checker_id"]] + checker_rules.get(v["checker_id"], [])
        matched = None
        for rid in candidates:
            part = apply_deviations([dict(v, rule_id=rid)], deviations, now=now)
            if part["deviated"]:
                matched = part["deviated"][0]
                break
        if matched is None:
            open_v.append(v)
        else:
            deviated.append(matched)

    return {
        "profile": profile_name,
        "evaluated": True,
        "status": "block" if open_v else "clean",
        "required_violations": len(required_viol),
        "required_open": open_v,
        "required_deviated": len(deviated),
        "non_required_violations": non_required,
        "unevaluated": unevaluated,
        "rejected_deviations": rejected_deviations,
        "note": ("undispositioned violations of profile-required checkers "
                 "block the gate; deviations are honored only while active, "
                 "in scope, and human-approved (misra_guard.deviation "
                 "semantics)"),
    }


def gate(profile_name: str,
         scan_findings: Optional[List[Any]] = None,
         model: Optional[Dict[str, Any]] = None,
         deviations: Optional[List[Any]] = None) -> Dict[str, Any]:
    """Gate a profile (PG3-AC-2).

    Structural gate: profile coverage must reach the profile's
    gate.min_checker_coverage threshold. When scan findings are supplied the
    finding-level gate also runs: undispositioned violations of
    profile-required checkers fail the gate; active in-scope deviations
    absorb them (see ``evaluate_findings``). Without findings the verdict is
    structural only — never a fabricated pass.
    """
    model = model or load_bindings()
    report = profile_report(profile_name, model)
    threshold = 100.0
    if report["resolved"]:
        threshold = report["gate"].get("min_checker_coverage", 100.0)
    structural_ok = bool(report["resolved"]) and report["coverage_pct"] >= threshold
    if scan_findings is None:
        findings_part: Dict[str, Any] = {
            "provided": False,
            "status": "not_applicable",
        }
        verdict = structural_ok
    else:
        findings_part = evaluate_findings(scan_findings, profile_name,
                                          model=model, deviations=deviations)
        findings_part["provided"] = True
        verdict = structural_ok and findings_part.get("status") == "clean"
    return {
        "profile": profile_name,
        "status": "pass" if verdict else "fail",
        "structural": {
            "threshold": threshold,
            "coverage_pct": report.get("coverage_pct", 0.0),
            "required": len(report.get("required", [])),
            "present": len(report.get("present", [])),
            "absent": len(report.get("absent", [])),
            "status": "pass" if structural_ok else "fail",
        },
        "findings": findings_part,
        "problems": model["problems"],
    }


# ---------------------------------------------------------------------------
# CLI: python -m misra_guard.compliance {profiles|report NAME|bindings}
# ---------------------------------------------------------------------------
def _ascii_table(headers: List[str], rows: List[List[Any]]) -> str:
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(str(cell)))
    sep = "+" + "+".join("-" * (w + 2) for w in widths) + "+"
    lines = [sep, "|" + "|".join(f" {h:<{widths[i]}} " for i, h in enumerate(headers)) + "|", sep]
    for row in rows:
        lines.append("|" + "|".join(f" {str(c):<{widths[i]}} " for i, c in enumerate(row)) + "|")
    lines.append(sep)
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        prog="python -m misra_guard.compliance",
        description="Standards 1:N bindings and security profiles (BTS round 14 / PG3)")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("profiles", help="list security profiles and gate thresholds")
    sub.add_parser("bindings", help="binding summary (checkers, rule bindings, standards)")
    rep = sub.add_parser("report", help="coverage report for one profile")
    rep.add_argument("name", help="profile name, e.g. CRA-Embedded")
    gt = sub.add_parser("gate", help="gate one profile (structural + "
                                     "finding-level when findings supplied)")
    gt.add_argument("name", help="profile name")
    gt.add_argument("--findings", help="findings JSON list "
                                       "({checker_id|rule_id, file?})")
    gt.add_argument("--deviations", help="deviations JSON list "
                                         "(DeviationRecord dicts)")

    args = parser.parse_args(argv)
    model = load_bindings()
    summary = model["summary"]
    if args.cmd == "bindings":
        print(f"bindings file: {model['path']}")
        print(f"checkers: {summary.get('checkers', 0)}  "
              f"rule bindings: {summary.get('bindings', 0)}  "
              f"platform checkers: {summary.get('platform_checker_count', 0)}")
        print("standards: " + ", ".join(summary.get("standards", [])))
        unmapped = summary.get("unbound_platform_checkers", [])
        print(f"unmapped platform checkers: {len(unmapped)}")
        for p in model["problems"]:
            print(f"PROBLEM: {p}")
        return 0

    if args.cmd == "profiles":
        rows = []
        for name in sorted(model["profiles"]):
            prof = model["profiles"][name]
            rows.append([name, len(prof["required_checkers"]),
                         prof["gate"].get("min_checker_coverage", "-"),
                         prof["description"][:60]])
        print(_ascii_table(["profile", "required", "gate_min_cov", "description"], rows))
        return 0

    if args.cmd == "gate":
        findings: List[Any] = []
        deviations: List[Any] = []
        if args.findings:
            with open(args.findings, encoding="utf-8") as fh:
                findings = json.load(fh)
        if args.deviations:
            with open(args.deviations, encoding="utf-8") as fh:
                deviations = json.load(fh)
        result = gate(args.name, scan_findings=findings,
                      model=model, deviations=deviations)
        print(json.dumps(result, ensure_ascii=False, indent=1))
        return 0 if result["status"] == "pass" else 1

    report = profile_report(args.name, model)
    if not report["resolved"]:
        print(f"ERROR: {report['error']}")
        return 2
    rows = [[rc, "present" if rc in report["present"] else "ABSENT"]
            for rc in report["required"]]
    print(_ascii_table(["required_checker", "status"], rows))
    print()
    print(f"coverage: {report['coverage_pct']}%  "
          f"({len(report['present'])}/{len(report['required'])} required checkers present)")
    print(f"bound checkers: {report['bound_checkers']}  "
          f"unmapped platform checkers: {len(report['unmapped_checkers'])}")
    for p in report["problems"]:
        print(f"PROBLEM: {p}")
    g = gate(args.name, model=model)
    print(f"gate: {g['status']} (threshold {g['structural']['threshold']}%)")
    return 0 if g["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
