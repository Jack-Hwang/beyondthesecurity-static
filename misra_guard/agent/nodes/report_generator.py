import os
import json
import time
import logging
from typing import List, Dict, Any
from jinja2 import Template
from config import settings
from misra_guard.agent.state import MisraState, MisraViolation
from common.history_db import record_misra_run
from common import sarif as sarif_mod
from misra_guard import baseline as baseline_mod
from misra_guard import cwe_catalog

logger = logging.getLogger("ReportGeneratorNode")

# Self-contained Jinja2 HTML Template for MISRA Guard Report
MISRA_HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="ko">
<head>
    <meta charset="UTF-8">
    <title>MISRA Compliance Analysis Report</title>
    <style>
        body {
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
            background-color: #0f172a;
            color: #f8fafc;
            margin: 0;
            padding: 2rem;
            line-height: 1.5;
        }
        .container {
            max-width: 1200px;
            margin: 0 auto;
        }
        header {
            border-bottom: 1px solid #334155;
            padding-bottom: 1.5rem;
            margin-bottom: 2rem;
        }
        h1 {
            font-size: 2.25rem;
            margin: 0;
            background: linear-gradient(135deg, #38bdf8, #818cf8);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }
        .meta {
            font-size: 0.875rem;
            color: #94a3b8;
            margin-top: 0.5rem;
        }
        .summary-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
            gap: 1.5rem;
            margin-bottom: 2.5rem;
        }
        .card {
            background-color: #1e293b;
            border: 1px solid #334155;
            border-radius: 0.75rem;
            padding: 1.5rem;
            text-align: center;
            box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.1), 0 2px 4px -1px rgba(0, 0, 0, 0.06);
        }
        .card .value {
            font-size: 2.5rem;
            font-weight: 700;
            color: #38bdf8;
            margin-bottom: 0.25rem;
        }
        .card .label {
            font-size: 0.875rem;
            color: #94a3b8;
            text-transform: uppercase;
            letter-spacing: 0.05em;
        }
        .card.mandatory .value { color: #f43f5e; }
        .card.required .value { color: #f59e0b; }
        .card.advisory .value { color: #10b981; }

        .section-title {
            font-size: 1.5rem;
            margin-top: 2rem;
            margin-bottom: 1rem;
            border-left: 4px solid #818cf8;
            padding-left: 0.75rem;
        }
        table {
            width: 100%;
            border-collapse: collapse;
            background-color: #1e293b;
            border: 1px solid #334155;
            border-radius: 0.75rem;
            overflow: hidden;
            margin-bottom: 2rem;
        }
        th, td {
            padding: 1rem;
            text-align: left;
            border-bottom: 1px solid #334155;
        }
        th {
            background-color: #0f172a;
            color: #94a3b8;
            font-weight: 600;
            font-size: 0.875rem;
            text-transform: uppercase;
        }
        tr:last-child td {
            border-bottom: none;
        }
        .badge {
            display: inline-block;
            padding: 0.25rem 0.5rem;
            font-size: 0.75rem;
            font-weight: 600;
            border-radius: 0.25rem;
            text-transform: uppercase;
        }
        .badge.mandatory { background-color: #881337; color: #fecdd3; }
        .badge.required { background-color: #78350f; color: #fef3c7; }
        .badge.advisory { background-color: #064e3b; color: #d1fae5; }
        .badge.fp { background-color: #334155; color: #cbd5e1; }

        .details-wrapper {
            margin-top: 2rem;
        }
        .detail-item {
            background-color: #1e293b;
            border: 1px solid #334155;
            border-radius: 0.75rem;
            padding: 1.5rem;
            margin-bottom: 1.5rem;
        }
        .detail-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            border-bottom: 1px solid #334155;
            padding-bottom: 0.75rem;
            margin-bottom: 1rem;
        }
        .detail-title {
            font-size: 1.125rem;
            font-weight: 600;
            color: #38bdf8;
        }
        .code-grid {
            display: grid;
            grid-template-columns: 1fr;
            gap: 1rem;
            margin-top: 1rem;
        }
        @media(min-width: 768px) {
            .code-grid {
                grid-template-columns: 1fr 1fr;
            }
        }
        .code-block {
            background-color: #0f172a;
            border: 1px solid #334155;
            border-radius: 0.5rem;
            padding: 1rem;
            font-family: 'Fira Code', Consolas, Monaco, monospace;
            font-size: 0.875rem;
            overflow-x: auto;
            white-space: pre-wrap;
        }
        .code-block.original {
            border-left: 4px solid #f43f5e;
        }
        .code-block.suggested {
            border-left: 4px solid #10b981;
        }
        .code-label {
            font-size: 0.75rem;
            color: #94a3b8;
            margin-bottom: 0.25rem;
            text-transform: uppercase;
            font-weight: 600;
        }
        .rationale-box {
            background-color: #0f172a;
            border-left: 4px solid #818cf8;
            border-radius: 0 0.5rem 0.5rem 0;
            padding: 1rem;
            margin-top: 1rem;
            font-size: 0.875rem;
        }
        .taint-flow-box {
            background-color: #1e293b;
            border-left: 4px solid #f59e0b;
            border-radius: 0 0.5rem 0.5rem 0;
            padding: 0.75rem 1rem;
            margin-top: 0.75rem;
            font-family: ui-monospace, "Cascadia Code", Consolas, monospace;
            font-size: 0.8rem;
            line-height: 1.5;
            color: #fcd34d;
        }
        .rule-detail-box {
            background-color: #0f172a;
            border-left: 4px solid #38bdf8;
            border-radius: 0 0.5rem 0.5rem 0;
            padding: 0.75rem 1rem;
            margin-top: 0.75rem;
            font-size: 0.8rem;
            line-height: 1.5;
            color: #bae6fd;
            white-space: pre-wrap;
        }
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>MISRA 규격 검증 분석 보고서</h1>
            <div class="meta">
                분석 시간: {{ timestamp }} | 대상 경로: {{ source_path }} | 기준: {{ target_standard }}
            </div>
        </header>

        <div class="summary-grid">
            <div class="card">
                <div class="value">{{ summary.total_files }}</div>
                <div class="label">분석된 파일 수</div>
            </div>
            <div class="card">
                <div class="value">{{ summary.total_violations }}</div>
                <div class="label">총 위반 건수</div>
            </div>
            <div class="card mandatory">
                <div class="value">{{ summary.mandatory_count }}</div>
                <div class="label">Mandatory</div>
            </div>
            <div class="card required">
                <div class="value">{{ summary.required_count }}</div>
                <div class="label">Required</div>
            </div>
            <div class="card advisory">
                <div class="value">{{ summary.advisory_count }}</div>
                <div class="label">Advisory</div>
            </div>
        </div>

        <div class="section-title">위반 목록</div>
        <table>
            <thead>
                <tr>
                    <th>파일</th>
                    <th>라인</th>
                    <th>규칙 ID</th>
                    <th>설명</th>
                    <th>심각도/유형</th>
                </tr>
            </thead>
            <tbody>
                {% for v in violations %}
                <tr>
                    <td>{{ v.file_basename }}</td>
                    <td>{{ v.line }}</td>
                    <td><strong>{{ v.rule_id }}</strong></td>
                    <td>{{ v.description }}</td>
                    <td>
                        {% if v.false_positive %}
                        <span class="badge fp">False Positive</span>
                        {% else %}
                        <span class="badge {{ v.severity.lower() }}">{{ v.severity }}</span>
                        {% endif %}
                    </td>
                </tr>
                {% endfor %}
            </tbody>
        </table>

        <div class="section-title">정밀 분석 및 수정안 상세</div>
        <div class="details-wrapper">
            {% for v in violations if not v.false_positive %}
            <div class="detail-item">
                <div class="detail-header">
                    <span class="detail-title">{{ v.file_basename }} - Line {{ v.line }} ({{ v.rule_id }})</span>
                    <span class="badge {{ v.severity.lower() }}">{{ v.severity }}</span>
                </div>
                <div><strong>위반 내용:</strong> {{ v.description }}</div>
                {% if v.taint_flow %}
                <div class="taint-flow-box">
                    <strong>🔎 데이터 흐름 추적 (Taint Flow, source→sink):</strong><br>
                    {{ v.taint_flow }}
                </div>
                {% endif %}
                {% if v.cross_standard and v.cross_standard|length > 1 %}
                <div style="margin-top:0.5rem;font-size:0.85rem;">
                    <strong>🔗 교차 표준 (동일 위반):</strong>
                    {% for c in v.cross_standard %}<span class="badge">{{ c.standard }} {{ c.rule_id }}</span> {% endfor %}
                </div>
                {% endif %}
                {% if v.rule_detail %}
                <div class="rule-detail-box">
                    <strong>📘 표준 근거 및 예제:</strong><br>
                    {{ v.rule_detail }}
                </div>
                {% endif %}

                <div class="code-grid">
                    <div>
                        <div class="code-label">기존 코드 (Original)</div>
                        <div class="code-block original">{{ v.original_code }}</div>
                    </div>
                    <div>
                        <div class="code-label">수정 제안 (Suggested Fix)</div>
                        <div class="code-block suggested">{{ v.suggested_fix }}</div>
                    </div>
                </div>
                
                <div class="rationale-box">
                    <strong>수정 근거 (Rationale):</strong><br>
                    {{ v.rationale }}
                </div>
            </div>
            {% endfor %}
        </div>
    </div>
</body>
</html>
"""

def _count_by(items, attr):
    out = {}
    for it in items:
        k = getattr(it, attr, "") or "unknown"
        out[k] = out.get(k, 0) + 1
    return out


def _serializable_baseline(bdiff):
    """Drop the non-JSON MisraViolation objects from a baseline diff."""
    if not bdiff:
        return {}
    out = {k: v for k, v in bdiff.items() if k != "new_violations"}
    out["new_violations"] = [
        {"rule_id": v.rule_id, "file": os.path.basename(v.file), "line": v.line,
         "description": v.description}
        for v in bdiff.get("new_violations", [])
    ]
    return out


def report_generator_node(state: MisraState) -> MisraState:
    """
    Generates JSON and HTML reports from the refined MISRA violations list.
    Saves results in reports/misra/.
    """
    violations = state.get("misra_violations", [])
    source_path = state.get("source_path", "")
    target_standard = state.get("target_standard", "both")
    
    # Exclude or include false positives based on statistics
    true_violations = [v for v in violations if not v.false_positive]
    
    mandatory_count = sum(1 for v in true_violations if v.severity.lower() == "mandatory")
    required_count = sum(1 for v in true_violations if v.severity.lower() == "required")
    advisory_count = sum(1 for v in true_violations if v.severity.lower() == "advisory")
    fp_count = sum(1 for v in violations if v.false_positive)
    
    # Security (CWE) breakdown across the hybrid engines.
    security_viol = [v for v in true_violations if v.finding_type == "security" or v.cwe]
    top25_count = sum(1 for v in security_viol if cwe_catalog.is_top25(v.cwe))
    taint_count = sum(1 for v in true_violations if v.engine in ("semgrep-taint", "taint"))
    interproc_taint_count = sum(1 for v in true_violations if v.taint_flow)
    ctu_count = sum(1 for v in true_violations if v.engine == "codechecker-ctu")
    security_summary = {
        "security_total": len(security_viol),
        "cwe_top25": top25_count,
        "taint_findings": taint_count,
        "interproc_taint_findings": interproc_taint_count,
        "ctu_findings": ctu_count,
        "by_engine": _count_by(true_violations, "engine"),
    }
    state["security_summary"] = security_summary

    summary = {
        "total_files": len(state.get("source_files", [])),
        "total_violations": len(true_violations),
        "mandatory_count": mandatory_count,
        "required_count": required_count,
        "advisory_count": advisory_count,
        "false_positives_count": fp_count,
        "security_count": len(security_viol),
        "cwe_top25_count": top25_count,
        "verified_count": sum(1 for v in true_violations if v.verified),
    }

    # Baseline diff: classify findings as new/existing vs a saved baseline.
    baseline_name = state.get("baseline_name")
    if baseline_name:
        try:
            bdiff = baseline_mod.diff_against_baseline(baseline_name, true_violations)
            state["baseline_diff"] = bdiff
            summary["new_violations_count"] = bdiff["new_count"]
        except Exception as e:
            logger.error(f"Baseline diff failed: {e}")

    state["summary"] = summary
    
    timestamp = time.strftime("%Y%m%d_%H%M%S")
    report_name = f"{timestamp}_misra_report"
    
    json_path = os.path.join(settings.REPORTS_DIR, "misra", f"{report_name}.json")
    html_path = os.path.join(settings.REPORTS_DIR, "misra", f"{report_name}.html")
    
    # Prepare serializable violations data
    serializable_violations = []
    for v in violations:
        v_dict = v.model_dump()
        v_dict["file_basename"] = os.path.basename(v.file)
        serializable_violations.append(v_dict)

    # Save JSON Report
    report_data = {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "source_path": source_path,
        "target_standard": target_standard,
        "summary": summary,
        "security_summary": state.get("security_summary", {}),
        "engine_health": state.get("engine_health", {}),
        "baseline_diff": _serializable_baseline(state.get("baseline_diff", {})),
        "codechecker_used": state.get("codechecker_used", False),
        "violations": serializable_violations
    }
    
    try:
        with open(json_path, "w", encoding="utf-8") as jf:
            json.dump(report_data, jf, indent=2, ensure_ascii=False)
        logger.info(f"Saved MISRA JSON report to {json_path}")
    except Exception as e:
        logger.error(f"Failed to write MISRA JSON report: {e}")

    # Render and Save HTML Report
    try:
        template = Template(MISRA_HTML_TEMPLATE)
        rendered_html = template.render(
            timestamp=report_data["timestamp"],
            source_path=source_path,
            target_standard=target_standard,
            summary=summary,
            violations=serializable_violations
        )
        
        with open(html_path, "w", encoding="utf-8") as hf:
            hf.write(rendered_html)
        logger.info(f"Saved MISRA HTML report to {html_path}")
    except Exception as e:
        logger.error(f"Failed to write MISRA HTML report: {e}")

    state["report_path"] = html_path

    # Export SARIF 2.1.0 (GitHub/GitLab code-scanning interchange format).
    try:
        sarif_path = sarif_mod.export_sarif(
            violations, out_path=os.path.join(settings.REPORTS_DIR, "misra", f"{report_name}.sarif"))
        state["sarif_path"] = sarif_path
    except Exception as e:
        logger.error(f"SARIF export failed: {e}")

    # Record run into persistent history DB for trend tracking
    record_misra_run(
        summary=summary,
        source_path=source_path,
        target_standard=target_standard,
        report_path=html_path,
    )
    return state
