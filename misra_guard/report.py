"""
Reusable SAST report builder — decoupled from the LangGraph pipeline.

`report_generator_node` renders the same HTML but is bound to graph state, history
and baseline side effects. This module exposes the pure render/summarize functions so
an HTTP endpoint (or a test) can turn a plain violations list into a self-contained
HTML report + a summary, reusing the SAME Jinja2 template so the on-demand export and
the pipeline report look identical. SARIF is produced separately via common.sarif.
"""
import os
import time
from typing import Any, Dict, List, Tuple

from jinja2 import Template

from misra_guard.agent.nodes.report_generator import MISRA_HTML_TEMPLATE

_TEMPLATE = Template(MISRA_HTML_TEMPLATE)


def _fp(v: Any) -> bool:
    return bool(getattr(v, "false_positive", False) if not isinstance(v, dict)
               else v.get("false_positive", False))


def _sev(v: Any) -> str:
    s = getattr(v, "severity", "") if not isinstance(v, dict) else v.get("severity", "")
    return (s or "").lower()


def summarize(violations: List[Any], total_files: int = 1) -> Dict[str, Any]:
    """Counts a report header needs — true (non-FP) violations broken out by severity."""
    true_v = [v for v in violations if not _fp(v)]
    return {
        "total_files": total_files,
        "total_violations": len(true_v),
        "mandatory_count": sum(1 for v in true_v if _sev(v) == "mandatory"),
        "required_count": sum(1 for v in true_v if _sev(v) == "required"),
        "advisory_count": sum(1 for v in true_v if _sev(v) == "advisory"),
        "false_positives_count": sum(1 for v in violations if _fp(v)),
    }


def _as_dict(v: Any) -> Dict[str, Any]:
    d = v.model_dump() if hasattr(v, "model_dump") else dict(v)
    d["file_basename"] = os.path.basename(d.get("file", "") or "")
    return d


def render_html(violations: List[Any], source_path: str = "",
                target_standard: str = "both", total_files: int = 1) -> Tuple[str, Dict[str, Any]]:
    """Render the self-contained MISRA HTML report. Returns (html, summary)."""
    rows = [_as_dict(v) for v in violations]
    summary = summarize(violations, total_files=total_files)
    html = _TEMPLATE.render(
        timestamp=time.strftime("%Y-%m-%d %H:%M:%S"),
        source_path=source_path or "(inline)",
        target_standard=target_standard,
        summary=summary,
        violations=rows,
    )
    return html, summary
