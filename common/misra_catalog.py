"""
MISRA rule-catalog reader — serves the FULL MISRA C:2012 (159 guidelines) and MISRA C++:2023
(179 rules) catalogs to the rule-explorer UI.

The rule ids, titles and categories are factual references. The rationale / amplification /
exception prose and the worked compliant/non-compliant examples are read verbatim from the
locally-stored analyzer catalogs (extracted from the user's LICENSED copies of the standards
for internal use) -- this module does not invent any standard text; it only reads and shapes
what is on disk. If a catalog file is absent it reports that honestly rather than fabricating
rules.

Pure and cached: `list_rules(std)` returns lightweight index rows; `get_rule(std, id)` returns
the full detail for one guideline.
"""
import json
import os
from functools import lru_cache
from typing import Any, Dict, List, Optional

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# standard key -> catalog file (analyzer view carries rationale + examples)
_SOURCES = {
    "c": os.path.join(_ROOT, "misramd", "misra_c_2012_analyzer.json"),
    "cpp": os.path.join(_ROOT, "misramd", "part1", "misra_cpp_2023_analyzer.json"),
    "autosar": os.path.join(_ROOT, "misramd", "autosar_cpp14_analyzer.json"),
    "c2025": os.path.join(_ROOT, "misramd", "misra_c_2025_catalog.json"),
}
_STANDARD_NAME = {"c": "MISRA C:2012", "cpp": "MISRA C++:2023", "autosar": "AUTOSAR C++14",
                  "c2025": "MISRA C:2025"}


def _normalize_c2025(data: Dict[str, Any]) -> Dict[str, Any]:
    """The MISRA C:2025 catalog carries the OFFICIAL rule text (title / rationale /
    amplification / exception / examples / see-also) extracted verbatim from the
    company-licensed MISRA C:2025 PDF, PLUS the team's own authored educational
    examples (summary / good_example / bad_example / automotive_example) matched by
    rule id. Map each entry onto the common rule shape without altering any text."""
    rules = []
    for e in data.get("entries", []) or []:
        good, bad = e.get("good_example") or "", e.get("bad_example") or ""
        official_ex = e.get("official_examples") or []
        rules.append({
            "id": e.get("id"),
            # official rule statement is the canonical title; fall back to authored summary
            "title": e.get("official_title") or e.get("summary") or "",
            "category": e.get("category") or "Required",
            "kind": "Dir" if e.get("type") == "directive" else "Rule",
            # ---- official normative text (licensed MISRA C:2025) ----
            "rationale": e.get("rationale") or "",
            "amplification": e.get("amplification") or "",
            "exception": e.get("exception") or "",
            "see_also": e.get("see_also") or [],
            "applies_to": e.get("applies_to") or "",
            "analysis": e.get("analysis") or "",
            # ---- authored educational content ----
            "summary": e.get("summary") or "",
            "note": e.get("note") or "",
            "minimal_examples": {"compliant": good, "non_compliant": bad},
            "full_examples": [{"code_blocks": official_ex}] if official_ex else [],
            "has_compliant_examples": bool(good),
            "has_non_compliant_examples": bool(bad or official_ex),
            "decidable": e.get("decidable"),
            "analysis_scope": e.get("analysis") or e.get("scope") or "",
            "amendment_source": e.get("amendment_source") or "",
            "automotive_example": e.get("automotive_example"),
            "chapter": e.get("chapter") or "",
        })
    return {"metadata": data.get("metadata", {}), "rules": rules}


def available_standards() -> List[Dict[str, Any]]:
    out = []
    for key, path in _SOURCES.items():
        out.append({"key": key, "standard": _STANDARD_NAME[key],
                    "available": os.path.isfile(path)})
    return out


@lru_cache(maxsize=4)
def _load(std: str) -> Dict[str, Any]:
    path = _SOURCES.get(std)
    if not path or not os.path.isfile(path):
        return {"metadata": {}, "rules": [], "_error": f"catalog file not found for '{std}'"}
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if std == "c2025":
        return _normalize_c2025(data)
    return data


def _category(rule: Dict[str, Any], std: str) -> str:
    """The severity-like label shown per rule. MISRA: `category` (Required/Advisory/Mandatory).
    AUTOSAR: `classification` (required/advisory) — its `category` is implementation/design."""
    if std == "autosar":
        return str(rule.get("classification") or "required").title()
    return rule.get("category") or "Required"


def _is_directive(rule: Dict[str, Any]) -> bool:
    return (rule.get("kind") in ("directive", "Dir")
            or (rule.get("detection_strategy") or "").lower() == "directive")


def _detectable(rule: Dict[str, Any]) -> bool:
    """Best-effort: does OUR pipeline (or a mapped tool) claim to detect this guideline?
    Honest heuristic from the analyzer metadata -- directives / 'impractical' aren't."""
    strat = (rule.get("detection_strategy") or "").lower()
    cx = (rule.get("detection_complexity") or "").lower()
    # directives are process/documentation guidelines -- not statically detectable
    if _is_directive(rule):
        return False
    if cx in ("impractical",):
        return False
    # MISRA C:2025 catalog carries a `decidable` flag instead of a strategy string.
    if "decidable" in rule:
        return str(rule.get("decidable")).lower().startswith("decidable")
    return bool(rule.get("existing_tool_mappings")) or strat in (
        "lexical", "preprocessor", "syntactic_ast", "type_aware_ast", "control_or_data_flow")


def metadata(std: str) -> Dict[str, Any]:
    data = _load(std)
    md = dict(data.get("metadata", {}) or {})
    rules = data.get("rules", []) or []
    md["standard"] = _STANDARD_NAME.get(std, std)
    md["loaded_rules"] = len(rules)
    md["with_examples"] = sum(1 for r in rules
                              if r.get("has_compliant_examples") or r.get("has_non_compliant_examples"))
    if data.get("_error"):
        md["error"] = data["_error"]
    return md


def list_rules(std: str) -> List[Dict[str, Any]]:
    rules = _load(std).get("rules", []) or []
    out = []
    for r in rules:
        out.append({
            "id": r.get("id"),
            "title": r.get("title"),
            "category": _category(r, std),
            "kind": "Dir" if _is_directive(r) else (r.get("kind") or "Rule"),
            "has_examples": bool(r.get("has_compliant_examples") or r.get("has_non_compliant_examples")),
            "detectable": _detectable(r),
        })
    return out


def _examples(rule: Dict[str, Any]) -> Dict[str, Any]:
    mini = rule.get("minimal_examples") or {}
    ex = {"compliant": mini.get("compliant") or "", "non_compliant": mini.get("non_compliant") or ""}
    # full example code blocks (verbatim from the licensed document), if present
    blocks = []
    for fe in (rule.get("full_examples") or []):
        for cb in (fe.get("code_blocks") or []):
            code = cb if isinstance(cb, str) else (cb.get("code") if isinstance(cb, dict) else None)
            if code:
                blocks.append(code)
    ex["full_blocks"] = blocks
    return ex


def get_rule(std: str, rule_id: str) -> Optional[Dict[str, Any]]:
    for r in _load(std).get("rules", []) or []:
        if r.get("id") == rule_id:
            return {
                "id": r.get("id"),
                "title": r.get("title"),
                "category": _category(r, std),
                "kind": "Dir" if _is_directive(r) else (r.get("kind") or "Rule"),
                "standard": _STANDARD_NAME.get(std, std),
                # AUTOSAR extra facets (implementation/design/... + enforcement)
                "autosar_category": r.get("category") if std == "autosar" else None,
                "enforcement": r.get("enforcement") if std == "autosar" else None,
                "rationale": r.get("rationale") or "",
                # AUTOSAR uses `note`; MISRA uses `amplification`
                "amplification": r.get("amplification") or r.get("note") or "",
                "exception": r.get("exception") or "",
                "see_also": r.get("see_also") or [],
                # MISRA C:2025: language versions + decidability, and the team's own note
                "applies_to": r.get("applies_to") or "",
                "analysis": r.get("analysis") or "",
                "summary": r.get("summary") or "",
                "team_note": r.get("note") or "",
                "detection_strategy": r.get("detection_strategy") or "",
                "detection_complexity": r.get("detection_complexity") or "",
                "tool_mappings": r.get("existing_tool_mappings") or [],
                "detectable": _detectable(r),
                "examples": _examples(r),
                # MISRA C:2025 extras (decidability, amendment origin, automotive example)
                "decidable": r.get("decidable"),
                "amendment_source": r.get("amendment_source"),
                "automotive_example": r.get("automotive_example"),
            }
    return None
