"""
Multi-standard lexical / preprocessor rule detector.

Runs the regex `pattern_hints` from every applicable coding standard (MISRA C:2012
for C, MISRA C++:2023 + AUTOSAR C++14 for C++) directly on source — the low-cost
"immediately implementable" tier from the integration guide, needing no Clang.
Findings carry the precise standard + rule ID and the official rationale/examples.

Context handling mirrors the standard's intent: comment/trigraph rules run on raw
source; numeric-literal rules run on source with strings/comments stripped so a
literal inside a string is not falsely flagged.
"""
import os
import re
import logging
from typing import List, Dict, Any

from config import settings
from common import standards_catalog

logger = logging.getLogger("StandardsLexical")

# Extracted pattern_hints that over-match compliant code — replaced with precise
# regex. Keyed (standard_key, rule_id). E.g. MISRA C++ 5.13.6 / AUTOSAR M2-13-4
# both flag compliant uppercase LL; restrict to the lowercase form they target.
_PATTERN_OVERRIDES = {
    ("misra_cpp_2023", "Rule 5.13.6"): [r"\b[0-9]+[uU]?ll\b"],
    ("autosar_cpp14", "M2-13-4"): [r"\b[0-9]+[uU]?ll\b"],
}


def _include_order_lines(raw: List[str], cleaned: List[str]) -> List[int]:
    """MISRA C 20.1: an #include is a violation only if PRECEDED by real code
    (not just other preprocessor directives / comments). The raw pattern flags
    every include; this positional check is what the rule actually means."""
    hits, seen_code = [], False
    for i, code in enumerate(cleaned):
        stripped = code.strip()
        is_include = bool(re.match(r"\s*#\s*include\b", raw[i]))
        if is_include:
            if seen_code:
                hits.append(i + 1)
            continue
        if stripped and not stripped.startswith("#"):
            seen_code = True
    return hits


# (standard_key, rule_id) -> handler(raw_lines, cleaned_lines) -> [line numbers].
# For rules whose correct detection needs positional context the regex lacks.
_SPECIAL_HANDLERS = {
    ("misra_c_2012", "Rule 20.1"): _include_order_lines,
}

# Lexical constructs that several standards prohibit identically. When 2+ of them
# flag the SAME line, their findings are merged into one cross-standard result
# (guide §12) — mirroring the AST-lite merger — instead of duplicate rows. Each
# group resolves to the real rule IDs by title keywords (no invented IDs); rules
# with empty titles (some AUTOSAR M2-13-x) simply won't join a group and stay
# standalone, which is honest rather than fabricated equivalence.
_MERGE_GROUPS = [
    {"key": "trigraph", "title_any": [("trigraph",)]},
    {"key": "comment_seq", "title_any": [("character sequence", "comment")]},
    {"key": "undef", "title_any": [("#undef",)]},
    {"key": "octal_const", "title_any": [("octal", "not be used")]},
]


def _clean_lines(raw_lines: List[str]) -> List[str]:
    out: List[str] = []
    in_block = False
    for raw in raw_lines:
        code = raw.rstrip("\n")
        if in_block:
            end = code.find("*/")
            if end == -1:
                out.append("")
                continue
            code = code[end + 2:]
            in_block = False
        code = re.sub(r"/\*.*?\*/", "", code)
        if "/*" in code:
            code = code[:code.find("/*")]
            in_block = True
        code = code.split("//", 1)[0]
        code = re.sub(r'"(?:[^"\\]|\\.)*"', '""', code)
        code = re.sub(r"'(?:[^'\\]|\\.)*'", "''", code)
        out.append(code)
    return out


def _wants_raw(rule: Dict[str, Any]) -> bool:
    title = (rule.get("title") or "").lower()
    pats = rule.get("pattern_hints") or []
    if "comment" in title or "trigraph" in title:
        return True
    if any(("/\\*" in p) or ("\\*/" in p) or ("\\?\\?" in p) for p in pats):
        return True
    return False


class StandardsLexicalRunner:
    def __init__(self):
        self.registry = standards_catalog.get_registry(settings.STANDARDS_DIR)
        # per catalog: list of (rule, wants_raw, [compiled patterns])
        self._compiled: Dict[str, List] = {}
        for key, cat in self.registry.catalogs().items():
            entries = []
            for rule in cat.lexical_rules():
                raw_pats = _PATTERN_OVERRIDES.get((key, rule.get("id"))) or rule.get("pattern_hints") or []
                pats = []
                for p in raw_pats:
                    try:
                        pats.append(re.compile(p))
                    except re.error as e:
                        logger.warning("Bad pattern %s/%s: %s", key, rule.get("id"), e)
                if pats:
                    entries.append((rule, _wants_raw(rule), pats))
            self._compiled[key] = entries

        # Resolve merge groups to real (cat_key, rule_id) -> group_key once.
        self._rule_group: Dict[tuple, str] = {}
        for g in _MERGE_GROUPS:
            for key, cat in self.registry.catalogs().items():
                for kws in g["title_any"]:
                    for rid in cat.find_by_title(*kws):
                        self._rule_group[(key, rid)] = g["key"]

    def _merge_cross_standard(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Collapse same-line findings that belong to the same construct group
        across >=2 standards into one cross-standard finding (guide §12)."""
        # Bucket groupable findings by (line, group_key); keep the rest as-is.
        buckets: Dict[tuple, List[Dict[str, Any]]] = {}
        passthrough: List[Dict[str, Any]] = []
        for f in findings:
            gk = self._rule_group.get((f["_cat_key"], f["rule_id"]))
            if gk is None:
                passthrough.append(f)
            else:
                buckets.setdefault((f["line"], gk), []).append(f)

        merged: List[Dict[str, Any]] = []
        for group in buckets.values():
            distinct = {f["standard"] for f in group}
            if len(distinct) < 2:
                merged.extend(group)      # only one standard here — no merge
                continue
            group.sort(key=lambda f: standards_catalog.STD_PRIORITY.get(f["_cat_key"], 9))
            primary = dict(group[0])
            cross = [{"standard": f["standard"], "rule_id": f["rule_id"]} for f in group]
            others = ", ".join(f"{f['standard']} {f['rule_id']}" for f in group[1:])
            primary["description"] = f"{primary['description']}  [also: {others}]"
            primary["cross_standard"] = cross
            merged.append(primary)
        out = passthrough + merged
        for f in out:
            f.pop("_cat_key", None)
        return out

    def run(self, filepath: str) -> List[Dict[str, Any]]:
        if not settings.ENABLE_MISRA_CPP_LEXICAL or not self.registry.available():
            return []
        lang = standards_catalog.language_of(os.path.splitext(filepath)[1])
        cats = self.registry.for_language(lang)
        if not cats:
            return []
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                raw_lines = f.readlines()
        except Exception:
            return []
        cleaned = _clean_lines(raw_lines)
        raw = [ln.rstrip("\n") for ln in raw_lines]

        findings: List[Dict[str, Any]] = []
        seen = set()
        for cat in cats:
            for rule, wants_raw, patterns in self._compiled.get(cat.key, []):
                rid = rule["id"]
                # Context-sensitive rules use a dedicated handler, not the raw regex.
                handler = _SPECIAL_HANDLERS.get((cat.key, rid))
                if handler:
                    hit_lines = handler(raw, cleaned)
                else:
                    lines = raw if wants_raw else cleaned
                    hit_lines = [i for i, text in enumerate(lines, 1)
                                 if text and any(p.search(text) for p in patterns)]
                for idx in hit_lines:
                        key = (idx, cat.key, rid)
                        if key in seen:
                            continue
                        seen.add(key)
                        findings.append({
                            "file": filepath, "line": idx, "rule_id": rid,
                            "description": rule.get("title", rid),
                            "severity": cat.severity(rid),
                            "engine": "std-lexical",
                            "finding_type": "misra",
                            "cwe": None,
                            "standard": cat.display,
                            "misra_cpp_detail": cat.enrich_text(rid),
                            "_cat_key": cat.key,   # internal: used by the merger
                        })
        findings = self._merge_cross_standard(findings)
        if findings:
            logger.info("std-lexical: %d finding(s) in %s.",
                        len(findings), os.path.basename(filepath))
        return findings
