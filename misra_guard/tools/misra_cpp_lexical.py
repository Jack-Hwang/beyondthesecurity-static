"""
MISRA C++:2023 lexical / preprocessor rule detector.

Per the integration guide (step 2), the lexical and preprocessor rules carry
regex `pattern_hints` and can be detected directly — no Clang toolchain required.
This runner loads those rules from the catalog and applies them to C++ source,
emitting findings tagged with the precise MISRA C++:2023 rule ID plus the official
rationale/examples, in the same finding shape the other runners use.

Context handling (to keep precision high):
  - Rules ABOUT comments (e.g. 5.7.1 "/* within a comment") and trigraph rules run
    against the RAW source — the offending text lives in comments by definition.
  - Numeric-literal rules (octal constants, literal suffixes) run against source
    with string literals and comments stripped, so "0777" inside a string/comment
    is not falsely flagged.
"""
import os
import re
import logging
from typing import List, Dict, Any

from config import settings
from misra_guard import misra_cpp_catalog

logger = logging.getLogger("MisraCppLexical")

_CPP_EXTS = (".cpp", ".cc", ".cxx", ".c++", ".hpp", ".hh", ".hxx", ".h", ".ipp")

_SEVERITY = {"mandatory": "Mandatory", "required": "Required", "advisory": "Advisory"}

# A few extracted pattern_hints over-match on pure-lexical grounds and would flag
# COMPLIANT code (a false positive is worse than a miss for a compliance tool).
# We override those with precise regex targeting the rule's actual violation form.
# Rule 5.13.6: the raw pattern `[0-9]+[uU]?[lL][lL]?` matches compliant `5LL`/`100L`
# too; the rule targets the ambiguous lowercase `ll` (e.g. `5ll`), so restrict to it.
_PATTERN_OVERRIDES = {
    "Rule 5.13.6": [r"\b[0-9]+[uU]?ll\b"],
}


def _clean_lines(raw_lines: List[str]) -> List[str]:
    """Strip //, /* */ comments and blank string/char-literal contents, preserving
    line count so line numbers stay correct."""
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


class MisraCppLexicalRunner:
    def __init__(self):
        self.catalog = misra_cpp_catalog.get_catalog()
        # Precompile (rule, wants_raw, [compiled patterns]).
        self._compiled = []
        for rule in self.catalog.lexical_rules():
            raw_patterns = _PATTERN_OVERRIDES.get(rule.get("id")) or rule.get("pattern_hints") or []
            pats = []
            for p in raw_patterns:
                try:
                    pats.append(re.compile(p))
                except re.error as e:
                    logger.warning("Skipping bad pattern for %s: %s", rule.get("id"), e)
            if pats:
                self._compiled.append((rule, _wants_raw(rule), pats))

    def run(self, filepath: str) -> List[Dict[str, Any]]:
        if not settings.ENABLE_MISRA_CPP_LEXICAL or not self._compiled:
            return []
        if not filepath.lower().endswith(_CPP_EXTS):
            return []
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                raw_lines = f.readlines()
        except Exception:
            return []
        cleaned = _clean_lines(raw_lines)
        raw = [ln.rstrip("\n") for ln in raw_lines]

        findings: List[Dict[str, Any]] = []
        seen = set()  # (line, rule_id)
        for rule, wants_raw, patterns in self._compiled:
            rid = rule["id"]
            lines = raw if wants_raw else cleaned
            for idx, text in enumerate(lines, 1):
                if not text:
                    continue
                if any(p.search(text) for p in patterns):
                    if (idx, rid) in seen:
                        continue
                    seen.add((idx, rid))
                    findings.append({
                        "file": filepath,
                        "line": idx,
                        "rule_id": rid,
                        "description": rule.get("title", rid),
                        "severity": _SEVERITY.get(str(rule.get("category", "")).lower(), "Required"),
                        "engine": "misra-cpp-lexical",
                        "finding_type": "misra",
                        "cwe": None,
                        "misra_cpp_detail": self.catalog.enrich_text(rid),
                    })
        if findings:
            logger.info("misra-cpp-lexical: %d finding(s) in %s.",
                        len(findings), os.path.basename(filepath))
        return findings
