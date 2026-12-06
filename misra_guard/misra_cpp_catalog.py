"""
MISRA C++:2023 rule catalog — loads the extracted analyzer dataset and exposes it
for (1) mapping generic tool findings to precise MISRA C++ rule IDs, (2) enriching
findings with official rationale + compliant/non-compliant examples, and (3)
driving the built-in lexical/preprocessor pattern detector.

The dataset (misramd/misra_cpp_2023_analyzer.json) holds 179 rules, each with a
detection_strategy, existing_tool_mappings (clang-tidy/cppcheck checker names),
pattern_hints (regex for lexical/preprocessor rules), category, rationale and
minimal_examples. Per the integration guide, this JSON supplies context on top of
real analyzers — it is not itself a detector, except for the lexical rules whose
regex we run directly.

Loaded once (singleton) and safe when the file is absent (returns empty catalog).
"""
import os
import json
import logging
from typing import Any, Dict, List, Optional

from config import settings

logger = logging.getLogger("MisraCppCatalog")


class MisraCppCatalog:
    def __init__(self, path: str):
        self.path = path
        self._by_id: Dict[str, Dict[str, Any]] = {}
        self._checker_to_rules: Dict[str, List[str]] = {}
        self._lexical_rules: List[Dict[str, Any]] = []
        self._load()

    def _load(self):
        if not self.path or not os.path.exists(self.path):
            logger.info("MISRA C++ catalog not found (%s); enrichment disabled.", self.path)
            return
        try:
            with open(self.path, encoding="utf-8") as f:
                doc = json.load(f)
        except Exception as e:
            logger.error("Failed to load MISRA C++ catalog: %s", e)
            return
        rules = doc.get("rules", doc) if isinstance(doc, dict) else doc
        for r in rules:
            rid = r.get("id")
            if not rid:
                continue
            self._by_id[rid] = r
            # Reverse map: tool checker -> MISRA rule IDs (for finding remap).
            for _tool, checkers in (r.get("existing_tool_mappings") or {}).items():
                for check in checkers or []:
                    self._checker_to_rules.setdefault(check, []).append(rid)
            # Directly-runnable lexical/preprocessor rules with regex patterns.
            if r.get("detection_strategy") in ("lexical", "preprocessor") and r.get("pattern_hints"):
                self._lexical_rules.append(r)
        logger.info(
            "MISRA C++:2023 catalog: %d rules, %d checker mappings, %d lexical rules.",
            len(self._by_id), len(self._checker_to_rules), len(self._lexical_rules))

    # -------------------------------------------------------------- accessors
    def available(self) -> bool:
        return bool(self._by_id)

    def rule(self, rule_id: str) -> Optional[Dict[str, Any]]:
        return self._by_id.get(rule_id)

    def lexical_rules(self) -> List[Dict[str, Any]]:
        return self._lexical_rules

    def rules_for_checker(self, checker_id: str) -> List[str]:
        """MISRA C++ rule IDs a clang-tidy/cppcheck checker maps to."""
        return self._checker_to_rules.get(checker_id, [])

    def category(self, rule_id: str) -> str:
        r = self._by_id.get(rule_id)
        return (r or {}).get("category", "Required")

    def enrich_text(self, rule_id: str) -> Optional[str]:
        """A compact rationale + example block to attach to a finding/report."""
        r = self._by_id.get(rule_id)
        if not r:
            return None
        ex = r.get("minimal_examples", {}) or {}
        parts = [f"[{r.get('id')}] {r.get('title', '')}",
                 f"Category: {r.get('category', '')}  |  Strategy: {r.get('detection_strategy', '')}"]
        if r.get("rationale"):
            parts.append(f"Rationale: {r['rationale']}")
        if ex.get("non_compliant"):
            parts.append(f"Non-compliant: {ex['non_compliant']}")
        if ex.get("compliant"):
            parts.append(f"Compliant: {ex['compliant']}")
        return "\n".join(parts)


_INSTANCE: Optional[MisraCppCatalog] = None


def get_catalog(path: Optional[str] = None) -> MisraCppCatalog:
    """Process-wide singleton; defaults to the configured catalog path."""
    global _INSTANCE
    p = path or settings.MISRA_CPP_CATALOG_PATH
    if _INSTANCE is None or _INSTANCE.path != p:
        _INSTANCE = MisraCppCatalog(p)
    return _INSTANCE
