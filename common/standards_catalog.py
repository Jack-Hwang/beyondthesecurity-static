"""
Multi-standard coding-rule catalog (MISRA C:2012, MISRA C++:2023, AUTOSAR C++14).

All three share one `*_analyzer.json` schema (id, detection_strategy, pattern_hints,
existing_tool_mappings, minimal_examples, rationale, ...). This registry
auto-discovers whatever analyzer datasets are present in a directory and exposes a
uniform API used by the lexical detector, the AST-lite heuristics, the tool-finding
remapper, and the report/SARIF layers.

Grounding principle: every rule ID we ever emit comes from a real loaded rule —
no invented IDs (a hard requirement from the integration guide).
"""
import os
import re
import json
import glob
import logging
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("StandardsCatalog")

# When one construct violates several standards, which is named the "primary".
# MISRA C++:2023 (newest C++) > AUTOSAR C++14 > MISRA C:2012. Shared by the
# AST-lite and lexical cross-standard mergers so both order identically.
STD_PRIORITY = {"misra_cpp_2023": 0, "autosar_cpp14": 1, "misra_c_2012": 2}

# dataset key (from <key>_analyzer.json) -> metadata
_STANDARD_META = {
    "misra_c_2012":  {"display": "MISRA C:2012",   "lang": "c",   "sarif": "MISRA-C-2012"},
    "misra_cpp_2023": {"display": "MISRA C++:2023", "lang": "cpp", "sarif": "MISRA-CPP-2023"},
    "autosar_cpp14": {"display": "AUTOSAR C++14",   "lang": "cpp", "sarif": "AUTOSAR"},
}


_XREF_RE = re.compile(r"\.?\s*see\s+misra\s+c\+\+\s+2008.*$", re.IGNORECASE)


def _norm_title(title: str) -> str:
    """Lowercased title with the AUTOSAR M-rule cross-ref tail removed."""
    return _XREF_RE.sub("", title).lower().strip()


def language_of(ext: str) -> str:
    ext = ext.lower()
    if ext in (".c",):
        return "c"
    if ext in (".cpp", ".cc", ".cxx", ".c++", ".hpp", ".hh", ".hxx", ".ipp"):
        return "cpp"
    if ext in (".h",):
        return "both"          # ambiguous C/C++ header
    return "unknown"


class StandardCatalog:
    """One coding standard's analyzer dataset."""

    def __init__(self, key: str, path: str):
        self.key = key
        self.path = path
        meta = _STANDARD_META.get(key, {"display": key, "lang": "cpp", "sarif": key.upper()})
        self.display = meta["display"]
        self.lang = meta["lang"]
        self.sarif_prefix = meta["sarif"]
        self._by_id: Dict[str, Dict[str, Any]] = {}
        self._lexical: List[Dict[str, Any]] = []
        self._checker_to_rules: Dict[str, List[str]] = {}
        self._load()

    def _load(self):
        try:
            with open(self.path, encoding="utf-8") as f:
                doc = json.load(f)
        except Exception as e:
            logger.error("Failed to load %s: %s", self.path, e)
            return
        rules = doc.get("rules", doc) if isinstance(doc, dict) else doc
        for r in rules:
            rid = r.get("id")
            if not rid:
                continue
            self._by_id[rid] = r
            if r.get("detection_strategy") in ("lexical", "preprocessor") and r.get("pattern_hints"):
                self._lexical.append(r)
            for _tool, checkers in (r.get("existing_tool_mappings") or {}).items():
                for check in checkers or []:
                    self._checker_to_rules.setdefault(check, []).append(rid)
        logger.info("%s: %d rules (%d lexical, %d checker maps).",
                    self.display, len(self._by_id), len(self._lexical),
                    len(self._checker_to_rules))

    # -- accessors --
    def rule(self, rid: str) -> Optional[Dict[str, Any]]:
        return self._by_id.get(rid)

    def lexical_rules(self) -> List[Dict[str, Any]]:
        return self._lexical

    def rules_for_checker(self, checker: str) -> List[str]:
        return self._checker_to_rules.get(checker, [])

    def find_by_title(self, *keywords: str) -> List[str]:
        """Rule IDs whose (normalized) title contains ALL given keywords. Used by
        the AST-lite heuristics to auto-map a signature to real rule IDs. The
        AUTOSAR M-rule cross-reference tail ('. See MISRA C++ 2008 [n]') is stripped
        first so a keyword only matches the rule's actual subject, not the note."""
        kws = [k.lower() for k in keywords]
        out = []
        for rid, r in self._by_id.items():
            title = _norm_title(r.get("title") or "")
            if all(k in title for k in kws):
                out.append(rid)
        return out

    def category(self, rid: str) -> str:
        r = self._by_id.get(rid) or {}
        return r.get("category") or r.get("classification") or "Required"

    def severity(self, rid: str) -> str:
        cat = self.category(rid).lower()
        if cat in ("mandatory",):
            return "Mandatory"
        if cat in ("required",):
            return "Required"
        if cat in ("advisory",):
            return "Advisory"
        return "Required"

    def enrich_text(self, rid: str) -> Optional[str]:
        r = self._by_id.get(rid)
        if not r:
            return None
        ex = r.get("minimal_examples", {}) or {}
        parts = [f"[{self.display} {rid}] {r.get('title', '')}",
                 f"Category: {self.category(rid)}  |  Strategy: {r.get('detection_strategy', '')}"]
        if r.get("rationale"):
            parts.append(f"Rationale: {r['rationale']}")
        if ex.get("non_compliant"):
            parts.append(f"Non-compliant: {ex['non_compliant']}")
        if ex.get("compliant"):
            parts.append(f"Compliant: {ex['compliant']}")
        return "\n".join(parts)

    def sarif_rule_id(self, rid: str) -> str:
        # MISRA "Rule 8.2.5" -> MISRA-CPP-2023-Rule-8.2.5 ; AUTOSAR "A5-2-4" -> AUTOSAR-A5-2-4
        token = rid.replace(" ", "-")
        return f"{self.sarif_prefix}-{token}"


class StandardsRegistry:
    def __init__(self, directory: str):
        self.directory = directory
        self._catalogs: Dict[str, StandardCatalog] = {}
        self._load()

    def _load(self):
        if not self.directory or not os.path.isdir(self.directory):
            logger.info("Standards dir not found (%s); catalogs disabled.", self.directory)
            return
        # Recursive so datasets split across subfolders (e.g. misramd/part1) all load.
        for path in sorted(glob.glob(os.path.join(self.directory, "**", "*_analyzer.json"),
                                     recursive=True)):
            stem = os.path.basename(path)[:-len("_analyzer.json")]
            if stem in _STANDARD_META and stem not in self._catalogs:
                self._catalogs[stem] = StandardCatalog(stem, path)
        logger.info("Standards registry: loaded %s.",
                    ", ".join(self._catalogs) or "(none)")

    def available(self) -> bool:
        return bool(self._catalogs)

    def catalogs(self) -> Dict[str, StandardCatalog]:
        return self._catalogs

    def get(self, key: str) -> Optional[StandardCatalog]:
        return self._catalogs.get(key)

    def for_language(self, lang: str) -> List[StandardCatalog]:
        """Catalogs that apply to a file language ('c' | 'cpp' | 'both')."""
        out = []
        for cat in self._catalogs.values():
            if lang == "both" or cat.lang == lang or (lang == "cpp" and cat.lang == "cpp") \
                    or (lang == "c" and cat.lang == "c"):
                out.append(cat)
        return out

    def rules_for_checker(self, checker: str) -> List[Tuple[str, str]]:
        """(standard_display, rule_id) pairs a clang-tidy/cppcheck checker maps to."""
        out = []
        for cat in self._catalogs.values():
            for rid in cat.rules_for_checker(checker):
                out.append((cat, rid))
        return out


_INSTANCE: Optional[StandardsRegistry] = None


def get_registry(directory: str) -> StandardsRegistry:
    global _INSTANCE
    if _INSTANCE is None or _INSTANCE.directory != directory:
        _INSTANCE = StandardsRegistry(directory)
    return _INSTANCE
