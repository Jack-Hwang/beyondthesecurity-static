"""
AST-lite: heuristic detection of high-value syntactic coding-rule violations.

The `syntactic_ast`/`type_aware_ast` rules are formally detected with a Clang
LibTooling AST (the integration guide's step 3). Where no Clang toolchain is
available, a curated subset has textual signatures robust enough for a
regex/heuristic first pass (e.g. `reinterpret_cast`, `goto`, `long double`,
dynamic-memory calls, `register`). This runner detects those and maps each hit to
the REAL rule ID(s) in every loaded standard via the catalog's title lookup —
so one `reinterpret_cast` becomes MISRA C++ 8.2.5 + AUTOSAR A5-2-4 automatically,
with no hard-coded IDs.

It is explicitly a heuristic layer (comment/string-stripped source, word-boundary
matching) — a complement to, not a replacement for, a full AST engine. Rules whose
detection genuinely needs type/flow information are left to Clang / the LLM layer.
"""
import os
import re
import logging
from typing import List, Dict, Any

from config import settings
from common import standards_catalog

logger = logging.getLogger("AstLite")

# Which standard is named as the "primary" when a construct violates several.
_STD_PRIORITY = standards_catalog.STD_PRIORITY

# Each heuristic: a textual signature + the title keyword-sets used to resolve the
# matching rule ID in each standard. `lang`: 'c' | 'cpp' | 'both'. `title_any` is a
# list of keyword tuples; a rule matches if it contains ALL keywords of ANY tuple.
_HEURISTICS = [
    {"key": "reinterpret_cast", "regex": r"\breinterpret_cast\b", "lang": "cpp",
     "desc": "reinterpret_cast used", "title_any": [("reinterpret_cast",)]},
    {"key": "long_double", "regex": r"\blong\s+double\b", "lang": "cpp",
     "desc": "long double type used", "title_any": [("long double",)]},
    {"key": "goto", "regex": r"\bgoto\b", "lang": "both",
     "desc": "goto statement used", "title_any": [("goto", "not be used")]},
    {"key": "register", "regex": r"\bregister\b", "lang": "both",
     "desc": "register storage-class specifier used", "title_any": [("register",)]},
    {"key": "dynamic_memory", "regex": r"\b(?:malloc|calloc|realloc|free)\s*\(", "lang": "both",
     "desc": "C dynamic memory function used",
     "title_any": [("malloc",), ("memory allocation",), ("dynamic memory",)]},
    # Cast to a scalar (non-void) type, or a pointer cast — NOT the idiomatic
    # `(void)expr` discard, which is conventionally allowed and would flood FPs.
    {"key": "c_style_cast",
     "regex": r"\(\s*(?:const\s+|volatile\s+)?(?:unsigned\s+|signed\s+)?"
              r"(?:bool|char|short|int|long|float|double|wchar_t|\w+_t)\s*\**\s*\)\s*[\w(&]"
              r"|\(\s*(?:const\s+)?[A-Za-z_]\w*\s*\*+\s*\)\s*[\w(&]",
     "lang": "cpp", "desc": "C-style cast used", "title_any": [("c-style cast",)]},
    {"key": "using_directive", "regex": r"\busing\s+namespace\b", "lang": "cpp",
     "desc": "using-directive used", "title_any": [("using-directive",), ("using directive",)]},
    {"key": "union", "regex": r"\bunion\b", "lang": "both",
     "desc": "union keyword used", "title_any": [("union", "not be used")]},
    {"key": "setjmp", "regex": r"\b(?:setjmp|longjmp)\b", "lang": "both",
     "desc": "setjmp/longjmp used", "title_any": [("setjmp",)]},
    # Non-placement `new Type` / `delete` — exclude placement new `new (ptr) T`,
    # which A18-5-2 does not prohibit, to keep precision high.
    {"key": "new_delete",
     "regex": r"\bnew\s+(?:const\s+|volatile\s+)?[A-Za-z_][\w:]*"
              r"|\bdelete\b(?:\s*\[\s*\])?\s*[A-Za-z_(]",
     "lang": "cpp", "desc": "non-placement new/delete expression used",
     "title_any": [("non-placement",)]},
]


def _is_mappable(cat, rid: str) -> bool:
    """Exclude directives (the guide treats them as non-automatable process rules).
    Title cross-ref flukes are handled by title normalization in the catalog."""
    return not rid.startswith("Dir")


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


# ── Macro-awareness pass ─────────────────────────────────────────────────────
# `#define NAME(params)` — a FUNCTION-LIKE macro definition (name immediately
# followed by '(' per C 6.10.3). A real codebase routinely wraps every public
# function's RETURN TYPE in one (the DLL-export idiom, e.g. cJSON's
# `#define CJSON_PUBLIC(type) ...` + `CJSON_PUBLIC(const char*)
# cJSON_Version(void);`). To a textual cast matcher the macro invocation's own
# parens — `(const char*)` — are indistinguishable from a C-style cast, so
# every such prototype/definition used to be reported as "C-style cast used".
# Collecting the function-like macro names DEFINED IN THE TRANSLATION UNIT
# (plus the quoted, on-disk headers it includes) and recording the '(' offset
# of each invocation lets a heuristic match be recognised as the macro's own
# parameter/argument syntax and suppressed — while a GENUINE cast in the same
# statement ('MACRO(a) (int)b') still starts at its own '(' and is kept.
_FUNC_LIKE_MACRO_DEF_RE = re.compile(
    r"^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)\(", re.M
)
_QUOTED_INCLUDE_RE = re.compile(r'^[ \t]*#[ \t]*include[ \t]*"([^"]+)"', re.M)


def _func_like_macro_names(filepath: str, raw: str) -> set:
    """Function-like macro names defined in this TU plus its quoted, on-disk
    local includes (one level — the standard 'export macro lives in the
    companion header' layout). ``raw`` must be the UNCLEANED source (a cleaned
    copy blanks string contents, which would erase '#include "x.h"'
    filenames); the text is comment/string-scrubbed here before scanning so a
    '#define' inside a comment cannot register a name."""
    names: set = set()
    scrubbed = "\n".join(_clean_lines(raw.splitlines()))
    texts = [scrubbed]
    try:
        base_dir = os.path.dirname(os.path.abspath(filepath))
        for m in _QUOTED_INCLUDE_RE.finditer(raw):
            inc = os.path.join(base_dir, m.group(1))
            if os.path.isfile(inc):
                try:
                    with open(inc, "r", encoding="utf-8", errors="ignore") as fh:
                        texts.append("\n".join(_clean_lines(fh.read().splitlines())))
                except OSError:
                    continue
    except OSError:
        pass
    for text in texts:
        names.update(_FUNC_LIKE_MACRO_DEF_RE.findall(text))
    return names


def _macro_invocation_starts(joined: str, names: set) -> set:
    """Offsets, in the joined cleaned text, of the '(' that opens an invocation
    of any known function-like macro."""
    starts: set = set()
    if not names:
        return starts
    for name in names:
        for m in re.finditer(r"(?<![\w])" + re.escape(name) + r"[ \t]*\(", joined):
            starts.add(m.end() - 1)
    return starts


class AstLiteRunner:
    def __init__(self):
        self.registry = standards_catalog.get_registry(settings.STANDARDS_DIR)
        # Resolve each heuristic to {catalog_key: [rule_ids]} once, from real rules.
        self._resolved = []
        for h in _HEURISTICS:
            mapping = {}
            for key, cat in self.registry.catalogs().items():
                ids: List[str] = []
                for kws in h["title_any"]:
                    ids.extend(r for r in cat.find_by_title(*kws) if _is_mappable(cat, r))
                # de-dup, then keep the single most canonical rule per standard
                # (shortest title = the direct prohibition) to avoid flooding a
                # line with every tangentially-related rule.
                seen = set()
                uniq = [r for r in ids if not (r in seen or seen.add(r))]
                if uniq:
                    uniq.sort(key=lambda r: len((cat.rule(r) or {}).get("title", "")))
                    mapping[key] = uniq[:1]
            if mapping:
                self._resolved.append((h, re.compile(h["regex"]), mapping))

    def run(self, filepath: str) -> List[Dict[str, Any]]:
        if not settings.ENABLE_AST_LITE or not self._resolved:
            return []
        lang = standards_catalog.language_of(os.path.splitext(filepath)[1])
        if lang == "unknown":
            return []
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                raw_lines = f.readlines()
            cleaned = _clean_lines(raw_lines)
        except Exception:
            return []

        findings: List[Dict[str, Any]] = []
        # Macro-awareness: a heuristic match that STARTS at the '(' of an
        # invocation of a function-like macro defined in this TU (or a quoted
        # header it includes) is the macro's own parameter/argument list —
        # e.g. the '(const char*)' of 'CJSON_PUBLIC(const char*)
        # cJSON_Version(void);' — not a C-style cast. A genuine cast in the
        # same statement ('MACRO(a) (int)b') starts at its own '(' and is
        # kept. Offsets are tracked against the joined cleaned text.
        joined = "\n".join(cleaned)
        line_offsets = [0]
        for text in cleaned:
            line_offsets.append(line_offsets[-1] + len(text) + 1)
        macro_starts = _macro_invocation_starts(
            joined, _func_like_macro_names(filepath, "".join(raw_lines))
        )
        for h, pattern, mapping in self._resolved:
            if h["lang"] != "both" and h["lang"] != lang and lang != "both":
                continue
            for idx, text in enumerate(cleaned, 1):
                if not text or not pattern.search(text):
                    continue
                m = pattern.search(text)
                if (line_offsets[idx - 1] + m.start()) in macro_starts:
                    continue
                # Collect the mapped (catalog, rule) across all applicable standards
                # for THIS construct, then emit ONE cross-standard finding (guide §12).
                refs = []
                for cat_key, rule_ids in mapping.items():
                    cat = self.registry.get(cat_key)
                    if lang != "both" and cat.lang != "both" and cat.lang != lang:
                        continue
                    for rid in rule_ids:
                        refs.append((cat, rid))
                if not refs:
                    continue
                refs.sort(key=lambda cr: _STD_PRIORITY.get(cr[0].key, 9))
                pcat, prid = refs[0]              # primary standard/rule
                prule = pcat.rule(prid) or {}
                cross = [{"standard": c.display, "rule_id": r} for c, r in refs]
                extra = "" if len(cross) == 1 else \
                    f"  [also: {', '.join(f'{c.display} {r}' for c, r in refs[1:])}]"
                findings.append({
                    "file": filepath, "line": idx, "rule_id": prid,
                    "description": f"{h['desc']} — {prule.get('title', prid)}{extra}",
                    "severity": pcat.severity(prid),
                    "engine": "ast-lite",
                    "finding_type": "misra",
                    "cwe": None,
                    "standard": pcat.display,
                    "cross_standard": cross,
                    "misra_cpp_detail": pcat.enrich_text(prid),
                })
        if findings:
            logger.info("ast-lite: %d finding(s) in %s.",
                        len(findings), os.path.basename(filepath))
        return findings
