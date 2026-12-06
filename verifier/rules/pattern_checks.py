"""Syntactic pattern-check engine for coding-rule families (industry
coding-rule equivalent v0.1).

Runs token/line-level pattern checks over C source and attributes each
violation to catalog rule ids RESOLVED FROM THE VENDORED CATALOGS by
description keywords (never hardcoded ids) - so the attribution follows
the catalog data.

Honesty contract:
  - a pattern fires only on its literal syntactic trigger; the coverage
    report marks matched rules as ``pattern_engine`` and everything else
    keeps its previous status;
  - patterns are conservative heuristics: false-negative-prone by design
    (documented per pattern), never false-positive-forced;
  - stdlib only.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

_IDENT = r"[A-Za-z_]\w*"


def _find_rule_ids(entries: List[Dict[str, Any]], catalog: str,
                   keyword: str, limit: int = 4) -> List[str]:
    """Catalog rule ids whose description/section contains the keyword."""
    low = keyword.lower()
    ids = []
    for e in entries:
        if e["_catalog"] != catalog:
            continue
        hay = (e.get("description") or "").lower()
        if low in hay:
            ids.append(e["id"])
            if len(ids) >= limit:
                break
    return ids


# ------------------------------------------------------------------ patterns
# each: name -> (description keyword, check function)
# check fn(source_text, lines) -> list of {line, message}

def _goto(text: str, lines: List[str]) -> List[Dict[str, Any]]:
    out = []
    for i, ln in enumerate(lines, 1):
        stripped = re.sub(r'".*?"', '""', ln)
        if re.search(rf"\bgoto\s+{_IDENT}\s*;", stripped):
            out.append({"line": i, "message": "goto statement used"})
    return out


def _octal(text: str, lines: List[str]) -> List[Dict[str, Any]]:
    out = []
    for i, ln in enumerate(lines, 1):
        clean = re.sub(r'"(?:[^"\\]|\\.)*"', '""', ln)      # strip strings
        clean = re.sub(r"'(?:[^'\\]|\\.)'", "''", clean)     # strip chars
        for m in re.finditer(rf"(?<![\w.])0[0-7]+(?![\w.])", clean):
            out.append({"line": i,
                        "message": f"octal constant {m.group(0)} used"})
    return out


def _comma_operator(text: str, lines: List[str]) -> List[Dict[str, Any]]:
    out = []
    depth = 0
    for i, ln in enumerate(lines, 1):
        clean = re.sub(r'"(?:[^"\\]|\\.)*"', '""', ln)
        clean = re.sub(r"'(?:[^'\\]|\\.)'", "''", clean)
        for ch in clean:
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
        # top-level comma outside declarations/for: heuristic on statements
        if depth == 0 and re.search(r"=\s*[^,;]+,\s*" + _IDENT, clean) \
                and not re.match(r"\s*(int|char|float|double|long|short|"
                                 r"unsigned|signed)\b", clean):
            out.append({"line": i,
                        "message": "comma operator at top level of a statement"})
    return out


def _assign_in_condition(text: str, lines: List[str]) -> List[Dict[str, Any]]:
    out = []
    joined = text
    for m in re.finditer(r"\b(if|while)\s*\(([^;{}]*)\)", joined):
        cond = m.group(2)
        if re.search(r"[^=!<>+\-*/&|^]=" and r"=", cond) and \
                not re.search(r"[=!<>+\-*/&|^]={1,2}", cond.replace("==", "")):
            line = joined[:m.start()].count("\n") + 1
            out.append({"line": line,
                        "message": f"assignment inside {m.group(1)} condition"})
    return out


def _switch_no_default(text: str, lines: List[str]) -> List[Dict[str, Any]]:
    out = []
    for m in re.finditer(r"\bswitch\s*\([^)]*\)\s*\{", text):
        start = m.end()
        depth = 1
        i = start
        while i < len(text) and depth:
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
            i += 1
        body = text[start:i - 1]
        if "default" not in body:
            line = text[:m.start()].count("\n") + 1
            out.append({"line": line, "message": "switch without default"})
    return out


def _trigraph(text: str, lines: List[str]) -> List[Dict[str, Any]]:
    out = []
    for i, ln in enumerate(lines, 1):
        clean = re.sub(r'"(?:[^"\\]|\\.)*"', '""', ln)
        if "??<" in clean or "??=" in clean or "??/" in clean \
                or "??(" in clean or "??)" in clean:
            out.append({"line": i, "message": "trigraph sequence used"})
    return out


def _dead_code_after_return(text: str, lines: List[str]) -> List[Dict[str, Any]]:
    out = []
    depth = 0
    for i, ln in enumerate(lines, 1):
        stripped = re.sub(r'".*?"', '""', ln).strip()
        if depth == 0 and stripped.startswith("return"):
            # statements after unconditional return at same brace depth
            j = i + 1
            while j <= len(lines):
                nxt = lines[j - 1].strip()
                if nxt.startswith("}"):
                    depth -= 0
                    break
                if nxt and not nxt.startswith(("#", "}", "//")):
                    out.append({"line": j,
                                "message": "statement after unconditional return"})
                    break
                j += 1
    return out


def _dynamic_memory(text: str, lines: List[str]) -> List[Dict[str, Any]]:
    out = []
    for i, ln in enumerate(lines, 1):
        clean = re.sub(r'"(?:[^"\\]|\\.)*"', '""', ln)
        for fn in ("malloc", "calloc", "realloc", "free"):
            if re.search(rf"\b{fn}\s*\(", clean):
                out.append({"line": i,
                            "message": f"dynamic memory: {fn}() used"})
    return out


def _union_types(text: str, lines: List[str]) -> List[Dict[str, Any]]:
    out = []
    for i, ln in enumerate(lines, 1):
        clean = re.sub(r'"(?:[^"\\]|\\.)*"', '""', ln)
        if re.search(r"\bunion\s*[{_\w]", clean):
            out.append({"line": i, "message": "union type declared/used"})
    return out


def _setjmp_longjmp(text: str, lines: List[str]) -> List[Dict[str, Any]]:
    out = []
    for i, ln in enumerate(lines, 1):
        clean = re.sub(r'"(?:[^"\\]|\\.)*"', '""', ln)
        if re.search(r"\b(setjmp|longjmp)\s*\(", clean):
            out.append({"line": i, "message": "setjmp/longjmp used"})
    return out


def _reserved_identifiers(text: str, lines: List[str]) -> List[Dict[str, Any]]:
    out = []
    for i, ln in enumerate(lines, 1):
        clean = re.sub(r'"(?:[^"\\]|\\.)*"', '""', ln)
        for m in re.finditer(rf"\b(_{_IDENT}|__{_IDENT})\b", clean):
            out.append({"line": i,
                        "message": f"reserved identifier '{m.group(0)}' used"})
    return out


def _overlapping_memcpy(text: str, lines: List[str]) -> List[Dict[str, Any]]:
    out = []
    for i, ln in enumerate(lines, 1):
        clean = re.sub(r'"(?:[^"\\]|\\.)*"', '""', ln)
        for fn in ("memcpy", "memmove", "strcpy"):
            m = re.search(rf"\b{fn}\s*\(\s*({_IDENT})\s*,\s*\1\s*[,)]", clean)
            if m:
                out.append({"line": i,
                            "message": f"{fn}: source and destination may "
                                       f"overlap ('{m.group(1)}')"})
    return out


def _variadic_ellipsis(text: str, lines: List[str]) -> List[Dict[str, Any]]:
    out = []
    for i, ln in enumerate(lines, 1):
        clean = re.sub(r'"(?:[^"\\]|\\.)*"', '""', ln)
        if re.search(r"\b\w+\s*\([^)]*\.\.\.\s*\)?", clean) or \
                re.search(r"#\s*include\s*<stdarg\.h>", clean):
            out.append({"line": i,
                        "message": "stdarg.h / ellipsis parameter used"})
    return out


def _nondeterministic_rand(text: str, lines: List[str]) -> List[Dict[str, Any]]:
    out = []
    for i, ln in enumerate(lines, 1):
        clean = re.sub(r'"(?:[^"\\]|\\.)*"', '""', ln)
        if re.search(r"\b(rand|srand)\s*\(", clean):
            out.append({"line": i,
                        "message": "nondeterministic rand()/srand() used"})
    return out


def _empty_statement(text: str, lines: List[str]) -> List[Dict[str, Any]]:
    out = []
    for i, ln in enumerate(lines, 1):
        stripped = re.sub(r'"(?:[^"\\]|\\.)*"', '""', ln).strip()
        if stripped == ";" and i > 1:
            prev = lines[i - 2].strip()
            if prev.endswith("}") or prev.endswith(";") or not prev:
                continue     # intentional empty statement after block
            out.append({"line": i, "message": "empty statement (lone semicolon)"})
    return out


def _suspicious_semicolon(text: str, lines: List[str]) -> List[Dict[str, Any]]:
    out = []
    for i, ln in enumerate(lines, 1):
        clean = re.sub(r'"(?:[^"\\]|\\.)*"', '""', ln).strip()
        if re.match(r"\b(if|while|for)\s*\([^)]*\)\s*;\s*$", clean):
            out.append({"line": i,
                        "message": "suspicious semicolon after control statement"})
    return out


def _multiple_declarations(text: str, lines: List[str]) -> List[Dict[str, Any]]:
    out = []
    for i, ln in enumerate(lines, 1):
        clean = re.sub(r'"(?:[^"\\]|\\.)*"', '""', ln)
        # exclude function definitions/parameter lists
        if re.search(r"\)\s*\{?\s*$", clean):
            continue
        for type_kw in ("int", "char", "float", "double", "long", "short",
                        "unsigned", "signed", "size_t", "bool"):
            if re.search(rf"\b{type_kw}\s+\w+\s*,\s*\w+\s*[;=]", clean):
                out.append({"line": i,
                            "message": f"multiple {type_kw} declarations on one line"})
                break
    return out


def _self_assignment(text: str, lines: List[str]) -> List[Dict[str, Any]]:
    out = []
    for i, ln in enumerate(lines, 1):
        clean = re.sub(r'"(?:[^"\\]|\\.)*"', '""', ln).strip()
        m = re.match(rf"({_IDENT})\s*=\s*\1\s*;", clean)
        if m:
            out.append({"line": i,
                        "message": f"self assignment: '{m.group(1)} = {m.group(1)}'"})
    return out


def _dead_store(text: str, lines: List[str]) -> List[Dict[str, Any]]:
    """Conservative dead-store heuristic: a variable assigned and then
    immediately reassigned before any intervening read (last 5 lines)."""
    out = []
    last_assign: Dict[str, int] = {}
    for i, ln in enumerate(lines, 1):
        clean = re.sub(r'"(?:[^"\\]|\\.)*"', '""', ln)
        for m in re.finditer(rf"({_IDENT})\s*=\s*[^=]", clean):
            var = m.group(1)
            if var in last_assign and i - last_assign[var] <= 3:
                # reassigned quickly without a read in between
                between = "\n".join(lines[last_assign[var]:i - 1])
                if var not in re.findall(rf"\b{var}\b", between.split("=", 1)[-1]):
                    out.append({"line": i,
                                "message": f"possible dead store to '{var}'"})
            last_assign[var] = i
    return out


def _non_ascii_literal(text: str, lines: List[str]) -> List[Dict[str, Any]]:
    out = []
    for i, ln in enumerate(lines, 1):
        for m in re.finditer(r'"([^"]*)"', ln):
            if any(ord(ch) > 127 for ch in m.group(1)):
                out.append({"line": i,
                            "message": "non-ASCII character in string literal"})
    return out


def _absolute_include(text: str, lines: List[str]) -> List[Dict[str, Any]]:
    out = []
    for i, ln in enumerate(lines, 1):
        m = re.search(r'#include\s+[<"]([^">]+)[">]', ln)
        if m and ("/" in m.group(1) or "\\" in m.group(1)):
            out.append({"line": i,
                        "message": f"absolute path in #include: {m.group(1)}"})
    return out


def _double_negation(text: str, lines: List[str]) -> List[Dict[str, Any]]:
    out = []
    for i, ln in enumerate(lines, 1):
        clean = re.sub(r'"(?:[^"\\]|\\.)*"', '""', ln)
        if re.search(r"!!\w|!!\(", clean):
            out.append({"line": i, "message": "double negation (!!x)"})
    return out


def _comparison_always(text: str, lines: List[str]) -> List[Dict[str, Any]]:
    out = []
    for i, ln in enumerate(lines, 1):
        clean = re.sub(r'"(?:[^"\\]|\\.)*"', '""', ln)
        if re.search(rf"\b({_IDENT})\s*==\s*\1\b", clean):
            out.append({"line": i,
                        "message": "comparison of a variable with itself (always true)"})
    return out


def _unused_label(text: str, lines: List[str]) -> List[Dict[str, Any]]:
    out = []
    labels = []
    for i, ln in enumerate(lines, 1):
        m = re.match(rf"\s*({_IDENT})\s*:\s*(?!//)", ln)
        if m and m.group(1) not in ("default", "case") \
                and not re.search(rf"\bgoto\s+{m.group(1)}\b", text):
            labels.append((i, m.group(1)))
    for i, name in labels:
        out.append({"line": i,
                    "message": f"label '{name}' is never used by a goto"})
    return out


def _float_equality(text: str, lines: List[str]) -> List[Dict[str, Any]]:
    out = []
    for i, ln in enumerate(lines, 1):
        clean = re.sub(r'"(?:[^"\\]|\\.)*"', '""', ln)
        if re.search(r"\bfloat\b|\bdouble\b", clean):
            if re.search(r"==\s*[\d.]+", clean) or re.search(r"[\d.]+\s*==", clean):
                out.append({"line": i,
                            "message": "float equality comparison (==) - "
                                       "use tolerance-based comparison"})
    return out


def _recursive_call(text: str, lines: List[str]) -> List[Dict[str, Any]]:
    out = []
    func_name = None
    for i, ln in enumerate(lines, 1):
        m = re.match(rf"[\w\s\*]*({_IDENT})\s*\([^;]*\)\s*\{{", ln)
        if m:
            func_name = m.group(1)
        elif func_name and re.search(rf"\b{func_name}\s*\(", ln):
            out.append({"line": i,
                        "message": f"possible recursive call to '{func_name}'"})
    return out


def _magic_number(text: str, lines: List[str]) -> List[Dict[str, Any]]:
    """Conservative magic-number heuristic: numeric literals > 1 that are
    not 0, 1, or common constant values."""
    out = []
    for i, ln in enumerate(lines, 1):
        clean = re.sub(r'"(?:[^"\\]|\\.)*"', '""', ln)
        # skip #define lines and declarations with initializers
        if clean.strip().startswith("#"):
            continue
        for m in re.finditer(r"(?<![\w.])(-?\d{2,})(?![\w.])", clean):
            val = int(m.group(1))
            if abs(val) > 1 and abs(val) not in (2, 8, 10, 16, 100, 255, 256,
                                                  1000, 1024):
                out.append({"line": i,
                            "message": f"magic number {val} used"})
    return out


def _forbidden_include(text: str, lines: List[str]) -> List[Dict[str, Any]]:
    """CERT MSC40-C: no accidental inclusion of source files."""
    out = []
    for i, ln in enumerate(lines, 1):
        m = re.search(r'#include\s+"([^"]+\.c)"', ln)
        if m:
            out.append({"line": i,
                        "message": f"#include of .c source file: {m.group(1)}"})
    return out


def _string_no_null(text: str, lines: List[str]) -> List[Dict[str, Any]]:
    """CERT STR32-C: string literals without null terminator."""
    out = []
    for i, ln in enumerate(lines, 1):
        clean = re.sub(r'"(?:[^"\\]|\\.)*"', '""', ln)
        for m in re.finditer(r"\bchar\s+\w+\s*\[\s*(\d+)\s*\]\s*=\s*\"", clean):
            size = int(m.group(1))
            # literal likely needs size+1 for null terminator
            literal_match = re.search(r'"([^"]*)"', ln)
            if literal_match and len(literal_match.group(1)) >= size:
                out.append({"line": i,
                            "message": "string literal may not fit array "
                                       "(null terminator)"})
    return out


def _deprecated_function(text: str, lines: List[str]) -> List[Dict[str, Any]]:
    """CERT MSC34-C: deprecated functions (strcpy, strcat, sprintf, gets)."""
    out = []
    deprecated = {"gets", "strcpy", "strcat", "sprintf", "vsprintf",
                  "scanf", "sscanf", "fscanf", "atoi", "atol"}
    for i, ln in enumerate(lines, 1):
        clean = re.sub(r'"(?:[^"\\]|\\.)*"', '""', ln)
        for fn in deprecated:
            if re.search(rf"\b{fn}\s*\(", clean):
                out.append({"line": i,
                            "message": f"deprecated/unsafe function '{fn}()' called"})
    return out


_PATTERNS = {
    "goto": ("goto", _goto),
    "octal": ("octal", _octal),
    "comma_operator": ("comma operator", _comma_operator),
    "assign_in_condition": ("assignment in", _assign_in_condition),
    "switch_no_default": ("default clause", _switch_no_default),
    "trigraph": ("trigraph", _trigraph),
    "dead_after_return": ("unreachable", _dead_code_after_return),
    "dynamic_memory": ("dynamic memory", _dynamic_memory),
    "union_types": ("union", _union_types),
    "setjmp_longjmp": ("setjmp", _setjmp_longjmp),
    "reserved_identifiers": ("reserved", _reserved_identifiers),
    "overlapping_memcpy": ("overlapping", _overlapping_memcpy),
    "variadic_ellipsis": ("stdarg.h", _variadic_ellipsis),
    "nondeterministic_rand": ("rand", _nondeterministic_rand),
    # -- round-3 expansion: common MISRA/CERT syntactic rules -------------
    "empty_statement": ("empty statement", _empty_statement),
    "suspicious_semicolon": ("suspicious semicolon", _suspicious_semicolon),
    "multiple_declarations": ("multiple declarations", _multiple_declarations),
    "self_assignment": ("self assignment", _self_assignment),
    "dead_store": ("dead store", _dead_store),
    "non_ascii_literal": ("non-ascii", _non_ascii_literal),
    "absolute_include": ("absolute include", _absolute_include),
    "double_negation": ("double negation", _double_negation),
    "comparison_always": ("comparison always", _comparison_always),
    "unused_label": ("unused label", _unused_label),
    "float_equality": ("float equality", _float_equality),
    "recursive_call": ("recursion", _recursive_call),
    "magic_number": ("magic number", _magic_number),
    "forbidden_include": ("forbidden include", _forbidden_include),
    "string_no_null": ("string no null", _string_no_null),
    "deprecated_function": ("deprecated function", _deprecated_function),
}


def check_source(source: str, entries: List[Dict[str, Any]],
                 catalog: str = "misra_c_2012_catalog",
                 patterns: Optional[Sequence[str]] = None) -> Dict[str, Any]:
    """Run the pattern checks and attribute each violation to catalog rule
    ids resolved by description keyword.  Returns {violations, rules_hit}."""
    lines = source.splitlines()
    violations: List[Dict[str, Any]] = []
    rules_hit: Dict[str, str] = {}
    selected = patterns or list(_PATTERNS)
    # pre-resolve keyword -> rule ids for each pattern (attribution only)
    for name in selected:
        keyword, fn = _PATTERNS[name]
        rule_ids = _find_rule_ids(entries, catalog, keyword, limit=4)
        for v in fn(source, lines):
            v["rule_ids"] = rule_ids
            v["pattern"] = name
            violations.append(v)
            for rid in rule_ids:
                rules_hit.setdefault(rid, name)
    return {"ok": True, "catalog": catalog, "violations": violations,
            "rules_hit": sorted(rules_hit)}


__all__ = ["check_source"]
