"""
Native MISRA C++:2023 + AUTOSAR C++14 rule engine — deterministic, in-house detection for
the DECIDABLE C++ constructs that both standards prohibit, needing no external toolchain.

The same physical construct usually violates a rule in BOTH standards (e.g. a reinterpret_cast
is MISRA C++:2023 Rule 8.2.5 AND AUTOSAR C++14 A5-2-4), so each detector emits one finding per
applicable standard and cross-links them (`cross_standard`) — the guide's §12 cross-standard
view. Rule ids/titles/categories are FACTS taken from the licensed analyzer catalogs
(`misramd/part1/misra_cpp_2023_analyzer.json`, `misramd/autosar_cpp14_analyzer.json`); the
detectors, descriptions and fixtures are our own.

Precision first: comment/string-stripped source, word-boundary and negative-look-behind
matching so member access (`obj.free(...)`) and identifiers that merely contain a banned name
are not flagged. Every rule ships compliant + non-compliant fixtures in the benchmark.
"""
import json
import os
import re
from functools import lru_cache
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

_MISRAMD = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                        "misramd")
_SRC = {
    "misra_cpp": (os.path.join(_MISRAMD, "part1", "misra_cpp_2023_analyzer.json"), "MISRA C++:2023"),
    "autosar":   (os.path.join(_MISRAMD, "autosar_cpp14_analyzer.json"), "AUTOSAR C++14"),
}


@lru_cache(maxsize=2)
def _meta(std_key: str) -> Dict[str, Tuple[str, str]]:
    """rule_id -> (title, severity) from the catalog. Severity from MISRA `category`
    (Required/Advisory) or AUTOSAR `classification` (required/advisory -> title-case)."""
    path, _ = _SRC[std_key]
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        return {}
    out = {}
    for r in data.get("rules", []) or []:
        cat = r.get("category") or r.get("classification") or "Required"
        # AUTOSAR `category` is implementation/design/... ; its *severity* is classification
        if std_key == "autosar":
            cat = r.get("classification") or "Required"
        out[r.get("id")] = (r.get("title") or "", str(cat).title())
    return out


def _call_re(name: str) -> re.Pattern:
    return re.compile(r"(?<![\w.>])" + re.escape(name) + r"\s*\(")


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


# --- construct table: (key, MISRA-C++ id, AUTOSAR id, description, regex) --------------
# id is None when a standard has no directly-equivalent decidable rule for the construct.
_CONSTRUCTS: List[Tuple[str, Optional[str], Optional[str], str, str]] = [
    ("reinterpret_cast", "Rule 8.2.5", "A5-2-4", "reinterpret_cast used",
     r"\breinterpret_cast\b"),
    ("const_cast", "Rule 8.2.3", None, "const_cast used (removes const/volatile qualification)",
     r"\bconst_cast\b"),
    ("c_style_cast", "Rule 8.2.2", "A5-2-2", "C-style cast used",
     r"\(\s*(?:const\s+|volatile\s+)?(?:unsigned\s+|signed\s+)?"
     r"(?:bool|char|char16_t|char32_t|wchar_t|short|int|long|float|double|\w+_t)\s*\**\s*\)\s*[\w(&]"
     r"|\(\s*(?:const\s+)?[A-Za-z_]\w*\s*\*+\s*\)\s*[\w(&]"),
    ("goto", "Rule 9.6.1", "A6-6-1", "goto statement used", r"\bgoto\b"),
    ("union", "Rule 12.3.1", "A9-5-1", "union keyword used", r"\bunion\b"),
    ("setjmp", "Rule 21.10.2", "M17-0-5", "setjmp/longjmp used", r"\b(?:setjmp|longjmp)\b"),
    ("register", None, "A7-1-4", "register keyword used", r"\bregister\b"),
    ("octal", "Rule 5.13.3", None, "octal constant used", r"(?<![\w.])0[0-7]+(?![.\w])"),
    ("null_macro", "Rule 7.11.1", None, "NULL used instead of nullptr", r"\bNULL\b"),
    ("using_namespace", None, "M7-3-4", "using-directive used", r"\busing\s+namespace\b"),
    ("new_delete", None, "A18-5-2", "non-placement new/delete used",
     r"\bnew\s+(?:const\s+|volatile\s+)?[A-Za-z_][\w:]*|\bdelete\b(?:\s*\[\s*\])?\s*[A-Za-z_(]"),
    ("va_variadic", "Rule 8.2.11", "A8-4-1", "C-style variadic (va_arg) used",
     r"(?<![\w.>])va_(?:start|arg)\s*\("),
    ("typedef", None, "A7-1-6", "typedef used (use an alias-declaration 'using')",
     r"\btypedef\b"),
    ("asm", "Rule 10.4.1", "A7-4-1", "asm declaration used",
     r"\b(?:asm|__asm|__asm__)\b"),
    ("friend", None, "A11-3-1", "friend declaration used", r"\bfriend\b"),
    ("c_array", "Rule 11.3.1", "A18-1-1", "C-style array declared (use std::array/std::vector)",
     r"\b(?:u?int(?:8|16|32|64)?_t|char16_t|char32_t|wchar_t|char|short|int|long|float|double|bool)"
     r"\s+(?!operator\b)\w+\s*\[\s*\d*\s*\]"),
    ("long_double", None, "A0-4-2", "long double type used", r"\blong\s+double\b"),
    ("offsetof", "Rule 21.2.4", "M18-2-1", "offsetof macro used", r"\boffsetof\b"),
    ("auto_ptr", None, "A18-1-3", "std::auto_ptr used", r"\bauto_ptr\b"),
    ("std_bind", None, "A18-9-1", "std::bind used", r"\bstd::bind\b"),
    ("dyn_exc_spec", None, "A15-4-1", "dynamic exception-specification used",
     r"\)\s*(?:const\s+)?throw\s*\("),
]

# banned library-function families -> (AUTOSAR id, MISRA-C++ id, names, desc)
_LIB_FUNCS = [
    ("A18-5-1", None, ["malloc", "calloc", "realloc", "free", "aligned_alloc"],
     "C dynamic-memory function used"),
    # AUTOSAR M27-0-1 / MISRA C++ Rule 30.0.1: the C stdio library shall not be used
    ("M27-0-1", "Rule 30.0.1",
     ["printf", "fprintf", "sprintf", "snprintf", "scanf", "fscanf", "sscanf", "fopen",
      "freopen", "fclose", "fflush", "fgets", "fputs", "gets", "puts", "fread", "fwrite",
      "getchar", "putchar", "perror", "remove", "rename"],
     "C stdio input/output function used"),
    # MISRA C++ Rule 21.2.3 / AUTOSAR M18-0-3: system() from <cstdlib>
    ("M18-0-3", "Rule 21.2.3", ["system", "abort", "getenv"], "process-control function from <cstdlib> used"),
    # MISRA C++ Rule 21.2.2: the C string-handling functions from <cstring>
    (None, "Rule 21.2.2",
     ["strcpy", "strncpy", "strcat", "strncat", "strcmp", "strncmp", "strchr", "strrchr",
      "strstr", "strtok", "strlen", "strspn", "strcspn", "strpbrk", "memcpy", "memmove",
      "memcmp", "memset", "memchr"],
     "C string/memory-handling function from <cstring> used"),
    # MISRA C++ Rule 24.5.1: the character-handling functions from <cctype>
    (None, "Rule 24.5.1",
     ["isalpha", "isdigit", "isalnum", "isspace", "isupper", "islower", "ispunct",
      "isxdigit", "iscntrl", "isgraph", "isprint", "isblank", "tolower", "toupper"],
     "C character-handling function from <cctype> used"),
    # MISRA C++ Rule 21.10.3 / AUTOSAR M18-7-1: <csignal> facilities
    ("M18-7-1", "Rule 21.10.3", ["signal", "raise"], "signal-handling function from <csignal> used"),
]

_CPP_EXT = (".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx")

# preprocessor rules run on RAW lines (a construct inside a comment IS still a directive).
# each -> (MISRA-C++ id, AUTOSAR id, description, matcher)
_PP_INCLUDE_RE = re.compile(r"^\s*#\s*include\b")
_PP_INCLUDE_WF_RE = re.compile(r'^\s*#\s*include\s*[<"]')
_PP_INCLUDE_NAME_RE = re.compile(r'^\s*#\s*include\s*[<"]\s*([^>"]+)\s*[>"]')
_PP_DEFINE_FUNC_RE = re.compile(r"^\s*#\s*define\s+[A-Za-z_]\w*\(")
_PP_DEFINE_RE = re.compile(r"^\s*#\s*define\s+[A-Za-z_]\w*(?:\([^)]*\))?\s*(.*)$")
_PP_PRAGMA_RE = re.compile(r"^\s*#\s*pragma\b|\b_Pragma\s*\(")
_PP_ERROR_RE = re.compile(r"^\s*#\s*error\b")
_TRIGRAPH_RE = re.compile(r"\?\?[=/'()!<>\-]")
# banned C++ headers -> (MISRA-C++ id, AUTOSAR id)
_BANNED_CPP_HEADERS = {
    "csignal": ("Rule 21.10.3", "M18-7-1"), "signal.h": ("Rule 21.10.3", "M18-7-1"),
    "csetjmp": ("Rule 21.10.2", "M17-0-5"), "setjmp.h": ("Rule 21.10.2", "M17-0-5"),
    "cstdio": (None, "M27-0-1"), "stdio.h": (None, "M27-0-1"),
    "clocale": (None, "A18-0-3"), "locale.h": (None, "A18-0-3"),
}


def native_rule_ids() -> frozenset:
    """Exact MISRA C++:2023 IDs emitted by a concrete native detector."""
    ids = {cpp_id for _key, cpp_id, _autosar, _desc, _rx in _CONSTRUCTS if cpp_id}
    ids.update(cpp_id for _autosar, cpp_id, _names, _desc in _LIB_FUNCS if cpp_id)
    ids.update(cpp_id for cpp_id, _autosar in _BANNED_CPP_HEADERS.values() if cpp_id)
    ids.update({"Rule 5.7.1", "Rule 19.6.1", "Rule 5.0.1", "Rule 19.0.2",
                "Rule 19.3.1", "Rule 19.2.2", "Rule 19.2.3", "Rule 0.1.2",
                "Rule 6.8.2", "Rule 6.8.3", "Rule 8.2.6", "Rule 8.2.7",
                "Rule 8.2.8", "Rule 11.6.1"})
    return frozenset(ids)


class CppStandardsRunner:
    """Deterministic native detector for decidable MISRA C++:2023 + AUTOSAR C++14 rules."""

    ENGINE = "cpp-standards"

    def run(self, file_path: str) -> List[Dict[str, Any]]:
        ext = os.path.splitext(file_path)[1].lower()
        # .h can be C or C++; only run when the caller routed a C++ check (extension-gated
        # here to C++ sources to avoid flagging C headers with C++-only rules).
        if ext not in _CPP_EXT:
            return []
        try:
            with open(file_path, encoding="utf-8", errors="replace") as f:
                raw = f.readlines()
        except Exception:
            return []
        cleaned = _clean_lines(raw)
        out: List[Dict[str, Any]] = []

        for key, cpp_id, aut_id, desc, rx in _CONSTRUCTS:
            pat = re.compile(rx)
            for i, code in enumerate(cleaned, 1):
                if pat.search(code):
                    out.extend(self._emit(cpp_id, aut_id, i, file_path, desc))

        for aut_id, cpp_id, names, desc in _LIB_FUNCS:
            for name in names:
                r = _call_re(name)
                for i, code in enumerate(cleaned, 1):
                    if r.search(code):
                        out.extend(self._emit(cpp_id, aut_id, i, file_path,
                                              f"{desc}: '{name}'"))

        out += self._preprocessor(raw, file_path)
        out += self._nested_comments(raw, file_path)
        out += self._semantic_rules(cleaned, "".join(raw), file_path)
        return out

    def _semantic_rules(self, cleaned, source, fp):
        """Bounded typed/function rules whose evidence is available without Clang."""
        out: List[Dict[str, Any]] = []
        try:
            from misra_guard.dataflow.cpp_resource import _parse_functions, _stmts
            functions = _parse_functions(cleaned, source, "cpp")
        except Exception:
            return out

        nonvoid = set()
        signature = re.compile(
            r"^\s*(?!void\b)(?:static\s+|inline\s+|constexpr\s+|consteval\s+)*"
            r"[A-Za-z_:][\w:<>, ]*(?:\s+|\s*[*&])(?P<name>[A-Za-z_]\w*)\s*\(")
        for line in cleaned:
            match = signature.match(line)
            if match:
                nonvoid.add(match.group("name"))

        builtin = (r"(?:bool|char|char8_t|char16_t|char32_t|wchar_t|short|int|long|"
                   r"float|double|size_t|ptrdiff_t|u?int(?:8|16|32|64)_t)")
        for function in functions:
            locals_: Set[str] = set()
            pointer_vars: Set[str] = set()
            integral_vars: Set[str] = set()
            for lineno, statement in _stmts(function.body):
                s = statement.strip()
                declaration = re.match(
                    r"^(?:const\s+|volatile\s+|static\s+)*" + builtin +
                    r"(?:\s*[*&]\s*|\s+)([A-Za-z_]\w*)\s*(.*)$", s)
                if declaration:
                    variable, tail = declaration.groups()
                    locals_.add(variable)
                    prefix = s[:declaration.start(1)]
                    if "*" in prefix:
                        pointer_vars.add(variable)
                    else:
                        integral_vars.add(variable)
                    # Rule 11.6.1: exact scalar declaration without initializer.
                    if (not tail.strip() and "static" not in prefix and
                            "extern" not in prefix):
                        out.extend(self._emit(
                            "Rule 11.6.1", None, lineno, fp,
                            f"local variable '{variable}' is not initialized"))

                # Also learn user-defined pointer declarations for cast/lifetime rules.
                user_pointer = re.match(
                    r"^(?:const\s+)?[A-Za-z_:][\w:<>, ]*\s*\*\s*"
                    r"([A-Za-z_]\w*)\b", s)
                if user_pointer:
                    locals_.add(user_pointer.group(1))
                    pointer_vars.add(user_pointer.group(1))
                ordinary_local = re.match(
                    r"^(?:const\s+)?[A-Za-z_:][\w:<>, ]+\s+([A-Za-z_]\w*)\s*"
                    r"(?:[=({]|$)", s)
                if ordinary_local:
                    locals_.add(ordinary_local.group(1))

                returned = re.search(r"\breturn\s+&\s*([A-Za-z_]\w*)\s*$", s)
                if returned and returned.group(1) in locals_:
                    out.extend(self._emit(
                        "Rule 6.8.2", None, lineno, fp,
                        f"address of local '{returned.group(1)}' is returned"))

                escape = re.search(
                    r"\bthis\s*->\s*([A-Za-z_]\w*)\s*=\s*&\s*([A-Za-z_]\w*)", s)
                if escape and escape.group(2) in locals_:
                    out.extend(self._emit(
                        "Rule 6.8.3", None, lineno, fp,
                        f"address of local '{escape.group(2)}' is stored in member "
                        f"'{escape.group(1)}' with a greater lifetime"))

                for cast in re.finditer(
                        r"(?:reinterpret_cast|static_cast)\s*<\s*([^>]+)\s*>\s*"
                        r"\(\s*([A-Za-z_]\w*|\d+)\s*\)", s):
                    target, operand = cast.groups()
                    target_pointer = "*" in target
                    target_integral = bool(re.search(
                        r"\b(?:char|short|int|long|size_t|ptrdiff_t|u?int\w*_t)\b",
                        target))
                    intptr = bool(re.search(r"\b(?:u?intptr_t|std\s*::\s*u?intptr_t)\b",
                                             target))
                    if target_pointer and (operand.isdigit() or operand in integral_vars):
                        out.extend(self._emit(
                            "Rule 8.2.6", None, lineno, fp,
                            f"integral value '{operand}' is cast to pointer type '{target}'"))
                    if target_integral and operand in pointer_vars:
                        out.extend(self._emit(
                            "Rule 8.2.7", None, lineno, fp,
                            f"pointer '{operand}' is cast to integral type '{target}'"))
                        if not intptr:
                            out.extend(self._emit(
                                "Rule 8.2.8", None, lineno, fp,
                                f"object pointer '{operand}' is cast to non-intptr type '{target}'"))

                bare = re.fullmatch(r"([A-Za-z_]\w*)\s*\([^;]*\)", s)
                if bare and bare.group(1) in nonvoid:
                    out.extend(self._emit(
                        "Rule 0.1.2", None, lineno, fp,
                        f"return value of function '{bare.group(1)}' is discarded"))
        return out

    def _nested_comments(self, raw: List[str], fp: str) -> List[Dict[str, Any]]:
        """MISRA C++:2023 Rule 5.7.1 — the character sequence /* shall not be used
        within a C-style comment. Char scanner tracks block-comment + string state so a
        '/*' inside a string literal is never mistaken for a comment marker."""
        out: List[Dict[str, Any]] = []
        in_block = False
        for i, line in enumerate(raw, 1):
            in_str = None
            j, L, flagged = 0, len(line), False
            while j < L:
                two = line[j:j + 2]
                if in_block:
                    if not flagged and two == "/*":
                        out.extend(self._emit("Rule 5.7.1", None, i, fp,
                                              "'/*' appears within a C-style comment"))
                        flagged = True
                    if two == "*/":
                        in_block = False
                        j += 2
                        continue
                    j += 1
                    continue
                if in_str:
                    if line[j] == "\\":
                        j += 2
                        continue
                    if line[j] == in_str:
                        in_str = None
                    j += 1
                    continue
                if line[j] in ('"', "'"):
                    in_str = line[j]
                    j += 1
                    continue
                if two == "/*":
                    in_block = True
                    j += 2
                    continue
                if two == "//":
                    break
                j += 1
        return out

    def _preprocessor(self, raw: List[str], fp: str) -> List[Dict[str, Any]]:
        """MISRA C++:2023 chapter-19 preprocessor rules (+ AUTOSAR cross-links). Run on raw
        lines because a directive inside a comment is still a directive."""
        out: List[Dict[str, Any]] = []
        for i, line in enumerate(raw, 1):
            if _PP_PRAGMA_RE.search(line):
                out.extend(self._emit("Rule 19.6.1", "A16-7-1", i, fp,
                                      "#pragma / _Pragma used"))
            if _PP_ERROR_RE.match(line):
                out.extend(self._emit(None, "A16-6-1", i, fp, "#error directive used"))
            if _TRIGRAPH_RE.search(line):
                out.extend(self._emit("Rule 5.0.1", "A2-5-1", i, fp, "trigraph-like sequence used"))
            im = _PP_INCLUDE_NAME_RE.match(line)
            if im:
                hdr = im.group(1).strip().replace("\\", "/").split("/")[-1].lower()
                if hdr in _BANNED_CPP_HEADERS:
                    cpp_id, aut_id = _BANNED_CPP_HEADERS[hdr]
                    out.extend(self._emit(cpp_id, aut_id, i, fp, f"#include <{hdr}> is prohibited"))
            if _PP_DEFINE_FUNC_RE.match(line):
                out.extend(self._emit("Rule 19.0.2", None, i, fp,
                                      "function-like macro defined (prefer an inline function)"))
            dm = _PP_DEFINE_RE.match(line)
            if dm:
                body = re.sub(r'"(?:[^"\\]|\\.)*"', "", dm.group(1))
                if re.search(r"##", body) or re.search(r"(?<!#)#(?!#)\s*[A-Za-z_]", body):
                    out.extend(self._emit("Rule 19.3.1", "M16-3-2", i, fp,
                                          "the # or ## preprocessor operator is used"))
            if _PP_INCLUDE_RE.match(line):
                if not _PP_INCLUDE_WF_RE.match(line):
                    out.extend(self._emit("Rule 19.2.2", None, i, fp,
                                          "#include is not followed by a <filename> or \"filename\""))
                else:
                    m = _PP_INCLUDE_NAME_RE.match(line)
                    if m and (any(c in m.group(1) for c in ("'", '"', "\\"))
                              or "/*" in m.group(1) or "//" in m.group(1)):
                        out.extend(self._emit("Rule 19.2.3", None, i, fp,
                                              "', \" , \\ or a comment sequence appears in a header name"))
        return out

    def _emit(self, cpp_id: Optional[str], aut_id: Optional[str], line: int,
              fp: str, desc: str) -> List[Dict[str, Any]]:
        """One finding per applicable standard, cross-linked to the other."""
        cross = []
        if cpp_id:
            cross.append({"standard": "MISRA C++:2023", "rule_id": cpp_id})
        if aut_id:
            cross.append({"standard": "AUTOSAR C++14", "rule_id": aut_id})
        res = []
        if cpp_id:
            res.append(self._finding("misra_cpp", "MISRA C++:2023", cpp_id, line, fp, desc, cross))
        if aut_id:
            res.append(self._finding("autosar", "AUTOSAR C++14", aut_id, line, fp, desc, cross))
        return res

    def _finding(self, std_key: str, std_name: str, rule_id: str, line: int, fp: str,
                 desc: str, cross: List[Dict[str, str]]) -> Dict[str, Any]:
        title, sev = _meta(std_key).get(rule_id, ("", "Required"))
        return {
            "file": fp, "line": line, "rule_id": rule_id, "standard": std_name,
            "severity": sev, "engine": self.ENGINE,
            "description": f"{title} — {desc}" if title else desc,
            # cross-standard equivalents for the SAME construct (guide §12)
            "cross_standard": [c for c in cross if c["rule_id"] != rule_id],
        }
