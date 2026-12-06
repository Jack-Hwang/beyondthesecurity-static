"""
Native MISRA C:2012 rule engine — deterministic, in-house detection for the DECIDABLE,
single-translation-unit guidelines that need no external toolchain (no cppcheck/clang).

Scope of this engine (grounded in the MISRA C:2012 guidelines in `references/` and the
in-repo catalog `misramd/misra_c_2012_analyzer.json`, which carries each rule's official
title/category): the library, header, preprocessor, constant and single-exit rules that are
precisely detectable by lexical/structural analysis. These are exactly the high-value
Required/Mandatory rules a project must enforce and that otherwise depended on cppcheck being
installed. Rule ids/titles/categories are FACTS taken from the catalog; the detectors and the
descriptions are our own.

Precision first: source is comment- and string-stripped before matching, function-call rules
use a negative look-behind so member access (`obj.free(...)`, `p->exit(...)`) and identifiers
that merely end in a banned name (`my_free(...)`) are NOT flagged, and header rules match the
`#include` line. Every rule ships with compliant + non-compliant fixtures in the benchmark, so
each detector is proven to fire on the violation and stay silent on compliant code.
"""
import os
import re
from functools import lru_cache
from typing import Any, Dict, List, Tuple

_CATALOG = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                        "misramd", "misra_c_2012_analyzer.json")

# --- banned Standard Library FUNCTIONS: rule_id -> set of function names --------------
_BANNED_FUNCS: Dict[str, List[str]] = {
    "Rule 17.1": ["va_start", "va_arg", "va_end", "va_copy"],   # <stdarg.h> features
    "Rule 21.3": ["malloc", "calloc", "realloc", "free", "aligned_alloc"],
    "Rule 21.6": [  # Standard Library input/output (<stdio.h> / <wchar.h>)
        "printf", "fprintf", "sprintf", "snprintf", "vprintf", "vfprintf", "vsprintf",
        "vsnprintf", "scanf", "fscanf", "sscanf", "vscanf", "vfscanf", "vsscanf",
        "fopen", "freopen", "fclose", "fflush", "setbuf", "setvbuf", "fgetc", "fgets",
        "fputc", "fputs", "getc", "getchar", "gets", "putc", "putchar", "puts", "ungetc",
        "fread", "fwrite", "fseek", "ftell", "rewind", "fgetpos", "fsetpos", "clearerr",
        "feof", "ferror", "perror", "remove", "rename", "tmpfile", "tmpnam"],
    "Rule 21.7": ["atof", "atoi", "atol", "atoll"],
    "Rule 21.8": ["abort", "exit", "_Exit", "quick_exit", "getenv", "system"],
    "Rule 21.21": ["system"],   # <stdlib.h> system() — also called out separately (AMD3)
    "Rule 21.9": ["bsearch", "qsort"],
    "Rule 21.10": [  # <time.h> date/time functions
        "time", "clock", "difftime", "mktime", "asctime", "ctime", "gmtime",
        "localtime", "strftime", "wcsftime", "timespec_get"],
    "Rule 21.12": [  # <fenv.h> exception features (Amendment 1)
        "feclearexcept", "fegetexceptflag", "feraiseexcept", "fesetexceptflag",
        "fetestexcept"],
    "Rule 21.24": ["rand", "srand"],  # C:2025 / AMD4 random generator ban
}

# --- banned HEADERS: rule_id -> header basename ---------------------------------------
_BANNED_HEADERS: Dict[str, str] = {
    "Rule 21.4": "setjmp.h",
    "Rule 21.5": "signal.h",
    "Rule 21.10": "time.h",
    "Rule 21.11": "tgmath.h",
}

# C keywords a macro shall not redefine (Rule 20.4).
_C_KEYWORDS = {
    "auto", "break", "case", "char", "const", "continue", "default", "do", "double",
    "else", "enum", "extern", "float", "for", "goto", "if", "inline", "int", "long",
    "register", "restrict", "return", "short", "signed", "sizeof", "static", "struct",
    "switch", "typedef", "union", "unsigned", "void", "volatile", "while", "_Bool",
    "_Complex", "_Imaginary",
}


_C2025 = os.path.join(os.path.dirname(_CATALOG), "misra_c_2025_catalog.json")


@lru_cache(maxsize=1)
def _catalog_meta() -> Dict[str, Tuple[str, str]]:
    """rule_id -> (title, category) from the official catalog (authoritative facts)."""
    import json
    try:
        with open(_CATALOG, encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        return {}
    out = {}
    for r in data.get("rules", []) or []:
        out[r.get("id")] = (r.get("title") or "", r.get("category") or "Required")
    return out


@lru_cache(maxsize=1)
def _c2025_meta() -> Dict[str, Tuple[str, str]]:
    """id -> (summary, category) from the MISRA C:2025 rollup (C:2012 + AMD1-4). Used to
    cross-link findings to the current edition AND to supply title/category for amendment
    rules (e.g. Rule 21.24) that are not in the C:2012 base catalog."""
    import json
    try:
        with open(_C2025, encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        return {}
    return {e.get("id"): (e.get("summary") or "", e.get("category") or "Required")
            for e in data.get("entries", []) or []}


def _c2025_ids() -> frozenset:
    return frozenset(_c2025_meta().keys())


def _title_cat(rule_id: str) -> Tuple[str, str]:
    # C:2012 base first; fall back to the C:2025 rollup for amendment-added rules.
    if rule_id in _catalog_meta():
        return _catalog_meta()[rule_id]
    return _c2025_meta().get(rule_id, ("", "Required"))


def _clean_lines(raw_lines: List[str]) -> List[str]:
    """Strip block/line comments and string/char literal CONTENTS (kept as empty quotes)
    so a banned name inside a comment or string is never flagged."""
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


# a call to NAME that is NOT member access and NOT a longer identifier ending in NAME
def _call_re(name: str) -> re.Pattern:
    return re.compile(r"(?<![\w.>])" + re.escape(name) + r"\s*\(")


_INCLUDE_RE = re.compile(r'^\s*#\s*include\s*[<"]\s*([^>"]+)\s*[>"]')
_INCLUDE_ANY_RE = re.compile(r"^\s*#\s*include\b")
_INCLUDE_WELLFORMED_RE = re.compile(r'^\s*#\s*include\s*[<"]')
_DEFINE_RE = re.compile(r"^\s*#\s*define\s+([A-Za-z_]\w*)")
# the body of a function-like or object-like macro, after the name/params
_DEFINE_BODY_RE = re.compile(r"^\s*#\s*define\s+[A-Za-z_]\w*(?:\([^)]*\))?\s*(.*)$")
_UNDEF_RE = re.compile(r"^\s*#\s*undef\b")
# a label definition at statement start (not case/default, not '::', not a bitfield ' : n')
_LABEL_DEF_RE = re.compile(r"^\s*([A-Za-z_]\w*)\s*:(?![:=])")
_GOTO_RE = re.compile(r"(?<![\w])goto\s+([A-Za-z_]\w*)")
_LABEL_SKIP = {"default", "case", "public", "private", "protected", "signals", "slots"}
# integer literal with a leading 0 that is not 0/0x/0b and not a float (no '.'/'e')
_OCTAL_RE = re.compile(r"(?<![\w.])0[0-7]+(?![.\w])")
# a lowercase 'l' used as an integer-literal suffix (Rule 7.3)
_LSUFFIX_RE = re.compile(r"(?<![\w.])\d[\dxXa-fA-F]*[uU]?l")
# trigraph sequences (Rule 4.2)
_TRIGRAPH_RE = re.compile(r"\?\?[=/'()!<>\-]")
# a variable-length array: a declaration whose array size is an identifier (not a
# constant expression). Conservative: the size must be a single lowercase-containing
# identifier (ALL-CAPS is treated as a macro constant and NOT flagged).
_VLA_RE = re.compile(
    r"(?:^|[;{])\s*(?:const\s+|static\s+|volatile\s+|register\s+|extern\s+)*"
    r"(?:unsigned\s+|signed\s+)?"
    r"(?:char|short|int|long(?:\s+long)?|float|double|_Bool|bool|size_t|"
    r"u?int(?:8|16|32|64|_least\d+|_fast\d+|max|ptr)?_t|struct\s+\w+|enum\s+\w+|\w+_t)\s+"
    r"(?P<name>\w+)\s*\[\s*(?P<sz>[A-Za-z_]\w*)\s*\]")
# an unconditional terminator that may end a switch-clause (Rule 16.3)
_TERM_RE = re.compile(r"(?<![\w])(?:break|return|goto|continue|exit|abort)\b")

_NATIVE_RULE_IDS = frozenset(
    set(_BANNED_FUNCS) | set(_BANNED_HEADERS) | {
        "Rule 2.6", "Rule 3.1", "Rule 4.2", "Rule 7.1", "Rule 7.3",
        "Rule 15.1", "Rule 15.5", "Rule 16.3", "Rule 16.4", "Rule 16.5",
        "Rule 16.6", "Rule 18.8", "Rule 20.1", "Rule 20.2", "Rule 20.3",
        "Rule 20.4", "Rule 20.5", "Rule 20.10", "Rule 2.7", "Rule 13.3",
        "Rule 17.7",
        # round 8 expansion: decidable subset, each pinned with bad/good twins
        # round 8 expansion: decidable subset NOT already owned by
        # the structural engine (15.6 and the assignment-in-condition
        # class as Rule 14.4 live there - duplicating them made the
        # c0 fixture report the same defect twice)
        "Rule 15.7", "Rule 19.1", "Rule 20.7", "Rule 21.2",
        "Rule 20.7", "Rule 21.2",
    })


def native_rule_ids() -> frozenset:
    """Exact rule IDs with a concrete detector in this module."""
    return _NATIVE_RULE_IDS


class MisraC2012Runner:
    """Deterministic native detector for the decidable MISRA C:2012 library / header /
    preprocessor / constant / single-exit rules. C sources only."""

    ENGINE = "misra-c-2012"
    STANDARD = "MISRA C:2012"

    def run(self, file_path: str) -> List[Dict[str, Any]]:
        ext = os.path.splitext(file_path)[1].lower()
        if ext not in (".c", ".h"):
            return []
        try:
            with open(file_path, encoding="utf-8", errors="replace") as f:
                raw = f.readlines()
        except Exception:
            return []
        cleaned = _clean_lines(raw)
        out: List[Dict[str, Any]] = []
        out += self._headers(raw, file_path)
        out += self._includes(raw, file_path)
        out += self._functions(cleaned, file_path)
        out += self._preprocessor(raw, cleaned, file_path)
        out += self._constants(cleaned, file_path)
        out += self._single_exit(cleaned, file_path)
        out += self._unused_labels(cleaned, file_path)
        out += self._switch_rules(cleaned, file_path)
        out += self._goto_statements(cleaned, file_path)
        out += self._vla(cleaned, file_path)
        out += self._include_order(cleaned, file_path)
        out += self._comment_lexical(raw, file_path)
        out += self._function_contract_rules(cleaned, "\n".join(cleaned), file_path)
        out += self._flow_braces(cleaned, file_path)
        out += self._macro_params(raw, file_path)
        out += self._reserved_ids(cleaned, file_path)
        out += self._overlapping_copy(cleaned, file_path)
        return out

    # -- round 8 expansion: Rule 15.6 / 15.7 (compound bodies, else-if chains) ---
    _COND_RE = re.compile(r"^\s*(?:}\s*)?\b(else\s+if|if|else|for|while|switch)\b")

    def _flow_braces(self, cleaned: List[str], fp: str) -> List[Dict[str, Any]]:
        """Rule 15.7: an if...else-if CHAIN shall end with a final 'else'.

        Decidable subset, stated honestly: chains are tracked only when their
        'if' starts a line; a lone if (no else-if) is compliant without an
        else; the final else may open on the same line as the closing brace
        or the next one (lookahead). (Rule 15.6 and the
        assignment-in-condition class are owned by misra_guard.tools.structural
        - this module deliberately does NOT duplicate them.)"""
        out: List[Dict[str, Any]] = []
        n = len(cleaned)
        running = 0                       # live brace depth
        chain: List[Dict[str, Any]] = []  # {'depth_after', 'had_elseif', 'terminated'}
        else_close = re.compile(r"^\s*}\s*else\b")

        def _closed_without_else(entry: Dict[str, Any], line_idx: int) -> bool:
            if not entry["had_elseif"] or entry["terminated"]:
                return False
            j = line_idx                  # 0-based: first line AFTER the close
            while j < n and not cleaned[j].split("//")[0].strip():
                j += 1
            nxt = cleaned[j].split("//")[0].strip() if j < n else ""
            return not nxt.startswith("else")

        for i, code in enumerate(cleaned, 1):
            # _clean_lines wraps each surviving line in single quotes - unwrap
            # before the keyword/brace logic (the quote form also defeats
            # the '} else' regex otherwise)
            stripped = code.split("//")[0].strip().strip("'").strip()
            if not stripped:
                continue
            m = self._COND_RE.match(stripped)
            kw = m.group(1) if m else None
            # '} else ...' on this line terminates the block it closes
            if else_close.match(stripped) and chain:
                chain[-1]["terminated"] = True
            for ch in stripped:
                if ch == "{":
                    running += 1
                elif ch == "}":
                    running -= 1
                    while chain and chain[-1]["depth_after"] > running:
                        e = chain.pop()
                        if _closed_without_else(e, i):
                            out.append(self._finding(
                                "Rule 15.7", i, fp,
                                "if...else-if construct is not terminated "
                                "with a final 'else'"))
            if m and kw in ("if", "else if"):
                close_idx = None
                depth_p = 0
                for idx, chx in enumerate(stripped):
                    if chx == "(":
                        depth_p += 1
                    elif chx == ")":
                        depth_p -= 1
                        if depth_p == 0:
                            close_idx = idx
                            break
                if close_idx is None:
                    continue
                rest = stripped[close_idx + 1:].strip()
                if rest == "{" or rest.startswith("{"):
                    chain.append({"depth_after": running,
                                  "had_elseif": kw == "else if",
                                  "terminated": False})
        return out


    # -- round 8 expansion: Rule 20.7 (macro parameters unparenthesized) ---------
    _DEFINE_RE = re.compile(r"^\s*#\s*define\s+(\w+)\(([^)]*)\)\s+(.+)$")

    def _macro_params(self, raw: List[str], fp: str) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for i, line in enumerate(raw, 1):
            m = self._DEFINE_RE.match(line.rstrip())
            if not m:
                continue
            name, params, body = m.group(1), m.group(2), m.group(3)
            plist = [p.strip() for p in params.split(",") if p.strip()]
            if not plist:
                continue                        # object-like macro: not 20.7
            body_wo = re.sub(r"#\s*\w+", "", body)   # ignore # and ## operand forms
            body_wo = re.sub(r"\bdefined\s*\(\s*\w+\s*\)", "", body_wo)
            body_wo = re.sub(r"\w+##\w+", "", body_wo)
            for prm in plist:
                if re.search(r"(?<![\w])" + re.escape(prm) + r"(?![\w])", body_wo):
                    # the parameter appears UNWRAPPED in the body
                    if not re.search(r"\(\s*" + re.escape(prm) + r"\s*\)", body_wo):
                        out.append(self._finding(
                            "Rule 20.7", i, fp,
                            "macro parameter '%s' of '%s' appears "
                            "unparenthesized in the expansion" % (prm, name)))
                        break
        return out

    # -- round 8 expansion: Rule 21.2 (reserved identifiers) ---------------------
    _RESERVED_OK = frozenset({
        "_Static_assert", "_Bool", "_Complex", "_Imaginary", "_Alignas",
        "_Alignof", "_Atomic", "_Noreturn", "_Thread_local", "_Generic",
        "__func__", "__LINE__", "__FILE__", "__DATE__", "__TIME__",
        "__STDC__", "__STDC_VERSION__", "__STDC_HOSTED__",
    })
    _RESERVED_RE = re.compile(r"\b(_[A-Z]\w*|\w*__\w*|_[A-Za-z]\w*__\w*)\b")
    _DECL_RE = re.compile(
        r"^\s*(?:typedef\s+|static\s+|extern\s+|const\s+|volatile\s+|"
        r"(?:unsigned|signed)\s+)*(?:void|char|short|int|long|float|double|"
        r"_Bool|bool|size_t|u?int\d+_t|u?int_least\d+_t|u?int_fast\d+_t|"
        r"uintmax_t|intmax_t|intptr_t|uintptr_t|struct\s+\w+|union\s+\w+|"
        r"enum\s+\w+)\b[^;]*;")

    def _reserved_ids(self, cleaned: List[str], fp: str) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        seen: set = set()
        for i, code in enumerate(cleaned, 1):
            if not self._DECL_RE.match(code):
                continue                        # usage lines are too noisy
            for m in self._RESERVED_RE.finditer(code):
                tok = m.group(0)
                if tok in self._RESERVED_OK or tok in seen:
                    continue
                seen.add(tok)
                out.append(self._finding(
                    "Rule 21.2", i, fp,
                    "'%s' is a reserved identifier (leading '_' + uppercase "
                    "/ double underscore) and shall not be declared" % tok))
        return out

    # -- round 8 expansion: Rule 19.1 (overlapping copy, same-object subset) -----
    _COPY_FUNCS = ("memcpy", "memmove", "strcpy", "strncpy", "strcat",
                   "strncat", "sprintf")

    def _overlapping_copy(self, cleaned: List[str], fp: str) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for i, code in enumerate(cleaned, 1):
            for fn in self._COPY_FUNCS:
                m = re.search(r"(?<![\w])" + fn + r"\s*\(", code)
                if not m:
                    continue
                depth, args, cur = 0, [], ""
                start = m.end() - 1
                for idx in range(start, len(code)):
                    ch = code[idx]
                    if ch == "(":
                        depth += 1
                        if depth == 1:
                            continue
                    elif ch == ")":
                        depth -= 1
                        if depth == 0:
                            args.append(cur)
                            break
                    if depth >= 1 and ch == "," and depth == 1:
                        args.append(cur)
                        cur = ""
                        continue
                    if depth >= 1:
                        cur += ch
                if len(args) >= 2:
                    dst = args[0].strip().lstrip("&").strip()
                    src = args[1].strip().lstrip("&").strip()
                    if dst and dst == src and not dst.startswith('"'):
                        out.append(self._finding(
                            "Rule 19.1", i, fp,
                            f"{fn}: source and destination are the same object "
                            f"'{dst}' (undefined behaviour by overlap)"))
        return out

    def _function_contract_rules(self, cleaned, source, fp):
        """Decidable function-contract rules added in C:2025 coverage tier."""
        out = []
        try:
            from misra_guard.dataflow.cpp_resource import _parse_functions, _stmts
            functions = _parse_functions(cleaned, source, "c")
        except Exception:
            return out

        # Same-TU non-void signatures provide exact evidence for discarded results.
        nonvoid = set()
        signature = re.compile(
            r"^\s*(?!void\b)(?:static\s+|extern\s+|inline\s+|const\s+)*"
            r"[A-Za-z_]\w*(?:\s+|\s*[*])+(?P<name>[A-Za-z_]\w*)\s*\(")
        for line in cleaned:
            match = signature.match(line)
            if match:
                nonvoid.add(match.group("name"))

        for function in functions:
            body_text = "\n".join(code for _line, code in function.body)
            # Rule 2.7: a named parameter that never appears in the function body.
            header_line = ""
            first_line = function.body[0][0] if function.body else 1
            for index in range(max(0, first_line - 3), min(len(cleaned), first_line)):
                if "(" in cleaned[index]:
                    header_line += " " + cleaned[index]
            params = re.search(r"\((.*)\)", header_line)
            if params:
                for parameter in params.group(1).split(","):
                    name = re.search(r"([A-Za-z_]\w*)\s*(?:\[[^]]*\])?\s*$", parameter)
                    if (name and name.group(1) != "void" and
                            not re.search(r"\b" + re.escape(name.group(1)) + r"\b", body_text)):
                        out.append(self._finding(
                            "Rule 2.7", first_line, fp,
                            f"function parameter '{name.group(1)}' is never used"))

            for lineno, statement in _stmts(function.body):
                s = statement.strip()

                def _has_133_violation(expr: str) -> bool:
                    incs = len(re.findall(r"(?:\+\+|--)", expr))
                    assign = re.search(r"(?<![=!<>+\-*/%&|^])=(?!=)", expr)
                    compound = re.search(r"(?:\+=|-=|\*=|/=|%=|&=|\|=|\^=|<<=|>>=)", expr)
                    return bool(incs and (incs > 1 or assign or compound))

                # Rule 13.3: ++/-- plus another side effect in one FULL
                # expression. A for-header's three clauses are separate full
                # expressions (C11 6.8.5.3) - judge each clause on its own,
                # else `for (i = 0; ...; ++i)` is a false positive. The body
                # travels inside the same _stmts blob: judge its fragments
                # separately so a body-side violation is not lost.
                for_head = re.match(r"^\s*for\s*\(", s)
                if for_head:
                    start = s.index("(", for_head.end() - 1)
                    depth_p, end = 0, None
                    for idx in range(start, len(s)):
                        if s[idx] == "(":
                            depth_p += 1
                        elif s[idx] == ")":
                            depth_p -= 1
                            if depth_p == 0:
                                end = idx
                                break
                    header = s[start + 1:end] if end is not None else ""
                    rest = s[end + 1:] if end is not None else s
                    clauses, cur, dp = [], "", 0
                    for ch in header:
                        if ch == "(":
                            dp += 1
                        elif ch == ")":
                            dp -= 1
                        if ch == ";" and dp == 0:
                            clauses.append(cur)
                            cur = ""
                            continue
                        cur += ch
                    clauses.append(cur)
                    body_frags = re.sub(r"[{}]", " ", rest).split(";")
                    if any(_has_133_violation(c) for c in clauses) or \
                            any(_has_133_violation(f) for f in body_frags):
                        out.append(self._finding(
                            "Rule 13.3", lineno, fp,
                            "a full expression combines ++/-- with another "
                            "side effect (for-clause or loop body)"))
                elif _has_133_violation(s):
                    out.append(self._finding(
                        "Rule 13.3", lineno, fp,
                        "a full expression combines ++/-- with another side effect"))

                # Rule 17.7: bare call to a same-TU non-void function. Explicit
                # (void) cast, assignment, return, condition, and argument uses differ.
                bare = re.fullmatch(r"([A-Za-z_]\w*)\s*\([^;]*\)", s)
                if bare and bare.group(1) in nonvoid:
                    out.append(self._finding(
                        "Rule 17.7", lineno, fp,
                        f"return value of non-void function '{bare.group(1)}' is discarded"))
        return out

    def _finding(self, rule_id: str, line: int, file_path: str, detail: str) -> Dict[str, Any]:
        title, cat = _title_cat(rule_id)
        f = {
            "file": file_path, "line": line, "rule_id": rule_id,
            "standard": self.STANDARD, "severity": cat, "engine": self.ENGINE,
            "description": f"{title} — {detail}" if title else detail,
        }
        # the guideline carries over into MISRA C:2025 (C:2012 + AMD1-4) -> cross-link it,
        # so a C:2012 finding is also actionable against the current edition.
        if rule_id in _c2025_ids():
            f["cross_standard"] = [{"standard": "MISRA C:2025", "rule_id": rule_id}]
        return f

    # -- headers (Rule 21.4/21.5/21.10/21.11) -----------------------------------------
    def _headers(self, raw: List[str], fp: str) -> List[Dict[str, Any]]:
        out = []
        for i, line in enumerate(raw, 1):
            m = _INCLUDE_RE.match(line)
            if not m:
                continue
            hdr = m.group(1).strip().replace("\\", "/").split("/")[-1].lower()
            for rid, banned in _BANNED_HEADERS.items():
                if hdr == banned:
                    out.append(self._finding(rid, i, fp, f"#include <{banned}> is prohibited"))
        return out

    # -- banned library functions (Rule 17.1/21.3/21.6/21.7/21.8/21.9/21.10/21.12) ----
    def _functions(self, cleaned: List[str], fp: str) -> List[Dict[str, Any]]:
        out = []
        for rid, names in _BANNED_FUNCS.items():
            for name in names:
                rx = _call_re(name)
                for i, code in enumerate(cleaned, 1):
                    if rx.search(code):
                        out.append(self._finding(rid, i, fp, f"call to prohibited function '{name}'"))
        return out

    # -- #include well-formedness (Rule 20.2 bad chars, Rule 20.3 malformed) ------------
    def _includes(self, raw: List[str], fp: str) -> List[Dict[str, Any]]:
        out = []
        for i, line in enumerate(raw, 1):
            if not _INCLUDE_ANY_RE.match(line):
                continue
            if not _INCLUDE_WELLFORMED_RE.match(line):
                # #include not followed by <filename> or "filename" (e.g. macro form)
                out.append(self._finding("Rule 20.3", i, fp,
                                         "#include is not followed by a <filename> or \"filename\""))
                continue
            m = _INCLUDE_RE.match(line)
            if m:
                name = m.group(1)
                if any(c in name for c in ("'", '"', "\\")) or "/*" in name or "//" in name:
                    out.append(self._finding("Rule 20.2", i, fp,
                                             "', \" , \\ or a comment sequence appears in a header name"))
        return out

    # -- preprocessor (20.4 macro==keyword, 20.5 #undef, 20.10 #/## operators) ----------
    def _preprocessor(self, raw: List[str], cleaned: List[str], fp: str) -> List[Dict[str, Any]]:
        out = []
        for i, line in enumerate(raw, 1):
            dm = _DEFINE_RE.match(line)
            if dm and dm.group(1) in _C_KEYWORDS:
                out.append(self._finding("Rule 20.4", i, fp,
                                         f"macro '{dm.group(1)}' has the same name as a keyword"))
            if dm:
                bm = _DEFINE_BODY_RE.match(line)
                body = bm.group(1) if bm else ""
                # strip string/char literals so a '#' inside a string isn't counted
                body = re.sub(r'"(?:[^"\\]|\\.)*"', "", body)
                # strip block and line comments from the body so that comment text
                # containing '#' or '##' does not produce false Rule 20.10 positives
                # (e.g. `#define FOO 1 /* use ## concat elsewhere */`)
                body = re.sub(r'/\*.*?\*/', "", body)
                body = body.split("//", 1)[0]
                if re.search(r"##", body) or re.search(r"(?<!#)#(?!#)\s*[A-Za-z_]", body):
                    out.append(self._finding("Rule 20.10", i, fp,
                                             "the # or ## preprocessor operator is used"))
            if _UNDEF_RE.match(line):
                out.append(self._finding("Rule 20.5", i, fp, "#undef should not be used"))
        return out

    # -- Rule 2.6: a function should not contain unused label declarations --------------
    def _unused_labels(self, cleaned: List[str], fp: str) -> List[Dict[str, Any]]:
        defined: Dict[str, int] = {}
        gotoed = set()
        for i, code in enumerate(cleaned, 1):
            for g in _GOTO_RE.findall(code):
                gotoed.add(g)
            m = _LABEL_DEF_RE.match(code)
            if m:
                name = m.group(1)
                # exclude keywords and access-specifiers; require it looks like a label line
                if name not in _LABEL_SKIP and name not in _C_KEYWORDS:
                    defined.setdefault(name, i)
        out = []
        for name, line in defined.items():
            if name not in gotoed:
                out.append(self._finding("Rule 2.6", line, fp,
                                         f"label '{name}' is declared but never referenced by a goto"))
        return out

    # -- constants (Rule 7.1 octal, Rule 7.3 lowercase 'l' suffix) ---------------------
    def _constants(self, cleaned: List[str], fp: str) -> List[Dict[str, Any]]:
        out = []
        for i, code in enumerate(cleaned, 1):
            if _OCTAL_RE.search(code):
                out.append(self._finding("Rule 7.1", i, fp, "octal constant used"))
            if _LSUFFIX_RE.search(code):
                out.append(self._finding("Rule 7.3", i, fp,
                                         "lowercase 'l' in an integer-constant suffix (use 'L')"))
        return out

    # -- switch well-formedness (Rule 16.5 default position, Rule 16.6 >=2 clauses) -----
    def _switch_rules(self, cleaned: List[str], fp: str) -> List[Dict[str, Any]]:
        """Find each switch body (brace-matched) and inspect its TOP-LEVEL case/default
        labels only (nested switches/blocks are skipped by relative brace depth)."""
        # char-offset text + offset->line map
        text_parts, line_of = [], []
        for i, code in enumerate(cleaned, 1):
            text_parts.append(code + "\n")
            line_of.extend([i] * (len(code) + 1))
        text = "".join(text_parts)
        out: List[Dict[str, Any]] = []
        for m in re.finditer(r"\bswitch\b\s*\(", text):
            # find the '{' that opens the switch body (skip the controlling expression)
            depth = 0
            j = m.end() - 1
            while j < len(text):
                if text[j] == "(":
                    depth += 1
                elif text[j] == ")":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            k = j + 1
            while k < len(text) and text[k] in " \t\r\n":
                k += 1
            if k >= len(text) or text[k] != "{":
                continue
            # brace-match the body
            bdepth = 0
            end = k
            while end < len(text):
                if text[end] == "{":
                    bdepth += 1
                elif text[end] == "}":
                    bdepth -= 1
                    if bdepth == 0:
                        break
                end += 1
            body = text[k + 1:end]
            base = k + 1
            labels = []  # (kind, offset_in_body, line)
            d = 0
            for lm in re.finditer(r"[{}]|(?<![\w])case\b|(?<![\w])default\b", body):
                tok = lm.group(0)
                if tok == "{":
                    d += 1
                elif tok == "}":
                    d -= 1
                elif d == 0:  # only labels at the switch's own top level
                    labels.append((tok, lm.start(), line_of[base + lm.start()]))
            sw_line = line_of[m.start()]
            if len(labels) < 2:
                out.append(self._finding("Rule 16.6", sw_line, fp,
                                         f"switch has {len(labels)} clause(s); at least two are required"))
            kinds = [t for t, _, _ in labels]
            defaults = [i for i, t in enumerate(kinds) if t == "default"]
            if defaults:
                di = defaults[0]
                if di != 0 and di != len(labels) - 1:
                    out.append(self._finding("Rule 16.5", labels[di][2], fp,
                                             "the default label is neither the first nor the last switch clause"))
            else:
                # Rule 16.4: every switch statement shall have a default label
                out.append(self._finding("Rule 16.4", sw_line, fp,
                                         "switch statement has no default label"))
            # Rule 16.3: every non-empty switch-clause shall be terminated by an
            # unconditional break/return/goto (empty clauses = stacked labels fall
            # through, which is permitted). Conservative: a clause containing ANY
            # terminator token anywhere is treated as terminated (avoids FPs on
            # terminators nested in blocks).
            for idx in range(len(labels)):
                seg_start = labels[idx][1]
                seg_end = labels[idx + 1][1] if idx + 1 < len(labels) else len(body)
                clause = body[seg_start:seg_end]
                clause_body = clause.split(":", 1)[1] if ":" in clause else clause
                if clause_body.strip() == "":
                    continue
                if not _TERM_RE.search(clause_body):
                    out.append(self._finding("Rule 16.3", labels[idx][2], fp,
                                             "switch-clause is not terminated by an unconditional "
                                             "break/return/goto"))
        return out

    # -- Rule 15.5: a function should have a single point of exit at the end ------------
    def _single_exit(self, cleaned: List[str], fp: str) -> List[Dict[str, Any]]:
        """Count return statements per top-level function body (brace depth). More than one
        return, or a single return that is not the final statement, violates 15.5. We report
        only the clear case: >= 2 return statements in one function body."""
        out = []
        depth = 0
        in_func = False
        func_start = 0
        returns: List[int] = []
        _ret = re.compile(r"(?<![\w])return\b")
        for i, code in enumerate(cleaned, 1):
            opens = code.count("{")
            closes = code.count("}")
            if not in_func and opens > 0 and depth == 0:
                # heuristic: a '{' at file scope opens a function/aggregate body
                in_func = True
                func_start = i
                returns = []
            if in_func:
                returns.extend([i] * len(_ret.findall(code)))
            depth += opens - closes
            if in_func and depth <= 0:
                if len(returns) >= 2:
                    out.append(self._finding("Rule 15.5", returns[1], fp,
                                             f"function has {len(returns)} return statements "
                                             f"(lines {', '.join(map(str, returns))}); single exit required"))
                in_func = False
                depth = 0
        return out

    # -- Rule 15.1: the goto statement should not be used ------------------------------
    def _goto_statements(self, cleaned: List[str], fp: str) -> List[Dict[str, Any]]:
        out = []
        for i, code in enumerate(cleaned, 1):
            for _ in _GOTO_RE.finditer(code):
                out.append(self._finding("Rule 15.1", i, fp, "goto statement used"))
        return out

    # -- Rule 18.8: variable-length array types shall not be used ----------------------
    def _vla(self, cleaned: List[str], fp: str) -> List[Dict[str, Any]]:
        out = []
        for i, code in enumerate(cleaned, 1):
            m = _VLA_RE.search(code)
            if m and not m.group("sz").isupper():   # ALL-CAPS size == macro constant, allowed
                out.append(self._finding("Rule 18.8", i, fp,
                                         f"array '{m.group('name')}' is sized by a non-constant "
                                         f"expression '{m.group('sz')}' (variable-length array)"))
        return out

    # -- Rule 20.1: #include shall only be preceded by preprocessor directives/comments -
    def _include_order(self, cleaned: List[str], fp: str) -> List[Dict[str, Any]]:
        out = []
        seen_code = False
        for i, code in enumerate(cleaned, 1):
            s = code.strip()
            if not s:
                continue
            if _INCLUDE_ANY_RE.match(code):
                if seen_code:
                    out.append(self._finding("Rule 20.1", i, fp,
                                             "#include is preceded by code other than preprocessor "
                                             "directives or comments"))
                continue
            if not s.startswith("#"):
                seen_code = True
        return out

    # -- Rule 4.2 (trigraphs) + Rule 3.1 ('/*' or '//' within a comment) ---------------
    def _comment_lexical(self, raw: List[str], fp: str) -> List[Dict[str, Any]]:
        """Char scanner over raw lines that tracks block-comment + string state so a
        comment marker inside a string literal is never mistaken for a comment."""
        out = []
        in_block = False
        for i, line in enumerate(raw, 1):
            if _TRIGRAPH_RE.search(line):
                out.append(self._finding("Rule 4.2", i, fp, "trigraph sequence used"))
            in_str = None
            j, L, flagged = 0, len(line), False
            while j < L:
                two = line[j:j + 2]
                if in_block:
                    if not flagged and (two == "/*" or two == "//"):
                        out.append(self._finding("Rule 3.1", i, fp,
                                                 "'/*' or '//' appears within a comment"))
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
                    if not flagged and "/*" in line[j + 2:]:
                        out.append(self._finding("Rule 3.1", i, fp,
                                                 "'/*' appears within a // comment"))
                    break
                j += 1
        return out
