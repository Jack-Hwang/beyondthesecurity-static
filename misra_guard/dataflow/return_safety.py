"""
Return-safety dataflow — CWE-562 "Return of Stack Variable Address".

A function that returns the address of one of its own locals hands the caller a
pointer into a stack frame that no longer exists; any later use is undefined
behaviour (a classic Coverity RETURN_LOCAL / clang -Wreturn-stack-address defect).

    int *f(void){ int x = 3;   return &x;   }   // &local
    char *g(void){ char b[64]; return b;    }   // local array decays to &b[0]
    int *h(void){ int x; int *p = &x; return p; } // pointer aliases a local

The checker parses each function, records which names are locals declared IN the
body (parameters, `static` locals and globals are excluded — their storage
outlives the call), tracks a pointer that is assigned the address of a local, and
flags a `return` of such an address. Deliberately conservative: it only fires when
the returned name is provably a stack local of this function, so a pointer that
came from malloc()/a parameter/a global is never flagged. Intra-procedural,
offline, no toolchain.
"""
import os
import re
import logging
from typing import List, Dict, Any, Tuple

logger = logging.getLogger("ReturnSafety")

_ID = r"[A-Za-z_]\w*"
_CONTROL_KW = {"if", "for", "while", "switch", "return", "sizeof", "do", "else"}
_TYPE_KW = {"const", "static", "register", "volatile", "unsigned", "signed",
            "struct", "union", "enum", "void", "char", "short", "int", "long",
            "float", "double", "size_t", "ssize_t", "bool", "wchar_t", "FILE",
            "auto", "inline", "extern"}
_TYPE_START = (r"(?:const\s+|static\s+|register\s+|volatile\s+|unsigned\s+|signed\s+|"
               r"struct\s+\w+\s+|union\s+\w+\s+|enum\s+\w+\s+)*"
               r"(?:void|char|short|int|long|float|double|size_t|ssize_t|bool|wchar_t|"
               r"u?int\w+_t|\w+_t)\b")
_HEADER_RE = re.compile(r"^\s*[A-Za-z_][\w\s\*\&]*?\b(" + _ID + r")\s*\(([^;{}]*)\)\s*(\{.*)?$")


def _clean_lines(raw_lines: List[str]) -> List[str]:
    out, in_block = [], False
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


def _split_stmts(code: str) -> List[str]:
    out, depth, cur = [], 0, []
    for ch in code:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == ";" and depth == 0:
            s = "".join(cur).strip()
            if s:
                out.append(s)
            cur = []
        else:
            cur.append(ch)
    s = "".join(cur).strip()
    if s:
        out.append(s)
    return out


class _Func:
    __slots__ = ("name", "params", "body")

    def __init__(self, name, params, body):
        self.name, self.params, self.body = name, params, body


def _parse_params(param_str: str) -> List[str]:
    if not param_str.strip() or param_str.strip() == "void":
        return []
    names = []
    depth, cur, parts = 0, [], []
    for ch in param_str:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(cur)); cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    for p in parts:
        p = re.sub(r"\[[^\]]*\]", "", p)
        ids = [t for t in re.findall(_ID, p) if t not in _TYPE_KW]
        if ids:
            names.append(ids[-1])
    return names


def _parse_functions(clean: List[str]) -> List[_Func]:
    funcs, i, n = [], 0, len(clean)
    while i < n:
        line = clean[i]
        m = _HEADER_RE.match(line)
        if m and ("{" in line or (i + 1 < n and clean[i + 1].strip().startswith("{"))):
            name = m.group(1)
            if name in _CONTROL_KW:
                i += 1
                continue
            params = _parse_params(m.group(2))
            depth, started, body, j = 0, False, [], i
            while j < n:
                cj = clean[j]
                depth += cj.count("{") - cj.count("}")
                if "{" in cj:
                    started = True
                if started:
                    seg = cj[cj.find("{") + 1:] if (j == i and "{" in cj) else cj
                    body.append((j + 1, seg))
                if started and depth <= 0:
                    break
                j += 1
            funcs.append(_Func(name, params, body))
            i = j + 1
            continue
        i += 1
    return funcs


class ReturnSafetyScanner:
    """Detect CWE-562 return-of-stack-address, intra-procedurally."""

    def run(self, filepath: str) -> List[Dict[str, Any]]:
        ext = os.path.splitext(filepath)[1].lower()
        if ext not in (".c", ".h", ".cpp", ".cc", ".cxx", ".hpp"):
            return []
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                raw = f.readlines()
        except Exception:
            return []
        clean = _clean_lines(raw)
        findings: List[Dict[str, Any]] = []
        for fn in _parse_functions(clean):
            findings.extend(self._analyze(filepath, fn))
        seen, out = set(), []
        for f in sorted(findings, key=lambda x: x["line"]):
            if f["line"] not in seen:
                seen.add(f["line"])
                out.append(f)
        if out:
            logger.info("return-safety: %d finding(s) in %s.", len(out), os.path.basename(filepath))
        return out

    def _analyze(self, filepath: str, fn: _Func) -> List[Dict[str, Any]]:
        params = set(fn.params)
        locals_: set = set()          # stack locals declared in the body
        arrays: set = set()           # local arrays (decay to &arr[0])
        alias_local: Dict[str, bool] = {}   # pointer -> currently aliases a local?
        decl_line: Dict[str, int] = {}
        hits: List[Dict[str, Any]] = []

        stmts = [(ln, s) for ln, code in fn.body for s in _split_stmts(code)]
        for lineno, code in stmts:
            code = code.strip()
            if not code:
                continue

            # -- local declarations (T name; / T name[...]; / T *p = &x;) --------
            is_static = bool(re.match(r"^\s*static\b", code))
            decl = re.match(r"^(?:const\s+|register\s+|volatile\s+)*"
                            r"(" + _TYPE_START + r")\s*(\*+)?\s*(" + _ID + r")\s*(\[[^\]]*\])?(.*)$", code)
            if decl and not is_static:
                is_ptr = bool(decl.group(2))
                nm = decl.group(3)
                is_arr = bool(decl.group(4))
                rest = decl.group(5) or ""
                if nm not in params:
                    decl_line.setdefault(nm, lineno)
                    if is_arr:
                        arrays.add(nm)
                    elif not is_ptr:
                        locals_.add(nm)
                    if is_ptr:
                        # pointer local: does its initializer take a local address?
                        alias_local[nm] = self._rhs_is_local_addr(rest, locals_, arrays)
                # a declaration is not a return; continue to next statement
                continue

            # -- pointer reassignment: p = &local / p = malloc / p = param -------
            # Track ALL simple assignments, not just variables already in alias_local.
            # Without this, a parameter pointer reassigned to a local address
            # (e.g. `int *p` is a param, then `p = &x;` inside the body) is
            # silently ignored, and `return p;` is never flagged (false negative).
            am = re.match(r"^\s*(" + _ID + r")\s*(?<![=!<>+\-*/%&|^])=(?!=)\s*(.*)$", code)
            if am:
                alias_local[am.group(1)] = self._rhs_is_local_addr(am.group(2), locals_, arrays)

            # -- return of a stack address --------------------------------------
            rm = re.match(r"^return\b(.*)$", code)
            if rm:
                expr = rm.group(1).strip().strip(";").strip()
                self._check_return(filepath, lineno, expr, locals_, arrays,
                                   alias_local, decl_line, hits)
        return hits

    @staticmethod
    def _rhs_is_local_addr(rhs: str, locals_: set, arrays: set) -> bool:
        rhs = rhs.lstrip("= ").strip()
        m = re.match(r"^&\s*(" + _ID + r")\b", rhs)
        if m and (m.group(1) in locals_ or m.group(1) in arrays):
            # Covers both `&scalar_local` and `&arr[0]` (the identifier after &
            # is the array name, which is a stack-allocated object).
            return True
        # bare local array on the RHS decays to its stack address (&arr[0])
        m2 = re.match(r"^(" + _ID + r")\s*$", rhs)
        if m2 and m2.group(1) in arrays:
            return True
        return False

    def _check_return(self, filepath, lineno, expr, locals_, arrays, alias_local, decl_line, hits):
        # return &local;  (optionally with a trailing [index] on an array element
        # of a local array — still a stack address)
        m = re.match(r"^&\s*(" + _ID + r")\b", expr)
        if m and (m.group(1) in locals_ or m.group(1) in arrays):
            return self._emit(filepath, lineno, m.group(1), "address-of-local",
                              f"returns &{m.group(1)}, the address of local variable "
                              f"'{m.group(1)}' (declared at line {decl_line.get(m.group(1), lineno)})",
                              hits)
        # return arr;  where arr is a local array (decays to &arr[0])
        m = re.match(r"^(" + _ID + r")\s*$", expr)
        if m and m.group(1) in arrays:
            return self._emit(filepath, lineno, m.group(1), "local-array-decay",
                              f"returns local array '{m.group(1)}', which decays to the "
                              f"address of its first element on the dead stack frame",
                              hits)
        # return p;  where p currently aliases a local address
        if m and alias_local.get(m.group(1)):
            return self._emit(filepath, lineno, m.group(1), "pointer-to-local",
                              f"returns pointer '{m.group(1)}', which was assigned the "
                              f"address of a local variable of this function", hits)

    @staticmethod
    def _emit(filepath, lineno, var, cat, detail, hits):
        hits.append({
            "file": filepath, "line": lineno, "rule_id": "Rule CWE-562", "standard": "CWE",
            "severity": "Mandatory", "cwe": "CWE-562", "engine": "return-safety",
            "finding_type": "security", "security_category": f"return-{cat}",
            "description": ("Return of stack variable address: the function " + detail +
                            ". The pointer dangles once the function returns; dereferencing "
                            "it is undefined behaviour. Return heap memory or an out-parameter."),
            "flow": [{"line": lineno, "desc": detail}],
            "flow_text": f"line {lineno}: {detail}",
        })
