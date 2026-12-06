"""
API-misuse checks — dangerous/banned functions (CWE-676 / CWE-377 / CWE-770) and
mismatched allocation/deallocation (CWE-762). These are the "use the right API"
findings Coverity, Fortify and CERT all ship; they are pattern- and pairing-based,
not dataflow, and complement the taint/memory engines.

  CWE-242/377/676/770  Banned / dangerous function
    A curated list of functions that cannot be used safely or have a mandated
    secure replacement — gets() (no bounds), mktemp()/tmpnam() (temp-file race),
    strtok()/gmtime()/asctime() (not reentrant), getwd()/cuserid() (unsafe), and
    alloca() (unbounded stack). Each finding names the secure alternative.

  CWE-762  Mismatched memory management
    Memory allocated with one family and released with an incompatible one, in the
    SAME function (so it is a true intra-procedural mismatch, not a factory pattern):
      malloc()/calloc()/realloc()/strdup()  must pair with  free()
      new T                                 must pair with  delete
      new T[]                               must pair with  delete[]
    e.g. `p = new int[4]; free(p);` or `p = malloc(8); delete p;`.

Deliberately precise — the banned list excludes bounded-copy functions (those are
the taint/Error Prone engines' job) to avoid double-reporting, and CWE-762 only
fires when BOTH the allocation and the mismatched release are seen for one pointer.
Offline, no toolchain.
"""
import os
import re
import logging
from typing import List, Dict, Any, Optional, Tuple

logger = logging.getLogger("ApiMisuse")

_ID = r"[A-Za-z_]\w*"
_CONTROL_KW = {"if", "for", "while", "switch", "return", "sizeof", "do", "else"}
_HEADER_RE = re.compile(r"^\s*[A-Za-z_][\w\s\*\&]*?\b(" + _ID + r")\s*\(([^;{}]*)\)\s*(\{.*)?$")

# Banned / dangerous function -> (cwe, message with the secure alternative).
_BANNED = {
    "gets": ("CWE-242", "gets() cannot be used safely (no bound) — use fgets(buf, sizeof buf, stdin)."),
    "mktemp": ("CWE-377", "mktemp() is a temp-file race — use mkstemp()."),
    "tmpnam": ("CWE-377", "tmpnam() is a temp-file race — use mkstemp()."),
    "tempnam": ("CWE-377", "tempnam() is a temp-file race — use mkstemp()."),
    "getwd": ("CWE-676", "getwd() has no output bound — use getcwd(buf, size)."),
    "cuserid": ("CWE-676", "cuserid() is unsafe/obsolete — use getpwuid(geteuid())."),
    "strtok": ("CWE-676", "strtok() is not reentrant (shared state) — use strtok_r()."),
    "gmtime": ("CWE-676", "gmtime() is not reentrant — use gmtime_r()."),
    "localtime": ("CWE-676", "localtime() is not reentrant — use localtime_r()."),
    "asctime": ("CWE-676", "asctime() is not reentrant/bounded — use strftime()."),
    "ctime": ("CWE-676", "ctime() is not reentrant — use ctime_r()/strftime()."),
    "rand_r": ("CWE-338", "rand_r() is not cryptographically secure — use a CSPRNG for secrets."),
    "alloca": ("CWE-770", "alloca() can exhaust the stack on large/unchecked sizes — use malloc()."),
    "getpass": ("CWE-676", "getpass() is obsolete/unsafe — use a termios-based prompt."),
}

# Allocation call -> kind.  Deallocation forms handled separately.
_ALLOC_KIND = {"malloc": "c", "calloc": "c", "realloc": "c",
               "strdup": "c", "strndup": "c", "aligned_alloc": "c"}
_COMPATIBLE = {"c": "free", "new": "delete", "new[]": "delete[]"}
_KIND_LABEL = {"c": "malloc-family", "new": "new", "new[]": "new[]"}
_DEALLOC_LABEL = {"free": "free()", "delete": "delete", "delete[]": "delete[]"}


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
    __slots__ = ("name", "body")

    def __init__(self, name, body):
        self.name, self.body = name, body


def _parse_functions(clean: List[str], raw_text=None, language: str = "c") -> List[_Func]:
    # Prefer the real tree-sitter frontend when raw source is available (finds
    # multi-line signatures, trailing-return types, ctor init-lists, complex
    # declarators and C++ methods the regex header match below misses); else fall back.
    if raw_text is not None:
        try:
            from misra_guard import frontend
            _lang = "cpp" if language in ("cpp", "c++", "cxx", "cc", "hpp", "hh", "hxx") else "c"
            fr = frontend.functions(raw_text, clean, _lang)
            if fr is not None:
                return [_Func(name, body) for (name, _params, body) in fr]
        except Exception:
            pass
    funcs, i, n = [], 0, len(clean)
    while i < n:
        line = clean[i]
        m = _HEADER_RE.match(line)
        if m and ("{" in line or (i + 1 < n and clean[i + 1].strip().startswith("{"))):
            name = m.group(1)
            if name in _CONTROL_KW:
                i += 1
                continue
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
            funcs.append(_Func(name, body))
            i = j + 1
            continue
        i += 1
    return funcs


class ApiMisuseScanner:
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
        self._banned(filepath, clean, findings)
        for fn in _parse_functions(clean, "".join(raw), ext.lstrip(".")):
            self._mismatched_alloc(filepath, fn, findings)
        seen, out = set(), []
        for f in sorted(findings, key=lambda x: x["line"]):
            k = (f["line"], f["cwe"], f.get("_k"))
            if k not in seen:
                seen.add(k)
                f.pop("_k", None)
                out.append(f)
        if out:
            logger.info("api-misuse: %d finding(s) in %s.", len(out), os.path.basename(filepath))
        return out

    @staticmethod
    def _mk(filepath, line, cwe, sev, cat, desc, k=""):
        return {"file": filepath, "line": line, "rule_id": f"Rule {cwe}", "standard": "CWE",
                "severity": sev, "cwe": cwe, "engine": "api-misuse",
                "finding_type": "security", "security_category": cat, "description": desc, "_k": k}

    def _banned(self, filepath, clean, findings):
        for lineno, code in enumerate(clean, 1):
            for fn, (cwe, msg) in _BANNED.items():
                # a real call: `fn(` not preceded by a member/qualifier char, and not
                # its own definition/declaration on this line.
                if re.search(r"(?<![\w.>])" + re.escape(fn) + r"\s*\(", code):
                    if re.match(r"^\s*[A-Za-z_][\w\s\*\&]*\b" + re.escape(fn) + r"\s*\([^;]*\)\s*\{?\s*$", code):
                        continue  # looks like a definition of a same-named function
                    findings.append(self._mk(filepath, lineno, cwe, "Required",
                                             "banned-function", msg, k=fn))

    def _mismatched_alloc(self, filepath, fn, findings):
        kind: Dict[str, Tuple[str, int]] = {}     # var -> (alloc_kind, line)
        stmts = [(ln, s) for ln, code in fn.body for s in _split_stmts(code)]
        for lineno, raw_code in stmts:
            # strip a leading statement label (`case 6:`, `default:`, goto target)
            # so a labelled alloc/dealloc in a switch/goto flow variant is still seen.
            code = re.sub(r"^\s*(?:case\b[^:]*|default|[A-Za-z_]\w*)\s*:(?!:)\s*", "", raw_code)
            # ---- allocation assignments ----
            ak = self._alloc_kind(code)
            if ak:
                var, k = ak
                kind[var] = (k, lineno)
                continue
            # ---- deallocations ----
            dk = self._dealloc(code)
            if dk:
                var, dform = dk
                rec = kind.get(var)
                if rec:
                    akind, aline = rec
                    if _COMPATIBLE.get(akind) != dform:
                        findings.append(self._mk(filepath, lineno, "CWE-762", "Mandatory",
                            "mismatched-free",
                            f"Mismatched deallocation: '{var}' was allocated with "
                            f"{_KIND_LABEL[akind]} at line {aline} but released with "
                            f"{_DEALLOC_LABEL[dform]} at line {lineno}. Use "
                            f"{_DEALLOC_LABEL[_COMPATIBLE[akind]]} to match "
                            f"{_KIND_LABEL[akind]}.", k=var))
                    kind.pop(var, None)

    @staticmethod
    def _alloc_kind(code: str) -> Optional[Tuple[str, str]]:
        m = re.search(r"(?:^|[;{])\s*(?:[A-Za-z_][\w\s\*<>:]*?[\s\*>])?(" + _ID +
                      r")\s*(?<![=!<>+\-*/%&|^])=(?!=)\s*(.*)$", code)
        if not m:
            return None
        var, rhs = m.group(1), m.group(2).strip()
        # new T[...]  /  new T
        nm = re.match(r"new\b\s+[^\[\](){};]+?(\[)?", rhs)
        if rhs.startswith("new ") or rhs.startswith("new\t"):
            return (var, "new[]" if re.match(r"new\b[^;]*\[", rhs) else "new")
        # C allocators (optionally behind a cast)
        rhs2 = re.sub(r"^\(\s*[^()]*\)\s*", "", rhs)   # strip a leading cast
        for a in _ALLOC_KIND:
            if re.match(r"(?<![\w])" + a + r"\s*\(", rhs2):
                return (var, "c")
        return None

    @staticmethod
    def _dealloc(code: str) -> Optional[Tuple[str, str]]:
        m = re.match(r"^delete\s*\[\s*\]\s*(" + _ID + r")\b", code)
        if m:
            return (m.group(1), "delete[]")
        m = re.match(r"^delete\s+(" + _ID + r")\b", code)
        if m:
            return (m.group(1), "delete")
        m = re.search(r"(?<![\w])free\s*\(\s*(" + _ID + r")\s*\)", code)
        if m:
            return (m.group(1), "free")
        return None
