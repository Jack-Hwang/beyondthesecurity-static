"""
Concurrency & race-safety dataflow — the Coverity LOCK family, absent from the
memory / injection / integer / crypto engines. High value for ECU / RTOS code
where a held lock or a file race is a real hazard.

Two intra-procedural, high-precision checkers:

  CWE-667  LOCK defects
    * double-lock (self-deadlock)     lock(m); ... lock(m);   with no unlock between
    * missing unlock on a path        lock(m); ... return;    (the lock leaks / the
                                      ECU deadlocks on that path) and at function end
    Precision guard: a "missing unlock" is only reported when the SAME function
    unlocks that mutex somewhere — proving the intent is to release it — so a
    deliberate lock-and-return-held handoff is not flagged.

  CWE-367  TOCTOU (time-of-check to time-of-use)
    access("/f", ...) / stat(p, ...) ... open("/f") / fopen(p)   on the SAME path
    with no reassignment between — the file can change between the check and the
    use (a classic privilege race).

Deliberately conservative (a reassignment / unlock / trylock clears state; only the
first argument of a known lock/check/use call is inspected) to keep precision high —
a concurrency checker that cries wolf gets turned off. Intra-procedural, offline, no
toolchain. Findings carry a flow trace.
"""
import os
import re
import logging
from typing import List, Dict, Any, Optional, Tuple

logger = logging.getLogger("Concurrency")

_ID = r"[A-Za-z_]\w*"
_CONTROL_KW = {"if", "for", "while", "switch", "return", "sizeof", "do", "else"}
_HEADER_RE = re.compile(r"^\s*[A-Za-z_][\w\s\*\&]*?\b(" + _ID + r")\s*\(([^;{}]*)\)\s*(\{.*)?$")

# Lock acquire / release APIs (pthreads, POSIX sems, common RTOS wrappers). The
# mutex object is argument 0. `trylock`-style calls are EXCLUDED (their return must
# be checked; treating them as unconditional acquisition would be a false positive).
_LOCKERS = {
    "pthread_mutex_lock", "pthread_spin_lock", "pthread_rwlock_wrlock",
    "pthread_rwlock_rdlock", "sem_wait", "mutex_lock", "spin_lock",
    "xSemaphoreTake", "osMutexAcquire", "k_mutex_lock", "rt_mutex_lock",
}
_UNLOCKERS = {
    "pthread_mutex_unlock", "pthread_spin_unlock", "pthread_rwlock_unlock",
    "sem_post", "mutex_unlock", "spin_unlock",
    "xSemaphoreGive", "osMutexRelease", "k_mutex_unlock", "rt_mutex_unlock",
}
# TOCTOU: filesystem CHECK calls (path = arg 0) then USE calls (path = arg 0).
_TOCTOU_CHECK = {"access": 0, "stat": 0, "lstat": 0, "faccessat": 1, "eaccess": 0}
_TOCTOU_USE = {"open": 0, "fopen": 0, "unlink": 0, "chmod": 0, "chown": 0,
               "rename": 0, "remove": 0, "creat": 0, "mkdir": 0}

# CWE-828: functions that are NOT async-signal-safe (POSIX async-signal-safe list,
# inverted). Calls to any of these inside a registered signal handler are flagged.
_ASYNC_UNSAFE = {
    "malloc", "free", "calloc", "realloc",
    "printf", "fprintf", "sprintf", "snprintf", "vprintf", "vfprintf",
    "scanf", "fscanf", "sscanf",
    "sleep", "usleep", "nanosleep",
    "pthread_mutex_lock", "pthread_mutex_unlock", "pthread_cond_wait",
    "getenv", "setenv", "putenv",
    "strtok",
    "fopen", "fclose", "fread", "fwrite",
    "syslog",
}
_ASYNC_UNSAFE_RE = re.compile(
    r"\b(" + "|".join(re.escape(fn) for fn in _ASYNC_UNSAFE) + r")\s*\("
)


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
        out.append(code)
    return out


def _pieces(body: List[Tuple[int, str]]) -> List[Tuple[int, str]]:
    """Split a function body into statement pieces on ';' (at paren depth 0) AND on
    braces, so a `return` inside `if(x){ return; }` is its own piece — needed to see
    an early return while a lock is held. Brace tokens themselves are dropped."""
    out: List[Tuple[int, str]] = []
    buf, buf_line, pdepth = "", None, 0
    for lineno, code in body:
        for ch in code:
            if ch in "([":
                pdepth += 1
                buf += ch
            elif ch in ")]":
                pdepth -= 1
                buf += ch
            elif ch in "{}":
                if buf.strip():
                    out.append((buf_line or lineno, buf.strip()))
                buf, buf_line = "", None
            elif ch == ";" and pdepth == 0:
                if buf.strip():
                    out.append((buf_line or lineno, buf.strip()))
                buf, buf_line = "", None
            else:
                if buf_line is None and ch.strip():
                    buf_line = lineno
                buf += ch
    if buf.strip():
        out.append((buf_line or 0, buf.strip()))
    return out


def _call_arg(code: str, fn: str, idx: int) -> Optional[str]:
    """Top-level argument `idx` of the first `fn(...)` call, else None."""
    m = re.search(r"(?<![\w])" + re.escape(fn) + r"\s*\(", code)
    if not m:
        return None
    start = code.index("(", m.start())
    depth, parts, cur = 0, [], []
    for k in range(start, len(code)):
        ch = code[k]
        if ch == "(":
            depth += 1
            if depth == 1:
                continue
        elif ch == ")":
            depth -= 1
            if depth == 0:
                parts.append("".join(cur).strip())
                return parts[idx] if idx < len(parts) else None
        if depth == 1 and ch == ",":
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    return None


def _norm(expr: Optional[str]) -> str:
    """Normalize a lock/path expression so &m and m, or "a" and "a", compare equal."""
    if expr is None:
        return ""
    return re.sub(r"\s+", "", expr).lstrip("&")


class _Func:
    __slots__ = ("name", "body")

    def __init__(self, name, body):
        self.name, self.body = name, body


def _lang_for(language: str) -> str:
    return "cpp" if language in ("cpp", "c++", "cxx", "cc", "hpp", "hh", "hxx") else "c"


def _parse_functions(clean: List[str], raw_text: Optional[str] = None,
                     language: str = "c") -> List[_Func]:
    # Prefer the REAL parser (tree-sitter) when the raw source is available and a
    # backend is installed — it finds multi-line signatures, trailing-return types,
    # constructor init-lists, complex declarators and C++ methods that the regex
    # header match below silently misses. Falls back to the heuristic parser.
    if raw_text is not None:
        try:
            from misra_guard import frontend
            fr = frontend.functions(raw_text, clean, _lang_for(language))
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


class ConcurrencyScanner:
    """Intra-procedural lock-safety (CWE-667) and TOCTOU (CWE-367) detection."""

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
        all_funcs_stmts: List[List[Tuple[int, str]]] = []
        for fn in _parse_functions(clean, "".join(raw), ext.lstrip(".")):
            stmts = _pieces(fn.body)
            self._check_locks(filepath, stmts, findings)
            self._check_toctou(filepath, stmts, findings)
            all_funcs_stmts.append(stmts)
        self._check_abba_deadlock(filepath, all_funcs_stmts, findings)
        findings.extend(self._signal_handler_safety(raw, filepath))
        seen, out = set(), []
        for f in sorted(findings, key=lambda x: x["line"]):
            k = (f["line"], f["cwe"], f["rule_id"], f.get("_key"))
            if k not in seen:
                seen.add(k)
                f.pop("_key", None)
                out.append(f)
        if out:
            logger.info("concurrency: %d finding(s) in %s.", len(out), os.path.basename(filepath))
        return out

    @staticmethod
    def _mk(filepath, line, cwe, sev, cat, desc, flow, key=""):
        return {
            "file": filepath, "line": line, "rule_id": f"Rule {cwe}", "standard": "CWE",
            "severity": sev, "cwe": cwe, "engine": "concurrency",
            "finding_type": "security", "security_category": cat, "description": desc,
            "flow": flow, "flow_text": "  →  ".join(f"line {s['line']}: {s['desc']}" for s in flow),
            "_key": key,
        }

    def _check_locks(self, filepath, stmts, findings):
        # First pass: which mutexes are unlocked ANYWHERE (intent-to-release guard).
        unlocked_ever = set()
        for _ln, code in stmts:
            for u in _UNLOCKERS:
                a = _call_arg(code, u, 0)
                if a is not None:
                    unlocked_ever.add(_norm(a))

        held: Dict[str, int] = {}   # mutex -> lock line
        for lineno, code in stmts:
            # unlock first (a single stmt is usually one call; order chosen so that
            # unlock;lock on one line nets to held, matching execution order poorly —
            # but statements are split, so each is atomic here).
            for u in _UNLOCKERS:
                a = _call_arg(code, u, 0)
                if a is not None:
                    held.pop(_norm(a), None)
            for lk in _LOCKERS:
                a = _call_arg(code, lk, 0)
                if a is None:
                    continue
                m = _norm(a)
                if m in held:
                    findings.append(self._mk(filepath, lineno, "CWE-667", "Mandatory",
                        "double-lock",
                        f"Double lock (self-deadlock): '{a}' is locked again at line "
                        f"{lineno} while already held from line {held[m]} — the thread "
                        f"blocks on itself. Unlock before re-locking or use a recursive mutex.",
                        [{"line": held[m], "desc": f"'{a}' locked"},
                         {"line": lineno, "desc": f"'{a}' locked again → self-deadlock"}], key=m))
                else:
                    held[m] = lineno
            # a return while a lock is held (and that lock is released elsewhere).
            if re.match(r"^return\b", code.strip()):
                for m, lline in held.items():
                    if m in unlocked_ever:
                        findings.append(self._mk(filepath, lineno, "CWE-667", "Required",
                            "lock-leak-on-return",
                            f"Lock held on a return path: the mutex locked at line {lline} "
                            f"is not unlocked before the return at line {lineno} — the lock "
                            f"leaks and other threads can deadlock. Unlock on every exit path.",
                            [{"line": lline, "desc": "mutex locked"},
                             {"line": lineno, "desc": "return without unlock → lock leak"}], key=m))
        # end of function: still-held locks that are released elsewhere = missing unlock.
        for m, lline in held.items():
            if m in unlocked_ever:
                findings.append(self._mk(filepath, lline, "CWE-667", "Required",
                    "lock-leak-at-exit",
                    f"Mutex locked at line {lline} is never unlocked on the function's "
                    f"fall-through exit — the lock leaks (deadlock risk). Ensure an unlock "
                    f"on every path (or use a scope guard).",
                    [{"line": lline, "desc": "mutex locked"},
                     {"line": lline, "desc": "no unlock on the fall-through path → leak"}], key=m))

    def _check_toctou(self, filepath, stmts, findings):
        checked: Dict[str, Tuple[str, int]] = {}   # path -> (check_fn, line)
        for lineno, code in stmts:
            # a reassignment of a checked path variable invalidates the check.
            lhs = re.match(r"^\s*(?:[A-Za-z_][\w\s\*]*?[\s\*])?(" + _ID +
                           r")\s*(?<![=!<>+\-*/%&|^])=(?!=)", code)
            if lhs and lhs.group(1) in checked:
                checked.pop(lhs.group(1), None)

            for cfn, idx in _TOCTOU_CHECK.items():
                a = _call_arg(code, cfn, idx)
                if a is not None:
                    checked[_norm(a)] = (cfn, lineno)
            for ufn, idx in _TOCTOU_USE.items():
                a = _call_arg(code, ufn, idx)
                if a is None:
                    continue
                key = _norm(a)
                if key in checked and key:
                    cfn, cline = checked[key]
                    findings.append(self._mk(filepath, lineno, "CWE-367", "Required",
                        "toctou",
                        f"TOCTOU race: path '{a}' is checked with {cfn}() at line {cline} "
                        f"then used with {ufn}() at line {lineno}. The file can change "
                        f"between the check and the use — operate on a file descriptor "
                        f"(openat/fstat) instead of re-resolving the path.",
                        [{"line": cline, "desc": f"path checked via {cfn}()"},
                         {"line": lineno, "desc": f"same path used via {ufn}() → race window"}],
                        key=key))
                    checked.pop(key, None)   # report once per check

    # ------------------------------------------------------------------
    # CWE-833  ABBA Lock-Order Deadlock
    # ------------------------------------------------------------------
    def _check_abba_deadlock(self, filepath: str,
                              all_funcs_stmts: List[List[Tuple[int, str]]],
                              findings: List[Dict[str, Any]]) -> None:
        """Detect ABBA lock-order inversions (CWE-833) across all functions in the TU.

        Walks every function's statement stream collecting (held_mutex, acquired_mutex)
        order pairs.  If both (A, B) and (B, A) appear, two threads can deadlock:
        one holding A waiting for B while another holds B waiting for A.
        """
        # (held_norm, acq_norm) -> (held_line, acq_line, held_raw, acq_raw)
        lock_order: Dict[Tuple[str, str], Tuple[int, int, str, str]] = {}

        for fn_stmts in all_funcs_stmts:
            held: Dict[str, Tuple[int, str]] = {}   # norm -> (line, raw_expr)
            for lineno, code in fn_stmts:
                # process unlocks first
                for u in _UNLOCKERS:
                    a = _call_arg(code, u, 0)
                    if a is not None:
                        held.pop(_norm(a), None)
                # process lock acquisitions
                for lk in _LOCKERS:
                    a = _call_arg(code, lk, 0)
                    if a is None:
                        continue
                    m = _norm(a)
                    # record (held_mutex, newly_acquired) for every currently-held mutex
                    for held_norm, (held_line, held_raw) in list(held.items()):
                        if held_norm != m:
                            pair = (held_norm, m)
                            if pair not in lock_order:
                                lock_order[pair] = (held_line, lineno, held_raw, a)
                    if m not in held:
                        held[m] = (lineno, a)

        # flag inversions: (A, B) and (B, A) both present
        reported: set = set()
        for (a_norm, b_norm), (a_hline, a_aline, a_raw, b_raw) in list(lock_order.items()):
            inv = (b_norm, a_norm)
            if inv not in lock_order:
                continue
            canonical = (min(a_norm, b_norm), max(a_norm, b_norm))
            if canonical in reported:
                continue
            reported.add(canonical)
            inv_hline, inv_aline, inv_a_raw, inv_b_raw = lock_order[inv]
            findings.append(self._mk(
                filepath, a_aline, "CWE-833", "Required", "lock-order-inversion",
                f"ABBA deadlock: '{a_raw}' then '{b_raw}' acquired at line {a_aline}, "
                f"but '{inv_a_raw}' then '{inv_b_raw}' acquired at line {inv_aline} "
                f"(reversed order) — two threads can deadlock waiting for each other "
                f"(CWE-833). Establish a consistent global lock-acquisition order.",
                [{"line": a_hline,  "desc": f"'{a_raw}' acquired"},
                 {"line": a_aline,  "desc": f"'{b_raw}' acquired while '{a_raw}' is held"},
                 {"line": inv_hline, "desc": f"'{inv_a_raw}' acquired (reverse order elsewhere)"},
                 {"line": inv_aline, "desc": f"'{inv_b_raw}' acquired while '{inv_a_raw}' held "
                                             f"— ABBA deadlock potential"}],
                key=f"abba-{canonical[0]}-{canonical[1]}"))

    # ------------------------------------------------------------------
    # CWE-828  Signal Handler With Async-Signal-Unsafe Function Call
    # ------------------------------------------------------------------
    def _signal_handler_safety(self, lines: list, filename: str) -> list:
        """Detect CWE-828: calls to async-signal-unsafe functions inside
        signal handlers that were registered via signal() or sigaction()."""

        # Step 1 — collect handler names from registration sites only.
        # We do NOT infer handlers from naming conventions; false-positive guard
        # requires confirmed registration (pattern A or B).
        handler_names: set = set()
        _pat_a = re.compile(r"signal\s*\(\s*SIG\w+\s*,\s*(\w+)")
        _pat_b = re.compile(r"\b\w+\.sa_(?:handler|sigaction)\s*=\s*(\w+)")
        for raw_line in lines:
            # Strip inline comments for pattern matching only
            stripped = raw_line.split("//")[0]
            stripped = re.sub(r"/\*.*?\*/", "", stripped)
            m = _pat_a.search(stripped)
            if m:
                name = m.group(1)
                if name not in ("SIG_DFL", "SIG_IGN", "SIG_ERR"):
                    handler_names.add(name)
            m = _pat_b.search(stripped)
            if m:
                name = m.group(1)
                if name not in ("SIG_DFL", "SIG_IGN", "SIG_ERR"):
                    handler_names.add(name)

        if not handler_names:
            return []

        # Step 2 — locate and extract each handler's function body via brace
        # balancing.  We work on the raw (unstripped) lines so that line numbers
        # match the original source exactly.
        findings: list = []

        for handler in handler_names:
            fn_def_re = re.compile(r"\bvoid\s+" + re.escape(handler) + r"\s*\(")

            # Find the line where the function definition starts.
            func_start: Optional[int] = None
            for i, raw_line in enumerate(lines):
                if fn_def_re.search(raw_line):
                    func_start = i
                    break
            if func_start is None:
                continue   # handler defined in another translation unit — skip

            # Walk forward from func_start, counting braces to isolate the body.
            depth = 0
            in_body = False
            body_lines: List[Tuple[int, str]] = []   # (1-based lineno, raw text)
            for i in range(func_start, len(lines)):
                raw_line = lines[i]
                # Track brace depth; ignore braces inside string/char literals
                # (heuristic — good enough for the function-boundary decision).
                for ch in raw_line:
                    if ch == "{":
                        depth += 1
                        in_body = True
                    elif ch == "}":
                        depth -= 1
                if in_body:
                    body_lines.append((i + 1, raw_line))
                if in_body and depth == 0:
                    break   # reached the closing brace of the handler

            # Step 3 — scan each body line for async-signal-unsafe calls.
            for lineno, body_line in body_lines:
                # Strip line comments and simple block comments before searching.
                cleaned = body_line.split("//")[0]
                cleaned = re.sub(r"/\*.*?\*/", "", cleaned)
                m = _ASYNC_UNSAFE_RE.search(cleaned)
                if m:
                    fn_name = m.group(1)
                    findings.append({
                        "file": filename,
                        "line": lineno,
                        "rule_id": "SIG-UNSAFE-01",
                        "cwe": "CWE-828",
                        "severity": "high",
                        "message": (
                            f"Async-signal-unsafe function '{fn_name}' called inside "
                            f"signal handler '{handler}' (CWE-828)."
                        ),
                        "engine": "concurrency",
                    })

        return findings
