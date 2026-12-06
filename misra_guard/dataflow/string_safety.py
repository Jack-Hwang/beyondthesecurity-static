"""
String safety analysis — CWE-120, CWE-131, and CWE-170.

Three patterns that trip up experienced C programmers and are flagged by Coverity /
CodeSonar under their BUFFER_SIZE and STR_* families:

  CWE-120  Buffer copy without checking size of input
    strcpy(dst, src) has no size argument — if strlen(src) >= sizeof(dst) the
    copy overflows the destination buffer:
        strcpy(buf, input);             // no size argument  -> CWE-120
    Safe pattern: strncpy + null-terminate, or snprintf / strcpy_s.
    Same applies to sprintf(buf, fmt, ...) → use snprintf(buf, size, fmt, ...).

  CWE-131  Incorrect calculation of buffer size
    malloc(strlen(s)) lacks the +1 required for the null terminator. The
    subsequent strcpy / strcat into that buffer writes one byte past the end:
        char *p = malloc(strlen(s));    // no room for '\\0'  -> CWE-131
        strcpy(p, s);                   // off-by-one overflow
    Safe pattern: malloc(strlen(s) + 1) then strcpy/memcpy.

  CWE-170  Improper null termination
    strncpy(dst, src, n) copies at most n bytes and does NOT null-terminate
    the destination when len(src) >= n. Any subsequent strlen/printf/strcpy on
    the unterminated buffer is undefined behaviour:
        char buf[8];
        strncpy(buf, src, 8);           // buf may lack '\\0' -> CWE-170
    Safe pattern: strncpy + dst[n-1] = '\\0', or snprintf / strlcpy.

FP guards:
  CWE-120: strcpy_s / strlcpy / strncpy / snprintf do NOT match the pattern
           (they carry an explicit size argument or are safe-by-design).
  CWE-131: malloc arg contains explicit +1 or +sizeof → safe allocation.
  CWE-170: explicit null-termination (dst[...]=0/'\\0') found after the call, or
           the destination pre-zeroed by memset(...,0,...) before the call.
"""
import os
import re
import logging
from typing import List, Dict, Any, Optional

logger = logging.getLogger("StringSafety")

_ID = r"[A-Za-z_]\w*"
_HEADER_RE = re.compile(
    r"^\s*[A-Za-z_][\w\s\*\&]*?\b(" + _ID + r")\s*\(([^;{}]*)\)\s*(\{.*)?$")

# Strips GCC/Clang __attribute__((...)) decorators — they contain nested parens
# that _HEADER_RE cannot match through, causing annotated function definitions
# such as `__attribute__((noinline)) void foo(int x) {` to be silently skipped.
_ATTR_STRIP_RE = re.compile(r"__attribute__\s*\(\s*\(.*?\)\s*\)")

# Control-flow keywords that are never function names (used in the fallback scan).
_HEADER_CFLOW = frozenset({
    "if", "for", "while", "switch", "do", "else", "return", "case", "default",
    "sizeof", "typeof", "typedef", "struct", "union", "enum", "goto",
})


# ── line cleaner ─────────────────────────────────────────────────────────────

def _clean(raw: str) -> str:
    """Strip comments and blank out string/char literal contents."""
    code = re.sub(r"/\*.*?\*/", "", raw)
    code = code.split("//", 1)[0]
    code = re.sub(r'"(?:[^"\\]|\\.)*"', '""', code)
    code = re.sub(r"'(?:[^'\\]|\\.)*'", "''", code)
    return code


# ── function parser ───────────────────────────────────────────────────────────

def _parse_functions(code: str):
    """Yield (name, start_lineno_1based, [raw body lines]) per function."""
    # Pre-strip multi-line block comments before line splitting so that brace
    # characters inside /* ... */ spanning multiple lines are never counted
    # by the depth tracker.  The per-line _clean() cannot handle this case
    # because it processes one line at a time and re.sub without DOTALL does
    # not cross newlines.  Newlines inside comments are preserved as blank
    # characters so that subsequent line indices remain stable.
    code = re.sub(r"/\*.*?\*/", lambda m: re.sub(r"[^\n]", " ", m.group()), code,
                  flags=re.DOTALL)
    lines = code.splitlines()
    i = 0
    while i < len(lines):
        raw = lines[i]
        # Primary match: try the canonical header pattern on the raw line, then
        # on a copy with __attribute__((...)) decorators stripped.  The decorators
        # contain nested parentheses that _HEADER_RE cannot traverse, so lines
        # such as `__attribute__((noinline)) void foo(int x) {` were previously
        # skipped entirely.
        m = _HEADER_RE.match(raw)
        if m is None:
            stripped = _ATTR_STRIP_RE.sub("", raw).lstrip()
            m = _HEADER_RE.match(stripped)

        if m:
            fn_name = m.group(1)
            # find opening brace on this line or the next 7; use _clean() so that
            # a '{' inside a string literal or comment is not mistaken for the body
            # opener (e.g. 'char s[] = "{init}";' would previously confuse the scan).
            # The window is widened from 3 to 8 to accommodate K&R-style definitions
            # where parameter-type declarations sit between the signature and the '{'.
            brace_idx = None
            for j in range(i, min(i + 8, len(lines))):
                if "{" in _clean(lines[j]):
                    brace_idx = j
                    break
            if brace_idx is not None:
                depth = 0
                body = []
                k = i
                while k < len(lines):
                    body.append(lines[k])
                    # Count braces on the cleaned line only — braces inside string
                    # literals or single-line block comments must not alter the depth
                    # counter (e.g. 'strcpy(buf, "a{b}c")' would corrupt it otherwise).
                    cl = _clean(lines[k])
                    depth += cl.count("{") - cl.count("}")
                    k += 1
                    if depth > 0:
                        pass  # still inside
                    elif k > brace_idx:
                        break
                yield fn_name, i + 1, body
                i = k
                continue

        else:
            # Fallback for K&R-style definitions and other non-standard signatures
            # that _HEADER_RE cannot match (e.g. `int foo(a, b) int a; int b; {`).
            # Heuristic: a line that contains `name(` and is NOT a control-flow
            # statement MAY be a function header.  Verify by finding the opening
            # brace within the next 6 lines; if found, use brace-balanced extraction.
            cl_fb = _clean(raw)
            if not re.match(r"^\s*(?:" + "|".join(_HEADER_CFLOW) + r")\b", cl_fb):
                fb_m = re.search(r"\b([A-Za-z_]\w*)\s*\([^;{]*$", cl_fb)
                if fb_m and fb_m.group(1) not in _HEADER_CFLOW:
                    fb_name = fb_m.group(1)
                    brace_idx = None
                    for j in range(i, min(i + 7, len(lines))):
                        if "{" in _clean(lines[j]):
                            brace_idx = j
                            break
                    if brace_idx is not None:
                        depth = 0
                        body = []
                        k = i
                        while k < len(lines):
                            body.append(lines[k])
                            cl = _clean(lines[k])
                            depth += cl.count("{") - cl.count("}")
                            k += 1
                            if depth > 0:
                                pass
                            elif k > brace_idx:
                                break
                        yield fb_name, i + 1, body
                        i = k
                        continue

        i += 1


# ── CWE-120: strcpy / sprintf without size argument ──────────────────────────
# strcpy(dst, src) — no size limit; also catches sprintf(buf, fmt, ...).
# Safe alternatives (strncpy/snprintf/strcpy_s/strlcpy) do NOT match because:
#   \bstrcpy\s*\( : strncpy starts with 'strn', strcpy_s has '_s(' after strcpy
#   \bsprintf\s*\(: snprintf starts with 'snp'
_UNSAFE_COPY_RE = re.compile(r"\b(strcpy|sprintf|vsprintf|gets)\s*\(")

# ── CWE-120 FP guard: a preceding `strlen(src) <= strlen(dst)` length guard ──
# Real-codebase finding (cJSON.c cJSON_SetValuestring): `strcpy(dst, src)` is
# guarded two lines above by `if (strlen(src) <= strlen(dst))`, which provably
# bounds the copy to dst's existing capacity — the strcpy cannot overflow.
# Mirrors the Round-12 branch-guard pattern in memory_safety.py (pending_guard):
# only an IMMEDIATELY preceding `if (cond)` is trusted as this statement's
# guard (the common `if (cond)\n{\n    stmt;` shape, skipping a lone brace
# line), never an arbitrary earlier conditional in the function — so this
# stays a narrow, sound suppression and does not hide an unguarded strcpy.
_GUARD_IF_RE = re.compile(r"^\s*(?:\}\s*)?if\s*\((.*)\)\s*\{?\s*$")


def _preceding_guard_cond(body: List[str], idx: int) -> Optional[str]:
    """Condition text of the `if (...)` immediately preceding body[idx],
    skipping blank lines and a lone opening brace. None if the nearest
    non-blank predecessor is not an `if`."""
    j = idx - 1
    while j >= 0:
        cl = _clean(body[j]).strip()
        if not cl or cl == "{":
            j -= 1
            continue
        m = _GUARD_IF_RE.match(cl)
        return m.group(1) if m else None
    return None


def _call_args(clean_line: str, fn: str) -> Optional[List[str]]:
    """Top-level argument strings of the first `fn(...)` call on this
    (already-cleaned) line, or None if the call or its closing paren is
    absent."""
    m = re.search(r"(?<![\w])" + re.escape(fn) + r"\s*\(", clean_line)
    if not m:
        return None
    start = clean_line.index("(", m.start())
    depth = 0
    for k in range(start, len(clean_line)):
        ch = clean_line[k]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                inner = clean_line[start + 1:k]
                parts, d, cur = [], 0, []
                for c in inner:
                    if c in "([{":
                        d += 1
                    elif c in ")]}":
                        d -= 1
                    if c == "," and d == 0:
                        parts.append("".join(cur).strip())
                        cur = []
                    else:
                        cur.append(c)
                parts.append("".join(cur).strip())
                return parts
    return None


def _strlen_guard_proves_safe(cond: str, dst: str, src: str) -> bool:
    """True if `cond` is (or contains, e.g. `a && strlen(..) <= strlen(..)`)
    a `strlen(src) <= strlen(dst)` comparison (or an equivalent ordering /
    strict form) — the exact shape that makes `strcpy(dst, src)` provably
    bounded by dst's current contents."""
    d, s = re.escape(dst), re.escape(src)
    patterns = (
        r"strlen\s*\(\s*" + s + r"\s*\)\s*<=\s*strlen\s*\(\s*" + d + r"\s*\)",
        r"strlen\s*\(\s*" + d + r"\s*\)\s*>=\s*strlen\s*\(\s*" + s + r"\s*\)",
        r"strlen\s*\(\s*" + s + r"\s*\)\s*<\s*strlen\s*\(\s*" + d + r"\s*\)",
        r"strlen\s*\(\s*" + d + r"\s*\)\s*>\s*strlen\s*\(\s*" + s + r"\s*\)",
    )
    return any(re.search(p, cond) for p in patterns)


def _strcpy_guarded_safe(clean_line: str, body: List[str], i: int) -> bool:
    """True if the `strcpy(dst, src)` call on body[i] is protected by an
    immediately preceding `if (strlen(src) <= strlen(dst))`-shaped guard."""
    args = _call_args(clean_line, "strcpy")
    if not args or len(args) != 2:
        return False
    dst, src = args[0].strip(), args[1].strip()
    if not dst or not src:
        return False
    cond = _preceding_guard_cond(body, i)
    if cond is None:
        return False
    return _strlen_guard_proves_safe(cond, dst, src)


def _find_cwe120(clean: str, lineno: int, filename: str) -> Optional[Dict]:
    m = _UNSAFE_COPY_RE.search(clean)
    if not m:
        return None
    fn = m.group(1)
    if fn == "strcpy":
        desc = (
            "strcpy() has no size argument — buffer overflow if source length "
            ">= destination size; use strncpy+null-terminate or snprintf (CWE-120).")
    elif fn == "vsprintf":
        desc = (
            "vsprintf() has no size argument — buffer overflow on long format output; "
            "use vsnprintf(buf, size, fmt, ap) instead (CWE-120).")
    elif fn == "gets":
        desc = (
            "gets() provides no way to limit input length and will overflow any "
            "fixed-size buffer given enough input; use fgets(buf, size, stdin) "
            "instead (CWE-120). gets() was removed from C11.")
    else:
        desc = (
            "sprintf() has no size argument — buffer overflow on long format output; "
            "use snprintf(buf, size, ...) instead (CWE-120).")
    return {
        "file": filename, "line": lineno, "cwe": "CWE-120",
        "rule_id": f"{fn}-no-size-check",
        "severity": "Required",
        "engine": "string-safety",
        "finding_type": "bug",
        "security_category": "string-safety",
        "standard": "CWE",
        "description": desc,
    }


# ── CWE-131: malloc(strlen(x)) without +1 ────────────────────────────────────

# Match: lhs = (optional C cast) malloc(FULL_MALLOC_ARG)
# where FULL_MALLOC_ARG contains strlen(...)
# The FULL_MALLOC_ARG group is used to check for +1/+sizeof.
_STRLEN_ALLOC_RE = re.compile(
    r"\b(" + _ID + r")\s*=\s*"
    r"(?:\(\s*(?:char|void|unsigned\s+char)\s*\*\s*\)\s*)?"
    r"malloc\s*\(([^;{]*strlen\s*\([^)]*\)[^;{]*)\)")

# +1 or +sizeof(anything) means the caller explicitly added at least 1 extra byte.
_HAS_PLUS_ONE = re.compile(r"\+\s*(?:[1-9]\d*|sizeof\b)")


def _find_cwe131(clean: str, lineno: int, filename: str) -> Optional[Dict]:
    m = _STRLEN_ALLOC_RE.search(clean)
    if not m:
        return None
    malloc_arg = m.group(2)
    if _HAS_PLUS_ONE.search(malloc_arg):
        return None          # explicit +1 or +sizeof → safe
    var = m.group(1)
    return {
        "file": filename, "line": lineno, "cwe": "CWE-131",
        "rule_id": "strlen-alloc-off-by-one",
        "severity": "Required",
        "engine": "string-safety",
        "finding_type": "bug",
        "security_category": "string-safety",
        "standard": "CWE",
        "description": (
            f"Buffer size off-by-one: malloc(strlen(...)) for '{var}' has no room "
            f"for the null terminator — add +1 to the allocation size (CWE-131)."),
    }


# ── CWE-193: strncat(dst, src, sizeof(dst)) off-by-one ───────────────────────
# strncat(dst, src, sizeof(dst)) appends up to sizeof(dst) ADDITIONAL bytes into
# a buffer that may already hold data — the correct count is
# sizeof(dst) - strlen(dst) - 1.
_STRNCAT_SIZEOF_RE = re.compile(
    r"\bstrncat\s*\(\s*(" + _ID + r")\s*,[^,]+,\s*sizeof\s*\(")


def _find_cwe193_strncat(clean: str, lineno: int, filename: str) -> Optional[Dict]:
    m = _STRNCAT_SIZEOF_RE.search(clean)
    if not m:
        return None
    dst = m.group(1)
    return {
        "file": filename, "line": lineno, "cwe": "CWE-193",
        "rule_id": "strncat-sizeof-full-size",
        "severity": "Required",
        "engine": "string-safety",
        "finding_type": "bug",
        "security_category": "string-safety",
        "standard": "CWE",
        "description": (
            f"strncat(dst, src, sizeof(dst)) uses the full buffer size as the count "
            f"— appending into a non-empty '{dst}' overflows it; "
            f"use sizeof(dst) - strlen(dst) - 1 as the count (CWE-193)."),
    }


# ── CWE-170: strncpy without null termination ─────────────────────────────────

# Match: strncpy(DST, src, size_expr)  — capture DST as group 1.
_STRNCPY_RE = re.compile(r"\bstrncpy\s*\(\s*(" + _ID + r")\s*,")


def _null_term_after(dst: str, lines: List[str]) -> bool:
    """True if any of these lines explicitly null-terminate dst."""
    # dst[anything] = 0  or  dst[anything] = '' (char literal was stripped)
    p1 = re.compile(r"\b" + re.escape(dst) + r"\s*\[[^\]]+\]\s*=\s*(?:0\b|'')")
    # memset(dst, 0, ...)
    p2 = re.compile(r"\bmemset\s*\(\s*" + re.escape(dst) + r"\s*,\s*0\b")
    for ln in lines:
        cl = _clean(ln)
        if p1.search(cl) or p2.search(cl):
            return True
    return False


def _pre_zeroed(dst: str, lines: List[str]) -> bool:
    """True if dst was zeroed by memset/calloc in any of these lines."""
    p = re.compile(r"\bmemset\s*\(\s*" + re.escape(dst) + r"\s*,\s*0\b")
    for ln in lines:
        if p.search(_clean(ln)):
            return True
    return False


# ── scanner ───────────────────────────────────────────────────────────────────

class StringSafetyScanner:
    """Intra-procedural string-safety checker: CWE-131 + CWE-170."""

    def run(self, filepath: str) -> List[Dict[str, Any]]:
        ext = os.path.splitext(filepath)[1].lower()
        if ext not in (".c", ".h", ".cpp", ".cc", ".cxx", ".hpp"):
            return []
        try:
            with open(filepath, encoding="utf-8", errors="ignore") as fh:
                code = fh.read()
        except OSError:
            return []
        return self._analyze(code, filepath)

    def _analyze(self, code: str, filename: str) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for fn_name, fn_start, body in _parse_functions(code):
            self._check_fn(fn_start, body, filename, out)
        return out

    def _check_fn(self, fn_start: int, body: List[str],
                  filename: str, out: List[Dict]):
        # ── CWE-120 pass ───────────────────────────────────────────────────────
        for i, raw in enumerate(body):
            cl = _clean(raw)
            f = _find_cwe120(cl, fn_start + i, filename)
            if not f:
                continue
            if f["rule_id"] == "strcpy-no-size-check" and _strcpy_guarded_safe(cl, body, i):
                continue   # strlen(src) <= strlen(dst) guard proves this copy is bounded
            out.append(f)

        # ── CWE-131 pass ───────────────────────────────────────────────────────
        for i, raw in enumerate(body):
            f = _find_cwe131(_clean(raw), fn_start + i, filename)
            if f:
                out.append(f)

        # ── CWE-193 pass ───────────────────────────────────────────────────────
        for i, raw in enumerate(body):
            f = _find_cwe193_strncat(_clean(raw), fn_start + i, filename)
            if f:
                out.append(f)

        # ── CWE-170 pass ───────────────────────────────────────────────────────
        for i, raw in enumerate(body):
            cl = _clean(raw)
            m = _STRNCPY_RE.search(cl)
            if not m:
                continue
            dst = m.group(1)
            # Include the same-line text before/after the strncpy match so that
            # single-line functions (and same-line memset/null-term) are handled.
            same_before = cl[:m.start()]
            same_after = cl[m.end():]
            before_lines = body[:i] + [same_before]
            after_lines = [same_after] + body[i + 1:]

            if _pre_zeroed(dst, before_lines):
                continue
            if _null_term_after(dst, after_lines):
                continue
            out.append({
                "file": filename, "line": fn_start + i, "cwe": "CWE-170",
                "rule_id": "strncpy-no-null-termination",
                "severity": "Required",
                "engine": "string-safety",
                "finding_type": "bug",
                "security_category": "string-safety",
                "standard": "CWE",
                "description": (
                    f"strncpy into '{dst}' may not null-terminate the destination "
                    f"when source length >= n — add dst[n-1]='\\0' after the copy "
                    f"or use snprintf / strlcpy (CWE-170)."),
            })
