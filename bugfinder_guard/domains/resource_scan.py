"""bugfinder_guard.domains.resource_scan -- Bug Finder style static scanner
for the memory (6) + resource (6) defects ids of ``defects_catalog``.

Catalog coverage (measured 2026-11-15 via
``verifier.rules.catalogs.entries()``)
--------------------------------------------------------------
memory (DYNAMIC_MEMORY/STATIC_MEMORY sections):
  FREED_PTR, DOUBLE_DEALLOCATION, BAD_FREE, MEM_LEAK, MEM_STD_LIB,
  UNPROTECTED_MEMORY_ALLOCATION
resource (RESOURCE_MANAGEMENT/GOOD_PRACTICE/SECURITY sections):
  RESOURCE_LEAK, CLOSED_RESOURCE_USE, RESOURCE_ACCESS_MODE_MISMATCH,
  FILE_OBJECT_MISUSE, RESOURCE_INJECTION, FILE_DOES_NOT_COMPILE

(The measured prefix query also returns ``FILE_EXPOSURE_TO_CHILD``; that is
a SECURITY-section defect outside the assigned memory+resource dozen and is
deliberately NOT covered here.)

Pairing design (same pattern as ``prover_guard.cpp_checks.check_nnt``)
---------------------------------------------------------------------
The malloc/free and fopen/fclose pairing reuses the new/delete pairing
pattern of ``prover_guard.cpp_checks``: allocations are collected per
assignment target variable name, deallocations per deallocated simple name,
and the two sets are paired by name -- count-based for the leak rules
(MEM_LEAK / RESOURCE_LEAK, file-wide, order-insensitive like check_nnt) and
linear per-function-scope scan for the use-after-free family (FREED_PTR /
DOUBLE_DEALLOCATION / CLOSED_RESOURCE_USE / MEM_STD_LIB).  ``realloc(p, n)``
credits an implicit free of its first argument (C realloc semantics) before
counting the new allocation of the assignment target.

Honesty contract
----------------
Every rule is a **경량 스캐너 근사 — 전체 C 전면 아님** (lightweight token
scanner, NOT a full C front).  Comments, string/char literal contents and
preprocessor ``#`` lines are blanked 1:1 with newlines preserved (verbatim
``spec_source.py`` pipeline), so reported line numbers are exact but no C
grammar, type system or dataflow is modeled.  Literal *contents* that a
rule genuinely needs (the fopen mode string for
RESOURCE_ACCESS_MODE_MISMATCH) are re-read from the ORIGINAL source at the
same 1:1 positions.  Known unmodeled shapes (honest limits, also in
``LIMITS``): pointer aliasing (``q = p``), struct-member pointers
(``s.buf = malloc(..)``), interprocedural pointer passing, macros expanding
to malloc/free/fopen, and mode strings held in variables.  A finding is a
scanner-level candidate, never a compiler-proven fact.

FILE_DOES_NOT_COMPILE is honestly NOT implemented (RULE_MAP note only):
whether a file compiles needs the original check's semantics, which no
textual approximation can judge honestly, so ``scan`` never emits it.
"""
from __future__ import annotations

import re
from bisect import bisect_left
from typing import Dict, List, Optional, Set, Tuple

__all__ = ["CATALOG_IDS", "RULE_MAP", "LIMITS", "scan"]

# --------------------------------------------------------------------------
# catalog ids (exactly the 12 assigned ids, measured from defects_catalog)
# --------------------------------------------------------------------------

CATALOG_IDS: Tuple[str, ...] = (
    "BAD_FREE",
    "CLOSED_RESOURCE_USE",
    "DOUBLE_DEALLOCATION",
    "FILE_DOES_NOT_COMPILE",
    "FILE_OBJECT_MISUSE",
    "FREED_PTR",
    "MEM_LEAK",
    "MEM_STD_LIB",
    "RESOURCE_ACCESS_MODE_MISMATCH",
    "RESOURCE_INJECTION",
    "RESOURCE_LEAK",
    "UNPROTECTED_MEMORY_ALLOCATION",
)

# severity measured from defects_catalog ``impact`` (High/Medium/Low)
_SEVERITY: Dict[str, str] = {
    "BAD_FREE": "high",
    "CLOSED_RESOURCE_USE": "high",
    "DOUBLE_DEALLOCATION": "high",
    "FILE_DOES_NOT_COMPILE": "low",
    "FILE_OBJECT_MISUSE": "low",
    "FREED_PTR": "high",
    "MEM_LEAK": "medium",
    "MEM_STD_LIB": "high",
    "RESOURCE_ACCESS_MODE_MISMATCH": "high",
    "RESOURCE_INJECTION": "high",
    "RESOURCE_LEAK": "high",
    "UNPROTECTED_MEMORY_ALLOCATION": "low",
}

# rule -> scanner strategy note; rule=None means honest non-implementation
RULE_MAP: Dict[str, Dict[str, Optional[str]]] = {
    "FREED_PTR": {
        "rule": "freed_use_linear",
        "note": "free(p) 이후 p의 식별자 사용을 함수 몸통 선형 스캔으로 탐지; "
                "lvalue 재배정(p = NULL)은 부활로 통과",
    },
    "DOUBLE_DEALLOCATION": {
        "rule": "double_free_linear",
        "note": "같은 함수 내 동일 변수에 대한 free 2회를 선형 스캔으로 탐지",
    },
    "BAD_FREE": {
        "rule": "bad_free_arg_shape",
        "note": "free(&var)/free(p+1)/free(arr[i]) 인자 형태를 근사 탐지; "
                "히프 블록 시작 주소 여부는 판정하지 않음",
    },
    "MEM_LEAK": {
        "rule": "alloc_free_count_pairing",
        "note": "new/delete 페어링과 동일한 변수명 기준 카운트 페어링"
                "(malloc/calloc/realloc -> free); realloc 첫 인자는 묵시 해제로 "
                "정산, return 식으로 반환되면 통과 근사",
    },
    "MEM_STD_LIB": {
        "rule": "stdlib_freed_arg",
        "note": "memcpy/strcpy 계열 인자에 free된 변수명 전달 탐지 "
                "(해당 사용은 FREED_PTR도 함께 보고될 수 있음)",
    },
    "UNPROTECTED_MEMORY_ALLOCATION": {
        "rule": "unchecked_immediate_deref",
        "note": "malloc/calloc/realloc 직후 2문장 창에서 *p / p[i] 역참조가 "
                "NULL 검사 if보다 앞서면 탐지",
    },
    "RESOURCE_LEAK": {
        "rule": "open_close_count_pairing",
        "note": "fopen/opendir/open -> fclose/closedir/close를 변수명 기준 "
                "카운트 페어링; return 전달 통과 근사",
    },
    "CLOSED_RESOURCE_USE": {
        "rule": "closed_use_linear",
        "note": "fclose/closedir/close 이후 핸들 변수 사용을 함수 몸통 선형 "
                "스캔으로 탐지",
    },
    "RESOURCE_ACCESS_MODE_MISMATCH": {
        "rule": "readonly_mode_write",
        "note": "fopen 모드 문자열(원문 1:1 복원)이 'r' 계열('+' 없음)일 때 "
                "fputs/fwrite/fprintf/fputc 대상 전달 탐지; 모드가 변수면 미판정",
    },
    "FILE_OBJECT_MISUSE": {
        "rule": "file_handle_nonfile_fn",
        "note": "fopen/opendir/open 핸들을 memcpy/strcpy 계열 인자 또는 free() "
                "인자로 사용하는 것을 근사 탐지",
    },
    "RESOURCE_INJECTION": {
        "rule": "tainted_open_path",
        "note": "argv/getenv/fgets 유래 변수가 fopen/opendir/open 경로 인자로 "
                "직행하는 테인트 근사(단문 대입 기반)",
    },
    # honest non-implementation: the original check judges whether the file
    # compiles -- no textual approximation can assert that honestly.
    "FILE_DOES_NOT_COMPILE": {
        "rule": None,
        "note": "정직 미구현 (honest non-implementation): 원 판정 기준(파일이 "
                "컴파일되는가)은 경량 텍스트 스캔으로 정직하게 근사할 수 없어 "
                "어설션을 내지 않음 -- scan()은 이 id를 결코 보고하지 않음",
    },
}

_LIMITS_SHARED: Tuple[str, ...] = (
    "경량 스캐너 근사 — 전체 C 전면 아님 (lightweight token-scan approximation, "
    "not a full C front): comments, string/char literals and preprocessor '#' "
    "lines are blanked 1:1 with newlines preserved, so line numbers stay "
    "exact but no C grammar or type system is modeled",
    "macro-generated code is invisible: '#define' bodies and directive lines "
    "are blanked, so macros expanding to malloc/free/fopen are never seen",
)

LIMITS: Tuple[str, ...] = _LIMITS_SHARED + (
    "별칭(aliasing, q = p), 구조체 멤버 포인터(s.buf = malloc(..)), 함수 간 "
    "포인터 전달은 모델링하지 않음 -- 모든 판정은 단순 변수명 기준 근사",
    "페어링 규칙(MEM_LEAK/RESOURCE_LEAK)은 파일 전역 변수명 카운트 기반"
    "(check_nnt의 new/delete 페어링과 동일 패턴), use-after-free 계열"
    "(FREED_PTR/DOUBLE_DEALLOCATION/CLOSED_RESOURCE_USE/MEM_STD_LIB)은 "
    "함수 몸통 선형 스캔 기반",
    "RESOURCE_ACCESS_MODE_MISMATCH와 RESOURCE_INJECTION은 원 카탈로그에서 "
    "feature_off/미구현 표기 -- 본 스캐너의 근사 결과이므로 참고용",
    "FILE_DOES_NOT_COMPILE는 정직 미구현: RULE_MAP의 note만 제공하고 결괏값에 "
    "절대 나타나지 않음",
)

# --------------------------------------------------------------------------
# source cleaning (verbatim reuse of the spec_source.py / cpp_checks.py
# pipeline) -- blanks comments, string/char literal contents and '#' lines,
# preserving every newline and all other positions 1:1.
# --------------------------------------------------------------------------

def _clean(source: str) -> str:
    out: List[str] = []
    i, n = 0, len(source)
    state = "code"
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if state == "code":
            if ch == "/" and nxt == "*":
                out.append("  ")
                i += 2
                state = "block"
            elif ch == "/" and nxt == "/":
                out.append("  ")
                i += 2
                state = "line"
            elif ch == '"':
                out.append('"')
                i += 1
                state = "dstr"
            elif ch == "'":
                out.append("'")
                i += 1
                state = "cstr"
            else:
                out.append(ch)
                i += 1
        elif state == "block":
            if ch == "*" and nxt == "/":
                out.append("  ")
                i += 2
                state = "code"
            elif ch == "\n":
                out.append("\n")
                i += 1
            else:
                out.append(" ")
                i += 1
        elif state == "line":
            if ch == "\n":
                out.append("\n")
                i += 1
                state = "code"
            else:
                out.append(" ")
                i += 1
        else:  # dstr / cstr
            quote = '"' if state == "dstr" else "'"
            if ch == "\\" and nxt:
                if nxt == "\n":
                    out.append("\\\n")
                else:
                    out.append("  ")
                i += 2
            elif ch == quote:
                out.append(quote)
                i += 1
                state = "code"
            elif ch == "\n":
                out.append("\n")
                i += 1
                state = "code"
            else:
                out.append(" ")
                i += 1
    cleaned = "".join(out)
    lines = cleaned.split("\n")
    in_directive = False
    for idx, line in enumerate(lines):
        is_directive = in_directive or line.lstrip().startswith("#")
        if is_directive:
            lines[idx] = " " * len(line)
        in_directive = is_directive and line.rstrip().endswith("\\")
    return "\n".join(lines)


def _newline_positions(text: str) -> List[int]:
    return [m.start() for m in re.finditer("\n", text)]


def _line_of(newlines: List[int], pos: int) -> int:
    """1-based line number of ``pos`` (newlines strictly before it, +1)."""
    return bisect_left(newlines, pos) + 1


def _delim_matches(clean: str, open_ch: str, close_ch: str) -> Dict[int, int]:
    """Open-delimiter index -> matching close index (unmatched ignored)."""
    match: Dict[int, int] = {}
    stack: List[int] = []
    for i, ch in enumerate(clean):
        if ch == open_ch:
            stack.append(i)
        elif ch == close_ch:
            if stack:
                match[stack.pop()] = i
    return match


# --------------------------------------------------------------------------
# shared regexes / token vocabulary
# --------------------------------------------------------------------------

_IDENT_RE = re.compile(r"[A-Za-z_]\w*")
_CAND_PAREN_RE = re.compile(r"([A-Za-z_]\w*)\s*\(")

_C_FUNCWORDS = frozenset({
    "if", "else", "for", "while", "do", "switch", "case", "default",
    "return", "goto", "break", "continue", "sizeof", "typedef", "static",
    "extern", "register", "volatile", "inline", "restrict", "struct",
    "union", "enum", "void", "int", "char", "long", "short", "float",
    "double", "unsigned", "signed", "const", "_Bool", "true", "false",
    "NULL",
})

_MEMORY_ALLOC = ("malloc", "calloc", "realloc")
_OPENERS = ("fopen", "opendir", "open")

# assignment -> allocation-call shape:  p = malloc(..) / p = (char*)malloc(..)
_ALLOC_ASSIGN_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*=(?!=)\s*"
    r"(?:\(\s*[A-Za-z_][\w\s]*?(?:\*\s*)+\))?\s*"   # optional C cast
    r"\b(malloc|calloc|realloc|fopen|opendir|open)\s*\(")

_CAST_RE = re.compile(r"\(\s*(?:const\s+)?[A-Za-z_][\w\s]*?(?:\*\s*)+\)")

_INTEREST_CALLS: Dict[str, str] = {
    "free": "mem_free",
    "fclose": "res_free", "closedir": "res_free", "close": "res_free",
    "memcpy": "stdlib", "memmove": "stdlib", "memset": "stdlib",
    "strcpy": "stdlib", "strncpy": "stdlib", "strcat": "stdlib",
    "strncat": "stdlib", "sprintf": "stdlib", "snprintf": "stdlib",
    "strlen": "stdlib",
    "fputs": "write", "fputc": "write", "fwrite": "write",
    "fprintf": "write",
}
# 0-based index of the FILE* argument in each write-family call
_WRITE_FP_ARG: Dict[str, int] = {
    "fputs": 1, "fputc": 1, "fwrite": 3, "fprintf": 0,
}

_TAINT_ASSIGN_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*=(?!=)[^;]*?\b(argv|getenv|fgets)\b")
_RETURN_RE = re.compile(r"\breturn\b[^;]*;")


def _split_args(text: str) -> List[Tuple[str, int]]:
    """(argument_text, start_offset_in_text) for top-level commas."""
    args: List[Tuple[str, int]] = []
    depth = 0
    cur: List[str] = []
    start = 0
    for i, ch in enumerate(text):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            args.append(("".join(cur), start))
            cur = []
            start = i + 1
        else:
            cur.append(ch)
    if cur or start < len(text) or args:
        args.append(("".join(cur), start))
    return args


def _first_ident(text: str) -> Optional[str]:
    m = _IDENT_RE.search(text)
    return m.group(0) if m else None


def _free_arg_kind(arg: str) -> Tuple[str, Optional[str]]:
    """Classify a free() argument text into plain/null/addr_of/array_elem/
    arith/unmodeled plus its leading identifier (approximate)."""
    a = arg.strip()
    if a in ("", "NULL", "0", "nullptr"):
        return "null", None
    a2 = _CAST_RE.sub(" ", a).strip()
    if re.fullmatch(r"[A-Za-z_]\w*", a2 or ""):
        return "plain", a2
    if "&" in a2:
        return "addr_of", _first_ident(a2)
    if "[" in a2:
        return "array_elem", _first_ident(a2)
    body = a2.replace("->", " ")
    if re.search(r"[+\-*/]", body):
        return "arith", _first_ident(a2)
    return "unmodeled", _first_ident(a2)


def _function_spans(clean: str, braces: Dict[int, int],
                    parens: Dict[int, int]) -> List[Tuple[int, int]]:
    """C function-body spans via the name(params){body} shape (C-only
    adaptation of cpp_checks._functions: no class/ctor logic).  Returns the
    outermost candidate spans (open-brace offset, matching-} offset)."""
    cands: List[Tuple[int, int]] = []
    for m in _CAND_PAREN_RE.finditer(clean):
        name = m.group(1)
        if name in _C_FUNCWORDS:
            continue
        openp = m.end() - 1
        closep = parens.get(openp)
        if closep is None:
            continue
        semi = clean.find(";", closep)
        brace = clean.find("{", closep)
        if brace == -1 or (semi != -1 and semi < brace):
            continue  # declaration/prototype, not a definition
        between = clean[closep + 1:brace]
        if len(between) > 400 or "}" in between:
            continue
        if between.count("(") != between.count(")"):
            continue  # e.g. ') {' of a nested control expression
        body_end = braces.get(brace)
        if body_end is None:
            continue
        cands.append((brace, body_end))
    outer: List[Tuple[int, int]] = []
    for i, (s, e) in enumerate(cands):
        contained = any(os_ < s and e < oe
                        for j, (os_, oe) in enumerate(cands) if j != i)
        if not contained:
            outer.append((s, e))
    return sorted(set(outer))


def _deref_pos(window: str, name: str) -> int:
    """First dereference position of ``name`` (*name or name[i]) in the
    window, skipping multiplications shaped 'ident * name', or -1."""
    star = re.compile(r"\*\s*" + re.escape(name) + r"\b")
    sub = re.compile(re.escape(name) + r"\s*\[")
    best = -1
    for m in star.finditer(window):
        j = m.start() - 1
        while j >= 0 and window[j] in " \t\r\n":
            j -= 1
        pch = window[j] if j >= 0 else ""
        if pch and (pch.isalnum() or pch in "_)]"):
            kw = re.search(r"([A-Za-z_]\w*)\s*\Z", window[:m.start()])
            if kw and kw.group(1) == "return":
                best = m.start()
                break
            continue  # 'a * p' multiplication shape
        best = m.start()
        break
    sm = sub.search(window)
    if sm is not None and (best == -1 or sm.start() < best):
        best = sm.start()
    return best


# --------------------------------------------------------------------------
# scan()
# --------------------------------------------------------------------------

def scan(source: str, file: str = "<source>") -> List[dict]:
    """Scan C source for the 11 implementable memory/resource defect ids
    (FILE_DOES_NOT_COMPILE is honestly never emitted).

    Returns ``[{"id", "severity", "file", "line", "message"}, ...]`` sorted
    by (line, id).  See the module docstring and ``LIMITS`` for the honesty
    contract of every approximation.
    """
    findings: List[dict] = []
    dedupe: Set[Tuple[str, int, str]] = set()

    def _emit(fid: str, line: int, message: str) -> None:
        key = (fid, line, message)
        if key in dedupe:
            return
        dedupe.add(key)
        findings.append({"id": fid, "severity": _SEVERITY[fid],
                         "file": file, "line": line, "message": message})

    clean = _clean(source)
    if not clean.strip():
        return findings
    newlines = _newline_positions(clean)
    braces = _delim_matches(clean, "{", "}")
    parens = _delim_matches(clean, "(", ")")
    spans = _function_spans(clean, braces, parens)

    # ---- pass 1: interest calls (free/fclose family, stdlib, write) -------
    events: List[Tuple[int, int, dict]] = []
    dealloc_spans: List[Tuple[int, int]] = []
    sizeof_spans: List[Tuple[int, int]] = []
    dealloc_events: List[dict] = []      # plain-name mem_free / res_free
    for m in _CAND_PAREN_RE.finditer(clean):
        fname = m.group(1)
        if fname in _C_FUNCWORDS:
            continue
        prev = clean[:m.start()].rstrip()
        if prev.endswith(("::", ".", "->")):
            continue  # qualified/member calls are unmodeled
        openp = m.end() - 1
        closep = parens.get(openp)
        if closep is None:
            continue
        if fname == "sizeof":
            sizeof_spans.append((openp, closep))
            continue
        kind = _INTEREST_CALLS.get(fname)
        if kind is None:
            continue
        args = _split_args(clean[openp + 1:closep])
        line = _line_of(newlines, m.start())
        if kind in ("mem_free", "res_free"):
            dealloc_spans.append((openp, closep))
            arg0 = args[0][0].strip() if args else ""
            k, nm = _free_arg_kind(arg0)
            if k == "plain" and nm:
                ev = {"t": kind, "pos": m.start(), "prio": 1,
                      "name": nm, "line": line, "fn": fname}
                events.append((m.start(), 1, ev))
                dealloc_events.append(ev)
            elif kind == "mem_free" and k in ("addr_of", "arith",
                                              "array_elem"):
                shown = arg0 if len(arg0) <= 40 else arg0[:37] + "..."
                _emit("BAD_FREE", line,
                      "free() 인자가 비-힙 주소 근사: '%s' (%s)"
                      % (shown, k))
            # null / unmodeled argument shapes: no event, no finding
        elif kind == "stdlib":
            events.append((m.start(), 2,
                           {"t": "stdlib", "pos": m.start(), "prio": 2,
                            "args": args, "line": line, "fn": fname}))
        elif kind == "write":
            idx = _WRITE_FP_ARG[fname]
            tgt = args[idx][0] if len(args) > idx else ""
            nm = _first_ident(tgt) if tgt.strip() else None
            if nm is not None:
                events.append((m.start(), 2,
                               {"t": "write_call", "pos": m.start(),
                                "prio": 2, "name": nm, "line": line,
                                "fn": fname}))

    # ---- pass 2: assignment-target allocations ----------------------------
    alloc_events: List[dict] = []
    alloc_lhs_spans: List[Tuple[int, int]] = []
    for m in _ALLOC_ASSIGN_RE.finditer(clean):
        name, fn = m.group(1), m.group(2)
        alloc_lhs_spans.append((m.start(1), m.end(1)))
        ev = {"t": "alloc", "pos": m.start(), "prio": 0, "name": name,
              "fn": fn, "line": _line_of(newlines, m.start())}
        openp = m.end() - 1
        closep = parens.get(openp)
        if closep is not None:
            args = _split_args(clean[openp + 1:closep])
            if fn == "realloc" and args:
                k, src = _free_arg_kind(args[0][0])
                if k == "plain" and src:
                    ev["realloc_src"] = src  # implicit free of the old block
            if fn == "fopen" and len(args) >= 2:
                text, rel = args[1]
                stripped = text.lstrip()
                if stripped.startswith('"'):
                    abs_q = openp + 1 + rel + (len(text) - len(stripped))
                    raw = source[abs_q:abs_q + len(stripped)]
                    endq = raw.find('"', 1)
                    if endq != -1:
                        ev["mode"] = raw[1:endq]
                        ev["readonly"] = (ev["mode"].startswith("r")
                                          and "+" not in ev["mode"])
            if fn in _MEMORY_ALLOC:
                # unprotected-deref window: rest of this statement + next one
                w_start = closep + 1
                semi1 = clean.find(";", w_start)
                if semi1 == -1:
                    w_end = min(len(clean), w_start + 400)
                else:
                    semi2 = clean.find(";", semi1 + 1)
                    w_end = (semi2 + 1) if semi2 != -1 \
                        else min(len(clean), semi1 + 200)
                window = clean[w_start:w_end]
                d = _deref_pos(window, name)
                ev["w_deref"] = (w_start + d) if d != -1 else None
                im = re.search(r"\bif\b", window)
                ev["w_if"] = (w_start + im.start()) if im else None
        events.append((m.start(), 0, ev))
        alloc_events.append(ev)

    # ---- pass 3: identifier uses / lvalue writes ---------------------------
    # alloc-LHS spans are excluded so the assignment target is judged by its
    # alloc event only (a same-position write event would wrongly clear the
    # fopen mode/handle state recorded by that very allocation).
    excluded = dealloc_spans + sizeof_spans + alloc_lhs_spans

    def _excluded(pos: int) -> bool:
        for s, e in excluded:
            if s <= pos <= e:
                return True
        return False

    plain_eq = re.compile(r"\s*=(?![=])")
    for m in _IDENT_RE.finditer(clean):
        name = m.group(0)
        if name in _C_FUNCWORDS:
            continue
        start = m.start()
        if _excluded(start):
            continue
        j = start - 1
        while j >= 0 and clean[j] in " \t\r\n":
            j -= 1
        pch = clean[j] if j >= 0 else ""
        p2 = clean[start - 2:start] if start >= 2 else ""
        line = _line_of(newlines, start)
        if p2 == "->" or pch == ".":
            continue  # struct member position: unmodeled
        if pch == "&":
            k = m.end()
            while k < len(clean) and clean[k] in " \t":
                k += 1
            nxt = clean[k] if k < len(clean) else ""
            if nxt not in "->[":
                continue  # '&p' address-of the variable itself: not a use
            events.append((start, 3, {"t": "use", "pos": start, "prio": 3,
                                      "name": name, "line": line}))
        elif pch == "*":
            events.append((start, 3, {"t": "use", "pos": start, "prio": 3,
                                      "name": name, "line": line}))
        elif plain_eq.match(clean[m.end():]):
            events.append((start, 2, {"t": "write", "pos": start,
                                      "prio": 2, "name": name,
                                      "line": line}))
        else:
            events.append((start, 3, {"t": "use", "pos": start, "prio": 3,
                                      "name": name, "line": line}))

    # ---- whole-file stage: RESOURCE_INJECTION (taint approximation) --------
    taint_names: Set[str] = set()
    for tm in _TAINT_ASSIGN_RE.finditer(clean):
        taint_names.add(tm.group(1))
    for m in _CAND_PAREN_RE.finditer(clean):
        if m.group(1) not in _OPENERS or m.group(1) in _C_FUNCWORDS:
            continue
        openp = m.end() - 1
        closep = parens.get(openp)
        if closep is None:
            continue
        prev = clean[:m.start()].rstrip()
        if prev.endswith(("::", ".", "->")):
            continue
        args = _split_args(clean[openp + 1:closep])
        if not args:
            continue
        path_text = args[0][0]
        idents = set(_IDENT_RE.findall(path_text))
        hits = sorted(idents & (taint_names | {"argv"}))
        if not hits and ("getenv" in path_text or "fgets" in path_text):
            hits = ["getenv/fgets 식"]
        if hits:
            _emit("RESOURCE_INJECTION", _line_of(newlines, m.start()),
                  "외부 입력(%s)이 %s() 경로 인자로 직행 (테인트 근사)"
                  % (", ".join(hits), m.group(1)))

    # ---- whole-file stage: count-based pairing (MEM_LEAK/RESOURCE_LEAK) ----
    # (check_nnt-style: per variable name, order-insensitive counts)
    exempt: Set[str] = set()
    for rm in _RETURN_RE.finditer(clean):
        exempt.update(_IDENT_RE.findall(rm.group(0)))
    mem_sites: Dict[str, List[int]] = {}
    res_sites: Dict[str, List[int]] = {}
    mem_frees: Dict[str, int] = {}
    res_frees: Dict[str, int] = {}
    for ev in alloc_events:
        if ev["fn"] in _MEMORY_ALLOC:
            mem_sites.setdefault(ev["name"], []).append(ev["line"])
        else:
            res_sites.setdefault(ev["name"], []).append(ev["line"])
        if ev.get("realloc_src"):
            mem_frees[ev["realloc_src"]] = \
                mem_frees.get(ev["realloc_src"], 0) + 1
    for ev in dealloc_events:
        if ev["t"] == "mem_free":
            mem_frees[ev["name"]] = mem_frees.get(ev["name"], 0) + 1
        else:
            res_frees[ev["name"]] = res_frees.get(ev["name"], 0) + 1
    for name, sites in sorted(mem_sites.items()):
        frees = mem_frees.get(name, 0)
        if name in exempt or frees >= len(sites):
            continue
        for line in sites[frees:]:
            _emit("MEM_LEAK", line,
                  "'%s' 할당 후 free 없음 (변수명 카운트 페어링 근사, "
                  "return 전달 제외)" % name)
    for name, sites in sorted(res_sites.items()):
        closes = res_frees.get(name, 0)
        if name in exempt or closes >= len(sites):
            continue
        for line in sites[closes:]:
            _emit("RESOURCE_LEAK", line,
                  "'%s' 리소스 핸들이 닫히지 않음 (open/close 카운트 페어링 "
                  "근사, return 전달 제외)" % name)

    # ---- per-function linear stage (use-after-free family) -----------------
    for bs, be in spans:
        body_events = sorted((e for e in events if bs < e[0] < be),
                             key=lambda e: (e[0], e[1]))
        freed_mem: Set[str] = set()
        freed_res: Set[str] = set()
        opened_res: Set[str] = set()
        file_mode: Dict[str, dict] = {}
        for _pos, _prio, ev in body_events:
            t = ev["t"]
            name = ev.get("name")
            if t == "alloc":
                if ev["fn"] in _MEMORY_ALLOC:
                    freed_mem.discard(name)
                    d, i = ev.get("w_deref"), ev.get("w_if")
                    if d is not None and (i is None or d < i):
                        _emit("UNPROTECTED_MEMORY_ALLOCATION",
                              _line_of(newlines, d),
                              "'%s' 할당 결과를 NULL 검사 없이 즉시 역참조"
                              % name)
                else:
                    freed_res.discard(name)
                    opened_res.add(name)
                    if ev.get("mode"):
                        file_mode[name] = ev
            elif t == "mem_free":
                if name in opened_res:
                    _emit("FILE_OBJECT_MISUSE", ev["line"],
                          "FILE 핸들 '%s'을(를) free()로 해제 (파일 객체 "
                          "오용 근사)" % name)
                    freed_res.add(name)
                elif name in freed_mem:
                    _emit("DOUBLE_DEALLOCATION", ev["line"],
                          "'%s'이(가) 두 번 해제됨 (double free)" % name)
                else:
                    freed_mem.add(name)
            elif t == "res_free":
                freed_res.add(name)
                file_mode.pop(name, None)
            elif t == "use":
                if name in freed_mem:
                    _emit("FREED_PTR", ev["line"],
                          "free된 포인터 '%s' 사용 (use-after-free, 선형 "
                          "스캔 근사)" % name)
                elif name in freed_res:
                    _emit("CLOSED_RESOURCE_USE", ev["line"],
                          "닫힌 핸들 '%s' 사용 (fclose/close 이후 사용 근사)"
                          % name)
            elif t == "write":
                freed_mem.discard(name)
                freed_res.discard(name)
                opened_res.discard(name)
                file_mode.pop(name, None)
            elif t == "stdlib":
                seen: Set[str] = set()
                for arg_text, _rel in ev["args"]:
                    for ident in _IDENT_RE.findall(arg_text):
                        if ident in seen:
                            continue
                        seen.add(ident)
                        if ident in freed_mem:
                            _emit("MEM_STD_LIB", ev["line"],
                                  "해제된 포인터 '%s'을(를) %s()에 전달"
                                  % (ident, ev["fn"]))
                        elif ident in opened_res:
                            _emit("FILE_OBJECT_MISUSE", ev["line"],
                                  "FILE 핸들 '%s'을(를) %s()에서 비-파일 "
                                  "용도로 사용 (근사)"
                                  % (ident, ev["fn"]))
            elif t == "write_call":
                fm = file_mode.get(name)
                if fm is not None and fm.get("readonly"):
                    _emit("RESOURCE_ACCESS_MODE_MISMATCH", ev["line"],
                          "읽기 전용 모드('%s') 스트림 '%s'에 쓰기 호출 "
                          "%s()" % (fm["mode"], name, ev["fn"]))

    findings.sort(key=lambda f: (f["line"], f["id"], f["message"]))
    return findings
