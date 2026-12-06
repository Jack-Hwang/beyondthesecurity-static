"""
Buffer bounds analysis — CWE-125 (out-of-bounds read) / CWE-787 (out-of-bounds
write) for the cases that are provable WITHOUT a solver: a fixed-size local array
and a compile-time-constant index or copy length. This is the "array subscript is
above array bounds" / "buffer overflow" report Coverity and cppcheck ship, kept
maximally precise by firing ONLY when every operand is a literal.

  CWE-125 / CWE-787  Constant out-of-bounds subscript
    A local array declared with a literal size, indexed with a literal that is
    negative or >= the size:
        char b[8];  b[8] = 0;      // valid indices are 0..7  -> off-by-one write
        int a[4];   x = a[10];     // read past the end
    Precision: the size and the index must BOTH be integer literals, the name must
    be a fixed array declared in this function, and a variable index is never
    flagged (that is the taint / solver engines' job).

  CWE-787  Static buffer overflow by constant-size copy
    A copy into a fixed local buffer whose source/length exceeds the buffer:
        char b[8];  strcpy(b, "0123456789");   // 11 bytes into 8  -> overflow
        char b[8];  memcpy(b, src, 16);        // 16 bytes into 8  -> overflow
    Precision: only when the destination is a known fixed local array and the
    source is a string literal (length known) or the length is an integer literal.

  CWE-125 / CWE-787  Heap pointer-offset out of bounds
    A byte pointer derived from a literal-sized malloc/calloc/new[] allocation is
    dereferenced at an exact constant offset outside the allocation. The points-to
    tier must prove every possible base object out of bounds; unknown/variable
    offsets and mixed safe/unsafe targets are skipped.

Deliberately conservative: multidimensional arrays, unsized (`[]`) arrays, VLAs,
non-literal sizes/indices and non-byte pointer scaling are skipped. Offline, no
toolchain.
"""
import os
import re
import logging
from typing import List, Dict, Any, Optional, Tuple

logger = logging.getLogger("BoundsCheck")

_ID = r"[A-Za-z_]\w*"
_CONTROL_KW = {"if", "for", "while", "switch", "return", "sizeof", "do", "else"}
_HEADER_RE = re.compile(r"^\s*[A-Za-z_][\w\s\*\&]*?\b(" + _ID + r")\s*\(([^;{}]*)\)\s*(\{.*)?$")
# A fixed-array declaration: `char buf[8];`  (one dimension, integer-literal size,
# no initializer that would resize it, not a pointer/param).
_ARRAY_DECL_RE = re.compile(
    r"^\s*(?:const\s+)?(?:unsigned\s+|signed\s+)?"
    r"(?:char|int|short|long|float|double|uint8_t|int8_t|uint16_t|int16_t|"
    r"uint32_t|int32_t|uint64_t|int64_t|size_t|wchar_t|u_char|byte)\s+"
    r"(" + _ID + r")\s*\[\s*(\d+)\s*\]\s*;?\s*$")
_BYTE_PTR_DECL_RE = re.compile(
    r"\b(?:const\s+)?(?:(?:unsigned|signed)\s+char|char|u?int8_t|byte)"
    r"\s*\*+\s*(" + _ID + r")\b")
# S3 FN closure (2026-10-26): heap ALLOCATION tier.  A typed pointer declared
# with an exact literal-sized allocation carries a provable ELEMENT capacity:
#   int *a = malloc(8 * sizeof(int));  a[8]   -> one-past-the-end read
#   long *v = calloc(6, sizeof(long)); v[7]  -> out of bounds
# A symbolic count (malloc(n * sizeof(int))) gives NO capacity — a constant
# index there is surfaced as low-confidence UNKNOWN evidence, never a verdict.
_HEAP_DECL_RE = re.compile(
    r"(?:^|[;{])\s*(?:static\s+|const\s+|unsigned\s+|signed\s+)*"
    r"(void|int|short|long|float|double|char|size_t|ssize_t|"
    r"u?int(?:8|16|32|64)_t|wchar_t|byte|[A-Za-z_]\w*)"
    r"\s*\*+\s*(" + _ID + r")\s*=\s*(malloc|calloc)"
    r"\s*\(([^()]*(?:\([^()]*\)[^()]*)*)\)")
# Element size (bytes) per type token — used to convert element counts to byte
# capacities for memcpy/memmove/strncpy overflow checks.
# Missing entries defaulted to 1 (element count used as byte count), producing
# false positives for non-char arrays — e.g. `int arr[4]` has 16 bytes but was
# treated as 4 bytes, so memcpy(arr, src, 5) was wrongly flagged as an overflow.
# Sizes use LP64 / LLP64 maximum (8 for long/size_t) to minimise false positives
# on 64-bit targets; may produce false negatives on ILP32 targets for those types.
_ELEM_BYTES = {
    "char": 1, "uint8_t": 1, "int8_t": 1, "u_char": 1, "byte": 1,
    "short": 2, "uint16_t": 2, "int16_t": 2,
    "int": 4, "uint32_t": 4, "int32_t": 4, "float": 4, "wchar_t": 4,
    "long": 8, "uint64_t": 8, "int64_t": 8, "double": 8, "size_t": 8,
}

# S3 FN closure: element byte size of the POINTER's declared type for the
# malloc(literal-bytes) form.  Types whose size is target-dependent (void*,
# struct*) cannot convert bytes to elements and are excluded from that form.
_HEAP_PTR_ELEM_BYTES: Dict[str, Optional[int]] = dict(_ELEM_BYTES)
_HEAP_PTR_ELEM_BYTES["void"] = None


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


def _str_literal_len(arg: str) -> Optional[int]:
    """Byte length (including the NUL terminator) of a string-literal argument, or
    None if the argument is not a single string literal.

    Handles all C escape sequences correctly:
    - Simple escapes (\\n, \\t, \\\\, etc.)  — 1 byte per 2-char source sequence
    - Hex escapes (\\xHH...)                  — 1 byte regardless of digit count
    - Octal escapes (\\0 .. \\377)            — 1 byte, 1-3 octal digits consumed
    The previous implementation counted hex/octal digit chars as individual bytes,
    over-estimating lengths like "\\x41\\x42" (2 bytes) as 6, producing false
    positives for buffers that can correctly hold the string."""
    s = arg.strip()
    m = re.fullmatch(r'"((?:[^"\\]|\\.)*)"', s)
    if not m:
        return None
    body = m.group(1)
    # count logical characters, consuming each escape sequence fully
    n, i = 0, 0
    while i < len(body):
        if body[i] == "\\" and i + 1 < len(body):
            nc = body[i + 1]
            if nc == 'x':
                # \xHH... — skip \x then all consecutive hex digits (any count)
                i += 2
                while i < len(body) and body[i] in '0123456789abcdefABCDEF':
                    i += 1
            elif nc in '01234567':
                # \NNN — octal escape: skip \ and consume up to 3 octal digits
                i += 1
                count = 0
                while i < len(body) and body[i] in '01234567' and count < 3:
                    i += 1
                    count += 1
            else:
                # simple escape: \n \t \\ \" \' \a \b \f \r \v \?
                i += 2
        else:
            i += 1
        n += 1
    return n + 1  # + NUL terminator


class BoundsCheckScanner:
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
        points_to = None
        try:
            from misra_guard.dataflow.callgraph import CallGraph
            points_to = CallGraph.from_source("".join(raw)).points_to
        except Exception as exc:
            logger.debug("pointer-offset bounds tier unavailable for %s: %s", filepath, exc)
        findings: List[Dict[str, Any]] = []
        for fn in _parse_functions(clean, "".join(raw), ext.lstrip(".")):
            self._scan_fn(filepath, fn, findings, points_to)
        seen, out = set(), []
        for f in sorted(findings, key=lambda x: (x["line"], x["cwe"])):
            k = (f["line"], f["cwe"], f["_k"])
            if k not in seen:
                seen.add(k)
                f.pop("_k", None)
                out.append(f)
        if out:
            logger.info("bounds-check: %d finding(s) in %s.", len(out), os.path.basename(filepath))
        return out

    def _scan_fn(self, filepath, fn, findings, points_to=None):
        sizes: Dict[str, int] = {}          # array name -> element count
        elem_bytes: Dict[str, int] = {}     # array name -> per-element byte size
        byte_pointers = set()
        # S3 FN closure: heap allocation element capacities.
        # name -> (capacity_elems | None, capacity_is_symbolic)
        heap_caps: Dict[str, Tuple[Optional[int], bool]] = {}
        for lineno, code in fn.body:
            declared_here = {match.group(1) for match in _BYTE_PTR_DECL_RE.finditer(code)}
            byte_pointers.update(declared_here)
            # ---- fixed-array declarations ----
            dm = _ARRAY_DECL_RE.match(code)
            if dm:
                name, cnt = dm.group(1), int(dm.group(2))
                sizes[name] = cnt
                type_tok = code.strip().split()[0]
                if type_tok in ("const", "unsigned", "signed"):
                    parts = code.strip().split()
                    type_tok = parts[1] if len(parts) > 1 else type_tok
                elem_bytes[name] = _ELEM_BYTES.get(type_tok, 0)
                continue
            # ---- heap allocation declarations (exact / symbolic capacity) ----
            # one-liner fixtures put the decl and the access on the SAME line,
            # so this is a finditer (not a full-line match) and must not
            # `continue` — same-line accesses are checked below
            for hm in _HEAP_DECL_RE.finditer(code):
                cap, symbolic = self._heap_capacity(hm.group(1), hm.group(3),
                                                    hm.group(4))
                if cap is not None or symbolic:
                    heap_caps[hm.group(2)] = (cap, symbolic)
            # a plain reassignment invalidates the tracked allocation extent
            # (`a = other;` — a deref write `*a = x;` is NOT a reassignment);
            # anchored on statement starts because one-liner fixtures put the
            # decl, the reassignment and the access on one physical line
            for hname in list(heap_caps):
                if re.search(r"(?:^|[;{])\s*" + re.escape(hname) + r"\s*=(?!=)",
                             code):
                    heap_caps.pop(hname, None)
            # ---- constant OOB subscript (read or write) ----
            for m in re.finditer(r"\b(" + _ID + r")\s*\[\s*(-?\d+)\s*\]", code):
                name, idx = m.group(1), int(m.group(2))
                if name in sizes and (idx < 0 or idx >= sizes[name]):
                    # is it on the left of an assignment => write, else read
                    after = code[m.end():].lstrip()
                    is_write = after.startswith("=") and not after.startswith("==")
                    cwe = "CWE-787" if is_write else "CWE-125"
                    kind = "write" if is_write else "read"
                    findings.append(self._mk(filepath, lineno, cwe, "Mandatory",
                        "constant-oob-subscript",
                        f"Out-of-bounds {kind}: '{name}[{idx}]' — valid indices are "
                        f"0..{sizes[name] - 1} for the {sizes[name]}-element array "
                        f"'{name}'. Index {idx} is outside the array.",
                        [{"line": lineno, "desc": f"'{name}[{idx}]' exceeds size {sizes[name]}"}],
                        k=f"{name}:{idx}"))
            # ---- heap allocation index reasoning (exact / symbolic) ----
            if heap_caps:
                # byte-type pointers with a live points-to model are owned by
                # the pointer-offset tier below — no duplicate reports
                tracked = {n: v for n, v in heap_caps.items()
                           if not (points_to is not None and n in byte_pointers)}
                if tracked:
                    self._heap_index_check(filepath, lineno, code, tracked, findings)
            # ---- constant-size copy overflow ----
            self._copy_overflow(filepath, lineno, code, sizes, elem_bytes, findings)
            # ---- allocation extent + pointer-offset OOB ----
            if points_to is not None and byte_pointers:
                self._pointer_offset_oob(filepath, fn.name, lineno, code, byte_pointers,
                                         declared_here, points_to, findings)

    # -- S3 FN closure: heap allocation index reasoning -------------------------
    @staticmethod
    def _heap_capacity(ptr_type: str, alloc: str, args_text: str) \
            -> Tuple[Optional[int], bool]:
        """(capacity_elems, symbolic) for a malloc/calloc declaration.

        Exact forms (capacity proven):
          malloc(N * sizeof(T)) / malloc(sizeof(T) * N)  -> N elements
          calloc(N, ...)                                  -> N elements
          malloc(N) with a byte-sized pointer type        -> N/elem elements
                                                            (only when N divides)
        Symbolic form (capacity unknown, index reasoning undecided):
          malloc(n * sizeof(T)) / calloc(n, ...)          -> (None, True)
        Any other shape (n + 16, n, f(x), ...) is NOT tracked at all — silence
        is the only honest answer without an exact contract."""
        args = [a.strip() for a in args_text.split(",")] if alloc == "calloc" \
            else [args_text.strip()]
        if alloc == "calloc":
            if not args:
                return None, False
            m = re.fullmatch(r"(\d+)[uUlL]*", args[0])
            if m:
                return int(m.group(1)), False
            if re.search(_ID, args[0]):
                return None, True
            return None, False
        expr = args[0]
        m = re.fullmatch(r"(\d+)[uUlL]*\s*\*\s*sizeof\s*\(\s*[A-Za-z_]\w*\s*\)",
                         expr)
        if m:
            return int(m.group(1)), False
        m = re.fullmatch(r"sizeof\s*\(\s*[A-Za-z_]\w*\s*\)\s*\*\s*(\d+)[uUlL]*",
                         expr)
        if m:
            return int(m.group(1)), False
        m = re.fullmatch(r"(\d+)[uUlL]*", expr)
        if m:
            elem = _HEAP_PTR_ELEM_BYTES.get(ptr_type)
            total = int(m.group(1))
            if elem and total % elem == 0:
                return total // elem, False
            return None, False
        if re.search(r"sizeof\s*\(", expr) and re.search(_ID, expr):
            return None, True        # malloc(n * sizeof(T)) — undecided
        return None, False

    def _heap_index_check(self, filepath, lineno, code,
                          heap_caps: Dict[str, Tuple[Optional[int], bool]],
                          findings) -> None:
        for m in re.finditer(r"\b(" + _ID + r")\s*\[\s*(-?\d+)\s*\]", code):
            name, idx = m.group(1), int(m.group(2))
            cap, symbolic = heap_caps.get(name, (None, False))
            if cap is None and not symbolic:
                continue
            after = code[m.end():].lstrip()
            is_write = after.startswith("=") and not after.startswith("==")
            cwe = "CWE-787" if is_write else "CWE-125"
            kind = "write" if is_write else "read"
            if cap is not None:
                if idx < 0 or idx >= cap:
                    findings.append(self._mk(
                        filepath, lineno, cwe, "Mandatory",
                        "heap-allocation-index-oob",
                        f"Out-of-bounds {kind}: '{name}[{idx}]' — the allocation "
                        f"holds {cap} element(s), valid indices are 0..{cap - 1}. "
                        f"Index {idx} is outside the heap region.",
                        [{"line": lineno,
                          "desc": f"'{name}[{idx}]' exceeds {cap}-element heap allocation"}],
                        k=f"heap:{name}:{idx}"))
                continue
            if idx < 0:
                # a negative index is out of bounds for ANY allocation extent
                findings.append(self._mk(
                    filepath, lineno, cwe, "Mandatory",
                    "heap-allocation-index-oob",
                    f"Out-of-bounds {kind}: '{name}[{idx}]' — a negative index "
                    f"is before the start of the heap allocation for every "
                    f"possible allocation size.",
                    [{"line": lineno,
                      "desc": f"'{name}[{idx}]' negative index before the allocation"}],
                    k=f"heap:{name}:{idx}"))
                continue
            if idx >= 1:
                # symbolic capacity + constant index: genuinely undecided (the
                # allocation may or may not extend past the index).  Low-
                # confidence UNKNOWN evidence — never a defect verdict.
                finding = self._mk(
                    filepath, lineno, cwe, "Advisory",
                    "heap-allocation-index-undecided",
                    f"Cannot decide whether '{name}[{idx}]' is in bounds: the "
                    f"allocation extent is symbolic, so the constant index {idx} "
                    f"may or may not exceed the region. Manual review needed.",
                    [{"line": lineno,
                      "desc": f"'{name}[{idx}]' vs symbolic allocation extent"}],
                    k=f"heap:{name}:{idx}")
                finding["proof_status"] = "UNKNOWN"
                finding["confidence"] = "low"
                findings.append(finding)
            # idx == 0 with a symbolic extent: allocations used at index 0 are
            # presumed non-empty (sound skip, matching tooling convention)

    @staticmethod
    def _proven_pointer_oob(points_to, symbol: str, access_index: int):
        targets = points_to.targets(symbol)
        if not targets:
            return None
        evidence = []
        for target in targets:
            extent = points_to.object_extents.get(target)
            lo, hi = points_to.offset_range(symbol, target)
            if extent is None or lo is None or hi is None or lo != hi:
                return None
            absolute = lo + access_index
            if 0 <= absolute < extent:
                return None
            evidence.append((absolute, extent))
        return evidence or None

    def _pointer_offset_oob(self, filepath, function, lineno, code, byte_pointers,
                            declared_here, points_to, findings):
        accesses = []
        occupied = []
        for match in re.finditer(r"\b(" + _ID + r")\s*\[\s*(-?\d+)\s*\]", code):
            name = match.group(1)
            if name in byte_pointers:
                accesses.append((match, name, int(match.group(2))))
                occupied.append((match.start(), match.end()))
        for match in re.finditer(r"\*\s*(" + _ID + r")\b", code):
            name = match.group(1)
            if name not in byte_pointers:
                continue
            # A star in `char *p = ...` is a declarator, not a dereference.
            if name in declared_here and match.start() < code.find("="):
                continue
            if any(start <= match.start() < end for start, end in occupied):
                continue
            accesses.append((match, name, 0))
        for match, name, index in accesses:
            symbol = f"{function}::{name}"
            evidence = self._proven_pointer_oob(points_to, symbol, index)
            if not evidence:
                continue
            after = code[match.end():].lstrip()
            is_write = after.startswith("=") and not after.startswith("==")
            cwe = "CWE-787" if is_write else "CWE-125"
            absolute, extent = evidence[0]
            findings.append(self._mk(
                filepath, lineno, cwe, "Mandatory", "pointer-offset-oob",
                f"Out-of-bounds {'write' if is_write else 'read'} through '{name}': "
                f"resolved allocation offset {absolute} is outside the proven "
                f"0..{extent - 1} byte extent. All possible base objects are out of bounds.",
                [{"line": lineno,
                  "desc": f"'{name}' accesses offset {absolute} of {extent}-byte object"}],
                k=f"pointer:{name}:{index}",
            ))

    def _copy_overflow(self, filepath, lineno, code, sizes, elem_bytes, findings):
        # strcpy(dst, "literal") / strcat use string length; memcpy(dst, src, N)
        m = re.search(r"\b(strcpy|strcat)\s*\(\s*(" + _ID + r")\s*,\s*(.+?)\)\s*;?\s*$", code)
        if m:
            fnname, dst, src = m.group(1), m.group(2), m.group(3)
            if dst in sizes:
                slen = _str_literal_len(src)
                cap = sizes[dst] * max(1, elem_bytes.get(dst, 1))
                if slen is not None and slen > cap:
                    findings.append(self._mk(filepath, lineno, "CWE-787", "Mandatory",
                        "static-buffer-overflow",
                        f"Buffer overflow: {fnname}() writes {slen} bytes (a "
                        f"{slen - 1}-char literal + NUL) into '{dst}', which holds "
                        f"only {cap}. Use a bounded copy (strlcpy/snprintf) or enlarge "
                        f"'{dst}'.",
                        [{"line": lineno, "desc": f"{slen} bytes into {cap}-byte '{dst}'"}],
                        k=f"{dst}:strcpy"))
            return
        # memcpy / memmove — identical overflow semantics for a constant byte count
        m = re.search(r"\b(memcpy|memmove)\s*\(\s*(" + _ID + r")\s*,\s*[^,]+,\s*(\d+)\s*\)", code)
        if m:
            fnname, dst, n = m.group(1), m.group(2), int(m.group(3))
            if dst in sizes:
                cap = sizes[dst] * max(1, elem_bytes.get(dst, 1))
                if n > cap:
                    findings.append(self._mk(filepath, lineno, "CWE-787", "Mandatory",
                        "static-buffer-overflow",
                        f"Buffer overflow: {fnname}() writes {n} bytes into '{dst}', "
                        f"which holds only {cap}. Clamp the length to sizeof({dst}).",
                        [{"line": lineno, "desc": f"{n} bytes into {cap}-byte '{dst}'"}],
                        k=f"{dst}:{fnname}"))
            return
        # strncpy(dst, src, N) with a literal N greater than the destination capacity
        m = re.search(r"\bstrncpy\s*\(\s*(" + _ID + r")\s*,\s*[^,]+,\s*(\d+)\s*\)", code)
        if m:
            dst, n = m.group(1), int(m.group(2))
            if dst in sizes:
                cap = sizes[dst] * max(1, elem_bytes.get(dst, 1))
                if n > cap:
                    findings.append(self._mk(filepath, lineno, "CWE-787", "Mandatory",
                        "static-buffer-overflow",
                        f"Buffer overflow: strncpy() may write {n} bytes into '{dst}', "
                        f"which holds only {cap}. Reduce the count to at most sizeof({dst})-1.",
                        [{"line": lineno, "desc": f"{n} bytes into {cap}-byte '{dst}'"}],
                        k=f"{dst}:strncpy"))

    @staticmethod
    def _mk(filepath, line, cwe, sev, cat, desc, flow, k=""):
        return {"file": filepath, "line": line, "rule_id": f"Rule {cwe}", "standard": "CWE",
                "severity": sev, "cwe": cwe, "engine": "bounds-check",
                "finding_type": "security", "security_category": cat, "description": desc,
                "flow": flow, "flow_text": "  →  ".join(f"line {s['line']}: {s['desc']}" for s in flow),
                "_k": k}
