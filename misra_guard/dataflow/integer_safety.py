"""
Integer & allocation-safety dataflow — Coverity-class defect families that the
taint (injection) and memory-safety (UAF/leak/NULL/uninit) engines do NOT cover.

Two high-precision, intra-procedural checkers:

  1. CWE-190  INTEGER OVERFLOW in an allocation size
     `p = malloc(n * size);`  — the multiplication can wrap on a 32-bit size_t,
     under-allocating the buffer (the classic heap-overflow precursor, CERT
     INT30-C/INT32-C, Coverity OVERFLOW_BEFORE_WIDEN / TAINTED_SCALAR alloc).
     Only the size argument of a real allocator is inspected; a `*` or `<<`
     between non-constant operands is flagged. `calloc(n, size)` is NOT flagged —
     it performs the overflow check itself and is the recommended fix. Operands
     proven bounded by a preceding relational guard are suppressed (precision).

  2. CWE-252  UNCHECKED RETURN of a privilege-changing call
     `setuid(0);` with the result discarded — if the privilege drop silently
     fails the process keeps elevated rights (CERT POS36-C). Flagged only when the
     return value is truly discarded (bare statement / `(void)` cast), never when
     it is assigned, tested, or compared.

Deliberately conservative — a checker that cries wolf gets turned off. No external
toolchain: runs everywhere, including air-gapped builds. Findings carry the
operator / call that triggered them for triage.
"""
import os
import re
import logging
from typing import List, Dict, Any, Optional

from misra_guard.dataflow.concurrency import _parse_functions, _pieces

logger = logging.getLogger("IntegerSafety")

_ID = r"[A-Za-z_]\w*"

# Allocators whose SIZE argument (by index) is overflow-sensitive. calloc is
# intentionally absent — it validates count*size overflow itself (the fix target).
_ALLOC_SIZE_ARG = {
    "malloc": 0, "alloca": 0, "realloc": 1, "valloc": 0, "pvalloc": 0,
    "xmalloc": 0, "kmalloc": 0, "vmalloc": 0, "OPENSSL_malloc": 0,
}

# Privilege-changing calls whose return MUST be checked (POS36-C). Ignoring a
# failed drop leaves the process running with elevated privileges.
_PRIV_CALLS = {
    "setuid", "setgid", "seteuid", "setegid", "setreuid", "setregid",
    "setresuid", "setresgid", "setgroups", "initgroups",
}

# Overflow-prone binary operators inside an allocation size (multiplication and
# left-shift wrap silently; addition is lower-signal and excluded for precision).
_OVERFLOW_OPS = ("*", "<<")

# ---- CWE-190 TAINTED-SCALAR arithmetic overflow (Coverity TAINTED_SCALAR) -----
# A scalar becomes attacker-/environment-controlled (unbounded) when assigned from
# one of these conversion/entropy sources, then an unchecked +, *, ++ on it can
# wrap. This is the dominant real-world integer-overflow pattern (and the whole of
# the Juliet CWE190 corpus), distinct from the allocation-size product above.
_SCALAR_SOURCE_CALLS = {
    "atoi", "atol", "atoll", "atof", "strtol", "strtoul", "strtoll", "strtoull",
    "strtoumax", "strtoimax", "rand", "random", "RAND32", "RAND64",
}
_SCANF_CALLS = {"scanf", "fscanf", "sscanf", "vscanf", "vfscanf", "vsscanf"}
# A value pinned to a type boundary is, by construction, one step from overflow.
_BOUNDARY_MACROS = {
    "INT_MAX", "UINT_MAX", "CHAR_MAX", "SCHAR_MAX", "UCHAR_MAX", "SHRT_MAX",
    "USHRT_MAX", "SHORT_MAX", "LONG_MAX", "ULONG_MAX", "LLONG_MAX", "ULLONG_MAX",
    "SIZE_MAX", "SSIZE_MAX", "INT8_MAX", "UINT8_MAX", "INT16_MAX", "UINT16_MAX",
    "INT32_MAX", "UINT32_MAX", "INT64_MAX", "UINT64_MAX", "INTMAX_MAX", "UINTMAX_MAX",
}
# CWE-190 is OVERFLOW: +, *, ++ (not - / -- which underflow → CWE-191).
_ARITH_SINK_RE_TMPL = (
    r"(?:\+\+\s*{v}\b"          # ++data (preinc)
    r"|\b{v}\s*\+\+"           # data++ (postinc)
    r"|\b{v}\b\s*(?:\+(?!\+)|\*|<<)"   # data + / data * / data <<  (not ++)
    r"|(?:\+(?!\+)|\*|<<)\s*{v}\b)"    # + data / * data / << data
)
# CWE-191 is UNDERFLOW: --, subtraction (unsigned wraps to a huge value).
_UNDERFLOW_SINK_RE_TMPL = (
    r"(?:--\s*{v}\b"            # --data (predec)
    r"|\b{v}\s*--"              # data-- (postdec)
    r"|\b{v}\b\s*-(?!-))"       # data - N (not data--)
)

# Functions whose (index) argument is a SIZE/COUNT — the sink for underflow / signed
# conversion in a length (Coverity NEGATIVE_RETURNS / SIGN_EXTENSION in a size).
_SIZE_ARG_FUNCS = {
    "memcpy": 2, "memmove": 2, "memset": 2, "strncpy": 2, "strncat": 2, "bcopy": 2,
    "strlcpy": 2, "strlcat": 2, "snprintf": 1, "malloc": 0, "alloca": 0, "calloc": 0,
    "realloc": 1, "fread": 1, "fwrite": 1,
}
# a length computed as strlen(...)-N is UNSIGNED: below zero it wraps to a huge size_t.
_STRLEN_MINUS = re.compile(r"(?:strlen|strnlen|wcslen)\s*\([^()]*\)\s*-")
_STRLEN_CALL = re.compile(r"(?:strlen|strnlen|wcslen)\s*\(([^()]*)\)")
# an explicit cast to an unsigned type applied to a plain identifier (signed→unsigned).
_UNSIGNED_CAST = re.compile(
    r"\(\s*(?:unsigned(?:\s+\w+)*|size_t|u_?int(?:8|16|32|64)_t|uint\w*|u_int\w*)\s*\)\s*"
    r"([A-Za-z_]\w*)")
# a bit-shift and its count operand (literal or identifier); '<<=' / '>>=' are skipped.
_SHIFT = re.compile(r"(?:<<|>>)\s*(-?\s*\d+|[A-Za-z_]\w*)")

# ---- S3 FN closure (2026-10-26): literal-multiplier wrap on a 32-bit int ----
# `return a * 1000000;` with an unguarded int operand: the safe-input ceiling is
# INT_MAX/|K| — beyond it the product wraps (CERT INT32-C, Coverity OVERFLOW).
# Precision threshold: only multipliers >= 1000 are flagged.  They push the safe
# ceiling to <= ~2.1M (routinely exceeded by unvalidated values); smaller
# multipliers are dominated by bit-scaling idioms where firing would drown the
# signal — a deliberately documented recall/precision trade, not a proof limit.
_MULT_WRAP_MIN_FACTOR = 1000
_INT_MAX_32 = 2147483647
_INT_MIN_32 = -2147483648
_MULT_LIT = r"(?:\d+|0[xX][0-9a-fA-F]+)[uUlL]*"
# `int`-family (32-bit-domain) scalar declaration: signature params AND locals.
# Function names (`int f(`) are excluded by the (?! ) lookahead; an explicit
# `unsigned` qualifier is captured so the caller can skip it (unsigned wrap is
# defined behaviour and a different signal).
_PARAM_SIG_RE = re.compile(
    r"\b(?:(unsigned|signed|const)\s+)*"
    r"(int32_t|int|signed)\b\s*\*?\s*([A-Za-z_]\w*)\b(?!\s*\()")

# CWE-197 Numeric Truncation: a narrow-type variable assigned from a wider-type value
# without an explicit (T)cast and without a prior range guard.# Narrow types that can lose bits when an int/long is assigned into them:
_NARROW_DECL_RE = re.compile(
    r"^(?:(?:signed|unsigned)\s+)?"
    r"(?:char|int8_t|uint8_t|int16_t|uint16_t|short(?:\s+int)?)\s+"
    r"(" + _ID + r")\s*=\s*(" + _ID + r")\s*;?\s*$"
)
# Wide integer types that may carry values exceeding a narrow type's range:
_WIDE_INT_TYPES = frozenset({
    "int", "long", "signed", "unsigned",
    "int32_t", "uint32_t", "int64_t", "uint64_t",
    "size_t", "ssize_t", "ptrdiff_t", "intmax_t", "uintmax_t",
    "int16_t", "uint16_t",    # wide relative to int8_t/char
})
# Function-parameter declaration: `int var`, `long var`, `size_t var` etc.
# Matches after ^, ',' or '(' so the first and subsequent params are found.
_INT_PARAM_RE = re.compile(
    r"(?:^|[,(])\s*(?:(?:signed|unsigned|const)\s+)*"
    r"(" + "|".join(_WIDE_INT_TYPES) + r")\s*\*?\s*(" + _ID + r")\s*(?:,|\)|$|\[)"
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


def _call_arg(code: str, fn: str, idx: int) -> Optional[str]:
    """Return top-level argument `idx` of the first `fn(...)` call, else None."""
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


def _split_top(expr: str, op: str) -> List[str]:
    """Split `expr` on a top-level (depth-0) occurrence of operator `op`."""
    out, depth, cur, i = [], 0, [], 0
    while i < len(expr):
        ch = expr[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if depth == 0 and expr[i:i + len(op)] == op:
            out.append("".join(cur))
            cur = []
            i += len(op)
            continue
        cur.append(ch)
        i += 1
    out.append("".join(cur))
    return out


def _is_constant(operand: str) -> bool:
    """A compile-time constant operand: pure integer/hex literal, sizeof(...), or
    an all-caps macro-style identifier (conventionally a #define constant)."""
    t = operand.strip().strip("()").strip()
    if not t:
        return True
    if re.fullmatch(r"0[xX][0-9a-fA-F]+[uUlL]*", t) or re.fullmatch(r"\d+[uUlL]*", t):
        return True
    if re.fullmatch(r"sizeof\s*\(.*\)", t) or re.fullmatch(r"sizeof\s+\w+", t):
        return True
    if re.fullmatch(r"[A-Z_][A-Z0-9_]*", t):   # MACRO_CONSTANT convention
        return True
    return False


def _overflow_operands(size_expr: str):
    """If the size expression has a top-level overflow-prone binary op between two
    operands that are not BOTH constants, return (op, left, right); else None."""
    for op in _OVERFLOW_OPS:
        parts = _split_top(size_expr, op)
        if len(parts) >= 2:
            left = parts[0]
            right = op.join(parts[1:])
            if not (_is_constant(left) and _is_constant(right)):
                # need at least one genuine variable operand (not both constant/empty)
                if re.search(_ID, left) or re.search(_ID, right):
                    return op, left.strip(), right.strip()
    return None


def _var_names(expr: str) -> List[str]:
    kws = {"sizeof", "int", "unsigned", "long", "short", "char", "size_t"}
    return [n for n in re.findall(_ID, expr) if n not in kws]


class IntegerSafetyScanner:
    """Intra-procedural integer/allocation-safety defect detection (C/C++)."""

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
        # flat statement stream with line numbers
        stmts = [(lineno, s) for lineno, code in enumerate(clean, 1) for s in _split_stmts(code)]

        findings: List[Dict[str, Any]] = []
        self._check_alloc_overflow(filepath, stmts, findings)
        self._check_multiply_overflow(filepath, clean, raw, ext, findings)
        self._check_unchecked_priv(filepath, stmts, findings)
        self._check_tainted_arith(filepath, clean, raw, ext, findings)
        self._check_tainted_underflow(filepath, clean, raw, ext, findings)
        self._check_underflow_size(filepath, clean, raw, ext, findings)
        self._check_sign_conversion(filepath, stmts, findings)
        self._check_bad_shift(filepath, ext, clean, raw, findings)
        self._check_tainted_divisor(filepath, clean, raw, ext, findings)
        self._check_numeric_truncation(filepath, clean, raw, ext, findings)

        seen, out = set(), []
        for f in sorted(findings, key=lambda x: x["line"]):
            k = (f["line"], f["cwe"], f["rule_id"])
            if k not in seen:
                seen.add(k)
                out.append(f)
        if out:
            logger.info("integer-safety: %d finding(s) in %s.", len(out), os.path.basename(filepath))
        return out

    # -- CWE-190: integer overflow in allocation size --------------------------
    def _check_alloc_overflow(self, filepath, stmts, findings):
        for i, (lineno, code) in enumerate(stmts):
            for alloc, size_idx in _ALLOC_SIZE_ARG.items():
                size_arg = _call_arg(code, alloc, size_idx)
                if size_arg is None:
                    continue
                ov = _overflow_operands(size_arg)
                if not ov:
                    continue
                op, left, right = ov
                operands = set(_var_names(left)) | set(_var_names(right))
                # Suppress if an operand is bounded by a preceding relational guard
                # in the recent statement window (precision over recall).
                if operands and self._guarded_before(stmts, i, operands):
                    continue
                findings.append({
                    "file": filepath, "line": lineno,
                    "rule_id": "Rule CWE-190", "standard": "CWE",
                    "severity": "Required", "cwe": "CWE-190",
                    "engine": "integer-safety", "finding_type": "security",
                    "security_category": "integer-overflow-alloc",
                    "description": (
                        f"Possible integer overflow in allocation size: "
                        f"'{size_arg.strip()}' uses '{op}' on non-constant operand(s) in "
                        f"{alloc}(). If the product wraps (32-bit size_t) the buffer is "
                        f"under-allocated → heap overflow. Use calloc() or check the "
                        f"multiplication against SIZE_MAX before allocating."),
                    "flow": [{"line": lineno, "desc": f"{alloc}() size = {size_arg.strip()}"}],
                    "flow_text": f"line {lineno}: {alloc}() size '{size_arg.strip()}' may overflow",
                })
                break

    # -- S3 FN closure: CWE-190 literal-multiplier wrap on a 32-bit int --------
    def _check_multiply_overflow(self, filepath, clean, raw, ext, findings):
        """`return a * 1000000;` — an unguarded 32-bit int operand multiplied by
        a large literal: any input beyond INT_MAX/|K| wraps (CERT INT32-C).

        Fires CONFIRMED only when
          * the multiplier is an integer literal with |K| >= _MULT_WRAP_MIN_FACTOR;
          * the other operand is a 32-bit int-domain scalar (param or local);
          * the operand has NO preceding relational bound in the function;
          * the operand is not widened by a cast ((int64_t)a makes the product
            wide arithmetic — provably no 32-bit wrap).

        A variable*variable product with NO literal and NO bounds anywhere is
        genuinely undecidable for this pass (it needs interval-product
        reasoning) — surfaced as low-confidence UNKNOWN evidence, never a
        defect verdict."""
        if ext not in (".c", ".h", ".cpp", ".cc", ".cxx", ".hpp"):
            return
        for fn in _parse_functions(clean, "".join(raw), ext.lstrip(".")):
            pieces = list(_pieces(fn.body))
            if not pieces:
                continue
            # 32-bit int-domain scalars: parameters from the signature + locals.
            # (The shared _INT_PARAM_RE anchors on the separator and consumes
            # it, so a second `int b` parameter is never matched — this pass
            # uses a non-overlapping type-first scan instead.)
            int_scalars: set = set()
            first_body_line = fn.body[0][0]
            sig_start = max(0, first_body_line - 6)
            sig_text = "".join(clean[sig_start:first_body_line])
            for pm in _PARAM_SIG_RE.finditer(sig_text):
                if "unsigned" in (pm.group(1) or ""):
                    continue
                int_scalars.add(pm.group(3))
            bounded: set = set()
            for lineno, raw_piece in pieces:
                piece = self._strip_label(raw_piece)
                # bounds present IN this piece sanitize its own multiplies
                # (the alloc-guard twin tests its operands in the same if)
                for v in int_scalars:
                    if re.search(r"\b" + re.escape(v) +
                                 r"\s*(<=|>=|<|>|==|!=)", piece) or \
                       re.search(r"(<=|>=|<|>|==|!=)\s*" +
                                 re.escape(v) + r"\b", piece):
                        bounded.add(v)
                for m in re.finditer(
                        r"\b(" + _ID + r")\s*\*\s*(" + _MULT_LIT + r")\b"
                        r"|(" + _MULT_LIT + r")\s*\*\s*\b(" + _ID + r")", piece):
                    var = m.group(1) or m.group(4)
                    lit = m.group(2) or m.group(3)
                    if var not in int_scalars or var in bounded:
                        continue
                    # widening cast on the operand: wide arithmetic, no 32-bit wrap
                    if re.search(r"\(\s*(?:long\s+long|unsigned\s+long\s+long|"
                                 r"int64_t|uint64_t|intmax_t|long(?:\s+int)?)\s*\)"
                                 r"\s*" + re.escape(var) + r"\b", piece):
                        continue
                    k = int(re.sub(r"[uUlL]+$", "", lit), 0)
                    if abs(k) < _MULT_WRAP_MIN_FACTOR:
                        continue
                    findings.append(self._mk_mult_wrap(filepath, lineno, var, k))
                # var * var with no literal and no bounds: genuinely undecided
                for m in re.finditer(r"\b([A-Za-z_]\w*)\s*\*\s*([A-Za-z_]\w*)\b",
                                     piece):
                    x, y = m.group(1), m.group(2)
                    if (x in int_scalars and y in int_scalars
                            and x not in bounded and y not in bounded):
                        finding = self._mk_mult_unknown(filepath, lineno, x, y)
                        findings.append(finding)
                # collect local int declarations for later pieces
                ld = re.match(
                    r"^(?:(?:signed|unsigned|const)\s+)*int\s+([A-Za-z_]\w*)\b",
                    piece.strip())
                if ld and ld.group(1) not in {"if", "for", "while", "return",
                                              "sizeof", "switch"}:
                    int_scalars.add(ld.group(1))

    def _mk_mult_wrap(self, filepath, lineno, var, k):
        ceiling_pos = _INT_MAX_32 // abs(k)
        ceiling_neg = -(-_INT_MIN_32 // abs(k))
        return {
            "file": filepath, "line": lineno,
            "rule_id": "Rule CWE-190", "standard": "CWE",
            "severity": "Required", "cwe": "CWE-190",
            "engine": "integer-safety", "finding_type": "security",
            "security_category": "integer-overflow-multiply-wrap",
            "description": (
                f"Integer overflow: '{var} * {k}' — '{var}' is a 32-bit int "
                f"with no range guard, so any '{var}' outside "
                f"[{ceiling_neg}, {ceiling_pos}] wraps the product (CWE-190 / "
                f"CERT INT32-C). Bound '{var}' before the multiply or compute "
                f"in a wider type."),
            "flow": [{"line": lineno,
                      "desc": f"'{var}' multiplied by {k} without a range check"}],
            "flow_text": (f"line {lineno}: '{var} * {k}' may exceed the 32-bit "
                          f"int range"),
        }

    @staticmethod
    def _mk_mult_unknown(filepath, lineno, x, y):
        finding = {
            "file": filepath, "line": lineno,
            "rule_id": "Rule CWE-190", "standard": "CWE",
            "severity": "Advisory", "cwe": "CWE-190",
            "engine": "integer-safety", "finding_type": "security",
            "security_category": "integer-overflow-undecided",
            "description": (
                f"Cannot decide whether '{x} * {y}' overflows: both operands "
                f"are unbounded 32-bit ints and this pass has no interval-"
                f"product reasoning, so the product may or may not exceed the "
                f"int range. Manual review needed — not a defect verdict."),
            "flow": [{"line": lineno,
                      "desc": f"'{x} * {y}' — unbounded 32-bit operands"}],
            "flow_text": f"line {lineno}: '{x} * {y}' wrap status undecided",
        }
        finding["proof_status"] = "UNKNOWN"
        finding["confidence"] = "low"
        return finding

    @staticmethod
    def _guarded_before(stmts, idx, operands, window: int = 12) -> bool:
        """True if a nearby preceding statement relationally bounds any operand,
        e.g. `if (n > MAX)` / `if (n <= LIMIT)` — a validated size is not a defect."""
        lo = max(0, idx - window)
        for _ln, code in stmts[lo:idx]:
            if not re.search(r"\b(if|while|assert|return)\b", code) and "?" not in code:
                continue
            for v in operands:
                if re.search(r"\b" + re.escape(v) + r"\s*(<=|>=|<|>|==|!=)", code) or \
                   re.search(r"(<=|>=|<|>|==|!=)\s*" + re.escape(v) + r"\b", code):
                    return True
        return False

    # -- CWE-190: tainted-scalar arithmetic overflow (flow-ordered, per-function) --
    def _check_tainted_arith(self, filepath, clean, raw, ext, findings):
        for fn in _parse_functions(clean, "".join(raw), ext.lstrip(".")):
            tainted: Dict[str, int] = {}          # var -> source line (flow-scoped)
            for lineno, raw_piece in _pieces(fn.body):
                # strip a leading statement label (`case 6:`, `default:`, a goto
                # target `sink:`) so an assignment/check anchored at ^ is still seen
                # inside switch/goto flow variants.
                piece = self._strip_label(raw_piece)
                # (1) sanitizer FIRST: an UPPER-bound test of a tainted var clears it.
                #     Only an upper bound prevents overflow — a lower-bound guard
                #     (`data > 0`, an underflow check) leaves overflow possible.
                for v in [v for v in tainted if self._bounded_above(piece, v)]:
                    tainted.pop(v, None)
                # (2) sink: an unchecked +, *, ++ on a still-tainted scalar overflows.
                for v, sline in list(tainted.items()):
                    if re.search(_ARITH_SINK_RE_TMPL.format(v=re.escape(v)), piece):
                        findings.append(self._mk_overflow(filepath, lineno, v, sline, piece))
                # (3) new taint from a source in this statement.
                self._apply_sources(piece, lineno, tainted)

    @staticmethod
    def _strip_label(piece: str) -> str:
        return re.sub(r"^\s*(?:case\b[^:]*|default|[A-Za-z_]\w*)\s*:(?!:)\s*", "", piece)

    @staticmethod
    def _bounded_above(code: str, v: str) -> bool:
        """True if `code` bounds `v` from ABOVE — the only kind of check that
        actually prevents an overflow. `data < MAX`, `MAX > data`, `data == K`,
        `abs(data) <= K` sanitize; `data > 0` / `0 < data` (lower bounds) do NOT.
        The `<(?!<)` guard keeps a left-shift `data << n` from reading as `data <`."""
        ev = re.escape(v)
        return bool(
            re.search(r"\b" + ev + r"\s*<(?!<)=?", code) or          # data <  / data <=
            re.search(r"\b" + ev + r"\s*==", code) or                # data == K (pinned)
            re.search(r"(?<![->])>=?\s*" + ev + r"\b", code) or      # K > data / K >= data
            # abs(data) / labs / imaxabs((cast)data) <= K  → magnitude bounded
            re.search(r"\b(?:abs|labs|llabs|imaxabs|fabs|fabsl)\s*\(\s*\(?[\w\s\*]*\)?\s*"
                      + ev + r"\b", code))

    @staticmethod
    def _apply_sources(code: str, lineno: int, tainted: Dict[str, int]):
        # scanf-family: every &var argument becomes tainted.
        for sc in _SCANF_CALLS:
            if re.search(r"(?<![\w])" + sc + r"\s*\(", code):
                for mv in re.finditer(r"&\s*(" + _ID + r")\b", code):
                    tainted[mv.group(1)] = lineno
        # assignment `[type] var = <optional cast> SOURCE(...)` or `var = BOUNDARY`.
        # The optional leading type/qualifier prefix lets a declaration-with-
        # initializer (`int data = atoi(s)`) taint `data`, not just a bare assignment.
        m = re.match(r"^(?:[A-Za-z_][\w\s\*<>:]*?[\s\*>])?(" + _ID +
                     r")\s*(?<![=!<>+\-*/%&|^])=(?!=)\s*(.+)$", code)
        if not m:
            return
        var, rhs = m.group(1), m.group(2).strip()
        rhs2 = re.sub(r"^\(\s*[^()]*\)\s*", "", rhs)        # strip a leading cast
        # boundary-macro assignment (data = INT_MAX)
        if re.fullmatch(r"\(?\s*[A-Z0-9_]*\s*\)?", rhs2.rstrip(";")) and \
           rhs2.rstrip(";").strip("() ") in _BOUNDARY_MACROS:
            tainted[var] = lineno
            return
        for src in _SCALAR_SOURCE_CALLS:
            if re.match(r"(?<![\w])" + src + r"\s*\(", rhs2):
                tainted[var] = lineno
                return
        # NOTE: a reassignment to a constant/non-source expr does NOT clear taint.
        # Juliet's control-flow variants place a `data = 2` sanitized-source in the
        # ELSE branch of the same `if` whose THEN branch taints `data`; clearing here
        # would wrongly suppress the tainted path after the linearized merge. Taint is
        # cleared ONLY by an explicit upper-bound check (_bounded_above).

    def _mk_overflow(self, filepath, lineno, var, sline, piece):
        return {
            "file": filepath, "line": lineno,
            "rule_id": "Rule CWE-190", "standard": "CWE",
            "severity": "Required", "cwe": "CWE-190",
            "engine": "integer-safety", "finding_type": "security",
            "security_category": "integer-overflow-tainted",
            "description": (
                f"Integer overflow: '{var}' holds an unbounded, externally-influenced "
                f"value (set at line {sline}) and is used in arithmetic here without a "
                f"range check — the operation can wrap (CWE-190 / CERT INT32-C). "
                f"Validate '{var}' against the type's limit before the arithmetic."),
            "flow": [{"line": sline, "desc": f"'{var}' set from an unbounded source"},
                     {"line": lineno, "desc": f"unchecked arithmetic on '{var}'"}],
            "flow_text": (f"line {sline}: '{var}' tainted (unbounded)  →  "
                          f"line {lineno}: arithmetic on '{var}' may overflow"),
        }

    # -- CWE-191: tainted-scalar arithmetic UNDERFLOW (IMP-003) -------------------
    def _check_tainted_underflow(self, filepath, clean, raw, ext, findings):
        """Detect CWE-191: tainted value from an external source used in a decrement or
        subtraction without a lower-bound check — if the value is 0 and unsigned the
        operation wraps to a very large number.  Mirrors _check_tainted_arith but tracks
        '-'/-- sinks and clears on a lower-bound guard (data > 0 / data >= 1 etc.)."""
        for fn in _parse_functions(clean, "".join(raw), ext.lstrip(".")):
            tainted: Dict[str, int] = {}   # var -> source line
            for lineno, raw_piece in _pieces(fn.body):
                piece = self._strip_label(raw_piece)
                # (1) lower-bound guard clears taint for CWE-191 (mirrors _bounded_above
                #     for CWE-190 but tests the opposite side of the range).
                for v in [v for v in tainted if self._bounded_below(piece, v)]:
                    tainted.pop(v, None)
                # (2) sink: decrement or subtraction on a still-tainted variable.
                for v, sline in list(tainted.items()):
                    if re.search(_UNDERFLOW_SINK_RE_TMPL.format(v=re.escape(v)), piece):
                        findings.append({
                            "file": filepath, "line": lineno,
                            "rule_id": "Rule CWE-191", "standard": "CWE",
                            "severity": "Required", "cwe": "CWE-191",
                            "engine": "integer-safety", "finding_type": "security",
                            "security_category": "integer-underflow-tainted",
                            "description": (
                                f"Integer underflow: '{v}' holds an unbounded, externally-influenced "
                                f"value (set at line {sline}) and is decremented or subtracted "
                                f"without a lower-bound check — if '{v}' is 0 and unsigned the "
                                f"operation wraps to a huge value (CWE-191 / CERT INT30-C). "
                                f"Check '{v}' > 0 before decrementing."),
                            "flow": [
                                {"line": sline, "desc": f"'{v}' set from an unbounded source"},
                                {"line": lineno, "desc": f"unchecked decrement/subtraction on '{v}'"},
                            ],
                            "flow_text": (f"line {sline}: '{v}' tainted (unbounded)  ->  "
                                          f"line {lineno}: decrement/subtraction on '{v}' may underflow"),
                        })
                # (3) new taint from the same sources used by _check_tainted_arith.
                self._apply_sources(piece, lineno, tainted)

    @staticmethod
    def _bounded_below(code: str, v: str) -> bool:
        """True if `code` establishes a LOWER bound on `v` — the kind of check that
        prevents unsigned underflow.  `data > 0`, `data >= 1`, `0 < data`, `1 <= data`,
        `data != 0`.  Mirror of _bounded_above (which checks upper bounds for CWE-190)."""
        ev = re.escape(v)
        return bool(
            re.search(r"\b" + ev + r"\s*>(?!>)=?", code) or         # data >  / data >=
            re.search(r"(?<![->])<(?!<)=?\s*" + ev + r"\b", code) or # 0 < data / 1 <= data
            re.search(r"\b" + ev + r"\s*!=\s*0\b", code) or          # data != 0
            re.search(r"\b0\s*!=\s*" + ev + r"\b", code))            # 0 != data

    # -- CWE-191: length/size UNDERFLOW used as a size (Coverity NEGATIVE_RETURNS) --
    def _check_underflow_size(self, filepath, clean, raw, ext, findings):
        """A length computed as strlen(x)-N is unsigned; if it drops below zero it
        wraps to a huge size_t. Flag when such a value reaches a size/count argument,
        directly or through one intra-procedural assignment. A relational check on the
        length before the use suppresses it (precision)."""
        for fn in _parse_functions(clean, "".join(raw), ext.lstrip(".")):
            negs: Dict[str, int] = {}                       # var -> line it became maybe-negative
            guarded_lens: set = set()                       # strlen(X) whose length was validated
            for lineno, raw_piece in _pieces(fn.body):
                piece = self._strip_label(raw_piece)
                # a check comparing strlen(X) against a value validates that length,
                # so a later strlen(X)-N is not an underflow (precision).
                if re.search(r"\b(if|while|assert)\b", piece) and re.search(r"(>=|>|==|!=)", piece):
                    for mm in _STRLEN_CALL.finditer(piece):
                        guarded_lens.add(mm.group(1).replace(" ", ""))
                for v in list(negs):                        # any relational check clears it
                    if re.search(r"\b(if|while|assert)\b", piece) and \
                       re.search(r"\b" + re.escape(v) + r"\b\s*(<|>|<=|>=|==|!=)", piece):
                        negs.pop(v, None)
                for fnname, idx in _SIZE_ARG_FUNCS.items():
                    arg = _call_arg(piece, fnname, idx)
                    if arg is None:
                        continue
                    if _STRLEN_MINUS.search(arg) and not self._len_guarded(arg, guarded_lens):
                        findings.append(self._mk_underflow(filepath, lineno, arg.strip(), None, fnname))
                        break
                    hit = next((v for v in negs if re.search(r"\b" + re.escape(v) + r"\b", arg)), None)
                    if hit:                                 # dataflow: n=strlen()-N; f(...,n)
                        findings.append(self._mk_underflow(filepath, lineno, hit, negs[hit], fnname))
                        break
                m = re.match(r"^(?:[A-Za-z_][\w\s\*<>:]*?[\s\*>])?(" + _ID +
                             r")\s*(?<![=!<>+\-*/%&|^])=(?!=)\s*(.+)$", piece)
                if m and _STRLEN_MINUS.search(m.group(2)) and not self._len_guarded(m.group(2), guarded_lens):
                    negs[m.group(1)] = lineno

    @staticmethod
    def _len_guarded(expr: str, guarded_lens: set) -> bool:
        mx = _STRLEN_CALL.search(expr)
        return bool(mx and mx.group(1).replace(" ", "") in guarded_lens)

    def _mk_underflow(self, filepath, lineno, what, sline, fnname):
        flow = [{"line": lineno, "desc": f"{fnname}() size uses a length that may go negative: {what}"}]
        if sline is not None:
            flow.insert(0, {"line": sline, "desc": f"'{what}' = length - N (unsigned; may underflow)"})
        where = f"'{what}'" if sline is None else f"'{what}' (set at line {sline})"
        return {
            "file": filepath, "line": lineno, "rule_id": "Rule CWE-191", "standard": "CWE",
            "severity": "Required", "cwe": "CWE-191", "engine": "integer-safety",
            "finding_type": "security", "security_category": "integer-underflow-size",
            "description": (
                f"Possible size underflow: {where} is used as the size in {fnname}(). A length "
                f"like strlen(x)-N is UNSIGNED — if it goes below zero it wraps to a huge size_t, "
                f"causing an over-read/over-write (CWE-191). Check the length >= N first."),
            "flow": flow,
            "flow_text": " -> ".join(f"L{s['line']}: {s['desc']}" for s in flow),
        }

    # -- CWE-195: signed value cast to unsigned in a size argument --------------
    def _check_sign_conversion(self, filepath, stmts, findings):
        """`f(..., (unsigned)n)` where n is signed: a negative n becomes a huge size_t
        → over-read/over-write. Flag an explicit unsigned/size_t cast of a plain
        identifier in a size argument (macros / sizeof excluded)."""
        for lineno, code in stmts:
            for fnname, idx in _SIZE_ARG_FUNCS.items():
                arg = _call_arg(code, fnname, idx)
                if arg is None:
                    continue
                m = _UNSIGNED_CAST.search(arg)
                if not m:
                    continue
                var = m.group(1)
                if var == "sizeof" or re.fullmatch(r"[A-Z_][A-Z0-9_]*", var):
                    continue                                # sizeof / MACRO are non-negative
                findings.append({
                    "file": filepath, "line": lineno, "rule_id": "Rule CWE-195", "standard": "CWE",
                    "severity": "Required", "cwe": "CWE-195", "engine": "integer-safety",
                    "finding_type": "security", "security_category": "signed-unsigned-size",
                    "description": (
                        f"Signed value '{var}' is cast to an unsigned type and used as the size in "
                        f"{fnname}(). If '{var}' is negative the cast yields a huge size_t → buffer "
                        f"over-read/over-write (CWE-195). Validate '{var}' >= 0 before the cast."),
                    "flow": [{"line": lineno, "desc": f"(unsigned){var} used as {fnname}() size"}],
                    "flow_text": f"line {lineno}: signed '{var}' cast to unsigned as {fnname}() size",
                })
                break

    # -- CWE-758: bad bit-shift (out-of-range / unbounded count) ----------------
    def _check_bad_shift(self, filepath, ext, clean, raw, findings):
        """A shift by a NEGATIVE or >= type-width count is undefined behavior; a shift
        by an identifier that is never upper-bounded in the function may exceed the
        width. C-only — C++ overloads '<<' for streams (would false-positive)."""
        if ext not in (".c", ".h"):
            return
        for fn in _parse_functions(clean, "".join(raw), ext.lstrip(".")):
            body = list(_pieces(fn.body))
            bounded: set = set()                            # identifiers with an upper bound fn-wide
            for _ln, rp in body:
                for mv in re.finditer(r"\b(" + _ID + r")\s*<=?\s*\w", rp):
                    bounded.add(mv.group(1))
                for mv in re.finditer(r"\w\s*>=?\s*(" + _ID + r")\b", rp):
                    bounded.add(mv.group(1))
            for lineno, rp in body:
                piece = self._strip_label(rp)
                for m in _SHIFT.finditer(piece):
                    rhs = m.group(1).replace(" ", "")
                    if re.fullmatch(r"-?\d+", rhs):
                        val = int(rhs)
                        if val < 0 or val >= 32:
                            findings.append(self._mk_badshift(
                                filepath, lineno, rhs, "Required",
                                f"shift count {val} is out of range (undefined for a 32-bit type)"))
                    elif rhs not in bounded and not re.fullmatch(r"[A-Z_][A-Z0-9_]*", rhs):
                        findings.append(self._mk_badshift(
                            filepath, lineno, rhs, "Advisory",
                            f"shift count '{rhs}' is never bounded (< width) — may be >= the type width"))

    def _mk_badshift(self, filepath, lineno, count, severity, why):
        return {
            "file": filepath, "line": lineno, "rule_id": "Rule CWE-758", "standard": "CWE",
            "severity": severity, "cwe": "CWE-758", "engine": "integer-safety",
            "finding_type": "security", "security_category": "bad-shift",
            "description": (
                f"Bit shift with a problematic count: {why} (CWE-758 undefined behavior). "
                f"Mask or range-check the shift amount to [0, width-1]."),
            "flow": [{"line": lineno, "desc": f"shift by '{count}' — {why}"}],
            "flow_text": f"line {lineno}: shift by '{count}' — {why}",
        }

    # -- CWE-369: tainted value used as divisor without a non-zero check -------
    def _check_tainted_divisor(self, filepath, clean, raw, ext, findings):
        """Detect CWE-369: a scalar set from an external/unbounded source (atoi, scanf,
        rand, etc.) used as the divisor of a `/` or `%` operation without a prior
        non-zero check — if the divisor is 0 the program aborts with a SIGFPE.

        Complements ValueflowEngine's known-zero detection (which fires when the
        divisor expression is provably zero at compile time, e.g. `n - n`); here the
        divisor is runtime-variable but externally controlled and therefore untrusted.

        Taint is cleared by any of:
          data != 0,  data > 0,  data >= 1,  0 < data,  1 <= data,
          if (data),  while (data),  assert(data)
        — all of which establish that `data` is non-zero before the division."""
        for fn in _parse_functions(clean, "".join(raw), ext.lstrip(".")):
            tainted: Dict[str, int] = {}   # var -> source line
            for lineno, raw_piece in _pieces(fn.body):
                piece = self._strip_label(raw_piece)
                # (1) a non-zero guard clears taint (prevents division-by-zero).
                #     _bounded_below covers > 0 / >= 1 / != 0.
                #     Additionally: bare truthiness (`if (v)`), any comparison of v
                #     inside an if/while/assert (including `if (v == 0) return` which
                #     exits on zero — conservatively clears, since the programmer has
                #     explicitly inspected the value before the division).
                cleared = []
                for v in tainted:
                    ev = re.escape(v)
                    any_cmp_in_cond = (
                        re.search(r"\b(if|while|assert)\b", piece) and
                        (re.search(r"\b" + ev + r"\s*(==|!=|<=?|>=?)", piece) or
                         re.search(r"(==|!=|<=?|>=?)\s*" + ev + r"\b", piece))
                    )
                    if self._bounded_below(piece, v) or \
                       re.search(r"\bif\s*\(\s*!?" + ev + r"\s*\)", piece) or \
                       re.search(r"\bwhile\s*\(\s*!?" + ev + r"\s*\)", piece) or \
                       re.search(r"\bassert\s*\(\s*!?\s*" + ev + r"\b", piece) or \
                       any_cmp_in_cond:
                        cleared.append(v)
                for v in cleared:
                    tainted.pop(v, None)
                # (2) sink: tainted variable appears as a divisor or modulo operand.
                #     Pattern: / var or % var at token boundary, excluding /= and %=.
                for v, sline in list(tainted.items()):
                    ev = re.escape(v)
                    if re.search(r"(?<![/])/(?![=])\s*" + ev + r"\b", piece) or \
                       re.search(r"%(?![=])\s*" + ev + r"\b", piece):
                        findings.append({
                            "file": filepath, "line": lineno,
                            "rule_id": "Rule CWE-369", "standard": "CWE",
                            "severity": "Required", "cwe": "CWE-369",
                            "engine": "integer-safety", "finding_type": "security",
                            "security_category": "tainted-divisor",
                            "description": (
                                f"Potential divide-by-zero: '{v}' is set from an external "
                                f"source (line {sline}) and used as a divisor or modulo "
                                f"operand without a non-zero check — if '{v}' is 0 the "
                                f"program raises SIGFPE (CWE-369 / CERT INT33-C). "
                                f"Check '{v}' != 0 before dividing."),
                            "flow": [
                                {"line": sline, "desc": f"'{v}' set from an unbounded source"},
                                {"line": lineno, "desc": f"'{v}' used as divisor without zero check"},
                            ],
                            "flow_text": (f"line {sline}: '{v}' tainted (may be zero)  ->  "
                                          f"line {lineno}: division by '{v}' without zero check"),
                        })
                # (3) new taint from the same sources used by _check_tainted_arith.
                self._apply_sources(piece, lineno, tainted)

    # -- CWE-197: numeric truncation (int/long assigned to char/short without bounds check) --
    def _check_numeric_truncation(self, filepath, clean, raw, ext, findings):
        """Detect CWE-197: a value from a wider integer type (int, long, size_t ...) is
        assigned directly to a narrower type (char, short, int8_t ...) without an
        explicit narrowing cast AND without a prior bounds check on the source variable.

        Fires on patterns like:
            int foo(int data) { char c = data; ... }
                                ^^^^^^^^^^^^^^^^^^ no explicit (char) cast, no check

        Does NOT fire when:
            - The assignment carries an explicit (char) / (short) / (int8_t) cast
              (programmer acknowledged the narrowing intentionally).
            - The source variable is bounded by a relational check in the preceding
              statements of the function (e.g. `if (data >= -128 && data <= 127)`).
            - The source is a literal or sizeof expression (trivially known-width)."""
        for fn in _parse_functions(clean, "".join(raw), ext.lstrip(".")):
            # Collect wide-int parameter names from the function signature.
            wide_params: set = set()
            pieces = list(_pieces(fn.body))
            if not pieces:
                continue
            # The function signature is in the raw source BEFORE the body's first
            # brace.  fn.body[0][0] is the 1-based line number of the opening '{';
            # the signature is on the preceding 1-5 lines.
            if fn.body:
                first_body_line = fn.body[0][0]   # 1-based line number of '{'
                sig_start = max(0, first_body_line - 6)  # look back up to 6 lines
                sig_end = first_body_line            # exclusive
                sig_text = "".join(clean[sig_start:sig_end])
                for m in _INT_PARAM_RE.finditer(sig_text):
                    wide_params.add(m.group(2))
            # Also collect locally-declared wide-int variables in the function body
            # so that `int data = atoi(s); char c = data;` is also flagged.
            local_wide: Dict[str, int] = {}   # var -> lineno where it was declared wide
            bounded: set = set()              # vars with a bounds check before the truncation

            for lineno, raw_piece in pieces:
                piece = self._strip_label(raw_piece)
                # Track bounds checks: if/while/assert containing a relational test on VAR
                if re.search(r"\b(if|while|assert)\b", piece):
                    for mv in re.finditer(r"\b(" + _ID + r")\b", piece):
                        vn = mv.group(1)
                        if (vn in wide_params or vn in local_wide) and \
                           re.search(r"\b" + re.escape(vn) + r"\s*(<=?|>=?|==|!=)", piece):
                            bounded.add(vn)
                # Track wide-int local declarations: `int var = ...` or `int var;`
                ld = re.match(
                    r"^(?:(?:signed|unsigned|const)\s+)*"
                    r"(" + "|".join(_WIDE_INT_TYPES) + r")\s+(" + _ID + r")\b",
                    piece.strip())
                if ld and ld.group(2) not in {"if", "for", "while", "return", "sizeof"}:
                    local_wide[ld.group(2)] = lineno

                # Detect narrowing assignment WITHOUT explicit cast
                # Pattern: char/short VAR = WIDE_VAR;   (clean line has no cast prefix)
                nm = _NARROW_DECL_RE.match(piece.strip())
                if not nm:
                    continue
                dst_var, src_var = nm.group(1), nm.group(2)
                # Skip if source is a literal / sizeof (trivially safe)
                if re.fullmatch(r"\d+[uUlL]*|0[xX][0-9A-Fa-f]+[uUlL]*", src_var):
                    continue
                # Source must be a known-wide variable (param or local)
                if src_var not in wide_params and src_var not in local_wide:
                    continue
                # Suppress if the programmer wrote an explicit cast on the raw line
                raw_line = raw[lineno - 1] if 0 < lineno <= len(raw) else ""
                if re.search(r"\(\s*(?:char|short|int8_t|uint8_t|int16_t|uint16_t)\s*\)",
                             raw_line):
                    continue
                # Suppress if the source variable was bounds-checked before this line
                if src_var in bounded:
                    continue
                src_line = local_wide.get(src_var, None)
                flow = []
                if src_line is not None:
                    flow.append({"line": src_line, "desc": f"'{src_var}' declared as wide int"})
                flow.append({"line": lineno,
                             "desc": f"'{src_var}' assigned to narrow '{dst_var}' without bounds check"})
                findings.append({
                    "file": filepath, "line": lineno,
                    "rule_id": "Rule CWE-197", "standard": "CWE",
                    "severity": "Required", "cwe": "CWE-197",
                    "engine": "integer-safety", "finding_type": "security",
                    "security_category": "numeric-truncation",
                    "description": (
                        f"Numeric truncation: '{src_var}' (wider integer type) is assigned "
                        f"to '{dst_var}' (narrower type) without an explicit cast or prior "
                        f"range check — values outside the narrow type's range are silently "
                        f"truncated (CWE-197 / CERT INT31-C). Add a range check or cast explicitly."),
                    "flow": flow,
                    "flow_text": " -> ".join(
                        f"L{s['line']}: {s['desc']}" for s in flow),
                })

    # -- CWE-252 / POS36-C: unchecked privilege-change return ------------------
    def _check_unchecked_priv(self, filepath, stmts, findings):
        # Statements are already split on ';' at depth 0, so a bare call statement
        # is exactly `fn(args)`; a checked one starts with `ret =`, `if`, `while`,
        # `return`, `(void)-less cast`, or embeds the call as a sub-expression.
        for lineno, code in stmts:
            stripped = code.strip()
            for fn in _PRIV_CALLS:
                if not re.search(r"(?<![\w])" + re.escape(fn) + r"\s*\(", stripped):
                    continue
                # Discarded ⇔ the whole statement IS the call (optional (void) cast).
                if re.fullmatch(r"(?:\(\s*void\s*\)\s*)?" + re.escape(fn) + r"\s*\(.*\)", stripped):
                    findings.append({
                        "file": filepath, "line": lineno,
                        "rule_id": "Rule CWE-252", "standard": "CWE",
                        "severity": "Required", "cwe": "CWE-252",
                        "engine": "integer-safety", "finding_type": "security",
                        "security_category": "unchecked-return-priv",
                        "description": (
                            f"Unchecked return value of {fn}(): a failed privilege "
                            f"change is ignored, so the process may keep elevated "
                            f"privileges (CERT POS36-C). Check the return value and "
                            f"abort on failure."),
                        "flow": [{"line": lineno, "desc": f"{fn}() return value discarded"}],
                        "flow_text": f"line {lineno}: {fn}() return value discarded",
                    })
    # end
