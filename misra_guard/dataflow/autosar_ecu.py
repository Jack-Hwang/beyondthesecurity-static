"""
AUTOSAR / ISO 26262 / ECU-specific SAST patterns.

Six detection rules targeting automotive embedded software defects that are
NOT covered by general-purpose static analysis engines:

  ECU-01  CWE-1284  Protocol-supplied length in memcpy/memmove without bounds check
  ECU-02  CWE-693   MMIO hardware register access without volatile qualifier
  ECU-03  CWE-1284  CAN DLC field used in memory access without validation
  ECU-04  CWE-1233  Trivially always-succeeding security function (do-nothing stub)
  ECU-05  CWE-252   Safety-critical function return value discarded (ECU variant)
  ECU-06  CWE-770   Dynamic memory allocation inside an interrupt service routine

All rules operate on a single file's source text (no cross-TU analysis) and are
intentionally conservative: known FP guards are applied for each rule so that
clean automotive code rarely triggers a false alarm.
"""
import os
import re
import logging
from typing import Any, Dict, List, Optional

__all__ = ["AutosarEcuScanner"]

logger = logging.getLogger("AutosarEcu")

# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

_ID = r"[A-Za-z_]\w*"

# Function-definition header:  <rettype ...> funcname ( args ) [const] [{]
_HEADER_RE = re.compile(
    r"^\s*[A-Za-z_][\w\s\*\&]*?\b(" + _ID + r")\s*\(([^;{}]*)\)\s*(?:const\s*)?(\{.*)?$"
)


def _clean(raw: str) -> str:
    """Strip inline block comments, line comments, and string/char literal
    contents from a *single* source line.  Returns the sanitised line."""
    code = re.sub(r"/\*.*?\*/", " ", raw)   # block comments on one line
    code = code.split("//", 1)[0]           # C++ / C99 line comment
    code = re.sub(r'"(?:[^"\\]|\\.)*"', '""', code)   # string literals
    code = re.sub(r"'(?:[^'\\]|\\.)*'", "''", code)   # char literals
    return code


def _parse_functions(code: str):
    """Yield ``(name, start_lineno_1based, body_lines)`` for every function
    definition found in *code*.  *body_lines* includes the header line and the
    closing brace line."""
    lines = code.splitlines()
    i = 0
    while i < len(lines):
        m = _HEADER_RE.match(lines[i])
        if m:
            # Locate the opening brace (same line or within the next two lines).
            brace_idx: Optional[int] = None
            for j in range(i, min(i + 3, len(lines))):
                if "{" in lines[j]:
                    brace_idx = j
                    break
            if brace_idx is not None:
                depth = 0
                body: List[str] = []
                k = i
                while k < len(lines):
                    body.append(lines[k])
                    depth += lines[k].count("{") - lines[k].count("}")
                    k += 1
                    if depth <= 0 and k > brace_idx:
                        break
                yield m.group(1), i + 1, body
                i = k
                continue
        i += 1


def _extract_nth_arg(line: str, after_open_paren: int, n: int) -> Optional[str]:
    """Return the *n*-th (1-based) argument of a function call.

    *after_open_paren* is the string index of the character immediately after
    the opening ``(``.  Handles arbitrarily nested parentheses/brackets.
    Returns ``None`` when the n-th argument cannot be found.
    """
    pos = after_open_paren
    depth = 1
    args: List[str] = []
    current: List[str] = []
    while pos < len(line):
        c = line[pos]
        if c in "([{":
            depth += 1
            current.append(c)
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                args.append("".join(current).strip())
                break
            current.append(c)
        elif c == "," and depth == 1:
            args.append("".join(current).strip())
            current = []
        else:
            current.append(c)
        pos += 1
    return args[n - 1] if n <= len(args) else None


def _make_finding(file: str, line: int, rule_id: str, cwe: str,
                  severity: str, message: str) -> Dict[str, Any]:
    return {
        "file": file,
        "line": line,
        "rule_id": rule_id,
        "cwe": cwe,
        "severity": severity,
        "message": message,
        "engine": "autosar-ecu",
    }


# ---------------------------------------------------------------------------
# ECU-01 – Protocol payload length in memcpy without bounds check
# CWE-1284 / high
# ---------------------------------------------------------------------------

_MEMCPY_CALL_RE = re.compile(r"\b(memcpy|memmove)\s*\(")

# Keywords that indicate a protocol-supplied (potentially attacker-controlled)
# length variable.
_LEN_KEYWORDS = ("len", "length", "dlc", "size", "payload_len")

# Guard pattern: an 'if' that compares a length-sounding name against a literal.
# Both orderings are matched: `len < N` AND the reversed form `N > len`.
_ECU01_GUARD_RE = re.compile(
    r"if\s*\(.*(?:"
    r"\b(?:len|length|dlc|size)\b.*[<>]=?\s*\d+"
    r"|\d+\s*[<>]=?.*\b(?:len|length|dlc|size)\b"
    r")"
)

# Compile-time size operators — not protocol-supplied.
_SIZEOF_RE = re.compile(r"\b(sizeof|offsetof|alignof)\b")

# ── FP guard: destination allocated to exactly the copied length ────────────
# Real-codebase finding (cJSON.c cJSON_strdup): `copy = hooks->allocate(length);
# ... memcpy(copy, string, length);` — the destination was allocated with the
# EXACT same length expression five lines earlier, so the copy provably
# cannot overflow `copy` regardless of where `length`'s value came from (it
# may still over-read `string`, a different, unrelated defect class this rule
# does not claim to cover). Matches `dst = [cast] IDENT[(->|.)IDENT](length_expr)`
# — i.e. any call (hooks->allocate(), malloc(), a wrapper) whose sole/matching
# argument is textually identical to the memcpy length argument.
def _alloc_exact_length_re(dst: str, length_expr: str) -> "re.Pattern[str]":
    return re.compile(
        r"\b" + re.escape(dst) + r"\b\s*=\s*(?:\([^()]{0,40}\)\s*)?"
        r"[A-Za-z_]\w*(?:\s*(?:->|\.)\s*[A-Za-z_]\w*)*\s*\(\s*" +
        re.escape(length_expr) + r"\s*\)"
    )


def _dst_exactly_allocated(dst: str, length_expr: str, window_lines: List[str]) -> bool:
    pattern = _alloc_exact_length_re(dst, length_expr)
    return any(pattern.search(ln) for ln in window_lines)


# ── Message-template guard: only claim "protocol-supplied" with real evidence
# A bare 'len'/'length'/'size' name (the bulk of what _LEN_KEYWORDS matches,
# since 'payload_len' already contains 'len') is NOT by itself evidence that
# the value traces back to a parsed network/wire field — e.g. cJSON_strdup's
# `length = strlen(string) + 1` is a generic string-duplicate helper with
# nothing to do with a protocol. Reserve the automotive/ECU "protocol-supplied
# length" wording for names or nearby context that actually say so; everything
# else gets a domain-neutral message.
_PROTOCOL_LEN_NAME_RE = re.compile(
    r"dlc|payload_len|pkt_len|packet_len|frame_len|msg_len|wire_len|rx_len",
    re.IGNORECASE)
_PROTOCOL_CONTEXT_RE = re.compile(
    r"\b(?:can_?frame|uds|dcm|diag(?:nostic)?|packet|pkt|frame|socket|recv|"
    r"ntohs|ntohl|payload|wire|protocol)\b", re.IGNORECASE)


def _is_protocol_len(var_name: str, context_lines: List[str]) -> bool:
    if _PROTOCOL_LEN_NAME_RE.search(var_name):
        return True
    return any(_PROTOCOL_CONTEXT_RE.search(ln) for ln in context_lines)


def _is_len_var(name: str) -> bool:
    lo = name.lower()
    return any(kw in lo for kw in _LEN_KEYWORDS)


def _check_ecu01(lines: List[str], filename: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for i, raw in enumerate(lines):
        cl = _clean(raw)
        m = _MEMCPY_CALL_RE.search(cl)
        if not m:
            continue

        # Extract the 1st argument (destination) and 3rd argument (size/count).
        dst_arg = _extract_nth_arg(cl, m.end(), 1)
        third = _extract_nth_arg(cl, m.end(), 3)
        if not third:
            continue

        # Skip compile-time constant sizes (sizeof / integer literals).
        if _SIZEOF_RE.search(third) or re.match(r"^\s*\d+\s*$", third):
            continue

        # Collect all identifiers in the 3rd arg and find those with len-ish names.
        ids = re.findall(r"[A-Za-z_]\w*", third)
        len_vars = [v for v in ids if _is_len_var(v)]
        if not len_vars:
            continue
        var_name = len_vars[0]

        # Accept if a bounds-check guard appears within the 10 preceding lines.
        # Two patterns are tried:
        #   1. The generic keyword guard from the spec (standalone len/size/dlc/...).
        #   2. A guard that names the exact detected variable (handles compound names
        #      such as 'payload_len' where \blen\b would not match).
        # Include the current line so that same-line guards like
        # `if (len <= N) { memcpy(dst, src, len); }` are also honoured.
        start = max(0, i - 10)
        window_cl = [_clean(lines[j]) for j in range(start, i + 1)]
        if any(_ECU01_GUARD_RE.search(ln) for ln in window_cl):
            continue
        # Both orderings: `payload_len < N` and `N > payload_len`.
        var_guard_re = re.compile(
            r"if\s*\(.*(?:"
            r"\b" + re.escape(var_name) + r"\b.*[<>]=?\s*\d+"
            r"|\d+\s*[<>]=?.*\b" + re.escape(var_name) + r"\b"
            r")"
        )
        if any(var_guard_re.search(ln) for ln in window_cl):
            continue

        # Destination provably sized to exactly this copy's length: the write
        # into dst cannot overflow regardless of where the length came from.
        if dst_arg and _dst_exactly_allocated(dst_arg.strip(), third.strip(), window_cl):
            continue

        if _is_protocol_len(var_name, window_cl):
            message = (
                f"memcpy with protocol-supplied length '{var_name}' lacks bounds check: "
                "buffer overflow risk (CWE-1284).")
        else:
            message = (
                f"memcpy length '{var_name}' is not validated against the destination "
                "buffer size before the copy (CWE-1284).")

        out.append(_make_finding(
            filename, i + 1, "ECU-01", "CWE-1284", "high", message))
    return out


# ---------------------------------------------------------------------------
# ECU-02 – MMIO hardware register access without volatile qualifier
# CWE-693 / high
# ---------------------------------------------------------------------------

# Pointer cast to a fixed hardware address: (uint32_t *)0x40001000
_MMIO_CAST_RE = re.compile(
    r"\(\s*(?:uint(?:8|16|32|64)_t|int(?:8|16|32|64)_t|uint_fast\w+)"
    r"\s*\*\s*\)\s*0x[0-9A-Fa-f]{4,}"
)
_VOLATILE_RE = re.compile(r"\bvolatile\b")


def _check_ecu02(lines: List[str], filename: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for i, raw in enumerate(lines):
        cl = _clean(raw)
        if not _MMIO_CAST_RE.search(cl):
            continue

        # Look for a 'volatile' qualifier within ±3 lines (declaration context).
        start = max(0, i - 3)
        end = min(len(lines), i + 4)
        if any(_VOLATILE_RE.search(_clean(lines[j])) for j in range(start, end)):
            continue

        out.append(_make_finding(
            filename, i + 1, "ECU-02", "CWE-693", "high",
            "Hardware register (MMIO) access without volatile qualifier: "
            "compiler may optimize away reads/writes (CWE-693)."
        ))
    return out


# ---------------------------------------------------------------------------
# ECU-03 – CAN DLC field used in memory access without validation
# CWE-1284 / high
# ---------------------------------------------------------------------------

# DLC as an array subscript: buf[dlc], buf[msg_dlc], etc.
_DLC_INDEX_RE = re.compile(r"\[\s*(?:\w+->|\w+\.)?\w*dlc\w*\s*\]", re.IGNORECASE)

# DLC as the size argument to memcpy (simple regex; handles typical CAN code).
_DLC_MEMCPY_RE = re.compile(
    r"\bmemcpy\s*\([^,]+,[^,]+,\s*\w*dlc\w*\s*\)", re.IGNORECASE
)

# Guard: an 'if' that validates the DLC value against a numeric limit.
# Both orderings are accepted: `dlc < 8` AND the reversed Yoda form `8 > dlc`.
_DLC_GUARD_RE = re.compile(
    r"if\s*\(.*(?:dlc.*[<>]=?\s*\d+|\d+\s*[<>]=?.*dlc)",
    re.IGNORECASE
)


def _check_ecu03(lines: List[str], filename: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for i, raw in enumerate(lines):
        cl = _clean(raw)
        if not (_DLC_INDEX_RE.search(cl) or _DLC_MEMCPY_RE.search(cl)):
            continue

        # Accept if a DLC bounds guard appears within the 5 preceding lines.
        # Include the current line so that same-line guards like
        # `if (dlc > 8) return; memcpy(out, data, dlc);` are also honoured.
        start = max(0, i - 5)
        if any(_DLC_GUARD_RE.search(_clean(lines[j])) for j in range(start, i + 1)):
            continue

        out.append(_make_finding(
            filename, i + 1, "ECU-03", "CWE-1284", "high",
            "CAN DLC field used in memory access without validation: "
            "DLC can be attacker-controlled (CWE-1284)."
        ))
    return out


# ---------------------------------------------------------------------------
# ECU-04 – Trivially always-succeeding security function (stub)
# CWE-1233 / high
# ---------------------------------------------------------------------------

# Function names that sound security-critical.
_SEC_FN_NAME_RE = re.compile(
    r"\b(?:auth(?:enticate)?|verify|check|validate|gate)_" + _ID +
    r"|\b" + _ID + r"_(?:auth|verify|check|validate)\b"
)

# A stub body line: return 0 / 1 / true / NULL (case-insensitive for 'true'/'NULL').
_STUB_RETURN_RE = re.compile(
    r"^\s*return\s+(?:0|1|true|NULL)\s*;\s*$", re.IGNORECASE
)


def _is_stub_body(body: List[str]) -> bool:
    """Return ``True`` when the function body has ≤ 3 content lines and all
    are bare ``return CONSTANT;`` statements — a do-nothing security stub."""
    content: List[str] = []
    for raw in body:
        cl = _clean(raw)
        stripped = cl.strip()
        if not stripped or re.match(r"^[{}\s]*$", stripped):
            continue
        content.append(stripped)

    if not content:
        return False

    header_line = content[0]
    # The first content line is always the function signature — drop it.
    content = content[1:]

    # Single-line function: the body is embedded in the header line itself,
    # e.g. `int auth_check(int u){return 1;}`.  Extract the text between
    # the first `{` and the last `}` and test that directly.
    if not content:
        inner_m = re.search(r"\{(.*)\}", header_line)
        if inner_m:
            inner = inner_m.group(1).strip()
            return bool(_STUB_RETURN_RE.match(inner))
        # No inline body and no remaining content → body is entirely empty.
        # A security function with an empty body is a do-nothing stub (never
        # even reaches a return statement, so the caller gets an unspecified
        # value — even worse than a trivial `return 1;`).
        return True

    if len(content) > 3:
        return False

    return all(_STUB_RETURN_RE.match(ln) for ln in content)


def _check_ecu04(source: str, filename: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for fn_name, fn_start, body in _parse_functions(source):
        if not _SEC_FN_NAME_RE.search(fn_name):
            continue
        if _is_stub_body(body):
            out.append(_make_finding(
                filename, fn_start, "ECU-04", "CWE-1233", "high",
                f"Security function '{fn_name}' always returns success: "
                "looks like a stub that bypasses security (CWE-1233)."
            ))
    return out


# ---------------------------------------------------------------------------
# ECU-05 – Safety-critical function return value discarded (ECU variant)
# CWE-252 / high
#
# Intentionally DIFFERENT from retval_check.py (which covers I/O syscalls).
# This rule targets automotive CRC, checksum, and signature-verification calls.
# ---------------------------------------------------------------------------

# Calls whose return value must be checked.
# Group 1: functions ending in a safety-critical suffix.
# Group 3: well-known standalone safety function names.
_SAFETY_CALL_RE = re.compile(
    r"\b(\w*_(?:crc|checksum|verify|authenticate|hash_verify|integrity_check|safety_check))\s*\("
    r"|\b(crc\d*|checksum|verify_signature|mac_verify)\s*\("
)

def _check_ecu05(lines: List[str], filename: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for i, raw in enumerate(lines):
        cl = _clean(raw)
        m = _SAFETY_CALL_RE.search(cl)
        if not m:
            continue

        fn_name = m.group(1) or m.group(2)

        # Inspect the text that precedes the call on the same cleaned line.
        # Determine whether the return value is clearly being consumed:
        #   • assignment:   something = call(...)  → "=" before the call name
        #   • condition:    if/while/assert (...)  → keyword before the call
        #   • return stmt:  return call(...)       → "return" before the call
        #   • logical-not:  !call(...)             → "!" immediately before "("
        before = cl[: m.start()].strip()
        if re.search(r"=(?!=)", before):                          # assignment
            continue
        if re.search(r"\b(?:if|while|return|assert)\b", before): # control flow
            continue
        if before.endswith("!"):                                  # logical-not
            continue

        out.append(_make_finding(
            filename, i + 1, "ECU-05", "CWE-252", "high",
            f"Return value of safety-critical function '{fn_name}' is discarded: "
            "verification result ignored (CWE-252)."
        ))
    return out


# ---------------------------------------------------------------------------
# ECU-06 – Dynamic memory allocation in interrupt service routine
# CWE-770 / medium
# ---------------------------------------------------------------------------

# ISR / IRQ handler naming conventions used in AUTOSAR, CMSIS, FreeRTOS, and
# bare-metal firmware (case-sensitive — handler names are typically fixed).
_ISR_NAME_RE = re.compile(
    r"^(?:ISR_\w+|\w+_ISR|\w+_IRQHandler|\w+_isr|\w+_irq"
    r"|SysTick_Handler|\w+_Handler)$"
)

# Dynamic-allocation calls that must not appear in an ISR.
_ALLOC_CALL_RE = re.compile(r"\b(?:malloc|calloc|realloc)\s*\(|\bnew\b")


def _check_ecu06(source: str, filename: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for fn_name, fn_start, body in _parse_functions(source):
        if not _ISR_NAME_RE.match(fn_name):
            continue
        # Report every allocation site found in the ISR body.
        for j, raw in enumerate(body):
            cl = _clean(raw)
            if _ALLOC_CALL_RE.search(cl):
                out.append(_make_finding(
                    filename, fn_start + j, "ECU-06", "CWE-770", "medium",
                    f"Dynamic allocation in ISR '{fn_name}': "
                    "non-deterministic timing in interrupt context (CWE-770)."
                ))
    return out


# ---------------------------------------------------------------------------
# ECU-07 – UDS serviceId used as array index without bounds check  C18
# CWE-1284 (Improper Validation of Specified Quantity) / high
#
# A UDS (ISO 14229-1) service request byte received over a diagnostic channel
# is a protocol-supplied value in [0x00, 0xFF]. Using it directly as an array
# index (`table[serviceId]`) without bounding it to the table size causes a
# potential out-of-bounds read or write — an exploitable ECU vulnerability in
# TARA attack categories R155-7.3.2 (vehicle communication) and R155-7.3.1.
#
# Pattern: identifier names matching typical UDS field names (serviceId,
# service_id, sid, uds_sid, diag_service) used in an array subscript context
# without an immediately preceding bounds check.
# ---------------------------------------------------------------------------

_UDS_SID_NAMES = re.compile(
    r"\b(?:service_?id|serviceId|uds_?sid|sid|diag_?service|dcm_?service|req_?sid)\b",
    re.IGNORECASE,
)
# Subscript use: the SID variable appears between [ ]
_SID_SUBSCRIPT_RE = re.compile(
    r"\[([^\]]{1,60})\]"
)
# Prior-line bounds guard: any of these patterns within the 3 preceding lines
# suppresses the finding.
_BOUNDS_GUARD_RE = re.compile(
    r"\b(?:if|assert|while|switch)\b.*\b(?:service_?id|serviceId|uds_?sid|sid|diag_?service)\b"
    r"|\b(?:service_?id|serviceId|uds_?sid|sid|diag_?service)\b.*(?:[<>]=?|==|!=)\s*\d",
    re.IGNORECASE,
)


def _check_ecu07(lines: List[str], filename: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for i, raw in enumerate(lines):
        cl = _clean(raw)
        # Look for an array subscript that contains a UDS SID identifier
        for sub_m in _SID_SUBSCRIPT_RE.finditer(cl):
            expr = sub_m.group(1)
            if not _UDS_SID_NAMES.search(expr):
                continue
            # Check 3 preceding non-blank lines for a bounds guard
            preceding = [_clean(lines[j]) for j in range(max(0, i - 3), i)
                         if lines[j].strip()]
            if any(_BOUNDS_GUARD_RE.search(p) for p in preceding):
                continue
            out.append(_make_finding(
                filename, i + 1, "ECU-07", "CWE-1284", "high",
                "UDS service ID used as array index without a preceding bounds check: "
                "a network-supplied byte in [0x00, 0xFF] can index past the table end "
                "(CWE-1284 / R155-7.3.2). Validate against the table size before use."
            ))
            break   # one finding per line is sufficient
    return out


# ---------------------------------------------------------------------------
# ECU-08 – AUTOSAR Det_ReportError / E_NOT_OK not called on module errors  C18
# CWE-703 (Improper Check or Handling of Exceptional Conditions) / medium
#
# AUTOSAR MCAL and BSW modules must call Det_ReportError() when a development
# error is detected (e.g. invalid pointer, out-of-range config). Code that has
# a non-zero E_NOT_OK result from a safety API but neither checks it nor calls
# Det_ReportError silently swallows errors — the DET (Development Error Tracer)
# never fires and the defect goes undetected in production logging.
#
# Heuristic: any call to a function returning a Std_ReturnType whose assignment
# is immediately followed by neither a conditional check nor Det_ReportError
# within the next 3 lines.
# ---------------------------------------------------------------------------

_STD_RET_ASSIGN_RE = re.compile(
    r"\b(Std_ReturnType|uint8)\s+(\w+)\s*=\s*(\w+)\s*\("
)
_CHECK_OR_DET_RE = re.compile(
    r"\bif\b|\bassert\b|\bDet_ReportError\b|\breturn\b|\bwhile\b",
    re.IGNORECASE,
)
_DET_REPORT_RE = re.compile(r"\bDet_ReportError\s*\(", re.IGNORECASE)


def _check_ecu08(lines: List[str], filename: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for i, raw in enumerate(lines):
        cl = _clean(raw)
        m = _STD_RET_ASSIGN_RE.search(cl)
        if not m:
            continue
        ret_var = m.group(2)
        # Check the next 3 non-blank lines for an error-handling pattern
        following = []
        j = i + 1
        while j < len(lines) and len(following) < 3:
            stripped = _clean(lines[j]).strip()
            if stripped:
                following.append(stripped)
            j += 1
        # A check on the return variable (if (ret != E_OK) / Det_ReportError) suppresses
        handled = any(
            (ret_var in fl and _CHECK_OR_DET_RE.search(fl)) or _DET_REPORT_RE.search(fl)
            for fl in following
        )
        if not handled:
            # Don't flag if this looks like a function-pointer or type declaration
            if not re.search(r"\bStd_ReturnType\s+\(\s*\*", cl):
                out.append(_make_finding(
                    filename, i + 1, "ECU-08", "CWE-703", "medium",
                    f"AUTOSAR Std_ReturnType result of '{m.group(3)}()' stored in '{ret_var}' "
                    "but not checked and Det_ReportError not called within 3 lines: "
                    "silent error propagation violates AUTOSAR BSW error handling (CWE-703)."
                ))
    return out


# ---------------------------------------------------------------------------
# Public scanner class
# ---------------------------------------------------------------------------

class AutosarEcuScanner:
    """AUTOSAR / ISO 26262 / ECU-specific SAST scanner.

    Usage::

        scanner = AutosarEcuScanner()
        findings = scanner.check(source_text, "path/to/file.c")

    Each finding is a ``dict`` with keys:
    ``file``, ``line``, ``rule_id``, ``cwe``, ``severity``, ``message``,
    ``engine`` (always ``"autosar-ecu"``).
    """

    _SUPPORTED_EXTS = frozenset({".c", ".cpp", ".cc", ".cxx"})

    def check(self, source: str, filename: str) -> list:
        """Scan *source* (the full text of a C/C++ file) for ECU-specific
        defects.

        Parameters
        ----------
        source:
            Complete source text of the file to analyse.
        filename:
            Path or display name used for the ``file`` field in each finding
            and for the file-extension guard.

        Returns
        -------
        list
            A (possibly empty) list of finding dicts.  Returns ``[]``
            immediately when the file extension is not a supported C/C++ type.
        """
        if os.path.splitext(filename)[1].lower() not in self._SUPPORTED_EXTS:
            return []

        lines = source.splitlines()
        out: list = []
        out.extend(_check_ecu01(lines, filename))
        out.extend(_check_ecu02(lines, filename))
        out.extend(_check_ecu03(lines, filename))
        out.extend(_check_ecu04(source, filename))
        out.extend(_check_ecu05(lines, filename))
        out.extend(_check_ecu06(source, filename))
        out.extend(_check_ecu07(lines, filename))   # C18
        out.extend(_check_ecu08(lines, filename))   # C18
        return out
