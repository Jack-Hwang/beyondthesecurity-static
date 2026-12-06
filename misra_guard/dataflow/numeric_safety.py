"""
Numeric-safety analysis — arithmetic-correctness defects that are UNCONDITIONALLY
wrong (so they can be reported at 0-FP without a solver), complementing the
integer-overflow engine.

  CWE-369  Divide by zero
    A division or remainder by a literal zero, or by a variable proven to be zero
    (assigned 0 and not reassigned before the division), on the same top-level path:
        x / 0;   x % 0;   d = 0; ... y = x / d;

  CWE-682 / CWE-758  Undefined shift
    A shift by a NEGATIVE literal (always undefined) or by a literal >= 64 (undefined
    for every standard integer width):
        x << -1;   x >> 64;   1u << 80;

  CWE-467  sizeof on a pointer used as a size
    `malloc(sizeof(p))` / `memcpy(d, s, sizeof(p))` where `p` is a pointer *variable*
    (declared `T *p`), not a type — a very common bug that allocates/copies pointer
    size (4/8 bytes) instead of the pointee/buffer.

All three fire only on syntactically-certain mistakes; a runtime-dependent divisor
or a width-dependent shift is left to the (path-sensitive) engines. Offline, no
toolchain; findings carry a short trace.
"""
import os
import re
import logging
from typing import List, Dict, Any, Tuple

from misra_guard.dataflow.concurrency import (
    _clean_lines, _pieces, _parse_functions, _ID)

logger = logging.getLogger("NumericSafety")

# A pointer declaration (param or local): a type token, then `*`, then the name,
# anchored to a statement/param boundary so `a * b` (multiplication) is NOT matched.
_PTR_DECL_RE = re.compile(
    r"(?:^|[;{(,])\s*(?:const\s+|volatile\s+|unsigned\s+|signed\s+|struct\s+|"
    r"union\s+|enum\s+|static\s+)*[A-Za-z_]\w*\s*\*\s*(" + _ID + r")\b")


class NumericSafetyScanner:
    @staticmethod
    def _pointer_parameters(source: str) -> Dict[str, set]:
        """Collect pointer parameters from signatures (function bodies exclude them)."""
        out: Dict[str, set] = {}
        for match in re.finditer(
                r"\b([A-Za-z_]\w*)\s*\(([^;{}()]*)\)\s*(?:const\s*)?\{", source,
                re.S):
            name, params = match.group(1), match.group(2)
            out.setdefault(name, set()).update(
                decl.group(1) for decl in _PTR_DECL_RE.finditer("(" + params))
        return out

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
        pointer_params = self._pointer_parameters("".join(raw))
        findings: List[Dict[str, Any]] = []
        for fn in _parse_functions(clean, "".join(raw), ext.lstrip(".")):
            # Collect pointer names from THIS function's body only to avoid
            # cross-function false positives (a pointer in fn A must not trigger
            # sizeof warnings for an unrelated variable of the same name in fn B).
            ptr_vars = {m.group(1)
                        for _ln, code in fn.body
                        for m in _PTR_DECL_RE.finditer(code)}
            ptr_vars.update(pointer_params.get(fn.name, set()))
            stmts = _pieces(fn.body)
            zero_vars: Dict[str, int] = {}
            for lineno, code in stmts:
                self._div_zero(filepath, lineno, code, zero_vars, findings)
                self._bad_shift(filepath, lineno, code, findings)
                self._sizeof_ptr(filepath, lineno, code, ptr_vars, findings)
                self._track_zero(code, zero_vars, lineno)
        seen, out = set(), []
        for f in sorted(findings, key=lambda x: (x["line"], x["cwe"])):
            k = (f["line"], f["cwe"], f["_key"])
            if k not in seen:
                seen.add(k)
                f.pop("_key", None)
                out.append(f)
        if out:
            logger.info("numeric-safety: %d finding(s) in %s.", len(out), os.path.basename(filepath))
        return out

    def _track_zero(self, code, zero_vars, lineno):
        m = re.match(r"^\s*(?:[A-Za-z_][\w\s\*]*?[\s\*])?(" + _ID +
                     r")\s*(?<![=!<>+\-*/%&|^])=(?!=)\s*(.+)$", code)
        if not m:
            return
        var, rhs = m.group(1), m.group(2).strip().rstrip(";")
        if re.fullmatch(r"0[uUlL]*", rhs):
            zero_vars[var] = lineno
        else:
            zero_vars.pop(var, None)          # reassigned to non-zero → clear

    def _div_zero(self, filepath, lineno, code, zero_vars, findings):
        # literal /0 or %0 (not part of a number like 10 or 0x0F or 0e5 handled
        # by \b and lookahead).  'eE' in the negative lookahead prevents matching
        # the leading '0' of a floating-point scientific-notation literal such as
        # `0e5` (= 0.0), where division/remainder is defined (yields ±inf/NaN).
        for m in re.finditer(r"[/%]\s*0(?![\dxXbB.eE])", code):
            findings.append(self._mk(filepath, lineno, "CWE-369", "Mandatory", "divide-by-zero",
                f"Division by zero: a '{code[m.start()]}' by the literal 0 at line {lineno} "
                f"is undefined behavior (traps on most targets).",
                [{"line": lineno, "desc": "division/remainder by literal 0"}], key=f"lit0:{m.start()}"))
        # divide by a variable proven zero
        for m in re.finditer(r"[/%]\s*(" + _ID + r")\b", code):
            v = m.group(1)
            if v in zero_vars:
                findings.append(self._mk(filepath, lineno, "CWE-369", "Mandatory", "divide-by-zero",
                    f"Division by zero: '{v}' was set to 0 at line {zero_vars[v]} and is used "
                    f"as a divisor at line {lineno} without reassignment.",
                    [{"line": zero_vars[v], "desc": f"'{v}' = 0"},
                     {"line": lineno, "desc": f"divide by '{v}' (== 0)"}], key=f"var0:{v}"))
        # self-subtraction divisor: (a - a) is always 0 regardless of a's value
        for m in re.finditer(r"[/%]\s*\(\s*(" + _ID + r")\s*-\s*\1\s*\)", code):
            ident = m.group(1)
            findings.append(self._mk(filepath, lineno, "CWE-369", "Mandatory", "divide-by-zero",
                f"Division by zero: '({ident} - {ident})' always evaluates to 0 "
                f"at line {lineno} (self-subtraction); the divisor is unconditionally zero.",
                [{"line": lineno, "desc": f"({ident} - {ident}) == 0 always"}],
                key=f"selfsub:{m.start()}"))

    def _bad_shift(self, filepath, lineno, code, findings):
        # Match both decimal and hex shift amounts (e.g. `x << 0x40` = 64 is UB).
        for m in re.finditer(r"(<<|>>)\s*(-?(?:0[xX][0-9A-Fa-f]+|\d+))", code):
            try:
                amt = int(m.group(2), 0)   # int("0x40", 0) = 64; int("64", 0) = 64
            except ValueError:
                continue
            if amt < 0 or amt >= 64:
                why = "negative" if amt < 0 else f"{amt} (>= 64)"
                findings.append(self._mk(filepath, lineno, "CWE-682", "Required", "undefined-shift",
                    f"Undefined shift: shifting by {why} at line {lineno} is undefined behavior "
                    f"for every standard integer width. Mask the shift amount to the type width.",
                    [{"line": lineno, "desc": f"shift by {m.group(2)} → undefined"}], key=f"sh:{m.start()}"))

    def _sizeof_ptr(self, filepath, lineno, code, ptr_vars, findings):
        for m in re.finditer(r"\bsizeof\s*\(\s*(" + _ID + r")\s*\)", code):
            v = m.group(1)
            if v in ptr_vars:
                findings.append(self._mk(filepath, lineno, "CWE-467", "Required", "sizeof-pointer",
                    f"sizeof on a pointer: 'sizeof({v})' at line {lineno} is the pointer size "
                    f"(4/8 bytes), not the size of what '{v}' points to. Use the element/buffer "
                    f"size (e.g. n * sizeof(*{v})) instead.",
                    [{"line": lineno, "desc": f"sizeof({v}) — '{v}' is a pointer"}], key=f"szp:{v}"))

    @staticmethod
    def _mk(filepath, line, cwe, sev, cat, desc, flow, key=""):
        return {"file": filepath, "line": line, "rule_id": f"Rule {cwe}", "standard": "CWE",
                "severity": sev, "cwe": cwe, "engine": "numeric-safety",
                "finding_type": "security", "security_category": cat, "description": desc,
                "flow": flow, "flow_text": "  →  ".join(f"line {s['line']}: {s['desc']}" for s in flow),
                "_key": key}
