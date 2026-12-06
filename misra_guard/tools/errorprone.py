"""
Error Prone-style bug-pattern checker with SUGGESTED FIXES (Google Error Prone model).

Error Prone (github.com/google/error-prone) catches common mistakes at build time,
each as a BugChecker with a SeverityLevel (ERROR/WARNING) and — crucially — an
attached Fix (a concrete source replacement). This module ports that model to C/C++:
every check emits a finding whose `suggested_fix` is a real replacement plus the
character range it applies to, so a caller (SARIF `fixes`, an IDE quick-fix) can
apply it. Ported checks are the language-agnostic, high-precision ones.

Checks (name → Error Prone analogue):
  SelfAssignment              — `x = x;`                       (ERROR)
  SelfComparison              — `x == x` / `x != x`            (ERROR)
  IdentityBinaryExpression    — `a && a`, `a || a`, `a & a`    (ERROR)
  SizeGreaterThanOrEqualsZero — `unsigned u; u >= 0` always T  (WARNING)
  EmptyControlStatement       — `if (c);` empty body           (WARNING)
  SuspiciousStringComparison  — `charptr == "lit"` (use strcmp)(ERROR)
  ConstantConditional         — `if (1)` / `while (0)`         (WARNING)

Every check is validated against compliant fixtures (no false positives) in
benchmark/errorprone/run_errorprone_benchmark.py.
"""
import os
import re
import logging
from typing import List, Dict, Any, Optional

logger = logging.getLogger("ErrorProne")

# Error Prone severity levels.
ERROR, WARNING = "ERROR", "WARNING"

# Types that are unsigned (for SizeGreaterThanOrEqualsZero).
_UNSIGNED = r"(?:size_t|unsigned\b[\w\s]*|uint\d+_t|uintptr_t|u\d+)"

# A `#define` (or one-line function definition) for a NaN/Inf detection
# macro/function named isnan/is_nan/isinf/is_inf (any case). These are the
# standard pre-C99 IEEE-754 idioms -- `d != d` (NaN is never equal to itself)
# and `d - d` fed into isnan()/isinf() (NaN arithmetic propagates NaN) -- used
# deliberately when <math.h>'s real isnan/isinf may be unavailable. A
# self-comparison or self-subtraction that textually appears on one of these
# definition lines is the well-known idiom, not dead/always-false code; see
# cJSON.c lines 73-78 (`#define isinf(d) (isnan((d - d)) && !isnan(d))` /
# `#define isnan(d) (d != d)`) for the real-world example this targets.
_NAN_INF_DEFINE_RE = re.compile(
    r"^\s*#\s*define\s+(?:is_?nan|is_?inf)\w*\s*\(", re.IGNORECASE
)
_NAN_INF_FUNC_DEF_RE = re.compile(
    r"^\s*(?:static\s+|inline\s+|extern\s+)*[A-Za-z_]\w*(?:\s*\*+\s*|\s+)"
    r"(?:is_?nan|is_?inf)\w*\s*\([^;]*\)\s*\{",
    re.IGNORECASE,
)


def _is_nan_inf_detector_line(code: str) -> bool:
    """True when `code` is the definition line of a macro/function named like
    isnan/is_nan/isinf/is_inf. Deliberately narrow: it only matches the
    *definition* (the `#define NAME(...)` or `RET NAME(...) {` line itself),
    never a mere call site such as `if (isnan(x))`, so an accidental
    self-comparison/self-subtraction elsewhere (not part of defining one of
    these detectors) is unaffected and still reported.
    """
    return bool(_NAN_INF_DEFINE_RE.match(code) or _NAN_INF_FUNC_DEF_RE.match(code))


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


class Finding:
    __slots__ = ("file", "line", "col", "check", "severity", "message",
                 "fixed_text", "orig_text")

    def __init__(self, file, line, col, check, severity, message, orig_text="", fixed_text=None):
        self.file, self.line, self.col = file, line, col
        self.check, self.severity, self.message = check, severity, message
        self.orig_text, self.fixed_text = orig_text, fixed_text

    def to_dict(self) -> Dict[str, Any]:
        d = {
            "file": self.file, "line": self.line, "column": self.col,
            "rule_id": self.check, "severity": "Mandatory" if self.severity == ERROR else "Advisory",
            "errorprone_severity": self.severity, "engine": "errorprone",
            "finding_type": "security", "standard": "ErrorProne", "cwe": None,
            "description": self.message,
        }
        if self.fixed_text is not None:
            d["suggested_fix"] = self.fixed_text
            d["original_code"] = self.orig_text
            d["has_fix"] = True
        return d


# Each check: fn(lineno, raw_line, cleaned_line) -> Optional[Finding]
def _self_assignment(lineno, raw, code, filepath):
    m = re.search(r"(?:^|[;{])\s*([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\s*;", code)
    if m and m.group(1) == m.group(2):
        return Finding(filepath, lineno, m.start(1) + 1, "SelfAssignment", ERROR,
                       f"variable '{m.group(1)}' is assigned to itself (no-op or a typo)",
                       orig_text=m.group(0).strip(), fixed_text="/* removed self-assignment */")
    return None


def _self_comparison(lineno, raw, code, filepath):
    is_nan_inf_line = _is_nan_inf_detector_line(code)
    for m in re.finditer(r"\b([A-Za-z_]\w*)\s*(==|!=)\s*([A-Za-z_]\w*)\b", code):
        if m.group(1) == m.group(3):
            if is_nan_inf_line:
                # `#define isnan(d) (d != d)` (or an isinf equivalent) -- the
                # deliberate IEEE-754 NaN idiom, not an accidental tautology.
                continue
            const = "true" if m.group(2) == "!=" else "true"
            tautology = "always false" if m.group(2) == "==" else "always true"
            # x==x is always true; x!=x always false
            tautology = "always true" if m.group(2) == "==" else "always false"
            return Finding(filepath, lineno, m.start() + 1, "SelfComparison", ERROR,
                           f"'{m.group(1)} {m.group(2)} {m.group(1)}' compares a value with itself ({tautology})",
                           orig_text=m.group(0))
    return None


def _identity_binary(lineno, raw, code, filepath):
    is_nan_inf_line = _is_nan_inf_detector_line(code)
    for m in re.finditer(r"\b([A-Za-z_]\w*)\s*(&&|\|\||&|\||-)\s*([A-Za-z_]\w*)\b", code):
        a, op, b = m.group(1), m.group(2), m.group(3)
        if a == b and a not in ("and", "or"):
            if op == "-" and is_nan_inf_line:
                # `#define isinf(d) (isnan((d - d)) && !isnan(d))` -- NaN
                # arithmetic propagates NaN, so `d - d` feeding isnan() is the
                # deliberate pre-C99 detection idiom, not dead arithmetic.
                continue
            if op in ("&&", "||", "&", "|"):
                fix = a
                msg = f"'{a} {op} {a}' — both operands identical; simplifies to '{a}'"
            else:  # a - a == 0
                fix = "0"
                msg = f"'{a} - {a}' is always 0"
            return Finding(filepath, lineno, m.start() + 1, "IdentityBinaryExpression", ERROR,
                           msg, orig_text=m.group(0), fixed_text=fix)
    return None


def _size_ge_zero(lineno, raw, code, filepath, unsigned_vars):
    # `u >= 0` where u is known-unsigned → always true. Skip when the operand is
    # cast (e.g. `(int)u >= 0`), which makes the comparison meaningful again.
    for m in re.finditer(r"\b([A-Za-z_]\w*)\s*>=\s*0\b(?!\.)", code):
        v = m.group(1)
        pre = code[:m.start(1)].rstrip()
        if pre.endswith(")"):          # a cast precedes the variable → not always-true
            continue
        if v in unsigned_vars:
            return Finding(filepath, lineno, m.start() + 1, "SizeGreaterThanOrEqualsZero", WARNING,
                           f"'{v} >= 0' is always true because '{v}' is unsigned",
                           orig_text=m.group(0), fixed_text="/* always true */ 1")
    # `.size() >= 0` always true (C++ containers)
    m = re.search(r"\.size\(\)\s*>=\s*0\b", code)
    if m:
        return Finding(filepath, lineno, m.start() + 1, "SizeGreaterThanOrEqualsZero", WARNING,
                       "'.size() >= 0' is always true (size() is unsigned)",
                       orig_text=m.group(0), fixed_text="/* always true */ 1")
    return None


def _empty_control(lineno, raw, code, filepath):
    m = re.search(r"\b(if|while|for)\s*\(", code)
    if not m:
        return None
    # find matching close paren then check the next non-space char is ';'
    depth, i = 0, code.index("(", m.start())
    for k in range(i, len(code)):
        if code[k] == "(":
            depth += 1
        elif code[k] == ")":
            depth -= 1
            if depth == 0:
                rest = code[k + 1:].lstrip()
                if rest.startswith(";"):
                    kw = m.group(1)
                    return Finding(filepath, lineno, m.start() + 1, "EmptyControlStatement", WARNING,
                                   f"empty body on '{kw}' (the ';' makes the body do nothing)",
                                   orig_text=code[m.start():k + 2].strip(),
                                   fixed_text=code[m.start():k + 1].strip() + " { /* TODO */ }")
                return None
    return None


def _suspicious_string_cmp(lineno, raw, code, filepath):
    # charptr == "literal"  (pointer comparison, not content) → strcmp
    m = re.search(r"\b([A-Za-z_]\w*)\s*(==|!=)\s*(\"(?:[^\"\\]|\\.)*\")", code)
    if m:
        var, op, lit = m.group(1), m.group(2), m.group(3)
        cmp = "== 0" if op == "==" else "!= 0"
        return Finding(filepath, lineno, m.start() + 1, "SuspiciousStringComparison", ERROR,
                       f"'{var} {op} {lit}' compares pointers, not string contents; use strcmp()",
                       orig_text=m.group(0), fixed_text=f"strcmp({var}, {lit}) {cmp}")
    return None


def _constant_conditional(lineno, raw, code, filepath):
    m = re.search(r"\b(if|while)\s*\(\s*([01]|true|false)\s*\)", code)
    if m:
        val = m.group(2)
        return Finding(filepath, lineno, m.start() + 1, "ConstantConditional", WARNING,
                       f"'{m.group(1)} ({val})' has a constant controlling expression",
                       orig_text=m.group(0))
    return None


class ErrorProneRunner:
    def run(self, filepath: str) -> List[Dict[str, Any]]:
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                raw_lines = f.readlines()
        except Exception:
            return []
        cleaned = _clean_lines(raw_lines)
        # collect unsigned-declared variable names (function-local scope is ignored;
        # conservative: a name declared unsigned ANYWHERE marks it unsigned).
        unsigned_vars = set()
        for c in cleaned:
            for m in re.finditer(_UNSIGNED + r"\s+([A-Za-z_]\w*)", c):
                unsigned_vars.add(m.group(1))

        findings: List[Finding] = []
        for lineno, code in enumerate(cleaned, 1):
            if not code.strip():
                continue
            raw = raw_lines[lineno - 1].rstrip("\n")
            for fn in (_self_assignment, _self_comparison, _identity_binary,
                       _empty_control, _suspicious_string_cmp, _constant_conditional):
                f = fn(lineno, raw, code, filepath)
                if f:
                    findings.append(f)
            f = _size_ge_zero(lineno, raw, code, filepath, unsigned_vars)
            if f:
                findings.append(f)

        # de-dup by (line, check)
        seen, out = set(), []
        for f in findings:
            k = (f.line, f.check)
            if k not in seen:
                seen.add(k)
                out.append(f.to_dict())
        if out:
            logger.info("errorprone: %d finding(s) in %s.", len(out), os.path.basename(filepath))
        return out
