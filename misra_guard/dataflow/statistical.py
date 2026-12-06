"""
Statistical inconsistency analysis (Coverity-gap closure: the one paradigm the
platform's proven-only engines structurally lack).

Every other dataflow engine here is *precision-first*: it reports only what it can
PROVE, so it is silent whenever it cannot. Coverity's signature checkers work the
other way — they INFER a function's contract from how the whole codebase mostly
uses it, then flag the minority of call sites that break the inferred contract. That
recovers real bugs no proven-only pass can see (a function whose result is error-
checked at 14 of 15 call sites almost certainly can fail; the 15th site that ignores
it is a latent bug), at the cost of some false positives — so every finding here is
labelled statistical/low-confidence and carries its own evidence (checked at K of N
sites), never presented as proven.

First checker: UNCHECKED-RETURN inconsistency (CWE-252 / CWE-476).
  * whole-program: needs ALL call sites of a function, so it runs as a project pass;
  * only PROJECT-DEFINED callees (their body is visible) — the usage ratio is then
    real data, not a guess, and libc idioms (printf, memcpy...) are excluded for free;
  * a call site is CHECKED (return tested), IGNORED (return discarded as a bare
    statement), or USED (assigned / returned / passed — neutral, never flagged);
  * fire only when  checked / (checked + ignored) >= THRESHOLD  and
    checked + ignored >= MIN_SITES  and  ignored >= 1  — i.e. a strong majority
    tests the value and a small minority does not.

Honest by construction: an explicit `(void)f()` cast is treated as a documented
intentional-ignore (never flagged); duplicate function names across files are noted
and left conservative; nothing is invented, and thresholds are disclosed in metrics.
Deterministic, offline, no toolchain.
"""
import os
import re
import logging
from typing import Any, Dict, List, Tuple

from misra_guard.tools.taint_scanner import (
    _clean_lines, _parse_functions, _expand_call_aliases, _ID)

logger = logging.getLogger("StatisticalInconsistency")

_EXTS = (".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx")
_QUALIFIERS = re.compile(
    r"\b(static|inline|extern|__inline|__forceinline|virtual|explicit|constexpr|friend|_Noreturn)\b")
_CTRL = {"if", "while", "for", "switch", "return", "sizeof", "case", "do", "else"}


def _returns_value(header_line: str, name: str) -> bool:
    """Decide whether a function definition returns a usable value (not `void`).
    A pointer return (`void *`) counts as a value; a bare `void` does not."""
    idx = header_line.find(name)
    if idx < 0:
        return True                       # unknown shape -> assume a value (conservative)
    pre = _QUALIFIERS.sub("", header_line[:idx]).strip()
    if "*" in pre:
        return True
    toks = pre.split()
    if not toks:
        return True
    return toks[-1] != "void"


class StatisticalInconsistencyScanner:
    """Whole-program statistical checker. `run_project(filepaths)` returns finding
    dicts in the same shape the other project linkers emit (file/line/cwe/description/
    flow/flow_text), so `static_analyzer._to_violation` maps them unchanged."""

    MIN_SITES: int = 4
    THRESHOLD: float = 0.75

    def __init__(self, min_sites: int = None, threshold: float = None):
        self.min_sites = int(min_sites) if min_sites else self.MIN_SITES
        self.threshold = float(threshold) if threshold else self.THRESHOLD
        self.notes: List[str] = []
        self.metrics: Dict[str, Any] = {
            "files_analyzed": 0, "functions": 0, "defined_callees": 0,
            "callees_with_contract": 0, "call_sites": 0, "findings": 0,
            "min_sites": self.min_sites, "threshold": self.threshold,
        }

    # ---- per-call-site classification -----------------------------------
    def _classify(self, callee: str, code: str, body: List[Tuple[int, str]], bi: int) -> str:
        c = code.strip()
        cq = re.escape(callee)
        call_re = r"\b" + cq + r"\s*\("
        if not re.search(call_re, c):
            return "none"
        # method / member access (obj.f(), p->f()) resolves differently — ignore
        if re.search(r"[.>]\s*" + cq + r"\s*\(", c):
            return "none"
        # explicit (void) cast == documented intentional ignore -> never a defect
        if re.search(r"\(\s*void\s*\)\s*" + cq + r"\s*\(", c):
            return "used"
        # return value tested in a branch condition
        if re.search(r"\b(if|while|switch)\s*\(", c) and re.search(call_re, c):
            return "checked"
        if re.search(r"!\s*" + cq + r"\s*\(", c):
            return "checked"
        if re.search(cq + r"\s*\([^;]*\)\s*(==|!=|<=|>=|<|>)", c):
            return "checked"
        if re.search(r"(==|!=|<=|>=|<|>|\?)\s*" + cq + r"\s*\(", c):
            return "checked"
        # return f(...) — responsibility passed to the caller -> neutral
        if re.match(r"^return\b", c):
            return "used"
        # assignment  LHS = ... f(...)  — LHS may carry a type ("int h = f()") or a
        # pointer/qualifier prefix ("struct S *p = f()"); capture the bound variable.
        m = re.match(r"^(?:[A-Za-z_][\w\s\*&]*?\b)?\s*([A-Za-z_]\w*)\s*=\s*(?!=)", c)
        if m and re.search(call_re, c):
            lhs = m.group(1)
            return "checked" if self._checks_ahead(body, bi, lhs) else "used"
        # bare discarded statement:  f(...);
        if re.match(r"^" + cq + r"\s*\([^;]*\)\s*;?\s*$", c):
            return "ignored"
        # passed as an argument / part of a larger expression -> neutral
        return "used"

    @staticmethod
    def _checks_ahead(body: List[Tuple[int, str]], bi: int, lhs: str) -> bool:
        """Is `lhs` tested within the next few statements (before being reassigned)?"""
        lq = re.escape(lhs)
        for k in range(bi + 1, min(bi + 9, len(body))):
            code = body[k][1].strip()
            if re.search(r"\b(if|while)\s*\([^)]*\b" + lq + r"\b", code):
                return True
            if re.search(r"!\s*" + lq + r"\b", code):
                return True
            if re.search(r"\b" + lq + r"\s*(==|!=|<=|>=|<|>)", code):
                return True
            if re.search(r"\bassert\s*\(\s*" + lq + r"\b", code):
                return True
            if re.match(r"^return\b.*\b" + lq + r"\b", code):
                return True
            if re.match(r"^" + lq + r"\s*=\s*(?!=)", code):   # reassigned -> stop
                return False
        return False

    # ---- whole-program run ----------------------------------------------
    def run_project(self, filepaths: List[str]) -> List[Dict[str, Any]]:
        defs: Dict[str, bool] = {}          # name -> returns_value
        collisions = set()
        callers: List[Tuple[str, str, List[Tuple[int, str]]]] = []   # (name, file, body)
        headers: Dict[str, str] = {}

        for fp in filepaths:
            if os.path.splitext(fp)[1].lower() not in _EXTS:
                continue
            try:
                with open(fp, "r", encoding="utf-8", errors="ignore") as f:
                    raw = f.readlines()
            except Exception:
                continue
            self.metrics["files_analyzed"] += 1
            clean = _expand_call_aliases(raw, _clean_lines(raw))
            for fn in _parse_functions(clean):
                self.metrics["functions"] += 1
                header = clean[fn.start - 1] if 0 <= fn.start - 1 < len(clean) else fn.name
                rv = _returns_value(header, fn.name)
                if fn.name in defs:
                    collisions.add(fn.name)
                else:
                    defs[fn.name] = rv
                    headers[fn.name] = header
                callers.append((fn.name, fp, fn.body))

        for c in sorted(collisions):
            self.notes.append(
                f"duplicate function name '{c}' across files — statistical usage "
                f"aggregated conservatively (contract may be over-approximated)")

        returning = {n for n, rv in defs.items() if rv}
        self.metrics["defined_callees"] = len(returning)
        if not returning:
            return []

        # aggregate call sites per callee
        sites: Dict[str, List[Dict[str, Any]]] = {n: [] for n in returning}
        for caller_name, fp, body in callers:
            for bi, (lineno, code) in enumerate(body):
                for name in set(re.findall(r"(" + _ID + r")\s*\(", code)):
                    if name not in returning or name == caller_name or name in _CTRL:
                        continue
                    klass = self._classify(name, code, body, bi)
                    if klass in ("checked", "ignored", "used"):
                        self.metrics["call_sites"] += 1
                        sites[name].append({"file": fp, "line": lineno,
                                            "klass": klass, "code": code.strip()})

        findings: List[Dict[str, Any]] = []
        for callee in sorted(returning):
            ss = sites[callee]
            checked = [s for s in ss if s["klass"] == "checked"]
            ignored = [s for s in ss if s["klass"] == "ignored"]
            observed = len(checked) + len(ignored)
            if observed < self.min_sites or not ignored:
                continue
            ratio = len(checked) / observed
            if ratio < self.threshold:
                continue
            self.metrics["callees_with_contract"] += 1
            evidence = sorted(checked, key=lambda s: (s["file"], s["line"]))[:3]
            for site in sorted(ignored, key=lambda s: (s["file"], s["line"])):
                conf = "medium" if ratio >= 0.9 else "low"
                sev = "Required" if ratio >= 0.9 else "Advisory"
                flow = [{"line": e["line"], "desc":
                         f"return value checked here [{os.path.basename(e['file'])}:{e['line']}]"}
                        for e in evidence]
                flow.append({"line": site["line"],
                             "desc": f"return value of {callee}() discarded here — no error/NULL check"})
                flow_text = (f"{callee}() return checked at {len(checked)}/{observed} sites "
                             f"({', '.join(os.path.basename(e['file']) + ':' + str(e['line']) for e in evidence)}) "
                             f"-> ignored here")
                findings.append({
                    "file": site["file"], "line": site["line"],
                    "rule_id": "CWE-252", "cwe": "CWE-252", "standard": "CWE",
                    "severity": sev, "engine": "statistical-inconsistency",
                    "finding_type": "security", "security_category": "Statistical inconsistency",
                    "description": (
                        f"Return value of '{callee}()' is checked at {len(checked)} of {observed} "
                        f"call sites but discarded here — inconsistent error handling. If "
                        f"'{callee}()' can fail, this path silently ignores the failure. "
                        f"(statistical inference, confidence: {conf})"),
                    "confidence": conf,
                    "rationale": (
                        "Coverity-style statistical checker: the majority of call sites test this "
                        "return value, so ignoring it here is likely a missing check. This is "
                        "inferred from usage, not proven — confirm whether the ignored path can fail."),
                    "suggested_fix": (
                        f"Check the result: `if ({callee}(...) != <ok>) {{ /* handle error */ }}`, "
                        f"or write `(void){callee}(...);` to document that ignoring it is intentional."),
                    "flow": flow, "flow_text": flow_text,
                    "statistical_evidence": {"callee": callee, "checked": len(checked),
                                             "ignored": len(ignored), "observed": observed,
                                             "ratio": round(ratio, 3)},
                    "analysis_scope": "whole-program-statistical",
                })

        # deterministic order + de-dup on (file, line, callee)
        seen = set()
        out = []
        for f in sorted(findings, key=lambda x: (x["file"], x["line"])):
            key = (os.path.abspath(f["file"]), f["line"], f["statistical_evidence"]["callee"])
            if key in seen:
                continue
            seen.add(key)
            out.append(f)
        self.metrics["findings"] = len(out)
        if out:
            logger.info("statistical-inconsistency: %d unchecked-return inconsistenc(ies) "
                        "across %d file(s).", len(out), self.metrics["files_analyzed"])
        return out
