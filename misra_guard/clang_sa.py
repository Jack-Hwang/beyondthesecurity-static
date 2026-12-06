"""clang Static Analyzer — OPTIONAL external engine module (Batch S3, task 6).

Same optional-engine pattern as misra_guard/cppcheck_integration.py and the
runner modules under misra_guard/tools/ (cppcheck_runner / semgrep_runner):

  * OPT-IN — nothing in the default pipeline imports or runs this module.  It
    executes only when a caller constructs ``ClangSAEngine(enabled=True)``
    (or relies on the global ``settings.ENABLE_CLANG_SA`` switch the other
    external engines share).  Absent/disabled clang degrades to an honest
    status record, never to a fake "checked, clean" claim (CLAUDE.md 2.1).
  * HONEST availability — health is "the binary actually runs" (exit 0 on
    ``--version``), via common.tool_health.tool_is_runnable.  An installed-but-
    broken clang is reported absent, same contract as clang_sa_runner.
  * BOUNDED — every invocation carries a wall-clock timeout (default 120 s
    per translation unit) so a hung analysis cannot block a scan.
  * MAPPED — clang analyzer checker names are mapped to CWE ids only where
    the mapping is documented (checker semantics taken from the official
    clang analyzer checker list); unmapped checkers keep the checker name as
    the rule id with cwe="" and are never guessed.

Single-TU scope: ``clang --analyze`` is invoked per translation unit with the
file's own directory on the include path (no compile database required).
Findings carry ``engine="clang-sa"`` and merge with the security scanner's
finding shape.
"""
from __future__ import annotations

import logging
import os
import re
from typing import Any, Dict, List, Optional

from common.file_utils import run_command
from common.tool_health import tool_is_runnable

logger = logging.getLogger("ClangSA")

# Diagnostic timeout per translation unit (seconds).
DEFAULT_TU_TIMEOUT = 120

# clang analyzer checker -> (CWE, category, mapping basis).
# Mapping basis is recorded per row: the checker's documented semantics map
# 1:1 onto the CWE; nothing is mapped by name similarity or guesswork.
CHECKER_CWE_MAP: Dict[str, Dict[str, str]] = {
    "core.NullDereference": {
        "cwe": "CWE-476", "category": "NULL Pointer Dereference",
        "basis": "checker warns on dereference of a null pointer"},
    "core.DivideZero": {
        "cwe": "CWE-369", "category": "Divide By Zero",
        "basis": "checker warns on division by a value proven zero"},
    "core.uninitialized.Assign": {
        "cwe": "CWE-457", "category": "Use of Uninitialized Variable",
        "basis": "checker warns on assignment of an uninitialized value"},
    "core.uninitialized.Branch": {
        "cwe": "CWE-457", "category": "Use of Uninitialized Variable",
        "basis": "checker warns on branching on an uninitialized value"},
    "core.uninitialized.CapturedBlockVariable": {
        "cwe": "CWE-457", "category": "Use of Uninitialized Variable",
        "basis": "checker warns on capturing an uninitialized variable"},
    "core.uninitialized.UndefReturn": {
        "cwe": "CWE-457", "category": "Use of Uninitialized Variable",
        "basis": "checker warns on returning an uninitialized value"},
    "core.UndefinedBinaryOperatorResult": {
        "cwe": "CWE-758", "category": "Undefined Behavior (operator result)",
        "basis": "checker warns on operands where the result is undefined"},
    "core.NonNullParamChecker": {
        "cwe": "CWE-476", "category": "NULL passed as non-null parameter",
        "basis": "checker warns on null passed to a _Nonnull parameter"},
    "core.StackAddressEscape": {
        "cwe": "CWE-562", "category": "Return of Stack Address",
        "basis": "checker warns on addresses escaping a dead stack frame"},
    "core.CallAndMessage": {
        "cwe": "CWE-457", "category": "Uninitialized/undefined call argument",
        "basis": "checker warns on calls passing undefined or null where "
                 "defined values are required"},
    "unix.Malloc": {
        "cwe": "CWE-401", "category": "Memory Leak / alloc-dealloc mismatch",
        "basis": "checker warns on leaked allocations and bad frees"},
    "unix.MallocSizeof": {
        "cwe": "CWE-131", "category": "Incorrect Buffer Size",
        "basis": "checker warns on malloc sized by the wrong sizeof"},
    "unix.MismatchedDeallocator": {
        "cwe": "CWE-401", "category": "Mismatched Deallocator",
        "basis": "checker warns on freeing with the wrong deallocator"},
    "cplusplus.NewDelete": {
        "cwe": "CWE-416", "category": "Use After Free",
        "basis": "checker warns on uses of freed memory (new/delete)"},
    "cplusplus.NewDeleteLeaks": {
        "cwe": "CWE-401", "category": "Memory Leak (C++)",
        "basis": "checker warns on leaked new allocations"},
    "deadcode.DeadStores": {
        "cwe": "CWE-563", "category": "Dead Store / Unused Assignment",
        "basis": "checker warns on assignments never read afterwards"},
    "security.insecureAPI.strcpy": {
        "cwe": "CWE-120", "category": "Buffer Overflow (strcpy)",
        "basis": "checker warns on unbounded strcpy (security.insecureAPI)"},
    "security.insecureAPI.strcpy_chk": {
        "cwe": "CWE-120", "category": "Buffer Overflow (strcpy)",
        "basis": "checker warns on strcpy crossing __strcpy_chk bounds"},
    "security.insecureAPI.UncheckedReturn": {
        "cwe": "CWE-252", "category": "Unchecked Return Value",
        "basis": "checker warns on ignored returns of security-relevant calls"},
    "security.insecureAPI.getpw": {
        "cwe": "CWE-120", "category": "Buffer Overflow (getpw)",
        "basis": "checker warns on the deprecated getpw() buffer API"},
    "security.insecureAPI.gets": {
        "cwe": "CWE-242", "category": "Inherently Dangerous Function (gets)",
        "basis": "checker warns on gets(), which cannot be bounded"},
}

# `path:line:col: warning: message [checker.Name]` — clang analyzer diagnostics
_DIAG_RE = re.compile(
    r"^(.*?):(\d+):(\d+):\s+warning:\s+(.*?)(?:\s+\[([^\]]+)\])?\s*$",
    re.MULTILINE)
# a fatal error means the TU never got analyzed (missing headers/toolchain)
_FATAL_ERROR = re.compile(r"fatal error:")
# any frontend `error:` diagnostic means the TU never compiled — an empty
# finding list for it is NOT a clean bill (2026-10-29: a missing semicolon
# emits a plain error:, not "fatal error:", and previously slipped through
# as "analyzed"/clean — a syntax-broken TU must never read as checked)
_FRONTEND_ERROR = re.compile(r"error:", re.IGNORECASE)


def executable() -> str:
    """Configured clang binary (env-overridable like the other tool paths)."""
    from config import settings
    return getattr(settings, "CLANG_PATH", "clang")


def enabled_globally() -> bool:
    from config import settings
    return bool(getattr(settings, "ENABLE_CLANG_SA", True))


def version() -> Optional[str]:
    """The clang version banner's first line, or None when it cannot run."""
    if not tool_is_runnable(executable()):
        return None
    _code, out, _err = run_command([executable(), "--version"], timeout=10)
    line = (out or "").strip().split("\n", 1)[0].strip() if (out or "").strip() else ""
    return line or None


def engine_status() -> Dict[str, Any]:
    """One honest status document for engine_health / API / reports."""
    runnable = tool_is_runnable(executable())
    opt_in = enabled_globally()
    return {
        "engine": "clang-sa",
        "optional": True,
        "opt_in": opt_in,
        "available": bool(runnable and opt_in),
        "binary_runs": bool(runnable),
        "executable": executable(),
        "version": version() if runnable else None,
        "reason": ("ready" if (runnable and opt_in) else
                   "disabled by configuration (ENABLE_CLANG_SA)" if runnable
                   else "clang binary not found or not runnable on this host"),
    }


class ClangSAEngine:
    """Runs ``clang --analyze`` over single translation units, opt-in."""

    def __init__(self, enabled: Optional[bool] = None, timeout: int = DEFAULT_TU_TIMEOUT):
        # enabled=None -> honour the shared settings switch (like the other
        # optional engines); an explicit True/False overrides per instance.
        self._enabled_override = enabled
        self.timeout = timeout
        # Honest per-TU outcome of the last analyze_file() call:
        #   "analyzed"      — clang ran and diagnosed the TU
        #   "compile-error" — clang could not build the TU (missing headers/
        #                     toolchain): NO findings is NOT a clean bill
        #   "timeout"       — the bounded timeout killed the analysis
        #   "skipped"       — engine disabled or clang absent (no execution)
        self.last_tu_status = "skipped"

    def is_enabled(self) -> bool:
        if self._enabled_override is not None:
            return bool(self._enabled_override)
        return enabled_globally()

    def check_installed(self) -> bool:
        return tool_is_runnable(executable())

    def analyze_file(self, filepath: str) -> List[Dict[str, Any]]:
        self.last_tu_status = "skipped"
        if not self.is_enabled():
            logger.info("clang-sa: engine not enabled; %s not analyzed "
                        "(opt-in engine, honest skip).", os.path.basename(filepath))
            return []
        if not self.check_installed():
            logger.info("clang-sa: clang not found on this host; %s not analyzed "
                        "(honest absence — no coverage claimed).",
                        os.path.basename(filepath))
            return []
        ext = os.path.splitext(filepath)[1].lower()
        lang_args = ["-x", "c++"] if ext in (".cpp", ".cc", ".cxx", ".hpp") else []
        incdir = os.path.dirname(os.path.abspath(filepath))
        cmd = [
            executable(), "--analyze",
            "-Xclang", "-analyzer-output=text",
            "-Xclang", "-analyzer-checker=core,deadcode,security,unix",
            "-ferror-limit=0", "-Wno-everything",
            "-I", incdir, *lang_args, filepath,
        ]
        code, stdout, stderr = run_command(cmd, timeout=self.timeout)
        output = stderr or stdout
        if code == -1 and "Timeout expired" in (stderr or ""):
            self.last_tu_status = "timeout"
            logger.warning("clang-sa: analysis of %s exceeded the %ds timeout "
                           "and was killed — no coverage claimed for this TU.",
                           os.path.basename(filepath), self.timeout)
            return []
        if _FATAL_ERROR.search(output or "") or (
                code not in (0, None) and _FRONTEND_ERROR.search(output or "")):
            # missing headers/toolchain etc.: the TU never got analyzed, so an
            # empty finding list must never be read as "checked, clean"
            self.last_tu_status = "compile-error"
            logger.warning("clang-sa: %s could not be compiled (missing "
                           "headers/toolchain?) — results are NOT a clean "
                           "bill for this TU.", os.path.basename(filepath))
            return []
        self.last_tu_status = "analyzed"
        return self._parse(output, filepath)

    def _parse(self, output: str, filepath: str) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        if not output:
            return findings
        base = os.path.basename(filepath).lower()
        for fpath, line_s, _col, msg, checker in _DIAG_RE.findall(output):
            if os.path.basename(fpath.strip()).lower() != base:
                continue          # notes from included headers are not TU findings
            mapping = CHECKER_CWE_MAP.get(checker or "")
            findings.append({
                "file": filepath,
                "line": int(line_s),
                "rule_id": checker or "clang-analyzer",
                "description": msg.strip(),
                "severity": "Required" if mapping else "Advisory",
                "engine": "clang-sa",
                "standard": "CWE" if mapping else "clang-analyzer",
                "cwe": mapping["cwe"] if mapping else "",
                "security_category": mapping["category"] if mapping
                else "Static Analysis Finding",
            })
        if findings:
            logger.info("clang-sa: %d finding(s) in %s.",
                        len(findings), os.path.basename(filepath))
        return findings


def analyze_file(filepath: str) -> List[Dict[str, Any]]:
    """Convenience opt-in entry (honours the settings switch)."""
    return ClangSAEngine().analyze_file(filepath)


__all__ = ["ClangSAEngine", "analyze_file", "engine_status", "version",
           "executable", "CHECKER_CWE_MAP", "DEFAULT_TU_TIMEOUT"]
