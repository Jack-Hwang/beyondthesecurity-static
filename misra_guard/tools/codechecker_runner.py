"""
CodeChecker runner — unified clang-sa + clang-tidy with cross-TU (whole-program).

This is the gap-closer toward Coverity/Polyspace: given a compile_commands.json
(the project's real build flags), CodeChecker drives the clang Static Analyzer
across *translation-unit boundaries* (--ctu), so a NULL/UAF/leak whose cause is in
one file and symptom in another is actually found — something per-file pattern
tools cannot do.

Workflow:
  CodeChecker analyze <compile_commands.json> -o <out> --ctu --analyzers sa tidy
  CodeChecker parse <out> -e json     → structured findings

If CodeChecker or a compile_commands.json is unavailable, the runner returns []
and the per-file engines (cppcheck/clang-tidy/clang-sa) still run.
"""
import os
import json
import glob
import logging
import tempfile
from typing import List, Dict, Any, Optional

from config import settings
from common.file_utils import run_command

logger = logging.getLogger("CodeCheckerRunner")

# CodeChecker/clang-sa checker name -> (CWE, category) — extends the clang-sa map.
_CHECKER_CWE = {
    "core.NullDereference": ("CWE-476", "NULL Pointer Dereference"),
    "core.DivideZero": ("CWE-369", "Divide By Zero"),
    "unix.Malloc": ("CWE-401", "Memory Leak"),
    "cplusplus.NewDelete": ("CWE-416", "Use After Free"),
    "cplusplus.NewDeleteLeaks": ("CWE-401", "Memory Leak"),
    "alpha.security.ArrayBoundV2": ("CWE-787", "Out-of-bounds Write"),
    "security.insecureAPI.strcpy": ("CWE-120", "Buffer Overflow"),
    "deadcode.DeadStores": ("CWE-563", "Dead Store"),
}


class CodeCheckerRunner:
    def __init__(self):
        self.executable = settings.CODECHECKER_PATH

    def check_installed(self) -> bool:
        # Short timeout: availability probe should not block the pipeline.
        code, _out, _err = run_command([self.executable, "--help"], timeout=10)
        return code == 0

    @staticmethod
    def find_compile_db(search_path: str) -> Optional[str]:
        """Locate a compile_commands.json at/under the analysis root."""
        if not search_path:
            return None
        if os.path.isfile(search_path):
            search_path = os.path.dirname(search_path)
        direct = os.path.join(search_path, "compile_commands.json")
        if os.path.exists(direct):
            return direct
        hits = glob.glob(os.path.join(search_path, "**", "compile_commands.json"), recursive=True)
        return hits[0] if hits else None

    def run_project(self, compile_db: str) -> List[Dict[str, Any]]:
        """Run a whole-project CTU analysis and return normalized findings."""
        if not settings.ENABLE_CODECHECKER:
            return []
        if not self.check_installed():
            logger.info("CodeChecker not installed; skipping cross-TU analysis.")
            return []
        if not compile_db or not os.path.exists(compile_db):
            return []

        out_dir = tempfile.mkdtemp(prefix="codechecker_")
        analyze_cmd = [
            self.executable, "analyze", compile_db,
            "-o", out_dir, "--analyzers", "clangsa", "clang-tidy",
        ]
        if settings.ENABLE_CTU:
            analyze_cmd.append("--ctu")

        logger.info(f"Running CodeChecker CTU analysis on {compile_db}")
        code, _out, err = run_command(analyze_cmd)
        # analyze returns non-zero when findings exist; that's not a failure.
        if not os.path.isdir(out_dir):
            logger.error(f"CodeChecker analyze produced no output: {err}")
            return []

        # Export findings as JSON
        parse_cmd = [self.executable, "parse", out_dir, "-e", "json"]
        code, stdout, _err = run_command(parse_cmd)
        if not (stdout or "").strip():
            return []
        return self._parse_json(stdout)

    def _parse_json(self, stdout: str) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        try:
            data = json.loads(stdout)
        except json.JSONDecodeError:
            logger.warning("CodeChecker parse output was not valid JSON.")
            return findings

        # CodeChecker JSON shape varies by version; handle the common "reports" list.
        reports = data.get("reports", data if isinstance(data, list) else [])
        for r in reports:
            checker = r.get("checker_name") or r.get("checkerName") or "clangsa"
            msg = r.get("message", "") or r.get("description", "")
            loc = r.get("file", {})
            fpath = (loc.get("path") if isinstance(loc, dict) else loc) or r.get("file_path", "")
            line = r.get("line") or (r.get("location", {}) or {}).get("line", 0)
            sev = str(r.get("severity", "HIGH")).upper()
            severity = "Mandatory" if sev in ("CRITICAL", "HIGH") else "Required" if sev == "MEDIUM" else "Advisory"
            cwe, category = _CHECKER_CWE.get(checker, ("", "Cross-TU Static Analysis"))
            findings.append({
                "file": fpath,
                "line": int(line or 0),
                "rule_id": checker,
                "description": msg,
                "severity": severity,
                "engine": "codechecker-ctu",
                "cwe": cwe,
                "security_category": category,
            })
        if findings:
            logger.info(f"CodeChecker CTU: {len(findings)} whole-program finding(s).")
        return findings
