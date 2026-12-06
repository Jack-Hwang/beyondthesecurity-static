import os
import re
import logging
from typing import List, Dict, Any, Iterable
from config import settings
from common.file_utils import run_command
from common.tool_health import tool_is_runnable

logger = logging.getLogger("ClangTidyRunner")

class ClangTidyRunner:
    # The literal checker glob this runner passes via `-checks=` below. The
    # MISRA rule-coverage ledger's external-evidence audit
    # (misra_guard/rule_coverage.py: audit_external_mapping) asks "was this
    # SPECIFIC checker ACTIVE in the run," not merely "does clang-tidy exist" --
    # so the set of checks we may honestly claim as "enabled" must mirror this
    # exact argument, never the full catalog of checks clang-tidy ships with.
    ENABLED_CHECK_PREFIXES = ("cppcoreguidelines-", "misc-")

    def __init__(self):
        self.executable = settings.CLANG_TIDY_PATH

    def enabled_check_ids(self, candidate_ids: Iterable[str]) -> List[str]:
        """Of ``candidate_ids`` (e.g. the MISRA catalog's mapped clang-tidy
        check names for some rule), return the ones genuinely ACTIVE under
        this runner's real ``-checks=`` argument -- a literal prefix match
        against the glob actually passed to clang-tidy below, never a guess.
        Checks the catalog maps but this invocation does NOT enable (e.g.
        modernize-*, bugprone-*, clang-analyzer-*, readability-*) are
        correctly excluded even though the catalog lists them, so compliance
        credit can never be claimed for a checker that did not actually run."""
        return sorted({
            str(c) for c in (candidate_ids or [])
            if str(c).startswith(self.ENABLED_CHECK_PREFIXES)
        })

    def check_installed(self) -> bool:
        # Health = the binary actually RUNS (exit 0), not merely exists on disk.
        # A present-but-broken clang-tidy emits no output, which the MISRA coverage
        # ledger would otherwise misread as "checked_external_no_violation" - a
        # false compliance claim (CLAUDE.md 2.1). See common/tool_health.py.
        return tool_is_runnable(self.executable)

    def run(self, filepath: str) -> List[Dict[str, Any]]:
        """
        Runs clang-tidy on the specified file and parses the stdout.
        Returns a list of violations.
        """
        if not self.check_installed():
            if settings.ENABLE_MOCK_FINDINGS:
                logger.warning(f"Clang-tidy not found at {self.executable}. ENABLE_MOCK_FINDINGS=on → SIMULATED results.")
                return self._get_mock_violations(filepath)
            logger.warning(f"Clang-tidy not found at {self.executable}. Skipping (no fabricated findings).")
            return []

        # Command format: clang-tidy -checks=-*,cppcoreguidelines-*,misc-* <filepath> --
        # "--" is required to prevent it from complaining about missing compilation database (compile_commands.json)
        cmd = [self.executable, "-checks=-*,cppcoreguidelines-*,misc-*", filepath, "--"]
        
        code, stdout, stderr = run_command(cmd)
        
        # Clang-tidy output is usually written to stdout
        return self._parse_output(stdout or stderr, filepath)

    def _parse_output(self, output: str, filepath: str) -> List[Dict[str, Any]]:
        violations = []
        if not output:
            return violations

        # Regex to parse clang-tidy warning lines:
        # C:\path\to\file.cpp:12:34: warning: msg [check-name]
        # `[^:]+` loses every native Windows diagnostic because the drive letter
        # itself contains a colon.  Anchor line/column after a non-greedy path.
        pattern = re.compile(
            r'^(.*?):(\d+):(\d+):\s+(warning|error):\s+(.*?)\s+\[([^\]]+)\]',
            re.MULTILINE)
        
        matches = pattern.findall(output)
        for match in matches:
            file_path, line_str, col_str, severity, msg, check_name = match
            
            # Exact match — substring `in` was wrong: "foo.c" is a substring of
            # "foobar.c", so warnings from foo.c would appear in foobar.c results.
            if os.path.basename(file_path).lower() == os.path.basename(filepath).lower():
                line = int(line_str)
                
                # Map clang-tidy check name to MISRA Rule ID if possible
                rule_id = self._map_check_to_rule(check_name, msg)
                
                violations.append({
                    "file": filepath,
                    "line": line,
                    "rule_id": rule_id,
                    "description": f"{msg} ({check_name})",
                    "severity": "Required" if severity == "warning" else "Mandatory"
                })
                
        return violations

    def _map_check_to_rule(self, check_name: str, msg: str) -> str:
        # Look for explicit MISRA rules referenced in message or check_name
        rule_match = re.search(r'(Rule|Directive|Dir)\s+(\d+\.\d+)', msg, re.IGNORECASE)
        if rule_match:
            return f"{rule_match.group(1).capitalize()} {rule_match.group(2)}"
            
        # Common C++ Core Guideline matches
        if "dead-code" in check_name or "unused" in check_name:
            return "Rule 0.1.1"
        elif "loop" in check_name:
            return "Rule 6.5.1"
        elif "header" in check_name:
            return "Rule 18.0.1"
            
        return "Unknown MISRA Rule"

    def _get_mock_violations(self, filepath: str) -> List[Dict[str, Any]]:
        """
        Mock violations for testing UI components.
        """
        violations = []
        filename = os.path.basename(filepath)
        
        content = ""
        if os.path.exists(filepath):
            try:
                with open(filepath, "r", encoding="utf-8") as f:
                    content = f.read()
            except Exception:
                pass

        lines = content.split("\n")
        for idx, line in enumerate(lines):
            # Trigger for standard C library headers (Rule 18.0.1)
            if "#include <stdio.h>" in line or "#include <stdlib.h>" in line:
                violations.append({
                    "file": filepath,
                    "line": idx + 1,
                    "rule_id": "Rule 18.0.1",
                    "description": "Standard C library headers should not be used in C++ files. Use C++ equivalents.",
                    "severity": "Required"
                })

            # Trigger for loop control variable modification (Rule 6.5.1)
            if "for (" in line and "++i" in line:
                # Let's inspect next lines for modification
                for offset in range(1, 4):
                    if idx + offset < len(lines):
                        next_l = lines[idx + offset]
                        if "i = " in next_l or "i +=" in next_l or "i++" in next_l:
                            violations.append({
                                "file": filepath,
                                "line": idx + offset + 1,
                                "rule_id": "Rule 6.5.1",
                                "description": "Loop control variable modified inside loop body.",
                                "severity": "Required"
                            })
                            break
                            
            # Trigger for dead code / unused variable (Rule 0.1.1)
            if "int unused_var" in line or "int temp_dead" in line:
                violations.append({
                    "file": filepath,
                    "line": idx + 1,
                    "rule_id": "Rule 0.1.1",
                    "description": "Project contains dead code (unused local variable).",
                    "severity": "Required"
                })

        if not violations and (filename.endswith(".cpp") or filename.endswith(".cc")):
            violations.append({
                "file": filepath,
                "line": 1,
                "rule_id": "Rule 18.0.1",
                "description": "Mock: C-style header file included in C++ source.",
                "severity": "Required"
            })
            
        return violations
