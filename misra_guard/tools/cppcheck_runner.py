import os
import re
import logging
import xml.etree.ElementTree as ET
from typing import List, Dict, Any, Iterable, Optional
from config import settings
from common.file_utils import run_command
from common.tool_health import tool_is_runnable

logger = logging.getLogger("CppcheckRunner")

class CppcheckRunner:
    # The severity categories enabled by the `--enable=...` argument this
    # runner actually passes below. cppcheck's own check-id -> severity
    # classification (queried live via `--errorlist`, never hardcoded/guessed
    # -- cppcheck's check set and severities vary by version) decides which
    # mapped catalog check ids this run genuinely activated.
    ENABLED_CATEGORIES = frozenset({"error", "warning", "style", "performance", "portability"})

    def __init__(self):
        self.executable = settings.CPPCHECK_PATH
        self._severity_cache: Optional[Dict[str, str]] = None

    def check_installed(self) -> bool:
        # Health = the binary actually RUNS (exit 0), not merely exists on disk.
        # A present-but-broken cppcheck emits no output, which the MISRA coverage
        # ledger would misread as "checked_external_no_violation" (CLAUDE.md 2.1).
        return tool_is_runnable(self.executable)

    # Bare ``--addon=misra`` relies on cppcheck resolving the addon name on
    # its own, which fails on several packaged builds (measured: the winget
    # POSIX layout reports "Did not find addon misra.py" even though the
    # addon sits under ../share/cppcheck/addons).  Locating the file here and
    # passing the FULL PATH keeps the MISRA addon lane working across
    # layouts; MISRA_ADDON_PATH overrides the search explicitly.
    _ADDON_SEARCH_SUBDIRS = (
        ("..", "share", "cppcheck", "addons"),
        ("share", "cppcheck", "addons"),
        ("addons",),
        ("..", "addons"),
    )

    def locate_misra_addon(self) -> Optional[str]:
        """Full path of the MISRA addon (misra.py) for THIS runner's binary,
        or None when it cannot be located (the bare-name fallback then
        applies and cppcheck reports the failure honestly)."""
        override = os.path.expanduser(
            str(getattr(settings, "MISRA_ADDON_PATH", "") or ""))
        if override and os.path.isfile(override):
            return os.path.normpath(override)
        exe_dir = os.path.dirname(os.path.abspath(self.executable or ""))
        for sub in self._ADDON_SEARCH_SUBDIRS:
            cand = os.path.normpath(os.path.join(exe_dir, *sub, "misra.py"))
            if os.path.isfile(cand):
                return cand
        return None

    def _check_severity_table(self) -> Dict[str, str]:
        """Query cppcheck's OWN ``--errorlist`` for the real severity of every
        check id it can produce under THIS installed binary -- grounded in the
        actual tool, never a hardcoded guess (cppcheck's check inventory and
        severities differ across versions). Absent/broken cppcheck -> empty
        table -> ``enabled_check_ids`` below honestly credits nothing."""
        if self._severity_cache is not None:
            return self._severity_cache
        table: Dict[str, str] = {}
        if self.check_installed():
            try:
                _, stdout, stderr = run_command([self.executable, "--errorlist"], timeout=30)
                xml_content = stdout or stderr or ""
                start = xml_content.find("<results")
                if start != -1:
                    root = ET.fromstring(xml_content[start:])
                    for err in root.findall(".//error"):
                        cid = err.get("id", "")
                        if cid:
                            table[cid] = err.get("severity", "")
            except Exception as e:
                logger.warning(
                    f"cppcheck --errorlist probe failed (honest skip, no external "
                    f"coverage credit from this run): {e}")
        self._severity_cache = table
        return table

    def enabled_check_ids(self, candidate_ids: Iterable[str]) -> List[str]:
        """Of ``candidate_ids`` (e.g. the MISRA catalog's mapped cppcheck check
        ids for some rule), return the ones genuinely ACTIVE under this
        runner's real invocation: the MISRA addon's own numeric rule ids
        (``--addon=misra`` is always passed below), plus native cppcheck ids
        whose OWN reported severity (queried live, see ``_check_severity_table``)
        falls inside the ``--enable=warning,style,performance,portability``
        categories actually passed. A check the catalog maps but this
        installed cppcheck does not report, or reports under a severity this
        run does not enable (e.g. ``information``), is correctly excluded."""
        table = self._check_severity_table()
        out = []
        for cid in (candidate_ids or []):
            cid = str(cid)
            if re.match(r'^misra-c\d{4}-\d+\.\d+$', cid):
                out.append(cid)
                continue
            if table.get(cid) in self.ENABLED_CATEGORIES:
                out.append(cid)
        return sorted(set(out))

    def run(self, filepath: str) -> List[Dict[str, Any]]:
        """
        Runs cppcheck on the specified file and parses the output.
        Returns a list of violations:
        [
            {
                "file": str,
                "line": int,
                "rule_id": str,  # e.g. "Rule 8.4" or "misra-c2012-8.4"
                "description": str,
                "severity": str
            }
        ]
        """
        if not self.check_installed():
            if settings.ENABLE_MOCK_FINDINGS:
                logger.warning(f"Cppcheck not found at {self.executable}. ENABLE_MOCK_FINDINGS=on → SIMULATED results.")
                return self._get_mock_violations(filepath)
            logger.warning(f"Cppcheck not found at {self.executable}. Skipping (no fabricated findings).")
            return []

        # Run cppcheck with the security/correctness checks enabled PLUS the MISRA
        # addon. --enable=all surfaces dataflow defects (null deref, int overflow,
        # leaks) that the MISRA addon alone does not. (Measured: addon-only missed
        # CWE-190/CWE-476; --enable=all catches them.)
        addon_path = self.locate_misra_addon()
        cmd = [
            self.executable,
            "--enable=warning,style,performance,portability",
            f"--addon={addon_path}" if addon_path else "--addon=misra",
            "--inconclusive",
            # Deeper value-flow analysis (cppcheck 2.11+) — catches more dataflow
            # defects (UAF, double-free, OOB, leaks) at some extra runtime cost.
            "--check-level=exhaustive",
            "--xml", "--xml-version=2", filepath,
        ]
        # Optional MISRA rule-texts file (gives rule descriptions; some rules need it).
        rule_texts = getattr(settings, "MISRA_RULE_TEXTS", "")
        if rule_texts and os.path.exists(rule_texts):
            cmd.append(f"--rule-texts={rule_texts}")
        
        # cppcheck outputs XML to stderr by default.
        # --check-level=exhaustive can take significantly longer than the default
        # 300 s for large/complex C++ files; use 600 s to avoid false timeouts.
        code, stdout, stderr = run_command(cmd, timeout=600)

        if code == -1:
            # Timeout or failed-to-start: process was killed by run_command.
            # Try to parse any partial XML that was emitted before the kill; if
            # there's none we fall through and return [].
            logger.warning(
                f"Cppcheck timed out or could not start for "
                f"{os.path.basename(filepath)}. Partial results (if any) below."
            )
            partial = stderr or stdout or ""
            if "<results" in partial:
                return self._parse_xml(partial, filepath)
            return []

        if code != 0 and not stderr:
            logger.error(f"Cppcheck execution failed (Exit code: {code}). stdout={stdout}")
            return []

        return self._parse_xml(stderr or stdout, filepath)

    def _parse_xml(self, xml_content: str, filepath: str) -> List[Dict[str, Any]]:
        violations = []
        try:
            # Clean up XML string (sometimes cppcheck outputs additional headers)
            # Find the start of <results>
            start_idx = xml_content.find("<results")
            if start_idx == -1:
                logger.warning("No XML <results> tag found in Cppcheck output.")
                return []
            
            clean_xml = xml_content[start_idx:]
            root = ET.fromstring(clean_xml)
            
            errors = root.findall(".//error")
            for err in errors:
                err_id = err.get("id", "")
                severity = err.get("severity", "style")
                msg = err.get("msg", "")
                cwe_num = err.get("cwe", "")  # cppcheck emits CWE numbers in XML v2

                # Skip non-actionable informational entries.
                if err_id in ("missingInclude", "toomanyconfigs", "checkersReport"):
                    continue

                is_misra = "misra" in err_id.lower() or self._is_misra_msg(msg)
                cwe = f"CWE-{cwe_num}" if cwe_num else None
                # Security if it's a known security/correctness check or carries a CWE,
                # and is NOT a MISRA-style rule. Otherwise treat as MISRA/style.
                is_security = (not is_misra) and (err_id in self._SECURITY_IDS or bool(cwe))
                finding_type = "security" if is_security else "misra"
                sev = self._map_severity(severity)

                locations = err.findall("location")
                targets = locations if locations else [None]
                for loc in targets:
                    loc_line = int(loc.get("line", 0)) if loc is not None else 1
                    rule_id = self._extract_rule_id(err_id, msg)
                    violations.append({
                        "file": filepath,
                        "line": loc_line or 1,
                        "rule_id": rule_id,
                        "description": msg,
                        "severity": sev,
                        "engine": "cppcheck",
                        "finding_type": finding_type,
                        "cwe": cwe,
                        "security_category": err_id if finding_type == "security" else None,
                    })
        except Exception as e:
            logger.error(f"Error parsing Cppcheck XML: {e}")
            logger.debug(f"Raw output: {xml_content}")
            
        return violations

    # cppcheck error ids that denote security-relevant (CWE) defects.
    _SECURITY_IDS = {
        "nullPointer", "nullPointerRedundantCheck", "uninitvar", "uninitdata",
        "integerOverflow", "integerOverflowCond", "memleak", "resourceLeak",
        "doubleFree", "useAfterFree", "arrayIndexOutOfBounds", "bufferAccessOutOfBounds",
        "negativeIndex", "invalidScanfFormatWidth", "wrongPrintfScanfArgNum",
        "danglingLifetime", "deallocret",
    }

    def _is_misra_msg(self, msg: str) -> bool:
        return bool(re.search(r'(Rule|Directive|Dir)\s+\d+\.\d+', msg, re.IGNORECASE))

    def _map_severity(self, sev: str) -> str:
        s = (sev or "").lower()
        if s == "error":
            return "Mandatory"
        if s in ("warning", "performance", "portability"):
            return "Required"
        return "Advisory"

    def _extract_rule_id(self, err_id: str, msg: str) -> str:
        # MISRA rule referenced in the message (e.g. "Rule 20.7", "Directive 4.1")
        rule_match = re.search(r'(Rule|Directive|Dir)\s+(\d+\.\d+)', msg, re.IGNORECASE)
        if rule_match:
            return f"{rule_match.group(1).capitalize()} {rule_match.group(2)}"
        # MISRA rule encoded in the err_id (e.g. misra-c2012-8.4)
        err_match = re.search(r'misra-c\d{4}-(\d+\.\d+)', err_id)
        if err_match:
            return f"Rule {err_match.group(1)}"
        # Non-MISRA cppcheck check: keep its native id (e.g. nullPointer, uninitvar).
        return err_id or "cppcheck"

    def _get_mock_violations(self, filepath: str) -> List[Dict[str, Any]]:
        """
        Returns mock violations if Cppcheck is not installed, to allow testing the dashboard UI.
        Only generates issues for files containing certain patterns or name keywords.
        """
        violations = []
        filename = os.path.basename(filepath)
        
        # Read the file content to find mock trigger lines
        content = ""
        if os.path.exists(filepath):
            try:
                with open(filepath, "r", encoding="utf-8") as f:
                    content = f.read()
            except Exception:
                pass

        # Check for uninitialized variable (Rule 9.1)
        # e.g., int x; float y; without initialization
        lines = content.split("\n")
        for idx, line in enumerate(lines):
            # Simple heuristic triggers
            if "int x;" in line or "int temp;" in line:
                violations.append({
                    "file": filepath,
                    "line": idx + 1,
                    "rule_id": "Rule 9.1",
                    "description": "The value of an object with automatic storage duration shall not be read before it has been written.",
                    "severity": "Mandatory"
                })
            
            # Check for no visible prototype (Rule 17.2 or Rule 8.4)
            if "int foo(void) {" in line and "header.h" not in content:
                violations.append({
                    "file": filepath,
                    "line": idx + 1,
                    "rule_id": "Rule 8.4",
                    "description": "A compatible declaration shall be visible when an object or function with external linkage is defined.",
                    "severity": "Required"
                })
                
            # Check for macro parameter lack of parenthesis (Rule 20.7)
            if "#define SQUARE(" in line and "((x) * (x))" not in line:
                violations.append({
                    "file": filepath,
                    "line": idx + 1,
                    "rule_id": "Rule 20.7",
                    "description": "Expressions within macro parameter expansions shall be enclosed in parentheses.",
                    "severity": "Required"
                })
                
        # If the file is empty or has no matches, return a default mock violation
        if not violations and (filename.endswith(".c") or filename.endswith(".cpp")):
            violations.append({
                "file": filepath,
                "line": 5,
                "rule_id": "Rule 9.1",
                "description": "Mock: Variable declared but potentially read before initialization.",
                "severity": "Mandatory"
            })
            
        return violations
