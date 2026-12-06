"""
Semgrep Runner Wrapper (Tier 1-9).
Runs Semgrep CLI to scan for security vulnerabilities (CWE) and maps findings to MISRA/CWE rules.
"""
import os
import re
import json
import logging
from typing import List, Dict, Any

from config import settings
from common.file_utils import run_command
from common.tool_probe_cache import cached_probe

logger = logging.getLogger("SemgrepRunner")


def _norm_path(p: str) -> str:
    return os.path.normcase(os.path.abspath(str(p or "")))


class SemgrepRunner:
    def __init__(self):
        # Default fallback to "semgrep" if settings doesn't define it
        self.executable = getattr(settings, "SEMGREP_PATH", "semgrep")
        self._batch = None      # normalised path -> JSON text of that file's results (prefetch)

    def check_installed(self) -> bool:
        if not self.executable:
            return False
        if os.path.exists(self.executable):
            return True
        # Short timeout: version probes must never block the pipeline if semgrep
        # is partially installed or the binary hangs at startup.  The probe
        # costs ~5 s and one scan asks ~10 times, so the outcome is cached
        # briefly (common.tool_probe_cache).
        def _probe() -> bool:
            code, _, _ = run_command([self.executable, "--version"], timeout=10)
            return code == 0
        return bool(cached_probe(("semgrep", self.executable, run_command), _probe))

    def _config(self) -> str:
        # Run with auto config or custom rules directory
        rules_dir = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "rules", "semgrep"
        )
        return rules_dir if os.path.isdir(rules_dir) and os.listdir(rules_dir) else "auto"

    def prefetch(self, filepaths: List[str], chunk: int = 20) -> int:
        """One semgrep process per chunk of files instead of one per file (each start
        costs ~10-14 s of rule loading). A chunk with unusable output, or with any
        result that cannot be matched to a requested file, is not cached - those files
        fall back to the per-file run, so findings are never silently dropped.
        Returns the number of files whose result is now cached."""
        self._batch = {}
        if not self.check_installed():
            return 0
        files, seen = [], set()
        for p in filepaths or []:
            n = _norm_path(p)
            if n not in seen and os.path.isfile(p):
                seen.add(n)
                files.append(p)
        if len(files) < 2:
            return 0
        covered = 0
        config = self._config()
        for i in range(0, len(files), chunk):
            part = files[i:i + chunk]
            code, stdout, _err = run_command(
                [self.executable, "scan", "--config", config, "--json"] + part,
                timeout=max(300, 30 * len(part)))
            if not (stdout or "").strip():
                continue
            try:
                data = json.loads(stdout)
            except json.JSONDecodeError:
                continue
            by_path: Dict[str, List[Any]] = {_norm_path(p): [] for p in part}
            unmatched = 0
            for res in data.get("results", []):
                n = _norm_path(res.get("path", ""))
                if n in by_path:
                    by_path[n].append(res)
                else:
                    unmatched += 1
            if unmatched:
                logger.warning("semgrep batch: %d result(s) not matched to a requested "
                               "file - falling back to per-file runs for this chunk", unmatched)
                continue
            for n, results in by_path.items():
                self._batch[n] = json.dumps({"results": results})
            covered += len(part)
        return covered

    def run(self, filepath: str) -> List[Dict[str, Any]]:
        """Runs semgrep on filepath and parses the JSON output."""
        if not self.check_installed():
            logger.warning(f"Semgrep not found. Skipping (no fabricated findings).")
            return []

        if self._batch is not None:
            hit = self._batch.get(_norm_path(filepath))
            if hit is not None:
                return self._parse_json_output(hit, filepath)

        config = self._config()
        
        cmd = [self.executable, "scan", "--config", config, "--json", filepath]
        
        code, stdout, stderr = run_command(cmd)
        if not stdout:
            return []
            
        return self._parse_json_output(stdout, filepath)

    def _parse_json_output(self, output: str, filepath: str) -> List[Dict[str, Any]]:
        violations = []
        try:
            data = json.loads(output)
            results = data.get("results", [])
            for r in results:
                path = r.get("path", "")
                if os.path.basename(path).lower() != os.path.basename(filepath).lower():
                    continue
                    
                start = r.get("start", {})
                line = start.get("line", 1)
                
                extra = r.get("extra", {})
                msg = extra.get("message", "")
                rule_id = r.get("check_id", "semgrep-rule")
                
                # Extract CWE metadata if any
                metadata = extra.get("metadata", {})
                cwe = None
                
                # Check for CWE field in metadata
                cwe_raw = metadata.get("cwe", "")
                if isinstance(cwe_raw, list) and cwe_raw:
                    cwe = cwe_raw[0]
                elif isinstance(cwe_raw, str) and cwe_raw:
                    cwe = cwe_raw
                    
                if cwe:
                    cwe_match = re.match(r'^(CWE-\d+)', cwe.strip())
                    if cwe_match:
                        cwe = cwe_match.group(1)
                
                # Try parsing CWE from the rule ID if metadata doesn't have it
                if not cwe:
                    cwe_match = re.search(r'\b(cwe-\d+)\b', rule_id.lower())
                    if cwe_match:
                        cwe = cwe_match.group(1).upper()

                # Map check to MISRA rule id if rule ID contains it
                mapped_rule_id = self._map_rule_id(rule_id, msg)

                violations.append({
                    "file": filepath,
                    "line": line,
                    "rule_id": mapped_rule_id,
                    "description": msg,
                    "severity": "Required",
                    "cwe": cwe,
                    "engine": "semgrep",
                    "finding_type": "security"
                })
        except Exception as e:
            logger.error(f"Failed to parse Semgrep JSON output: {e}")
            
        return violations

    def _map_rule_id(self, check_id: str, msg: str) -> str:
        # Look for MISRA references in message or check_id
        m = re.search(r'(Rule|Directive|Dir)\s+(\d+\.\d+)', msg, re.IGNORECASE)
        if m:
            return f"{m.group(1).capitalize()} {m.group(2)}"
        m = re.search(r'(Rule|Directive|Dir)\s+(\d+\.\d+)', check_id, re.IGNORECASE)
        if m:
            return f"{m.group(1).capitalize()} {m.group(2)}"
        return check_id
