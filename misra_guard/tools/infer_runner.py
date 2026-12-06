"""
Infer Runner Wrapper (Tier 1-9).
Runs Facebook Infer static analyzer on source files and parses the report.json output.
"""
import os
import re
import json
import logging
import shutil
from typing import List, Dict, Any

from config import settings
from common.file_utils import run_command

logger = logging.getLogger("InferRunner")


class InferRunner:
    def __init__(self):
        self.executable = getattr(settings, "INFER_PATH", "infer")

    def check_installed(self) -> bool:
        if not self.executable:
            return False
        if os.path.exists(self.executable):
            return True
        # Short timeout: version probes must never stall the pipeline.
        code, _, _ = run_command([self.executable, "--version"], timeout=10)
        return code == 0

    def run(self, filepath: str) -> List[Dict[str, Any]]:
        """
        Runs infer on filepath and parses the generated infer-out/report.json.
        """
        if not self.check_installed():
            logger.warning("Infer not found. Skipping (no fabricated findings).")
            return []

        # Run compilation wrapper for infer
        # Command: infer run -- clang -c <filepath>
        # We output to a temp infer-out folder to avoid conflicts
        out_dir = os.path.join(
            os.path.dirname(filepath),
            f"infer-out-{os.path.basename(filepath)}"
        )
        if os.path.exists(out_dir):
            shutil.rmtree(out_dir)
            
        cmd = [self.executable, "run", "-o", out_dir, "--", "clang", "-c", filepath]
        
        try:
            code, stdout, stderr = run_command(cmd)
            report_path = os.path.join(out_dir, "report.json")
            if not os.path.exists(report_path):
                return []
                
            return self._parse_report_json(report_path, filepath)
        except Exception as e:
            logger.error(f"Infer execution failed: {e}")
            return []
        finally:
            # Clean up the output directory
            if os.path.exists(out_dir):
                try:
                    shutil.rmtree(out_dir)
                except Exception:
                    pass

    def _parse_report_json(self, report_path: str, filepath: str) -> List[Dict[str, Any]]:
        violations = []
        try:
            with open(report_path, "r", encoding="utf-8") as f:
                data = json.load(f)
                
            # Mapping Infer bug types to CWE
            bug_cwe_map = {
                "NULL_DEREFERENCE": "CWE-476",
                "RESOURCE_LEAK": "CWE-775",
                "MEMORY_LEAK": "CWE-401",
                "USE_AFTER_FREE": "CWE-416",
                "BUFFER_OVERRUN_L1": "CWE-120",
                "BUFFER_OVERRUN_L2": "CWE-120",
                "BUFFER_OVERRUN_L3": "CWE-120",
                "DIVIDE_BY_ZERO": "CWE-369",
            }
            
            for item in data:
                file_rel = item.get("file", "")
                if os.path.basename(file_rel).lower() != os.path.basename(filepath).lower():
                    continue
                    
                line = item.get("line", 1)
                bug_type = item.get("bug_type", "INFER_BUG")
                qualifier = item.get("qualifier", "")
                
                cwe = bug_cwe_map.get(bug_type, "CWE-699") # general C/C++ weakness category fallback

                violations.append({
                    "file": filepath,
                    "line": line,
                    "rule_id": bug_type,
                    "description": qualifier,
                    "severity": "Required",
                    "cwe": cwe,
                    "engine": "infer",
                    "finding_type": "security"
                })
        except Exception as e:
            logger.error(f"Failed to parse Infer report.json: {e}")
            
        return violations
