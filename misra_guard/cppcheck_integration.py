"""Cppcheck integration -- subprocess bridge to a locally installed engine.

Resolves the cppcheck binary from ``settings.CPPCHECK_PATH`` or ``PATH``,
runs ``cppcheck --xml-version=2`` over a file/folder/TU list, and parses
the XML findings into the payload shape misra_guard.service consumes.
Findings live in a DEDICATED payload section (never mixed into the MISRA
rule_coverage ledger): the ledger's native/external evidence contract is
separate from this engine's findings.

Honesty contract: this module drives the community cppcheck engine only.
There is no premium addon and none is claimed. The runtime rule catalog is
derived from the installed engine via ``cppcheck --errorlist``; advisory
standards attribution comes from the project's own bindings
(``misra_guard/data/standards_bindings.json``), not from a vendor
knowledge base.  The pure regex-tier supplement (``pure_analyzers``) is a
port-only component and is not part of this community integration.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from config import settings

ENGINE_OVERRIDE = getattr(settings, "CPPCHECK_PATH", None)


def _cpp_std(target_standard: str) -> str:
    """Product target_standard -> cppcheck --std value.

    Anything C++-ish (misra_cpp / autosar / c++*) scans as c++17,
    everything else as c11.
    """
    t = (target_standard or "").lower()
    if "cpp" in t or "++" in t or "autosar" in t:
        return "c++17"
    return "c11"


def _resolve_engine() -> Optional[str]:
    if ENGINE_OVERRIDE and os.path.isfile(ENGINE_OVERRIDE):
        return ENGINE_OVERRIDE
    return shutil.which("cppcheck")


def engine_available() -> bool:
    return _resolve_engine() is not None


# historical alias (the engine used to be a bundled binary)
def port_available() -> bool:
    return engine_available()


def version() -> Optional[str]:
    engine = _resolve_engine()
    if not engine:
        return None
    try:
        out = subprocess.run([engine, "--version"], capture_output=True,
                             timeout=30)
        line = (out.stdout or out.stderr).decode("utf-8", "replace").strip()
        return line.splitlines()[0] if line else None
    except Exception:
        return None


def license_status() -> Dict[str, Any]:
    """Honest engine/license state (no addon is claimed, ever)."""
    return {
        "licensed": False,
        "license_file": None,
        "core_rules_active": engine_available(),
        "premium_addon": "not_applicable: community cppcheck engine",
        "licensing_basis": ("upstream cppcheck is GPL-3.0; this integration "
                            "runs the locally installed engine binary"),
    }


def catalog() -> Dict[str, Any]:
    """Rule catalog derived at runtime from the installed engine."""
    engine = _resolve_engine()
    if not engine:
        return {"available": False,
                "note": "cppcheck not found (set CPPCHECK_PATH or install on PATH)"}
    try:
        proc = subprocess.run([engine, "--errorlist", "--xml"],
                              capture_output=True, timeout=120)
        root = ET.fromstring(proc.stdout.decode("utf-8", "replace"))
    except Exception as exc:
        return {"available": False, "error": str(exc)[:200]}
    by_sev: Dict[str, int] = {}
    cwe_mapped = 0
    total = 0
    for err in root.iter("error"):
        total += 1
        sev = err.get("severity", "?")
        by_sev[sev] = by_sev.get(sev, 0) + 1
        cwe = err.get("cwe") or ""
        if cwe and cwe not in ("0",):
            cwe_mapped += 1
    return {
        "available": True,
        "total_rules": total,
        "by_severity": by_sev,
        "cwe_mapped_rules": cwe_mapped,
        "note": "runtime-derived from `cppcheck --errorlist`",
    }


def integration_status() -> Dict[str, Any]:
    """One status document for engine_health / API / reports."""
    ok = engine_available()
    return {
        "engine": "cppcheck",
        "available": ok,
        "version": version() if ok else None,
        "engine_path": _resolve_engine() if ok else None,
        "license": license_status(),
        "catalog": catalog(),
        "note": ("subprocess bridge to the locally installed cppcheck; "
                 "findings are reported in the dedicated 'cppcheck' payload "
                 "section, separate from the native MISRA rule ledger"),
    }


@dataclass
class CppcheckAnalysis:
    findings: List[Dict[str, Any]] = field(default_factory=list)
    summary: Dict[str, Any] = field(default_factory=dict)
    compliance: Dict[str, Any] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    elapsed_seconds: float = 0.0

    def to_payload(self) -> Dict[str, Any]:
        return {
            "engine": integration_status(),
            "summary": self.summary,
            "findings": self.findings,
            "standards_compliance": self.compliance,
            "errors": self.errors,
            "elapsed_seconds": round(self.elapsed_seconds, 2),
        }


def _parse_xml_v2(text: str) -> List[Dict[str, Any]]:
    """Parse ``cppcheck --xml-version=2`` stdout into finding dicts."""
    root = ET.fromstring(text)
    findings: List[Dict[str, Any]] = []
    for err in root.iter("error"):
        loc = err.find("location")
        cwe = err.get("cwe") or None
        if cwe in ("", "0"):
            cwe = None
        findings.append({
            "rule_id": err.get("id", ""),
            "severity": err.get("severity", ""),
            "msg": err.get("msg", ""),
            "cwe": cwe,
            "inconclusive": err.get("inconclusive") == "true",
            "file": loc.get("file") if loc is not None else None,
            "line": int(loc.get("line", "0") or 0) if loc is not None else 0,
        })
    return findings


def analyze(target, std: str = "c11",
            standards: Optional[List[str]] = None,
            inconclusive: bool = False,
            libraries: Optional[List[str]] = None,
            platform: Optional[str] = None,
            timeout: float = 600.0) -> CppcheckAnalysis:
    """Scan one file/folder/list with the installed cppcheck engine."""
    import time as _time

    out = CppcheckAnalysis()
    engine = _resolve_engine()
    if not engine:
        out.errors.append("SETUP_REQUIRED: cppcheck engine not found "
                          "(set settings.CPPCHECK_PATH or install cppcheck "
                          "on PATH)")
        return out
    argv = [engine, f"--std={_cpp_std(std)}", "--xml-version=2",
            "--enable=warning,style,performance,portability", "--quiet"]
    if inconclusive:
        argv.append("--inconclusive")
    if platform:
        argv.append(f"--platform={platform}")
    for lib in (libraries or []):
        argv.append(f"--library={lib}")
    targets = target if isinstance(target, (list, tuple)) else [target]
    argv.extend(str(t) for t in targets)

    started = _time.time()
    try:
        proc = subprocess.run(argv, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        out.errors.append(f"cppcheck timed out after {timeout:.0f}s")
        return out
    out.elapsed_seconds = _time.time() - started
    # cppcheck prints the XML report on STDERR (progress text goes to stdout)
    out.findings = _parse_xml_v2(proc.stderr.decode("utf-8", "replace"))
    stderr_tail = proc.stderr.decode("utf-8", "replace").strip()
    if proc.returncode != 0 and not out.findings:
        out.errors.append(stderr_tail[:500] or
                          f"cppcheck exited with {proc.returncode}")

    by_sev: Dict[str, int] = {}
    for f in out.findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
    out.summary = {
        "total_findings": len(out.findings),
        "by_severity": by_sev,
        "files_checked": len({f["file"] for f in out.findings if f["file"]}),
        "engine_version": version() or "cppcheck",
        "license": license_status(),
    }
    out.compliance = {
        "note": ("standards attribution is served from the project's own "
                 "bindings (misra_guard/data/standards_bindings.json); no "
                 "vendor knowledge base is bundled"),
    }
    return out


def analyze_files(files: List[str], std: str = "c11",
                  standards: Optional[List[str]] = None,
                  libraries: Optional[List[str]] = None,
                  platform: Optional[str] = None,
                  inconclusive: bool = False) -> CppcheckAnalysis:
    """Scan an explicit file list (the product's loaded TU inventory)."""
    if not files:
        out = CppcheckAnalysis()
        out.errors.append("no source files loaded")
        return out
    return analyze([str(f) for f in files], std=std, standards=standards,
                   libraries=libraries, platform=platform,
                   inconclusive=inconclusive)


__all__ = ["engine_available", "port_available", "version",
           "license_status", "catalog", "integration_status",
           "CppcheckAnalysis", "analyze", "analyze_files"]
