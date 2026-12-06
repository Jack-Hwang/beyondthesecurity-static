"""Bug Finder-style scan runner — dispatches the five domain scanners over
one C/C++ source and merges their findings.

Findings contract (all domains): {"id", "severity", "file", "line",
"message"} where id is an EXACT verifier defects_catalog id.  Dedupe key is
(id, file, line) — two domains firing the same row collapse into one.

Ledger join: `detection_summary()` joins the findings against
verifier.rules.defects_mapping.defects_detection_ledger() so the honest
detection statement is runtime-derived: engine_rte (prover engine kinds),
static_scanned (this runner), planned, other_domain, unclassified.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

from bugfinder_guard.domains import conc_quality_scan, control_scan, cpp_scan, crypto_scan, resource_scan

_SCANNERS = [
    crypto_scan.scan,
    cpp_scan.scan,
    resource_scan.scan,
    control_scan.scan,
    conc_quality_scan.scan,
]


def scan_source(source: str, file: str = "<source>") -> Dict[str, Any]:
    """Run every domain scanner over one source, dedupe findings, return
    the Bug Finder-style result with a runtime-derived coverage join."""
    findings: List[Dict[str, Any]] = []
    seen: set = set()
    for scanner in _SCANNERS:
        for f in scanner(source, file=file):
            key = (f.get("id"), f.get("file"), f.get("line"))
            if key in seen:
                continue
            seen.add(key)
            findings.append(f)
    findings.sort(key=lambda f: (f.get("line", 0), f.get("id", "")))
    return {
        "schema": "bugfinder.scan.v1",
        "file": file,
        "total_findings": len(findings),
        "findings": findings,
        "scanners": len(_SCANNERS),
    }


def scan_file(path: str) -> Dict[str, Any]:
    """scan_source over a file on disk (fail-closed on unreadable)."""
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"not a file: {path}")
    return scan_source(p.read_text(encoding="utf-8", errors="replace"),
                       file=p.name)


def detection_summary(findings: List[Dict[str, Any]] = ()) -> Dict[str, Any]:
    """Join findings (any subset) against the 440-check defects ledger for
    the honest detection statement:
      engine_rte      — detected by the prover abstract engine (22)
      static_scanned  — detected by this runner's pattern scanners
      planned         — judge feasible, listed (2)
      other_domain    — needs a subsystem not present (named, honest)
    Counts are runtime-derived from the ledger, never hand-written."""
    from verifier.rules.defects_mapping import defects_detection_ledger
    ledger = defects_detection_ledger()
    fired_ids = {f["id"] for f in findings}
    rows = []
    for row in ledger["rows"]:
        status = row["status"]
        fired = row["id"] in fired_ids
        if fired:
            status = "static_scanned"
        rows.append({"id": row["id"], "status": status,
                     "domain": row["domain"], "fired": fired})
    by_status: Dict[str, int] = {}
    for r in rows:
        by_status[r["status"]] = by_status.get(r["status"], 0) + 1
    return {"ledger_total": ledger["total"], "rows": rows,
            "by_status": by_status}
