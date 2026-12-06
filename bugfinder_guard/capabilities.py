"""bugfinder_guard capabilities — honest, runtime-derived.

Detection statement for the 440 Bug Finder defect checks:
  engine_rte      22 — judged by the prover_guard abstract engine kinds
  static_scanned  N  — judged by this module's pattern scanners (runtime count)
  planned_value    2 — judge feasible, listed honestly
  other_domain / unclassified — the rest, named by domain
Nothing claims detection the scanners do not perform.
"""
from __future__ import annotations

from typing import Any, Dict


def capability_report() -> Dict[str, Any]:
    from bugfinder_guard.domains import conc_quality_scan, control_scan, cpp_scan, crypto_scan, resource_scan
    from bugfinder_guard.scan import _SCANNERS
    from verifier.rules.defects_mapping import defects_detection_ledger
    ledger = defects_detection_ledger()
    scanned_ids = sum(len(getattr(m, "CATALOG_IDS", ()) or ()) for m in
                      (crypto_scan, cpp_scan, resource_scan, control_scan,
                       conc_quality_scan))
    return {
        "schema": "bts-bugfinder-capabilities-1",
        "guard": "bugfinder_guard",
        "standard": "Polyspace Bug Finder-style defect detection",
        "ledger_total": ledger["total"],
        "by_status": ledger["counts"],
        "by_domain": ledger["by_domain"],
        "scanner_domains": len(_SCANNERS),
        "static_scanned_ids": scanned_ids,
        "honesty": ("engine_rte는 prover 추상엔진 판정, static_scanned는 본 "
                    "스캐너 패턴 판정 — 나머지는 타 도메인/원문 부재로 미분류"),
    }


# alias convention shared with other guards
get_capabilities = capability_report


if __name__ == "__main__":
    import json
    print(json.dumps(capability_report(), ensure_ascii=False, indent=1))
