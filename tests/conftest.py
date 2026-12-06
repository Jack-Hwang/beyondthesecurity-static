"""Bootstrap the repo root onto sys.path and gate optional-data tests.

Tests that exercise official-standard rule catalogs (MISRA / AUTOSAR / CERT
official wording) skip honestly here: this public bundle ships only the
clean-room catalogs (defects / RTE / metrics / authored custom rules).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _catalog_has(name: str) -> bool:
    try:
        doc = json.loads((ROOT / "verifier" / "data" / "catalogs.json")
                         .read_text(encoding="utf-8"))
        return name in doc
    except Exception:
        return False


# test name -> catalog the test exercises
_CATALOG_GATED = {
    "test_finding_marks_rule_non_compliant_not_merely_checked":
        "misra_c_2012_catalog",
    "test_rule_coverage_never_calls_automation_gaps_compliant":
        "misra_c_2012_catalog",
}


@pytest.fixture(autouse=True)
def _gate_official_catalog_tests(request):
    name = request.node.name.split("[")[0]
    need = _CATALOG_GATED.get(name)
    if need and not _catalog_has(need):
        pytest.skip(f"official-standard catalog '{need}' is not redistributed")
