"""prover_guard AUTOSAR compliance-report tests (round N).

The four AUTOSAR_* spec-compliance reports (IMPL / NOIMPL / USE /
COMPLIANCE) verified against the REAL vendored AUTOSAR C++14 catalog:
every KIND_TO_AUTOSAR rule id must exist in list_rules("autosar"),
synthetic verdicts drive structure + arithmetic checks, empty verdicts
must produce empty reports (no fabricated coverage), and the compliance
percentage is checked against the full-catalog denominator.
Offline, stdlib only.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from common.misra_catalog import list_rules, metadata
from prover_guard.autosar_report import (
    HONESTY_NOTE,
    KIND_TO_AUTOSAR,
    NOIMPL_NOTE,
    autosar_compliance,
    autosar_impl,
    autosar_noimpl,
    autosar_use,
    mapping_table,
)
from prover_guard.rte_matrix import KIND_TO_RTE_ID


# --------------------------------------------------------------------------
# real catalog, loaded once per module
# --------------------------------------------------------------------------

@pytest.fixture(scope="module")
def autosar_rules():
    rules = list_rules("autosar")
    if not rules:
        pytest.skip("AUTOSAR C++14 catalog not available on disk")
    return rules


def _verdict(kind, color):
    return {"kind": kind, "color": color, "location": "test.c:%s" % kind}


# --------------------------------------------------------------------------
# 1-3. catalog + mapping-table integrity
# --------------------------------------------------------------------------

def test_autosar_catalog_loads(autosar_rules):
    md = metadata("autosar")
    assert md.get("standard") == "AUTOSAR C++14"
    assert len(autosar_rules) == md["loaded_rules"] and len(autosar_rules) > 0
    ids = [r["id"] for r in autosar_rules]
    assert len(ids) == len(set(ids)), "catalog rule ids must be unique"
    assert all(r.get("title") for r in autosar_rules[:10])


def test_mapping_rules_exist_in_catalog(autosar_rules):
    """The honesty contract: only real catalog rule ids are referenced."""
    catalog_ids = {r["id"] for r in autosar_rules}
    referenced = {rid for entry in KIND_TO_AUTOSAR.values() for rid in entry["rules"]}
    assert referenced, "mapping table must not be empty"
    missing = referenced - catalog_ids
    assert missing == set(), "KIND_TO_AUTOSAR references non-catalog rules: %s" % sorted(missing)


def test_mapping_kinds_are_engine_kinds_and_annotated():
    """Every mapped kind is a real KIND_TO_RTE_ID key with rules + note."""
    for kind, entry in KIND_TO_AUTOSAR.items():
        assert kind in KIND_TO_RTE_ID, kind
        assert isinstance(entry["rules"], list) and entry["rules"], kind
        note = entry["note"].lower()
        assert any(w in note for w in ("exact", "family", "broader")), \
            "%s: mapping note must state its tightness rationale" % kind
    # deliberate honesty: the unmapped set is non-trivial (small reports ok)
    assert len(KIND_TO_AUTOSAR) < len(KIND_TO_RTE_ID)


# --------------------------------------------------------------------------
# 4-5. AUTOSAR_IMPL
# --------------------------------------------------------------------------

def test_impl_report_counts(autosar_rules):
    verdicts = [
        _verdict("zdv", "red"),
        _verdict("shf", "green"),
        _verdict("obai", "orange"),
    ]
    rep = autosar_impl(verdicts, autosar_rules)
    assert rep["schema"] == "autosar-impl-v1"
    assert rep["implemented_rules"] == ["A5-2-5", "A5-6-1", "M5-8-1"]
    assert rep["covered_kinds"] == ["obai", "shf", "zdv"]
    assert rep["unmapped_kinds"] == []
    assert rep["dropped_rule_ids"] == []
    assert rep["total_catalog"] == len(autosar_rules)
    assert set(rep["implemented_rules"]) <= {r["id"] for r in autosar_rules}


def test_impl_empty_verdicts_is_empty(autosar_rules):
    rep = autosar_impl([], autosar_rules)
    assert rep["implemented_rules"] == []
    assert rep["covered_kinds"] == []
    assert rep["total_catalog"] == len(autosar_rules)
    # a verdict kind with no mapping must never invent rules
    rep2 = autosar_impl([_verdict("no_such_kind", "green")], autosar_rules)
    assert rep2["implemented_rules"] == []
    assert rep2["unmapped_kinds"] == ["no_such_kind"]


# --------------------------------------------------------------------------
# 6-7. AUTOSAR_NOIMPL
# --------------------------------------------------------------------------

def test_noimpl_from_impl_report(autosar_rules):
    impl = autosar_impl([_verdict("zdv", "red")], autosar_rules)
    rep = autosar_noimpl(autosar_rules, impl)
    assert rep["schema"] == "autosar-noimpl-v1"
    assert rep["mapping_source"] == "impl_report"
    assert rep["implemented_rules"] == 1
    assert rep["not_implemented_rules"] == rep["total_catalog"] - 1
    assert rep["total_catalog"] == len(autosar_rules)
    assert "판정 커버하지 않는 룰" in rep["note"]


def test_noimpl_accepts_kind_table_and_id_list(autosar_rules):
    configured = {rid for e in KIND_TO_AUTOSAR.values() for rid in e["rules"]}
    rep_table = autosar_noimpl(autosar_rules, KIND_TO_AUTOSAR)
    assert rep_table["mapping_source"] == "kind_table"
    assert rep_table["implemented_rules"] == len(configured)
    assert rep_table["not_implemented_rules"] == \
        len(autosar_rules) - len(configured)
    rep_ids = autosar_noimpl(autosar_rules, {"A5-6-1", "M5-8-1"})
    assert rep_ids["implemented_rules"] == 2
    assert rep_ids["not_implemented_rules"] == len(autosar_rules) - 2


# --------------------------------------------------------------------------
# 8-11. AUTOSAR_USE
# --------------------------------------------------------------------------

def test_use_green_is_compliant(autosar_rules):
    rep = autosar_use([_verdict("zdv", "green")], autosar_rules)
    assert rep["schema"] == "autosar-use-v1"
    assert rep["compliant_rules"] == ["A5-6-1"]
    assert rep["compliant_count"] == 1
    assert rep["violation_count"] == 0
    assert "A5-6-1" not in rep["violated_rules"]


def test_use_violation_dominates_shared_rule(autosar_rules):
    """A4-7-1 is shared by ovfl (red) and nivl (green): one violation wins."""
    rep = autosar_use([_verdict("ovfl", "red"), _verdict("nivl", "green")],
                      autosar_rules)
    assert "A4-7-1" in rep["violated_rules"]
    assert "A4-7-1" not in rep["compliant_rules"]
    assert set(rep["compliant_rules"]) == {"M5-0-6"}
    assert rep["compliant_count"] == 1 and rep["violation_count"] == 1
    assert sorted(rep["used_rules"]) == sorted(["A4-7-1", "M5-0-6"])


def test_use_gray_is_unproven_neither(autosar_rules):
    rep = autosar_use([_verdict("zdv", "gray")], autosar_rules)
    assert rep["gray_rules"] == ["A5-6-1"]
    assert rep["compliant_count"] == 0 and rep["violation_count"] == 0
    assert rep["used_rules"] == ["A5-6-1"]  # gray still proves coverage


def test_use_empty_verdicts_is_empty(autosar_rules):
    rep = autosar_use([], autosar_rules)
    assert rep["used_rules"] == []
    assert rep["compliant_count"] == 0 and rep["violation_count"] == 0
    assert rep["total_catalog"] == len(autosar_rules)


# --------------------------------------------------------------------------
# 12-13. AUTOSAR_COMPLIANCE
# --------------------------------------------------------------------------

def test_compliance_summary_and_pct(autosar_rules):
    verdicts = [_verdict("zdv", "green"), _verdict("shf", "green")]
    rep = autosar_compliance(verdicts, autosar_rules)
    assert rep["schema"] == "autosar-compliance-v1"
    summary = rep["summary"]
    assert summary["compliant_rules"] == ["A5-6-1", "M5-8-1"]
    assert summary["compliant_count"] == 2
    assert summary["not_implemented_rules"] == len(autosar_rules) - 2
    assert summary["total_catalog"] == len(autosar_rules)
    expected_pct = round(100.0 * 2 / len(autosar_rules), 2)
    assert rep["compliance_pct"] == expected_pct
    # honesty declaration present and self-describing
    assert "KIND_TO_AUTOSAR" in rep["honesty"]
    assert "FULL catalog" in rep["honesty"]
    # all four report kinds stay JSON-serializable on the same input
    for doc in (autosar_impl(verdicts, autosar_rules),
                autosar_noimpl(autosar_rules, rep["summary"]),
                rep):
        json.dumps(doc, ensure_ascii=False)


def test_compliance_empty_is_zero_and_honesty_constants():
    rep = autosar_compliance([], [])
    assert rep["compliance_pct"] == 0.0
    assert rep["summary"]["total_catalog"] == 0
    assert rep["summary"]["not_implemented_rules"] == 0
    # honesty constants carry the declared contract even without a catalog
    assert "NOIMPL 리포트" in NOIMPL_NOTE
    assert "KIND_TO_AUTOSAR" in HONESTY_NOTE
    # mapping_table() is a copy of the declared table (rules + notes)
    table = mapping_table()
    assert table == {k: {"rules": e["rules"], "note": e["note"]}
                     for k, e in KIND_TO_AUTOSAR.items()}
    table["zdv"]["rules"].append("tampered")
    assert "tampered" not in KIND_TO_AUTOSAR["zdv"]["rules"]
