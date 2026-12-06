from misra_guard.rule_coverage import build_rule_coverage
from misra_guard.tools.cpp_standards import native_rule_ids as cpp_native_ids
from misra_guard.tools.misra_c_2012 import native_rule_ids as c_native_ids


def test_native_detector_inventories_include_concrete_rules():
    assert "Rule 20.4" in c_native_ids()
    assert "Rule 8.2.5" in cpp_native_ids()


def test_rule_coverage_never_calls_automation_gaps_compliant():
    # v2: an engine status string alone is not execution evidence — claimed
    # rules without detector run records stay not_run and are never counted
    # as checked or compliant.
    status_only = build_rule_coverage("misra_cpp", {
        "cpp-standards": {"status": "ok"},
        "std-lexical": {"status": "ok"},
        "ast-lite": {"status": "ok"},
        "structural": {"status": "ok"},
        "misra-cpp-semantic": {"status": "ok"},
        "clang-tidy": {"status": "unavailable"},
        "clang-sa": {"status": "unavailable"},
    }, [])
    assert status_only["total_rules"] >= 170
    assert status_only["counts"]["not_run"] > 0
    assert status_only["counts"]["checked_no_violation"] == 0
    assert status_only["counts"]["non_compliant"] == 0
    assert status_only["execution_complete"] is False
    assert status_only["zero_findings_is_evidence"] is False
    assert not any(row["compliance_evidence"]
                   for row in status_only["rows"])
    assert not any(row["status"] == "compliant" for row in status_only["rows"])

    # With real detector run records the claimed rules are checked; the
    # unavailable external tools are surfaced as missing engines and keep the
    # zero-findings gate off (0 findings is still not full-scope evidence).
    tus = ["TU_A.cpp", "TU_B.cpp"]
    executed = build_rule_coverage("misra_cpp", {
        "cpp-standards": {"status": "ok", "processed_files": tus},
        "std-lexical": {"status": "ok", "processed_files": tus},
        "ast-lite": {"status": "ok", "processed_files": tus},
        "structural": {"status": "ok", "processed_files": tus},
        "misra-cpp-semantic": {"status": "ok", "processed_files": tus},
        "clang-tidy": {"status": "unavailable"},
        "clang-sa": {"status": "unavailable"},
    }, [])
    assert executed["counts"]["checked_no_violation"] > 0
    assert executed["counts"]["not_run"] == 0
    assert "clang-tidy" in {
        e["engine"] for e in executed["limitations"]["missing_engines"]}
    assert executed["zero_findings_is_evidence"] is False


def test_finding_marks_rule_non_compliant_not_merely_checked():
    report = build_rule_coverage("misra_c2025", {
        "misra-c-2012": {"status": "ok"},
    }, [{"standard": "MISRA C:2012", "rule_id": "Rule 20.4"}])
    row = next(row for row in report["rows"] if row["rule_id"] == "Rule 20.4")
    assert row["status"] == "non_compliant"

