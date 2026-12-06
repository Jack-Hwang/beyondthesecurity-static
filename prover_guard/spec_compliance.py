"""Spec-compliance layer (rounds 9-11): the 8 AUTOSAR/Simulink/embedded
spec-compliance RTE checks implemented as validators and compliance reports
(the same shape Polyspace gives them — compliance dashboards, not value
analyses).

  GLOBAL_SET_AT_INITIALIZATION   spec_source.scan  (C source scanner)
  SIMULINK_DESIGN_MINMAX         spec_source.scan  (annotation presence)
  I2C_SMBUS_COMPLIANCE           spec_source.scan  (return-usage scan)
  AUTOSAR_USE / IMPL / NOIMPL / COMPLIANCE   autosar_report (catalog reports)
  CODE_BEHAVIOR_SPEC_COMPLIANCE  behavior_report.compliance_table (verdict buckets)

With this layer, the matrix's honest end state is:
  implemented 37 (28 engine kinds + IPT + 8 spec checks)
  out_of_scope_interval 5 (EXCP/OOP/CPP/NNT/EXC — need a C++ front; the
  engine is a C engine — permanent, per-check reasons in rte_matrix).
"""
from __future__ import annotations

from typing import Any, Dict, List

from prover_guard import spec_source
from prover_guard import autosar_report
from prover_guard import behavior_report

SPEC_CHECK_IDS = [
    "GLOBAL_SET_AT_INITIALIZATION",
    "SIMULINK_DESIGN_MINMAX",
    "I2C_SMBUS_COMPLIANCE",
    "AUTOSAR_USE",
    "AUTOSAR_IMPL",
    "AUTOSAR_NOIMPL",
    "AUTOSAR_COMPLIANCE",
    "CODE_BEHAVIOR_SPEC_COMPLIANCE",
]


def run_source_checks(source: str) -> Dict[str, Any]:
    """The 3 source-scanner spec checks over one C translation unit."""
    rows = []
    for check_id, fn in (
        ("GLOBAL_SET_AT_INITIALIZATION", spec_source.check_global_set_at_initialization),
        ("SIMULINK_DESIGN_MINMAX", spec_source.check_simulink_design_minmax),
        ("I2C_SMBUS_COMPLIANCE", spec_source.check_i2c_smbus_compliance),
    ):
        res = fn(source)
        res["rte_id"] = check_id
        rows.append(res)
    return {"schema": "prover.spec-source.v1", "rows": rows}


def run_autosar_reports(verdicts: List[Dict[str, Any]],
                        rules: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The 4 AUTOSAR compliance reports over engine verdicts + catalog."""
    from prover_guard.autosar_report import (
        autosar_compliance, autosar_impl, autosar_noimpl, autosar_use)
    impl = autosar_impl(verdicts, rules)
    use = autosar_use(verdicts, rules)
    noimpl = autosar_noimpl(rules, impl.get("mapping_table")
                            or impl.get("covered_kinds") or [])
    comp = autosar_compliance(verdicts, rules)
    return {"schema": "prover.autosar-reports.v1",
            "impl": impl, "use": use, "noimpl": noimpl, "compliance": comp}


def run_behavior_report(verdicts: List[Dict[str, Any]],
                        spec: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """CODE_BEHAVIOR_SPEC_COMPLIANCE over engine verdicts."""
    return behavior_report.compliance_table(verdicts, spec)


def run_all(source: str, verdicts: List[Dict[str, Any]],
            rules: List[Dict[str, Any]],
            behavior_spec: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """The whole spec-compliance layer over one project: source + verdicts
    + AUTOSAR catalog."""
    return {
        "schema": "prover.spec-compliance.v1",
        "checks": SPEC_CHECK_IDS,
        "source": run_source_checks(source),
        "autosar": run_autosar_reports(verdicts, rules),
        "behavior": run_behavior_report(verdicts, behavior_spec),
        "honesty": ("8종 spec compliance는 리포트/검증 계층 — 추상해석 수치가 "
                    "아니며 도구 부재 환경에서도 산출 가능"),
    }
