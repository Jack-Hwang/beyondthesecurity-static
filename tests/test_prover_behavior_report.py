"""Round-11 prover_guard tests: the CODE_BEHAVIOR_SPEC_COMPLIANCE report
(prover_guard.behavior_report) and the IPT matrix surgery (rte_matrix).

The surgery part pins the integration fix: judge_ptr_type (verdict.py) has
judged IPT since the pointer-lite round, but KIND_TO_RTE_ID was missing the
"ipt" mapping, so coverage() mis-filed IPT as out_of_scope_interval.  These
tests pin the post-surgery truth: implemented 29, out_of_scope_interval 5,
IPT classified as implemented.  Offline, stdlib only.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from prover_guard.behavior_report import (
    CHECK_ID,
    HONESTY,
    compliance_table,
    summary_table,
)
from prover_guard.rte_matrix import (
    KIND_TO_RTE_ID,
    _OUT_OF_SCOPE_INTERVAL,
    coverage,
)
from prover_guard.verdict import judge_ptr_type


def v(kind, color, location):
    return {"kind": kind, "color": color, "location": location}


# --------------------------------------------------------------------------
# compliance_table: bucket aggregation
# --------------------------------------------------------------------------

def test_buckets_aggregate_all_four_colors():
    verdicts = [
        v("ovfl", "red", "a.c:1"),
        v("zdv", "orange", "a.c:2"),
        v("niv", "green", "a.c:3"),
        v("obai", "green", "a.c:4"),
        v("unfl", "gray", "a.c:5"),
    ]
    t = compliance_table(verdicts)
    assert t["check_id"] == CHECK_ID == "CODE_BEHAVIOR_SPEC_COMPLIANCE"
    assert t["honesty"] == HONESTY
    assert t["buckets"] == {"red": 1, "orange": 1, "green": 2, "gray": 1}


def test_no_spec_is_overall_summary():
    verdicts = [v("ovfl", "red", "a.c:1"), v("zdv", "green", "a.c:2")]
    t = compliance_table(verdicts, None)
    assert t["spec_declared"] is False
    assert t["violations"] == []            # nothing declared -> nothing to breach
    assert t["compliance_pct"] is None      # no spec: a pct would be fabricated
    assert t["buckets"] == {"red": 1, "orange": 0, "green": 1, "gray": 0}


def test_spec_violation_filter_keys_exact():
    spec = {"ovfl": {"required": True, "max_color": "green"},
            "zdv": {"required": True, "max_color": "green"}}
    verdicts = [
        v("ovfl", "red", "a.c:1"),
        v("zdv", "orange", "a.c:2"),
        v("niv", "green", "a.c:3"),
        v("obai", "gray", "a.c:4"),
        v("unfl", "orange", "a.c:5"),        # kind not in spec: unregulated
    ]
    t = compliance_table(verdicts, spec)
    assert t["spec_declared"] is True
    assert t["violations"] == [
        {"kind": "ovfl", "location": "a.c:1", "color": "red"},
        {"kind": "zdv", "location": "a.c:2", "color": "orange"},
    ]
    assert set(t["violations"][0]) == {"kind", "location", "color"}


def test_spec_ceiling_orange_lets_orange_pass():
    spec = {"ovfl": {"required": True, "max_color": "orange"}}
    t = compliance_table([v("ovfl", "orange", "a.c:1"),
                          v("ovfl", "red", "a.c:2"),
                          v("ovfl", "green", "a.c:3")], spec)
    assert t["violations"] == [{"kind": "ovfl", "location": "a.c:2", "color": "red"}]


def test_compliance_pct_calculation():
    spec = {"ovfl": {"required": True, "max_color": "green"}}
    all_ok = compliance_table([v("ovfl", "green", "a.c:1"),
                               v("zdv", "green", "a.c:2"),
                               v("niv", "gray", "a.c:3")], spec)
    assert all_ok["compliance_pct"] == 100.0
    one_bad = compliance_table([v("ovfl", "green", "a.c:1"),
                                v("ovfl", "red", "a.c:2"),
                                v("ovfl", "orange", "a.c:3")], spec)
    # red AND orange both exceed the green ceiling (honesty: both are
    # spec-violation candidates); only the green verdict complies
    assert len(one_bad["violations"]) == 2
    assert one_bad["compliance_pct"] == 33.3


def test_empty_verdicts_honest_zero_state():
    spec = {"ovfl": {"required": True, "max_color": "green"}}
    t = compliance_table([], spec)
    assert t["buckets"] == {"red": 0, "orange": 0, "green": 0, "gray": 0}
    assert t["violations"] == []
    assert t["compliance_pct"] is None       # nothing checked, no honest pct
    assert t["spec_declared"] is True


def test_advisory_required_false_never_violates():
    spec = {"ovfl": {"required": False, "max_color": "green"},
            "zdv": {"required": True, "max_color": "green"}}
    t = compliance_table([v("ovfl", "red", "a.c:1"), v("zdv", "red", "a.c:2")], spec)
    assert t["violations"] == [{"kind": "zdv", "location": "a.c:2", "color": "red"}]


def test_unknown_color_rejected_not_fabricated():
    with pytest.raises(ValueError):
        compliance_table([v("ovfl", "blue", "a.c:1")])


# --------------------------------------------------------------------------
# summary_table: multi-file aggregation
# --------------------------------------------------------------------------

def test_summary_table_merges_per_file_tables():
    spec = {"ovfl": {"required": True, "max_color": "green"}}
    f1 = compliance_table([v("ovfl", "red", "a.c:1"), v("zdv", "green", "a.c:2")], spec)
    f2 = compliance_table([v("ovfl", "orange", "b.c:1"), v("niv", "green", "b.c:2")], spec)
    s = summary_table([f1, f2])
    assert s["check_id"] == CHECK_ID
    assert s["spec_declared"] is True
    assert s["buckets"] == {"red": 1, "orange": 1, "green": 2, "gray": 0}
    assert s["violations"] == [
        {"kind": "ovfl", "location": "a.c:1", "color": "red"},
        {"kind": "ovfl", "location": "b.c:1", "color": "orange"},
    ]
    assert s["compliance_pct"] == 50.0       # 2 of 4 merged verdicts within ceiling


def test_summary_table_from_raw_verdict_rows():
    rows = [v("ovfl", "red", "a.c:1"), v("zdv", "gray", "b.c:9")]
    s = summary_table(rows)
    assert s["spec_declared"] is False
    assert s["violations"] == []
    assert s["compliance_pct"] is None
    assert s["buckets"] == {"red": 1, "orange": 0, "green": 0, "gray": 1}


# --------------------------------------------------------------------------
# IPT matrix surgery (round 8 integration miss, fixed round 11)
# --------------------------------------------------------------------------

def test_ipt_mapped_and_no_longer_out_of_scope():
    assert KIND_TO_RTE_ID["ipt"] == "IPT"
    assert "IPT" not in _OUT_OF_SCOPE_INTERVAL
    # round 12: the 5 former out-of-scope ids are implemented via
    # cpp_checks lightweight scanners - OOS set is empty by design
    assert _OUT_OF_SCOPE_INTERVAL == set()


def test_ipt_matrix_counts_post_surgery():
    m = coverage()
    assert m["ok"] is True and m["total"] == 42
    assert m["counts"]["implemented"] == 42   # 28 engine + IPT + 8 spec + 5 cpp scanner
    assert m["counts"]["out_of_scope_interval"] == 0   # all implemented (round 12 cpp scanners)
    assert m["counts"]["spec_compliance"] == 0   # spec layer implemented (rounds 9-11)
    ipt = next(r for r in m["rows"] if r["id"] == "IPT")
    assert ipt["status"] == "implemented"


def test_ipt_judgments_flow_through_report():
    """End-to-end: judge_ptr_type's real IPT colors must surface in the
    compliance report under the kind the matrix now maps."""
    judgments = [
        judge_ptr_type(("p", "int *", None), ("q", "int *", None), None),   # green
        judge_ptr_type(("p", "int *", None), ("q", "char *", None), None),  # red
        judge_ptr_type(None, ("q", "char *", None), None),                  # orange
    ]
    verdicts = [v("ipt", j.color, f"link.c:{i + 1}")
                for i, j in enumerate(judgments)]
    assert [j.color for j in judgments] == ["green", "red", "orange"]
    spec = {"ipt": {"required": True, "max_color": "green"}}
    t = compliance_table(verdicts, spec)
    assert t["buckets"] == {"red": 1, "orange": 1, "green": 1, "gray": 0}
    assert t["violations"] == [
        {"kind": "ipt", "location": "link.c:2", "color": "red"},
        {"kind": "ipt", "location": "link.c:3", "color": "orange"},
    ]
    assert t["compliance_pct"] == 33.3
