"""Regression: the four portability/precision check kinds were accepted by the
CFG validator but their judge functions were never imported into
``prover_guard.engine``, so running them raised NameError (found by the e2e
static sweep, ruff F821).  Each kind must now produce a verdict, never crash.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from prover_guard.engine import analyze_program, parse_program

SCHEMA = "prover-cfg-v1"


def _run_single_check(check: dict, setup_ops=None, fname="f") -> dict:
    ops = list(setup_ops or [])
    ops.append(dict(op="check", id="c", **check))
    ops.append({"op": "halt"})
    spec = {
        "schema": SCHEMA, "name": fname,
        "functions": {fname: {
            "params": [], "locals": ["x"], "entry": "B0",
            "blocks": {"B0": {"ops": ops, "succs": []}},
        }},
    }
    res = analyze_program(parse_program(spec))
    return {c["check_id"]: c for c in res["functions"][fname]["checks"]}["c"]


def _assign_const(value):
    return {"op": "assign", "target": "x",
            "value": {"expr": "const", "value": value}}


def test_bitwise_neg_nonnegative_is_green():
    c = _run_single_check({"kind": "bitwise_neg",
                           "expr": {"expr": "var", "name": "x"}},
                          [_assign_const(5)])
    assert c["color"] == "green"
    assert "BITWISE_NEG" in c["evidence"]["internal_ids"]


def test_conv_precision_inside_range_is_green_outside_is_red():
    inside = _run_single_check(
        {"kind": "conv_precision", "bits": 8, "signed": True,
         "expr": {"expr": "var", "name": "x"}}, [_assign_const(100)])
    assert inside["color"] == "green"
    outside = _run_single_check(
        {"kind": "conv_precision", "bits": 8, "signed": True,
         "expr": {"expr": "var", "name": "x"}}, [_assign_const(1000)])
    assert outside["color"] == "red"


def test_float_precision_loss_runs_and_uses_float_state():
    # no float state for the var -> TOP -> not excluded (sound orange)
    c = _run_single_check({"kind": "float_precision_loss",
                           "expr": {"expr": "var", "name": "x"}})
    assert c["color"] in ("orange", "gray", "green", "red")
    small = _run_single_check({"kind": "float_precision_loss",
                               "expr": {"expr": "fconst", "value": 10.0}})
    assert small["color"] == "green"


def test_bool_operation_is_reported_orange():
    c = _run_single_check({"kind": "bool_operation", "var": "flag", "opr": "+"})
    assert c["color"] == "orange"
    assert "INVALID_OPERATION_ON_BOOLEAN" in c["evidence"]["internal_ids"]
