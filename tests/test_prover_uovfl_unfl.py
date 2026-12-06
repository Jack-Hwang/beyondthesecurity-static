"""RTE engine extension tests: UOVFL (unsigned overflow) and UNFL (float
underflow) check kinds, judged through the real abstract engine.

Golden expectations per the honesty contract:
  red   - violation proven on every reaching path (point interval outside
          the unsigned type bounds / a point subnormal result);
  green - provably safe (range inclusion holds / normal magnitude);
  orange - possible but not proven (interval crosses the bound; unconstrained
          float).
Plus: internal_ids carry the RTE identity checks (the original catalog maps
UOVFL/UNFL to NO internal variants - they are judged directly), and the
existing 4-color evidence pipeline (validate_verdicts) accepts them.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from prover_guard.checks.ids import RTE_IDENTITY_CHECKS
from prover_guard.engine import analyze_program, parse_program
from prover_guard.verdict import validate_verdicts

SCHEMA = "prover-cfg-v1"


def _run(spec: dict) -> dict:
    return analyze_program(parse_program(spec))


def _checks(result: dict, fname: str) -> dict:
    return {c["check_id"]: c for c in result["functions"][fname]["checks"]}


# ------------------------------------------------------------------- uovfl

def test_uovfl_red_point_outside_uint16():
    spec = {
        "schema": SCHEMA, "name": "uovfl_red",
        "functions": {"uovfl_red": {
            "params": [], "locals": ["x", "y"], "entry": "B0",
            "blocks": {"B0": {
                "ops": [
                    {"op": "assign", "target": "x",
                     "value": {"expr": "const", "value": 60000}},
                    {"op": "assign", "target": "y",
                     "value": {"expr": "binop", "opr": "+",
                               "left": {"expr": "var", "name": "x"},
                               "right": {"expr": "const", "value": 10000}}},
                    {"op": "check", "id": "u", "kind": "uovfl",
                     "expr": {"expr": "var", "name": "y"}, "bits": 16},
                    {"op": "halt"},
                ], "succs": []}}},
        }}
    c = _checks(_run(spec), "uovfl_red")["u"]
    assert c["color"] == "red"
    assert c["evidence"]["internal_ids"] == ["UOVFL"]


def test_uovfl_green_point_inside_uint32():
    spec = {
        "schema": SCHEMA, "name": "uovfl_green",
        "functions": {"uovfl_green": {
            "params": [], "locals": ["x", "y"], "entry": "B0",
            "blocks": {"B0": {
                "ops": [
                    {"op": "assign", "target": "x",
                     "value": {"expr": "const", "value": 1000}},
                    {"op": "assign", "target": "y",
                     "value": {"expr": "binop", "opr": "+",
                               "left": {"expr": "var", "name": "x"},
                               "right": {"expr": "var", "name": "x"}}},
                    {"op": "check", "id": "u", "kind": "uovfl",
                     "expr": {"expr": "var", "name": "y"}, "bits": 32},
                    {"op": "halt"},
                ], "succs": []}}},
        }}
    c = _checks(_run(spec), "uovfl_green")["u"]
    assert c["color"] == "green"


def test_uovfl_orange_interval_crosses_bound():
    # NOTE (honest limitation, backlog): assume-based refinement of a cmp on a
    # param currently drives the abstract state to bottom (gray) - the same
    # happens for the pre-existing check kinds, so the orange case here uses
    # the unconstrained param range instead.  The assume quirk is an engine
    # backlog item, NOT a UOVFL judge issue.
    spec = {
        "schema": SCHEMA, "name": "uovfl_orange",
        "functions": {"uovfl_orange": {
            "params": ["x"], "locals": ["y"], "entry": "B0",
            "blocks": {"B0": {
                "ops": [
                    {"op": "assign", "target": "y",
                     "value": {"expr": "binop", "opr": "+",
                               "left": {"expr": "var", "name": "x"},
                               "right": {"expr": "const", "value": 100}}},
                    {"op": "check", "id": "u", "kind": "uovfl",
                     "expr": {"expr": "var", "name": "y"}, "bits": 32},
                    {"op": "halt"},
                ], "succs": []}}},
        }}
    c = _checks(_run(spec), "uovfl_orange")["u"]
    assert c["color"] == "orange"


def test_uovfl_orange_via_assume_range():
    """Assume-based range narrowing now survives the final judging fold
    (regression for the dcons threshold sign fix: two assumes no longer
    collapse the state to gray)."""
    spec = {
        "schema": SCHEMA, "name": "uovfl_assume",
        "functions": {"uovfl_assume": {
            "params": ["x"], "locals": ["y"], "entry": "B0",
            "blocks": {"B0": {
                "ops": [
                    {"op": "assume",
                     "cond": {"expr": "cmp",
                              "left": {"expr": "var", "name": "x"}, "opr": ">=",
                              "right": {"expr": "const", "value": 4000000000}},
                     "branch": "true"},
                    {"op": "assume",
                     "cond": {"expr": "cmp",
                              "left": {"expr": "var", "name": "x"}, "opr": "<=",
                              "right": {"expr": "const", "value": 4300000000}},
                     "branch": "true"},
                    {"op": "assign", "target": "y",
                     "value": {"expr": "binop", "opr": "+",
                               "left": {"expr": "var", "name": "x"},
                               "right": {"expr": "const", "value": 100}}},
                    {"op": "check", "id": "u", "kind": "uovfl",
                     "expr": {"expr": "var", "name": "y"}, "bits": 32},
                    {"op": "halt"},
                ], "succs": []}}},
        }}
    c = _checks(_run(spec), "uovfl_assume")["u"]
    assert c["color"] == "orange"


# -------------------------------------------------------------------- unfl

def test_unfl_red_point_subnormal():
    spec = {
        "schema": SCHEMA, "name": "unfl_red",
        "functions": {"unfl_red": {
            "params": [], "locals": ["r"], "entry": "B0",
            "kinds": {"r": "float"},
            "blocks": {"B0": {
                "ops": [
                    {"op": "check", "id": "u", "kind": "unfl",
                     "expr": {"expr": "fbinop", "opr": "*",
                              "left": {"expr": "fconst", "value": 1e-20},
                              "right": {"expr": "fconst", "value": 1e-20}}},
                    {"op": "halt"},
                ], "succs": []}}},
        }}
    c = _checks(_run(spec), "unfl_red")["u"]
    assert c["color"] == "red"
    assert c["evidence"]["internal_ids"] == ["UNFL"]


def test_unfl_green_normal_magnitude():
    spec = {
        "schema": SCHEMA, "name": "unfl_green",
        "functions": {"unfl_green": {
            "params": [], "locals": ["r"], "entry": "B0",
            "kinds": {"r": "float"},
            "blocks": {"B0": {
                "ops": [
                    {"op": "check", "id": "u", "kind": "unfl",
                     "expr": {"expr": "fbinop", "opr": "*",
                              "left": {"expr": "fconst", "value": 1e20},
                              "right": {"expr": "fconst", "value": 1e-20}}},
                    {"op": "halt"},
                ], "succs": []}}},
        }}
    c = _checks(_run(spec), "unfl_green")["u"]
    assert c["color"] == "green"


def test_unfl_green_exact_zero():
    spec = {
        "schema": SCHEMA, "name": "unfl_zero",
        "functions": {"unfl_zero": {
            "params": [], "locals": [], "entry": "B0",
            "blocks": {"B0": {
                "ops": [
                    {"op": "check", "id": "u", "kind": "unfl",
                     "expr": {"expr": "fbinop", "opr": "*",
                              "left": {"expr": "fconst", "value": 0.0},
                              "right": {"expr": "fconst", "value": 1e-20}}},
                    {"op": "halt"},
                ], "succs": []}}},
        }}
    c = _checks(_run(spec), "unfl_zero")["u"]
    assert c["color"] == "green"


def test_unfl_orange_unconstrained_float():
    spec = {
        "schema": SCHEMA, "name": "unfl_top",
        "functions": {"unfl_top": {
            "params": [], "locals": [], "entry": "B0",
            "blocks": {"B0": {
                "ops": [
                    {"op": "check", "id": "u", "kind": "unfl",
                     "expr": {"expr": "ftop"}},
                    {"op": "halt"},
                ], "succs": []}}},
        }}
    c = _checks(_run(spec), "unfl_top")["u"]
    assert c["color"] == "orange"


# -------------------------------------------------- identity checks + gates

def test_rte_identity_checks_declared():
    assert RTE_IDENTITY_CHECKS["UOVFL"] == ("UOVFL",)
    assert RTE_IDENTITY_CHECKS["UNFL"] == ("UNFL",)


def test_extended_verdicts_pass_validation_gates():
    spec = {
        "schema": SCHEMA, "name": "uovfl_red",
        "functions": {"uovfl_red": {
            "params": [], "locals": ["x", "y"], "entry": "B0",
            "blocks": {"B0": {
                "ops": [
                    {"op": "assign", "target": "x",
                     "value": {"expr": "const", "value": 60000}},
                    {"op": "assign", "target": "y",
                     "value": {"expr": "binop", "opr": "+",
                               "left": {"expr": "var", "name": "x"},
                               "right": {"expr": "const", "value": 10000}}},
                    {"op": "check", "id": "u", "kind": "uovfl",
                     "expr": {"expr": "var", "name": "y"}, "bits": 16},
                    {"op": "halt"},
                ], "succs": []}}},
        }}
    result = _run(spec)
    from prover_guard.verdict import CheckVerdict, validate_verdicts as _vv
    verdicts = []
    for fres in result["functions"].values():
        for chk in fres["checks"]:
            verdicts.append(CheckVerdict(chk["check_id"], chk["kind"],
                                         "uovfl_red", chk["color"],
                                         chk["reason"], chk.get("evidence") or {}))
    problems = _vv(verdicts)
    assert problems == []


# ---------------------------------------------------------------- subnormal

def test_subnormal_red_point():
    spec = {
        "schema": SCHEMA, "name": "sub_red",
        "functions": {"sub_red": {
            "params": [], "locals": [], "entry": "B0",
            "blocks": {"B0": {
                "ops": [
                    {"op": "check", "id": "s", "kind": "subnormal",
                     "expr": {"expr": "fbinop", "opr": "*",
                              "left": {"expr": "fconst", "value": 1e-20},
                              "right": {"expr": "fconst", "value": 1e-20}}},
                    {"op": "halt"},
                ], "succs": []}}},
        }}
    c = _checks(_run(spec), "sub_red")["s"]
    assert c["color"] == "red"
    assert c["evidence"]["internal_ids"] == ["SUBNORMAL"]


def test_subnormal_green_normal_range():
    spec = {
        "schema": SCHEMA, "name": "sub_green",
        "functions": {"sub_green": {
            "params": [], "locals": [], "entry": "B0",
            "blocks": {"B0": {
                "ops": [
                    {"op": "check", "id": "s", "kind": "subnormal",
                     "expr": {"expr": "fbinop", "opr": "*",
                              "left": {"expr": "fconst", "value": 1e20},
                              "right": {"expr": "fconst", "value": 1e-20}}},
                    {"op": "halt"},
                ], "succs": []}}},
        }}
    assert _checks(_run(spec), "sub_green")["s"]["color"] == "green"


def test_subnormal_green_exact_zero():
    spec = {
        "schema": SCHEMA, "name": "sub_zero",
        "functions": {"sub_zero": {
            "params": [], "locals": [], "entry": "B0",
            "blocks": {"B0": {
                "ops": [
                    {"op": "check", "id": "s", "kind": "subnormal",
                     "expr": {"expr": "fbinop", "opr": "*",
                              "left": {"expr": "fconst", "value": 0.0},
                              "right": {"expr": "fconst", "value": 1e-30}}},
                    {"op": "halt"},
                ], "succs": []}}},
        }}
    assert _checks(_run(spec), "sub_zero")["s"]["color"] == "green"


# -------------------------------------------------- shf / pow / nivl / unr

def test_shf_green_point_shift():
    spec = {
        "schema": SCHEMA, "name": "shf_green",
        "functions": {"shf_green": {
            "params": [], "locals": ["x", "y"], "entry": "B0",
            "blocks": {"B0": {
                "ops": [
                    {"op": "assign", "target": "x",
                     "value": {"expr": "const", "value": 3}},
                    {"op": "check", "id": "s", "kind": "shf",
                     "value": {"expr": "var", "name": "x"},
                     "shift": {"expr": "const", "value": 2}, "bits": 8},
                    {"op": "halt"},
                ], "succs": []}}},
        }}
    c = _checks(_run(spec), "shf_green")["s"]
    assert c["color"] == "green"          # 3 << 2 = 12 < 255
    assert c["evidence"]["internal_ids"][0] == "SHF"


def test_shf_red_negative_shift():
    spec = {
        "schema": SCHEMA, "name": "shf_neg",
        "functions": {"shf_neg": {
            "params": [], "locals": ["x"], "entry": "B0",
            "blocks": {"B0": {
                "ops": [
                    {"op": "assign", "target": "x",
                     "value": {"expr": "const", "value": 3}},
                    {"op": "check", "id": "s", "kind": "shf",
                     "value": {"expr": "var", "name": "x"},
                     "shift": {"expr": "const", "value": -1}, "bits": 8},
                    {"op": "halt"},
                ], "succs": []}}},
        }}
    assert _checks(_run(spec), "shf_neg")["s"]["color"] == "red"


def test_shf_red_shift_beyond_width():
    spec = {
        "schema": SCHEMA, "name": "shf_wide",
        "functions": {"shf_wide": {
            "params": [], "locals": ["x"], "entry": "B0",
            "blocks": {"B0": {
                "ops": [
                    {"op": "assign", "target": "x",
                     "value": {"expr": "const", "value": 3}},
                    {"op": "check", "id": "s", "kind": "shf",
                     "value": {"expr": "var", "name": "x"},
                     "shift": {"expr": "const", "value": 8}, "bits": 8},
                    {"op": "halt"},
                ], "succs": []}}},
        }}
    assert _checks(_run(spec), "shf_wide")["s"]["color"] == "red"


def test_pow_red_overflow_via_binop():
    spec = {
        "schema": SCHEMA, "name": "pow_red",
        "functions": {"pow_red": {
            "params": [], "locals": ["y"], "entry": "B0",
            "blocks": {"B0": {
                "ops": [
                    {"op": "assign", "target": "y",
                     "value": {"expr": "binop", "opr": "pow",
                               "left": {"expr": "const", "value": 2},
                               "right": {"expr": "const", "value": 20}}},
                    {"op": "check", "id": "p", "kind": "pow",
                     "base": {"expr": "const", "value": 2},
                     "exp": {"expr": "const", "value": 20}, "bits": 16},
                    {"op": "halt"},
                ], "succs": []}}},
        }}
    c = _checks(_run(spec), "pow_red")["p"]
    assert c["color"] == "red"            # 2**20 = 1048576 > 65535


def test_pow_green_exact():
    spec = {
        "schema": SCHEMA, "name": "pow_green",
        "functions": {"pow_green": {
            "params": [], "locals": [], "entry": "B0",
            "blocks": {"B0": {
                "ops": [
                    {"op": "check", "id": "p", "kind": "pow",
                     "base": {"expr": "const", "value": 2},
                     "exp": {"expr": "const", "value": 10}, "bits": 16},
                    {"op": "halt"},
                ], "succs": []}}},
        }}
    assert _checks(_run(spec), "pow_green")["p"]["color"] == "green"


def test_nivl_local_uninit_read():
    spec = {
        "schema": SCHEMA, "name": "nivl_local",
        "functions": {"nivl_local": {
            "params": [], "locals": ["u"], "entry": "B0",
            "blocks": {"B0": {
                "ops": [
                    {"op": "check", "id": "n", "kind": "nivl",
                     "var": "u"},
                    {"op": "halt"},
                ], "succs": []}}},
        }}
    c = _checks(_run(spec), "nivl_local")["n"]
    assert c["color"] == "red"
    assert c["evidence"]["internal_ids"] == ["NIVL"]


def test_unr_reports_unreachable_blocks():
    spec = {
        "schema": SCHEMA, "name": "unr_case",
        "functions": {"unr_case": {
            "params": [], "locals": [], "entry": "B0",
            "blocks": {
                "B0": {"ops": [
                    {"op": "assume",
                     "cond": {"expr": "cmp",
                              "left": {"expr": "const", "value": 1},
                              "opr": ">=",
                              "right": {"expr": "const", "value": 1}},
                     "branch": "false"},
                    {"op": "halt"},
                ], "succs": ["B1"]},
                "B1": {"ops": [{"op": "halt"}], "succs": []},
            },
        }}}
    result = _run(spec)
    fname = list(result["functions"])[0]
    assert "B1" in result["functions"][fname]["unreachable_blocks"]


# ------------------------------------------------------- invalid float op

def test_invalid_float_op_orange_zero_div():
    """0/0: NaN not excluded -> orange (never folded into a value verdict)."""
    spec = {
        "schema": SCHEMA, "name": "ifo_zero",
        "functions": {"ifo_zero": {
            "params": [], "locals": [], "entry": "B0",
            "blocks": {"B0": {
                "ops": [
                    {"op": "check", "id": "f", "kind": "invalid_float_op",
                     "expr": {"expr": "fbinop", "opr": "/",
                              "left": {"expr": "fconst", "value": 0.0},
                              "right": {"expr": "fconst", "value": 0.0}}},
                    {"op": "halt"},
                ], "succs": []}}},
        }}
    c = _checks(_run(spec), "ifo_zero")["f"]
    assert c["color"] == "orange"
    assert c["evidence"]["internal_ids"][0] == "NON_FINITE_NAN"


def test_invalid_float_op_green_clean_div():
    spec = {
        "schema": SCHEMA, "name": "ifo_clean",
        "functions": {"ifo_clean": {
            "params": [], "locals": [], "entry": "B0",
            "blocks": {"B0": {
                "ops": [
                    {"op": "check", "id": "f", "kind": "invalid_float_op",
                     "expr": {"expr": "fbinop", "opr": "/",
                              "left": {"expr": "fconst", "value": 1.0},
                              "right": {"expr": "fconst", "value": 4.0}}},
                    {"op": "halt"},
                ], "succs": []}}},
        }}
    assert _checks(_run(spec), "ifo_clean")["f"]["color"] == "green"


def test_invalid_float_op_propagates_through_add():
    spec = {
        "schema": SCHEMA, "name": "ifo_prop",
        "functions": {"ifo_prop": {
            "params": [], "locals": [], "entry": "B0",
            "blocks": {"B0": {
                "ops": [
                    {"op": "check", "id": "f", "kind": "invalid_float_op",
                     "expr": {"expr": "fbinop", "opr": "+",
                              "left": {"expr": "fbinop", "opr": "/",
                                       "left": {"expr": "fconst", "value": 0.0},
                                       "right": {"expr": "fconst", "value": 0.0}},
                              "right": {"expr": "fconst", "value": 1.0}}},
                    {"op": "halt"},
                ], "succs": []}}},
        }}
    assert _checks(_run(spec), "ifo_prop")["f"]["color"] == "orange"


# ------------------------------------------------------------ irv / frv

def test_irv_local_uninit_read():
    spec = {
        "schema": SCHEMA, "name": "irv_local",
        "functions": {"irv_local": {
            "params": [], "locals": ["u"], "entry": "B0",
            "blocks": {"B0": {
                "ops": [
                    {"op": "check", "id": "n", "kind": "irv", "var": "u"},
                    {"op": "halt"},
                ], "succs": []}}},
        }}
    c = _checks(_run(spec), "irv_local")["n"]
    assert c["color"] == "red"
    assert c["evidence"]["internal_ids"] == ["IRV"]


def test_frv_float_local_uninit_read():
    spec = {
        "schema": SCHEMA, "name": "frv_local",
        "functions": {"frv_local": {
            "params": [], "locals": ["g"], "entry": "B0",
            "kinds": {"g": "float"},
            "blocks": {"B0": {
                "ops": [
                    {"op": "check", "id": "f", "kind": "frv", "var": "g"},
                    {"op": "halt"},
                ], "succs": []}}},
        }}
    c = _checks(_run(spec), "frv_local")["f"]
    assert c["color"] == "red"
    assert c["evidence"]["internal_ids"] == ["FRV"]


def test_frv_green_after_init():
    spec = {
        "schema": SCHEMA, "name": "frv_init",
        "functions": {"frv_init": {
            "params": [], "locals": ["g"], "entry": "B0",
            "kinds": {"g": "float"},
            "blocks": {"B0": {
                "ops": [
                    {"op": "assign", "target": "g",
                     "value": {"expr": "fconst", "value": 1.5}},
                    {"op": "check", "id": "f", "kind": "frv", "var": "g"},
                    {"op": "halt"},
                ], "succs": []}}},
        }}
    c = _checks(_run(spec), "frv_init")["f"]
    assert c["color"] == "green"


# ------------------------------------------------- termination (NTC family)

def test_ntc_green_bounded_counter_loop():
    spec = {
        "schema": SCHEMA, "name": "ntc_green",
        "functions": {"ntc_green": {
            "params": [], "locals": ["i"], "entry": "B0",
            "blocks": {
                "B0": {"ops": [
                    {"op": "assign", "target": "i",
                     "value": {"expr": "const", "value": 0}},
                ], "succs": ["B1"]},
                "B1": {"ops": [
                    {"op": "assume",
                     "cond": {"expr": "cmp",
                              "left": {"expr": "var", "name": "i"},
                              "opr": "<",
                              "right": {"expr": "const", "value": 10}},
                     "branch": "true"},
                ], "succs": ["B2", "B3"]},
                "B2": {"ops": [
                    {"op": "assign", "target": "i",
                     "value": {"expr": "binop", "opr": "+",
                               "left": {"expr": "var", "name": "i"},
                               "right": {"expr": "const", "value": 1}}},
                ], "succs": ["B1"]},
                "B3": {"ops": [{"op": "halt"}], "succs": []},
            },
        }}}
    result = _run(spec)
    fname = list(result["functions"])[0]
    term = result["functions"][fname]["termination"]
    assert term and term[0]["color"] == "green"
    assert term[0]["counter"] == "i"
    assert "10" in term[0]["bound"]


def test_ntc_orange_unbounded_loop():
    spec = {
        "schema": SCHEMA, "name": "ntc_orange",
        "functions": {"ntc_orange": {
            "params": [], "locals": ["i"], "entry": "B0",
            "blocks": {
                "B0": {"ops": [], "succs": ["B1"]},
                "B1": {"ops": [
                    {"op": "assign", "target": "i",
                     "value": {"expr": "binop", "opr": "+",
                               "left": {"expr": "var", "name": "i"},
                               "right": {"expr": "const", "value": 1}}},
                ], "succs": ["B1"]},
            },
        }}}
    result = _run(spec)
    fname = list(result["functions"])[0]
    term = result["functions"][fname]["termination"]
    assert term and term[0]["color"] == "orange"
    assert "not proven" in term[0]["reason"]


# ---------------------------------------------------- ipt / fnc / fnr

def test_ipt_red_incompatible_types():
    spec = {
        "schema": SCHEMA, "name": "ipt_red",
        "functions": {"ipt_red": {
            "params": [], "locals": ["p", "q"], "entry": "B0",
            "arrays": {"a": 10, "b": 10},
            "blocks": {"B0": {
                "ops": [
                    {"op": "assign", "target": "p",
                     "value": {"expr": "addr", "base": "a", "type": "int*",
                               "offset": {"expr": "const", "value": 0}}},
                    {"op": "assign", "target": "q",
                     "value": {"expr": "addr", "base": "b", "type": "char*",
                               "offset": {"expr": "const", "value": 0}}},
                    {"op": "check", "id": "t", "kind": "ipt",
                     "ptr_a": "p", "ptr_b": "q"},
                    {"op": "halt"},
                ], "succs": []}}},
        }}
    c = _checks(_run(spec), "ipt_red")["t"]
    assert c["color"] == "red"
    assert c["evidence"]["internal_ids"] == ["IPT"]


def test_ipt_green_same_type():
    spec = {
        "schema": SCHEMA, "name": "ipt_green",
        "functions": {"ipt_green": {
            "params": [], "locals": ["p", "q"], "entry": "B0",
            "arrays": {"a": 10},
            "blocks": {"B0": {
                "ops": [
                    {"op": "assign", "target": "p",
                     "value": {"expr": "addr", "base": "a", "type": "int*",
                               "offset": {"expr": "const", "value": 0}}},
                    {"op": "assign", "target": "q",
                     "value": {"expr": "addr", "base": "a", "type": "int*",
                               "offset": {"expr": "const", "value": 4}}},
                    {"op": "check", "id": "t", "kind": "ipt",
                     "ptr_a": "p", "ptr_b": "q"},
                    {"op": "halt"},
                ], "succs": []}}},
        }}
    assert _checks(_run(spec), "ipt_green")["t"]["color"] == "green"


def test_fnc_fnr_callgraph():
    spec = {
        "schema": SCHEMA, "name": "cg",
        "roots": ["main"],
        "functions": {
            "main": {
                "params": [], "locals": [], "entry": "B0",
                "blocks": {"B0": {"ops": [
                    {"op": "call", "callee": "helper"},
                    {"op": "halt"},
                ], "succs": []}},
            },
            "helper": {
                "params": [], "locals": [], "entry": "B0",
                "blocks": {"B0": {"ops": [{"op": "halt"}], "succs": []}},
            },
            "dead_fn": {
                "params": [], "locals": [], "entry": "B0",
                "blocks": {"B0": {"ops": [{"op": "halt"}], "succs": []}},
            },
        },
    }
    result = _run(spec)
    assert result["fnc_functions"] == ["dead_fn"]      # never called
    assert result["fnr_functions"] == ["dead_fn"]      # never reached
