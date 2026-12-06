"""Golden tests for the IDP pointer-lite model.

The engine records pointer targets (base array + offset interval) on
``p = &a[i]`` assignments and judges dereference safety against the
declared array size:
  green  - offset interval certainly inside [0, size)
  red    - offset interval certainly outside
  orange - crossing the seam, or an unknown pointer target (sound).
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from prover_guard.engine import analyze_program, parse_program

SCHEMA = "prover-cfg-v1"


def _run(spec: dict) -> dict:
    return analyze_program(parse_program(spec))


def _checks(result: dict, fname: str) -> dict:
    return {c["check_id"]: c for c in result["functions"][fname]["checks"]}


def test_idp_green_offset_inside():
    spec = {
        "schema": SCHEMA, "name": "idp_green",
        "functions": {"idp_green": {
            "params": [], "locals": ["p"], "entry": "B0",
            "arrays": {"a": 10},
            "blocks": {"B0": {
                "ops": [
                    {"op": "assign", "target": "p",
                     "value": {"expr": "addr", "base": "a",
                               "offset": {"expr": "const", "value": 5}}},
                    {"op": "check", "id": "d", "kind": "idp",
                     "ptr": "p", "size": 10},
                    {"op": "halt"},
                ], "succs": []}}},
        }}
    c = _checks(_run(spec), "idp_green")["d"]
    assert c["color"] == "green"
    assert c["evidence"]["internal_ids"] == ["IDP"]
    assert c["evidence"]["base"] == "a"


def test_idp_red_offset_certainly_outside():
    spec = {
        "schema": SCHEMA, "name": "idp_red",
        "functions": {"idp_red": {
            "params": [], "locals": ["p"], "entry": "B0",
            "arrays": {"a": 10},
            "blocks": {"B0": {
                "ops": [
                    {"op": "assign", "target": "p",
                     "value": {"expr": "addr", "base": "a",
                               "offset": {"expr": "const", "value": 15}}},
                    {"op": "check", "id": "d", "kind": "idp",
                     "ptr": "p", "size": 10},
                    {"op": "halt"},
                ], "succs": []}}},
        }}
    assert _checks(_run(spec), "idp_red")["d"]["color"] == "red"


def test_idp_orange_offset_crosses_boundary():
    spec = {
        "schema": SCHEMA, "name": "idp_orange",
        "functions": {"idp_orange": {
            "params": ["k"], "locals": ["p"], "entry": "B0",
            "arrays": {"a": 10},
            "blocks": {"B0": {
                "ops": [
                    {"op": "assume",
                     "cond": {"expr": "cmp",
                              "left": {"expr": "var", "name": "k"}, "opr": ">=",
                              "right": {"expr": "const", "value": 8}},
                     "branch": "true"},
                    {"op": "assume",
                     "cond": {"expr": "cmp",
                              "left": {"expr": "var", "name": "k"}, "opr": "<=",
                              "right": {"expr": "const", "value": 12}},
                     "branch": "true"},
                    {"op": "assign", "target": "p",
                     "value": {"expr": "addr", "base": "a", "offset":
                               {"expr": "var", "name": "k"}}},
                    {"op": "check", "id": "d", "kind": "idp",
                     "ptr": "p", "size": 10},
                    {"op": "halt"},
                ], "succs": []}}},
        }}
    assert _checks(_run(spec), "idp_orange")["d"]["color"] == "orange"


def test_idp_orange_unknown_target():
    spec = {
        "schema": SCHEMA, "name": "idp_unknown",
        "functions": {"idp_unknown": {
            "params": [], "locals": ["p"], "entry": "B0",
            "blocks": {"B0": {
                "ops": [
                    {"op": "check", "id": "d", "kind": "idp",
                     "ptr": "p", "size": 10},
                    {"op": "halt"},
                ], "succs": []}}},
        }}
    assert _checks(_run(spec), "idp_unknown")["d"]["color"] == "orange"
