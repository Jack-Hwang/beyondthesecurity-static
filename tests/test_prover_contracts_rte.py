"""Golden tests for the seven contract/pointer/lib RTE judges:
NIP, ABS_ADDR, STD_LIB, PRECONDITION,
POSTCONDITION, STUB_PRECONDITION, COR.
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


# -------------------------------------------------------------------- nip

def test_nip_uninit_pointer_local_red():
    spec = {
        "schema": SCHEMA, "name": "nip_local",
        "functions": {"nip_local": {
            "params": [], "locals": ["p"], "entry": "B0",
            "blocks": {"B0": {
                "ops": [
                    {"op": "check", "id": "n", "kind": "nip", "var": "p"},
                    {"op": "halt"},
                ], "succs": []}}},
        }}
    c = _checks(_run(spec), "nip_local")["n"]
    assert c["color"] == "red"
    assert c["evidence"]["internal_ids"] == ["NIP"]


# --------------------------------------------------------------- abs_addr

def test_abs_addr_nonzero_constant_red():
    spec = {
        "schema": SCHEMA, "name": "abs_red",
        "functions": {"abs_red": {
            "params": [], "locals": [], "entry": "B0",
            "blocks": {"B0": {
                "ops": [
                    {"op": "check", "id": "a", "kind": "abs_addr",
                     "expr": {"expr": "const", "value": 0x4000}},
                    {"op": "halt"},
                ], "succs": []}}},
        }}
    assert _checks(_run(spec), "abs_red")["a"]["color"] == "red"


def test_abs_addr_null_constant_green():
    spec = {
        "schema": SCHEMA, "name": "abs_null",
        "functions": {"abs_null": {
            "params": [], "locals": [], "entry": "B0",
            "blocks": {"B0": {
                "ops": [
                    {"op": "check", "id": "a", "kind": "abs_addr",
                     "expr": {"expr": "const", "value": 0}},
                    {"op": "halt"},
                ], "succs": []}}},
        }}
    assert _checks(_run(spec), "abs_null")["a"]["color"] == "green"


# ---------------------------------------------------------------- std_lib

def test_std_lib_malloc_negative_size_red():
    spec = {
        "schema": SCHEMA, "name": "std_red",
        "functions": {"std_red": {
            "params": [], "locals": [], "entry": "B0",
            "blocks": {"B0": {
                "ops": [
                    {"op": "check", "id": "s", "kind": "std_lib",
                     "func": "malloc",
                     "args": [{"expr": "binop", "opr": "-",
                               "left": {"expr": "const", "value": 0},
                               "right": {"expr": "const", "value": 8}}]},
                    {"op": "halt"},
                ], "succs": []}}},
        }}
    c = _checks(_run(spec), "std_red")["s"]
    assert c["color"] == "red"
    assert c["evidence"]["internal_ids"] == ["STD_LIB"]


def test_std_lib_malloc_valid_green():
    spec = {
        "schema": SCHEMA, "name": "std_green",
        "functions": {"std_green": {
            "params": [], "locals": [], "entry": "B0",
            "blocks": {"B0": {
                "ops": [
                    {"op": "check", "id": "s", "kind": "std_lib",
                     "func": "malloc",
                     "args": [{"expr": "const", "value": 16}]},
                    {"op": "halt"},
                ], "succs": []}}},
        }}
    assert _checks(_run(spec), "std_green")["s"]["color"] == "green"


def test_std_lib_unmodeled_func_orange():
    spec = {
        "schema": SCHEMA, "name": "std_orange",
        "functions": {"std_orange": {
            "params": [], "locals": [], "entry": "B0",
            "blocks": {"B0": {
                "ops": [
                    {"op": "check", "id": "s", "kind": "std_lib",
                     "func": "qsort_r",
                     "args": []},
                    {"op": "halt"},
                ], "succs": []}}},
        }}
    assert _checks(_run(spec), "std_orange")["s"]["color"] == "orange"


# --------------------------------------------------- pre/post/stub/cor

def test_precondition_green_in_range():
    spec = {
        "schema": SCHEMA, "name": "pre_green",
        "functions": {"pre_green": {
            "params": ["x"], "locals": [], "entry": "B0",
            "blocks": {"B0": {
                "ops": [
                    {"op": "assume",
                     "cond": {"expr": "cmp",
                              "left": {"expr": "var", "name": "x"}, "opr": ">=",
                              "right": {"expr": "const", "value": 0}},
                     "branch": "true"},
                    {"op": "assume",
                     "cond": {"expr": "cmp",
                              "left": {"expr": "var", "name": "x"}, "opr": "<=",
                              "right": {"expr": "const", "value": 10}},
                     "branch": "true"},
                    {"op": "check", "id": "p", "kind": "precondition",
                     "expr": {"expr": "var", "name": "x"}, "lo": 0, "hi": 100},
                    {"op": "halt"},
                ], "succs": []}}},
        }}
    assert _checks(_run(spec), "pre_green")["p"]["color"] == "green"


def test_postcondition_red_out_of_contract():
    spec = {
        "schema": SCHEMA, "name": "post_red",
        "functions": {"post_red": {
            "params": [], "locals": ["y"], "entry": "B0",
            "blocks": {"B0": {
                "ops": [
                    {"op": "assign", "target": "y",
                     "value": {"expr": "const", "value": 50}},
                    {"op": "check", "id": "p", "kind": "postcondition",
                     "expr": {"expr": "var", "name": "y"}, "lo": 0, "hi": 10},
                    {"op": "halt"},
                ], "succs": []}}},
        }}
    assert _checks(_run(spec), "post_red")["p"]["color"] == "red"


def test_stub_precondition_red():
    spec = {
        "schema": SCHEMA, "name": "stub_red",
        "functions": {"stub_red": {
            "params": [], "locals": ["v"], "entry": "B0",
            "blocks": {"B0": {
                "ops": [
                    {"op": "assign", "target": "v",
                     "value": {"expr": "const", "value": -5}},
                    {"op": "check", "id": "p", "kind": "stub_precondition",
                     "expr": {"expr": "var", "name": "v"}, "lo": 0, "hi": 9},
                    {"op": "halt"},
                ], "succs": []}}},
        }}
    assert _checks(_run(spec), "stub_red")["p"]["color"] == "red"


def test_cor_green_provable_condition():
    spec = {
        "schema": SCHEMA, "name": "cor_green",
        "functions": {"cor_green": {
            "params": [], "locals": ["x"], "entry": "B0",
            "blocks": {"B0": {
                "ops": [
                    {"op": "assign", "target": "x",
                     "value": {"expr": "const", "value": 5}},
                    {"op": "check", "id": "c", "kind": "cor",
                     "cond": {"expr": "cmp",
                              "left": {"expr": "var", "name": "x"},
                              "opr": ">=",
                              "right": {"expr": "const", "value": 1}}},
                    {"op": "halt"},
                ], "succs": []}}},
        }}
    assert _checks(_run(spec), "cor_green")["c"]["color"] == "green"


# ----------------------------------------------------------------- router

def test_router_crosscheck_29_ids():
    import pytest as _pytest

    _pytest.importorskip("verifier.rules.api_routes")
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from verifier.rules.api_routes import router

    app = FastAPI()
    app.include_router(router)
    client = TestClient(app)
    x = client.get("/api/rules/rte/crosscheck").json()
    assert x["ok"] and x["all_matched"] and x["checked"] == 29
