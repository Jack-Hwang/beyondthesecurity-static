"""prover_guard.front.parse_c typedef-table tests.

Simple value typedefs (``typedef unsigned char u8;``) must be recognized as
int/float kinds so typedef'd functions/params/locals parse.  Pointer,
struct/enum/union, array and function-pointer typedefs must NOT be
collected -- code that uses them stays unsupported and honest-skips.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from prover_guard.front.parse_c import _collect_typedefs, parse_c_source, tokenize


def test_simple_int_typedef_function_and_param():
    src = ("typedef unsigned char u8;\n"
           "u8 f(u8 x) { u8 y = x; return y; }\n")
    p = parse_c_source(src, "t.c")
    assert "f" in p["program"]["functions"]
    kinds = p["program"]["functions"]["f"]["kinds"]
    assert kinds.get("x") != "float"


def test_float_typedef_param_maps_to_float_kind():
    src = ("typedef double volts;\n"
           "volts g(volts y) { return y; }\n")
    p = parse_c_source(src, "t.c")
    assert "g" in p["program"]["functions"]
    assert p["program"]["functions"]["g"]["kinds"].get("y") == "float"


def test_typedef_local_declaration_routes_to_declaration():
    src = ("typedef unsigned short u16;\n"
           "int f(int x) { u16 t = 3; return x + t; }\n")
    p = parse_c_source(src, "t.c")
    assert "f" in p["program"]["functions"]


def test_pointer_typedef_not_collected():
    toks = tokenize("typedef char* str_t;\n")
    assert _collect_typedefs(toks) == {}


def test_struct_typedef_not_collected():
    toks = tokenize("typedef struct S { int a; } S;\n")
    assert _collect_typedefs(toks) == {}


def test_function_using_unknown_typedef_honest_skips():
    src = ("typedef char* str_t;\n"
           "int f(void) { str_t x = 0; return 1; }\n")
    p = parse_c_source(src, "t.c")
    assert "f" not in p["program"]["functions"]
    assert p["skip_records"], "honest skip record missing"


def test_typedef_sample_produces_rte_finding_via_engine():
    """Regression: a typedef'd uninit-local function yields an NIV finding."""
    from prover_guard.engine import analyze_program, parse_program

    src = ("typedef unsigned char u8;\n"
           "u8 frame_status(u8 dlc) { u8 status;\n"
           "  if (dlc > 8) { status = 1; }\n"
           "  return status; }\n")
    parsed = parse_c_source(src, "sample.c")
    program = parse_program(parsed["program"], "sample.c")
    result = analyze_program(program)
    checks = [c for fr in result["functions"].values()
              for c in fr.get("checks", [])]
    assert any(c.get("kind") == "niv" for c in checks), checks
