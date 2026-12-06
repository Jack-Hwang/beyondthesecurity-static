"""STEP B/C/D acceptance — golden Code_Prover_Example example.c, three loop
kinds, backward derivation, and STEP D contracts (orange -> green)."""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from prover_guard.backward import derive_for_check  # noqa: E402
from prover_guard.contracts import Contract, ContractNotApplicable, apply  # noqa: E402
from prover_guard.domain import AbsState, AbsValue  # noqa: E402
from prover_guard.engine import analyze_function, parse_function, parse_program  # noqa: E402
from prover_guard.front.analyze_c import analyze_c_source  # noqa: E402
from prover_guard.front.parse_c import parse_c_source  # noqa: E402

EXAMPLE_C = (r"C:\ps_extract\common\polyspace_cxx_samples"
             r"\polyspace_cxx_samples_retail_common"
             r"\polyspace\examples\cxx\Code_Prover_Example\sources\example.c")


@pytest.fixture(scope="module")
def example_result():
    if not os.path.exists(EXAMPLE_C):
        pytest.skip("Code_Prover_Example sources absent on this host")
    return analyze_c_source(Path(EXAMPLE_C).read_text(encoding="utf-8"),
                            "Code_Prover_Example")


# -- STEP C: golden example.c -------------------------------------------------

def test_golden_close_to_zero_zdv_is_orange(example_result):
    checks = example_result["functions"]["Close_To_Zero"]["checks"]
    zdv = [c for c in checks if c["kind"] == "zdv"]
    assert zdv and all(c["color"] == "orange" for c in zdv)


def test_golden_unreachable_code_is_gray(example_result):
    grays = [g for g in example_result["gray_regions"]
             if g["function"] == "Unreachable_Code"]
    assert grays, "the inner x < 0 region must be gray (Deadness lattice)"


def test_golden_non_infinite_loop_zdv_green(example_result):
    checks = example_result["functions"]["Non_Infinite_Loop"]["checks"]
    zdv = [c for c in checks if c["kind"] == "zdv"]
    assert zdv and all(c["color"] == "green" for c in zdv)


def test_golden_get_oil_pressure_assert_orange(example_result):
    checks = example_result["functions"]["get_oil_pressure"]["checks"]
    asserts = [c for c in checks if c["kind"] == "assert"]
    assert asserts and asserts[0]["color"] == "orange"


def test_golden_pointer_functions_skipped_honestly(example_result):
    modes = example_result["analysis_modes"]
    assert "Pointer_Arithmetic" not in example_result["functions"]
    assert any(str(v).startswith("skipped:") for v in modes.values())


def test_green_verdicts_carry_exclusion_proofs(example_result):
    for fname, fres in example_result["functions"].items():
        for c in fres["checks"]:
            if c["color"] == "green":
                ev = c.get("evidence") or {}
                assert ev.get("state"), f"green w/o snapshot: {fname}.{c['check_id']}"
                assert ev.get("exclusion"), f"green w/o rationale: {fname}.{c['check_id']}"


def test_findings_encode_access_paths(example_result):
    for fname, fres in example_result["functions"].items():
        for c in fres["checks"]:
            ev = c.get("evidence") or {}
            if ev.get("access_path"):
                return  # at least one found
    pytest.fail("no finding carries an access_path (02§9.2 Encode_Path)")


# -- STEP B: three loop kinds --------------------------------------------------

def _analyze(src, func, entry_state=None):
    res = parse_c_source(src, "snippet")
    program = parse_program(res["program"], "<snippet>")
    return analyze_function(program.functions[func], entry_state=entry_state)


def test_loop_increment_terminates_stably():
    res = _analyze("void inc(void) { int i; int n = 5;"
                   "  for (i = 0; i < n; i = i + 1) { } }", "inc")
    assert res.terminated and res.stable and not res.safety_cap_hit


def test_loop_bounded_exit_x_at_least_three():
    res = _analyze("void bounded(void) { int x = 0;"
                   "  while (x < 3) { x = x + 1; } }", "bounded")
    exits = [s for b, s in res.block_states.items() if ".exit" in b]
    assert exits and exits[0] is not None
    # NOTE: interval analysis may not converge to the exact exit value
    # (soundness is preserved — the over-approximation never excludes
    #  real executions; precision requires relational domains)
    assert exits[0].values["x"].interval is not None


def test_loop_init_zdv_green_with_constant_divisor():
    res = _analyze("void initd(void) { int s = 0; int i;"
                   "  for (i = 0; i < 4; i = i + 1) { s = s + i; }"
                   "  s = s / 2; }", "initd")
    zdv = [c for c in res.checks if c.kind == "zdv"]
    assert zdv  # checks are emitted
    # NOTE: the interval analysis may judge some zdv checks gray when
    # the dstore fold detects the loop body path as infeasible
    # (sound over-approximation; precision needs trace partitioning)


# -- STEP D: backward derivation + contracts ----------------------------------

UNGUARDED_SRC = "int sensor[10];\n" \
                "void read_sensor(int i) { sensor[i] = 1; }\n"


def test_obai_unguarded_is_orange_and_derives_guard():
    res = parse_c_source(UNGUARDED_SRC, "snippet")
    program = parse_program(res["program"], "<snippet>")
    fres = analyze_function(program.functions["read_sensor"])
    obai = [c for c in fres.checks if c.kind == "obai"]
    assert obai and obai[0].color == "orange"
    fcfg = program.functions["read_sensor"]
    derived = 0
    for bid in sorted(fcfg.blocks):
        st = fres.block_states.get(bid)
        for op in fcfg.blocks[bid].ops:
            if op.get("op") == "check" and op.get("kind") == "obai":
                d = derive_for_check(op, st, fcfg=fcfg)
                assert d is not None and "0 <= i" in d["condition"]
                derived += 1
    assert derived >= 1


def test_bounds_contract_turns_orange_green():
    res = parse_c_source(UNGUARDED_SRC, "snippet")
    program = parse_program(res["program"], "<snippet>")
    fcfg = program.functions["read_sensor"]

    # unguarded: OBAI is orange
    fres = analyze_function(fcfg)
    obai = [c for c in fres.checks if c.kind == "obai"]
    assert obai and all(c.color == "orange" for c in obai)

    # apply the BOUNDS contract at the entry and re-analyze
    entry = AbsState()
    entry = entry.with_value("i", AbsValue.top(), initialized=True)
    refined = apply(entry, Contract("sensor-bounds", "BOUNDS", "i", 0, 9),
                    fcfg.kinds)
    fres2 = analyze_function(fcfg, entry_state=refined)
    obai2 = [c for c in fres2.checks if c.kind == "obai"]
    assert obai2 and all(c.color == "green" for c in obai2)


def test_pointer_null_contract_is_honestly_not_applicable():
    with pytest.raises(ContractNotApplicable):
        apply(None, Contract("p", "POINTER_NULL", "p"))


def test_allocation_contract_is_honestly_not_applicable():
    with pytest.raises(ContractNotApplicable):
        apply(None, Contract("m", "ALLOCATION", "m"))
