"""Round-14 PG1 prover_guard tests: domain lattice properties (absorption,
widening convergence <= 25, reduced-product consistency), worklist
termination, the 4 golden samples' expected colors (OBAI/ZDV/NIV/OVFL),
the green-evidence honesty contract, CLI smoke (ASCII) and evidence-file
writing.  Offline, stdlib only.
"""
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from prover_guard import __version__ as PG_VERSION
from prover_guard.baseline import GOLDEN_DIR, GOLDEN_EXPECTED, baseline_check
from prover_guard.capabilities import capabilities
from prover_guard.domain import (
    WIDENING_THRESHOLDS,
    AbsState,
    AbsValue,
    Congruence,
    InitFlags,
    Interval,
)
from prover_guard.engine import (
    analyze_function,
    analyze_program,
    load_program,
    parse_program,
)
from prover_guard.sarif_out import SARIF_SCHEMA_URI, SARIF_VERSION, resolve_sites
from prover_guard.verdict import (
    CheckVerdict,
    load_evidence,
    to_sarif,
    validate_verdicts,
    write_sarif,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

GOLDEN_FIXTURES = ["obai_green.json", "zdv_green.json", "niv.json", "ovfl_red.json"]


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

def analyze_fixture(fixture: str) -> dict:
    return analyze_program(load_program(GOLDEN_DIR / fixture))


def checks_of(result: dict, fname: str) -> dict:
    return {c["check_id"]: c for c in result["functions"][fname]["checks"]}


def rebuild_verdicts(result: dict):
    out = []
    for fname_spec, fres in result["functions"].items():
        fname = fname_spec.split(":", 1)[1] if ":" in fname_spec else fname_spec
        for chk in fres["checks"]:
            out.append(CheckVerdict(chk["check_id"], chk["kind"], fname,
                                    chk["color"], chk["reason"], chk.get("evidence") or {}))
    return out


MISC_CFG = {
    "schema": "prover-cfg-v1",
    "name": "misc",
    "functions": {
        "dead_and_assert": {
            "params": [], "locals": ["x"], "entry": "B0",
            "blocks": {
                "B0": {"ops": [{"op": "assign", "target": "x",
                                "value": {"expr": "const", "value": 5}}],
                       "succs": ["B1"]},
                "B1": {"ops": [{"op": "check", "id": "assert_small", "kind": "assert",
                                "cond": {"expr": "cmp", "opr": "<",
                                         "left": {"expr": "var", "name": "x"},
                                         "right": {"expr": "const", "value": 3}}}],
                       "succs": []},
                "B2": {"ops": [{"op": "check", "id": "dead_niv", "kind": "niv", "var": "x"}],
                       "succs": []},
            },
        },
        "assert_green": {
            "params": [], "locals": ["x"], "entry": "B0",
            "blocks": {
                "B0": {"ops": [{"op": "assign", "target": "x",
                                "value": {"expr": "const", "value": 5}}],
                       "succs": ["B1"]},
                "B1": {"ops": [{"op": "check", "id": "assert_eq", "kind": "assert",
                                "cond": {"expr": "cmp", "opr": "==",
                                         "left": {"expr": "var", "name": "x"},
                                         "right": {"expr": "const", "value": 5}}}],
                       "succs": []},
            },
        },
        "assert_orange": {
            "params": ["p"], "locals": [], "entry": "B0",
            "blocks": {
                "B0": {"ops": [], "succs": ["B1"]},
                "B1": {"ops": [{"op": "check", "id": "assert_pos", "kind": "assert",
                                "cond": {"expr": "cmp", "opr": ">",
                                         "left": {"expr": "var", "name": "p"},
                                         "right": {"expr": "const", "value": 0}}}],
                       "succs": []},
            },
        },
    },
}

INFINITE_LOOP_CFG = {
    "schema": "prover-cfg-v1",
    "name": "infinite_loop",
    "functions": {
        "spin": {
            "params": [], "locals": ["x"], "entry": "B0",
            "blocks": {
                "B0": {"ops": [{"op": "assign", "target": "x",
                                "value": {"expr": "const", "value": 0}}],
                       "succs": ["B1"]},
                "B1": {"ops": [{"op": "assign", "target": "x",
                                "value": {"expr": "binop", "opr": "+",
                                          "left": {"expr": "var", "name": "x"},
                                          "right": {"expr": "const", "value": 1}}}],
                       "succs": ["B1"]},
            },
        },
    },
}


# --------------------------------------------------------------------------
# 1-2. Interval lattice properties
# --------------------------------------------------------------------------

def _rand_interval(rng):
    lo = rng.randint(-6, 10)
    hi = lo + rng.randint(-1, 12)  # -1 -> empty interval
    if rng.random() < 0.15:
        lo = float("-inf")
    if rng.random() < 0.15:
        hi = float("inf")
    return Interval(lo, hi)


def test_interval_lattice_properties():
    import random

    rng = random.Random(1414)
    for _ in range(200):
        a = _rand_interval(rng)
        b = _rand_interval(rng)
        # absorption / idempotence
        assert a.join(a) == a
        assert a.meet(a) == a
        # commutativity
        assert a.join(b) == b.join(a)
        assert a.meet(b) == b.meet(a)
        # meet is a lower bound of both, join an upper bound
        assert a.meet(b).leq(a) and a.meet(b).leq(b)
        assert a.leq(a.join(b)) and b.leq(a.join(b))
        # widening over-approximates both arguments
        w = a.widen(b)
        assert a.leq(w) and b.leq(w)


def test_interval_widening_convergence_and_thresholds():
    import random

    rng = random.Random(1415)
    # threshold ladder behavior: growing bound jumps to the next threshold,
    # past the last threshold it jumps to infinity
    assert Interval(0, 0).widen(Interval(0, 10)) == Interval(0, 16)
    w = Interval(0, 0).widen(Interval(0, 70000))
    assert w.hi == float("inf") and w.lo == 0
    assert Interval(0, 0).widen(Interval(-5, 3)) == Interval(float("-inf"), 8)
    # every ascending chain stabilizes within <= 25 widen steps
    for _trial in range(50):
        cur = _rand_interval(rng)
        stable_at = None
        for step in range(25):
            grow_lo = cur.lo - rng.randint(0, 3) if step % 2 else cur.lo
            nxt = Interval(grow_lo, cur.hi + rng.randint(1, 5))
            widened = cur.widen(nxt)
            assert cur.leq(widened) and nxt.leq(widened)
            if widened == cur:
                stable_at = step
                break
            cur = widened
        assert stable_at is not None, "widening chain did not converge in 25 steps"


# --------------------------------------------------------------------------
# 3-5. Congruence, reduced product, AbsState
# --------------------------------------------------------------------------

def _rand_cong(rng):
    return Congruence.of(rng.randint(-8, 8), rng.choice([0, 1, 2, 3, 4, 6, 8]))


def test_congruence_lattice_properties():
    import random

    rng = random.Random(1416)
    for _ in range(200):
        a = _rand_cong(rng)
        b = _rand_cong(rng)
        assert a.join(a) == a
        assert a.meet(a) == a
        assert a.join(b) == b.join(a)
        assert a.meet(b) == b.meet(a)
        assert a.meet(b).leq(a) and a.meet(b).leq(b)
        assert a.leq(a.join(b)) and b.leq(a.join(b))
        # documented subset rule: {c2 + m2 k} <= {c1 + m1 j} iff m1|m2 and c2=c1 (mod m1)
        if b.m != 0:
            if a.m % b.m == 0 and (a.c - b.c) % b.m == 0:
                assert a.leq(b)
        else:
            assert a.leq(b) == (a.m == 0 and a.c == b.c)
    # stride collapse
    assert Congruence.of(0, 2).join(Congruence.of(1, 4)) == Congruence.top()
    assert Congruence.of(0, 4).join(Congruence.of(2, 4)) == Congruence.of(0, 2)
    # inconsistent meet is bottom
    assert Congruence.of(0, 2).meet(Congruence.of(1, 4)).is_bottom()
    assert Congruence.of(0, 2).meet(Congruence.of(2, 4)) == Congruence.of(2, 4)


def test_reduced_product_reduction_consistency():
    import random

    # blueprint example: [0,7] x (2Z) reduces to [0,6] x (2Z)
    r = AbsValue(Interval(0, 7), Congruence.of(0, 2)).reduce()
    assert r.interval == Interval(0, 6)
    assert r.cong == Congruence.of(0, 2)
    # contradiction collapses to bottom
    assert AbsValue(Interval(3, 3), Congruence.of(0, 2)).reduce().is_bottom()
    # a point interval pins the congruence
    r2 = AbsValue(Interval(4, 4), Congruence.top()).reduce()
    assert r2.interval == Interval(4, 4)
    assert r2.cong == Congruence.point(4)

    rng = random.Random(1417)
    for _ in range(150):
        lo = rng.randint(-9, 9)
        hi = lo + rng.randint(0, 14)
        cg = _rand_cong(rng)
        original = AbsValue(Interval(lo, hi), cg)
        v = original.reduce()
        # reduction stays inside the original element ...
        if v.is_bottom():
            # bottom only when the class and the interval are disjoint
            assert not any(lo <= p <= hi and cg.satisfies(p) for p in range(lo, hi + 1))
            continue
        assert v.leq(original)
        # ... and the concrete value set is PRESERVED exactly: the pair
        # (interval, congruence) denotes their intersection, so reduction may
        # tighten the span but never adds or drops a concrete value
        for p in range(lo - 2, hi + 3):
            in_orig = lo <= p <= hi and cg.satisfies(p)
            in_red = v.interval.contains(p) and v.cong.satisfies(p)
            assert in_orig == in_red, f"reduction changed concrete membership at {p}"
        # tightness: the reduced span endpoints are class members (m >= 1)
        if cg.m > 1 and v.interval.lo != float("-inf") and v.interval.hi != float("inf"):
            assert v.cong.satisfies(int(v.interval.lo))
            assert v.cong.satisfies(int(v.interval.hi))


def test_absstate_and_niv_flag_algebra():
    inited = AbsState.of({"x": AbsValue.point(1)}, {"x": InitFlags()})
    uninit = AbsState.of({"x": AbsValue.top()}, {"x": InitFlags.uninitialized()})
    j = inited.join(uninit)
    assert j.get("x").is_top()
    flags = j.init_flags("x")
    assert flags.maybe is True and flags.always is False
    # both paths uninitialized -> certain
    both = uninit.join(uninit)
    assert both.init_flags("x").always is True
    # bottom (None) handling
    assert AbsState.bottom() is None
    assert uninit.join(None) == uninit
    assert inited.join(None) == inited
    # widen absorption
    assert inited.widen(inited) == inited
    # refinement preserves init flags
    refined = inited.refined_value("x", AbsValue.point(1))
    assert refined.init_flags("x") == inited.init_flags("x")


# --------------------------------------------------------------------------
# 6. worklist termination (PG1-AC-2)
# --------------------------------------------------------------------------

@pytest.mark.parametrize("fixture", GOLDEN_FIXTURES)
def test_worklist_termination(fixture):
    result = analyze_fixture(fixture)
    for fname, fres in result["functions"].items():
        assert fres["terminated"] is True, fname
        assert fres["stable"] is True, fname
        assert fres["safety_cap_hit"] is False, fname
        assert fres["iterations_total"] < 500, fname
        assert fres["narrowing_passes"] <= 5, fname


def test_widening_tames_infinite_loop():
    program = parse_program(INFINITE_LOOP_CFG, "<test>")
    result = analyze_program(program)
    fres = result["functions"]["spin"]
    assert fres["terminated"] is True
    assert fres["stable"] is True
    assert fres["loop_heads"] == ["B1"]
    assert fres["reachable_blocks"] == ["B0", "B1"]
    # threshold widening pushed the loop counter to the sound top [0, +inf)
    detail = analyze_function(program.functions["spin"])
    st = detail.block_states["B1"]
    assert st.get("x").interval.lo == 0
    assert st.get("x").interval.hi == float("inf")


# --------------------------------------------------------------------------
# 7-10. golden samples (PG1-AC-4)
# --------------------------------------------------------------------------

def test_golden_obai_green():
    result = analyze_fixture("obai_green.json")
    checks = checks_of(result, "obai_green")
    assert checks["obai_1"]["color"] == "green"
    ev = checks["obai_1"]["evidence"]
    assert ev["state"]["i"]["interval"] == [0, 9]
    assert "exclusion" in ev
    fres = result["functions"]["obai_green"]
    assert fres["terminated"] and fres["stable"]
    assert fres["narrowing_passes"] >= 1  # narrowing re-refined the widened loop head


def test_golden_zdv_green():
    result = analyze_fixture("zdv_green.json")
    checks = checks_of(result, "zdv_green")
    assert checks["zdv_1"]["color"] == "green"
    ev = checks["zdv_1"]["evidence"]
    assert ev["divisor_interval"] == "[1,inf]"
    assert ev["state"]["d"]["interval"] == [1, "inf"]


def test_golden_niv_colors():
    result = analyze_fixture("niv.json")
    green = checks_of(result, "niv_green")["niv_read"]
    orange = checks_of(result, "niv_orange")["niv_read"]
    assert green["color"] == "green"
    assert "dominates" in green["reason"]
    assert orange["color"] == "orange"
    assert "may be uninitialized" in orange["reason"]
    # the orange check must NOT claim a red-grade certainty
    assert orange["evidence"]["state"]["x"]["init"]["uninit_maybe"] is True
    assert orange["evidence"]["state"]["x"]["init"]["uninit_always"] is False


def test_golden_ovfl_red():
    result = analyze_fixture("ovfl_red.json")
    checks = checks_of(result, "ovfl_red")
    assert checks["ovfl_add"]["color"] == "red"
    ev = checks["ovfl_add"]["evidence"]
    assert ev["value_interval"] == "[4000000000,4000000000]"
    assert ev["safe_range"] == "[-2147483648,2147483647]"


# --------------------------------------------------------------------------
# 11-12. gray/assert checks + green-evidence honesty (PG1-AC-3)
# --------------------------------------------------------------------------

def test_gray_and_assert_checks():
    result = analyze_program(parse_program(MISC_CFG, "<test>"))
    dead = checks_of(result, "dead_and_assert")
    assert dead["dead_niv"]["color"] == "gray"          # unreachable block
    assert dead["assert_small"]["color"] == "red"       # 5 < 3 fails on all paths
    green = checks_of(result, "assert_green")["assert_eq"]
    assert green["color"] == "green"                    # negation refines to bottom
    assert "exclusion" in green["evidence"]
    orange = checks_of(result, "assert_orange")["assert_pos"]
    assert orange["color"] == "orange"                  # unknown param: both feasible


def test_green_requires_evidence():
    # a green verdict without a stored snapshot is a lint-level failure
    bare = CheckVerdict("c1", "niv", "f", "green", "looks fine")
    problems = validate_verdicts([bare])
    assert any("GREEN_WITHOUT_EVIDENCE" in p for p in problems)
    snapshot_only = CheckVerdict("c2", "niv", "f", "green", "looks fine",
                                 {"state": {"x": {}}})
    assert any("GREEN_WITHOUT_EVIDENCE" in p for p in validate_verdicts([snapshot_only]))
    # and every golden green verdict carries a full snapshot
    for fixture in GOLDEN_FIXTURES:
        result = analyze_fixture(fixture)
        for v in rebuild_verdicts(result):
            if v.color == "green":
                assert v.evidence.get("state"), v.key
                assert v.evidence.get("exclusion"), v.key
        assert validate_verdicts(rebuild_verdicts(result)) == [], fixture


# --------------------------------------------------------------------------
# 13. baseline comparator (PG1-AC-4)
# --------------------------------------------------------------------------

def test_baseline_matches():
    b = baseline_check()
    assert b["ok"] is True
    assert b["expected"] == GOLDEN_EXPECTED
    assert len(b["expected_vs_actual"]) == 5
    assert all(r["match"] for r in b["expected_vs_actual"])
    assert b["validations"] == []
    assert b["counts"] == {"green": 3, "orange": 1, "red": 1, "gray": 0}
    assert b["actual"] == dict(GOLDEN_EXPECTED)


# --------------------------------------------------------------------------
# 14-16. CLI, capabilities, evidence file
# --------------------------------------------------------------------------

def _run_cli(args, extra_env=None):
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    return subprocess.run([sys.executable, "-m", "prover_guard.cli"] + args,
                          cwd=ROOT, env=env, capture_output=True, text=True,
                          encoding="utf-8", timeout=120)


def test_cli_smoke():
    g = _run_cli(["golden", "--no-evidence"])
    assert g.returncode == 0, g.stdout + g.stderr
    assert g.stdout.isascii(), "CLI output must be ASCII-only"
    assert "GOLDEN PASS" in g.stdout
    assert f"v{PG_VERSION}" in g.stdout
    r = _run_cli(["run", str(GOLDEN_DIR / "niv.json"), "--no-evidence"])
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout.isascii()
    assert "RUN COMPLETE" in r.stdout
    assert "orange" in r.stdout
    # bad input -> exit 2 with ASCII error
    bad = _run_cli(["run", str(GOLDEN_DIR / "does_not_exist.json")])
    assert bad.returncode == 2
    assert bad.stderr.isascii()


def test_cli_version_and_capabilities_flags():
    v = _run_cli(["--version"])
    assert v.returncode == 0 and PG_VERSION in v.stdout
    caps = _run_cli(["capabilities"])
    assert caps.returncode == 0
    data = json.loads(caps.stdout)
    assert data["schema"] == "bts-prover-capabilities-v1"
    assert "Interval x Congruence" in data["prover"]["domain"]
    assert data["prover"]["colors"] == ["green", "orange", "red", "gray"]
    assert data["prover"]["widening_thresholds"] == list(WIDENING_THRESHOLDS)
    assert data["prover"]["widening_threshold_count"] == len(WIDENING_THRESHOLDS)
    assert data["prover"]["llm_required"] is False
    assert data["engines"]["external_required"] == []
    assert data["engines"]["pure_python"] is True
    shape = capabilities()
    assert set(shape) == {"schema", "prover", "engines"}


def test_evidence_file_written(tmp_path):
    ev_dir = tmp_path / "ev"
    g = _run_cli(["golden"], extra_env={"PROVER_GUARD_EVIDENCE_DIR": str(ev_dir)})
    assert g.returncode == 0, g.stdout + g.stderr
    latest = ev_dir / "prover_latest.json"
    assert latest.exists(), "evidence/prover_latest.json convention"
    report = load_evidence(latest)
    assert report["schema"] == "bts-prover-evidence-v1"
    assert report["mode"] == "golden"
    assert len(report["verdicts"]) == 5
    assert report["counts"] == {"green": 3, "orange": 1, "red": 1, "gray": 0}
    snaps = report["green_evidence_snapshots"]
    assert len(snaps) == 3
    for key, snap in snaps.items():
        assert snap.get("state"), key
        assert snap.get("exclusion"), key
    assert report["baseline"]["ok"] is True
    history = list((ev_dir / "history").glob("prover_*.json"))
    assert len(history) == 1
    assert json.loads(history[0].read_text(encoding="utf-8"))["verdicts"] == report["verdicts"]


# --------------------------------------------------------------------------
# 17-19. SARIF 2.1.0 output (PX-AC-1, round 16)
# --------------------------------------------------------------------------

def _sarif_input():
    """Verdict dict (key -> to_json() + resolved CFG site) covering every
    color: OVFL golden (red) + MISC_CFG (green, orange, red, gray)."""
    verdicts: dict = {}
    for prog in (load_program(GOLDEN_DIR / "ovfl_red.json"), parse_program(MISC_CFG, "<misc>")):
        sites = resolve_sites(prog)
        for v in rebuild_verdicts(analyze_program(prog)):
            entry = v.to_json()
            site = sites.get(v.key)
            if site:
                entry["site"] = site
            verdicts[v.key] = entry
    return verdicts, {"schema": "bts-prover-evidence-v1"}


def test_sarif_structure_and_color_mapping():
    verdicts, evidence = _sarif_input()
    # fallback exercised: one verdict without a resolved CFG site
    verdicts["assert_orange|assert_pos"].pop("site")
    doc = to_sarif(verdicts, evidence)

    assert doc["version"] == SARIF_VERSION == "2.1.0"
    assert doc["$schema"] == SARIF_SCHEMA_URI
    assert "sarif-schema-2.1.0.json" in doc["$schema"]
    run = doc["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "BTS prover_guard"
    assert driver["informationUri"]
    assert [r["id"] for r in driver["rules"]] == sorted(
        {r["ruleId"] for r in run["results"]})

    results = {(r["ruleId"], r["properties"]["function"]): r for r in run["results"]}
    # red -> level error, ruleId BTS-PROVER-OVFL from the OVFL golden
    ovfl = results[("BTS-PROVER-OVFL", "ovfl_red")]
    assert ovfl["level"] == "error"
    assert ovfl["properties"]["color"] == "red"
    msg = ovfl["message"]["text"]
    assert "ovfl_add" in msg and "ovfl_red" in msg and "RED" in msg
    assert "entirely outside safe range" in msg          # rationale
    # CFG site resolvable: fixture artifact + function.block logical name
    assert ovfl["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].endswith("ovfl_red.json")
    assert ovfl["locations"][0]["logicalLocations"][0]["fullyQualifiedName"] == "ovfl_red.B1.ovfl_add"
    # evidence snapshot reference: function + state digest
    fp = ovfl["partialFingerprints"]["btsProverEvidence"]
    assert fp.startswith("ovfl_red@sha256:")
    assert ovfl["properties"]["evidence-state-digest"].startswith("sha256:")
    att = ovfl["attachments"][0]
    assert att["artifactLocation"]["uri"] == "evidence/prover_latest.json"
    assert "function=ovfl_red" in att["description"]["text"]

    # orange -> level warning (not-excluded is never a confirmed bug)
    orange = results[("BTS-PROVER-ASSERT", "assert_orange")]
    assert orange["level"] == "warning"
    assert orange["properties"]["color"] == "orange"
    # no resolved site -> logical name only, no physicalLocation
    assert "physicalLocation" not in orange["locations"][0]
    assert orange["locations"][0]["logicalLocations"][0]["fullyQualifiedName"] == "assert_orange.assert_pos"
    # the red assert in the same run keeps its resolved site
    assert "dead_and_assert.B1.assert_small" in {
        r["locations"][0]["logicalLocations"][0]["fullyQualifiedName"] for r in run["results"]}

    # gray (dead_niv) and green (assert_eq) NEVER become results
    fqns = {r["locations"][0]["logicalLocations"][0]["fullyQualifiedName"]
            for r in run["results"]}
    assert "dead_and_assert.B2.dead_niv" not in fqns
    assert "assert_green.B1.assert_eq" not in fqns
    # green/gray surface as counts in run properties only
    assert run["properties"]["counts"] == {"green": 1, "orange": 1, "red": 2, "gray": 1}
    assert run["properties"]["green-count"] == 1
    assert run["properties"]["gray-count"] == 1


def test_sarif_deterministic_bytes(tmp_path):
    verdicts, evidence = _sarif_input()
    t1 = json.dumps(to_sarif(verdicts, evidence), indent=2, sort_keys=True)
    t2 = json.dumps(to_sarif(verdicts, evidence), indent=2, sort_keys=True)
    assert t1 == t2
    assert t1.isascii(), "SARIF output must be ASCII-safe"
    assert "endTimeUtc" not in t1 and "generated" not in t1  # no timestamps inside
    # the only timestamp inlet is the injectable parameter
    stamped = to_sarif(verdicts, evidence, generated_utc="2026-01-01T00:00:00Z")
    assert stamped["runs"][0]["invocations"][0]["endTimeUtc"] == "2026-01-01T00:00:00Z"
    # write hook: parent dirs created, byte-identical files for identical input
    p1 = write_sarif(verdicts, str(tmp_path / "a" / "one.sarif"), evidence_report=evidence)
    p2 = write_sarif(verdicts, str(tmp_path / "b" / "two.sarif"), evidence_report=evidence)
    assert (tmp_path / "a" / "one.sarif").read_bytes() == (tmp_path / "b" / "two.sarif").read_bytes()
    assert p1.endswith("one.sarif")


def test_cli_sarif_output(tmp_path):
    out = tmp_path / "r16" / "prover.sarif"
    g = _run_cli(["golden", "--no-evidence", "--sarif", str(out)])
    assert g.returncode == 0, g.stdout + g.stderr
    assert "SARIF written:" in g.stdout
    assert out.exists()
    raw = out.read_text(encoding="utf-8")
    assert raw.isascii()
    doc = json.loads(raw)
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    ovfl = [r for r in run["results"] if r["ruleId"] == "BTS-PROVER-OVFL"]
    assert len(ovfl) == 1 and ovfl[0]["level"] == "error"
    assert run["properties"]["counts"] == {"green": 3, "orange": 1, "red": 1, "gray": 0}
    assert run["properties"]["green-count"] == 3

    out2 = tmp_path / "r16" / "run.sarif"
    r = _run_cli(["run", str(GOLDEN_DIR / "niv.json"), "--no-evidence", "--sarif", str(out2)])
    assert r.returncode == 0, r.stdout + r.stderr
    assert "SARIF written:" in r.stdout
    doc2 = json.loads(out2.read_text(encoding="utf-8"))
    assert any(res["level"] == "warning" and res["properties"]["color"] == "orange"
               for res in doc2["runs"][0]["results"])
    assert doc2["runs"][0]["properties"]["counts"]["orange"] == 1


def test_float_division_branch_no_nameerror(tmp_path):
    """Round-16 regression: the float-division ZDV path referenced
    judge_zero_divisor_float without importing it — NameError on any CFG
    whose divisor expression is float-typed (documented in-round fix)."""
    cfg = {
        "schema": "prover-cfg-v1",
        "name": "zdv_float",
        "description": "float divisor branch: q = 100.0 / d, d float",
        "functions": {
            "zdv_float": {
                "params": ["d"],
                "locals": ["q"],
                "entry": "B0",
                "blocks": {
                    "B0": {
                        "ops": [
                            {"op": "assign", "target": "d",
                             "value": {"expr": "const", "value": 1.5}},
                        ],
                        "succs": ["B1"],
                    },
                    "B1": {
                        "ops": [
                            {"op": "check", "id": "zdv_f1", "kind": "zdv",
                             "dividend": {"expr": "const", "value": 100.0},
                             "divisor": {"expr": "var", "name": "d"}},
                            {"op": "halt"},
                        ],
                        "succs": [],
                    },
                },
            }
        },
    }
    path = tmp_path / "fdiv.json"
    path.write_text(json.dumps(cfg), encoding="utf-8")
    program = load_program(path)
    report = analyze_program(program)  # must not raise NameError
    assert report is not None
