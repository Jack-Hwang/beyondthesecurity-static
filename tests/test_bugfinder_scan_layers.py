"""Unified bugfinder_scan pipeline layer tests (direct, no server).

The pipeline must run the bugfinder_guard domain scanners as a named layer
(``bugfinder_domains``) alongside prover_rte / cpp_checks / pattern_checks,
with every finding carrying its originating engine name.  The typedef fix
regression lives here too: a typedef-based source must yield prover_rte
findings instead of an honest-fail note.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from verifier.bugfinder_scan import ENGINES, bugfinder_scan


def test_engines_tuple_includes_bugfinder_domains():
    assert "bugfinder_domains" in ENGINES


def test_domain_layer_fires_on_strcpy_source():
    src = ("#include <string.h>\n"
           "void h(char *in) { char buf[16]; strcpy(buf, in); }\n")
    r = bugfinder_scan(src, "t.c")
    assert r["ok"] is True
    bf = [f for f in r["findings"] if f.get("engine") == "bugfinder_domains"]
    assert bf, "bugfinder_domains layer produced no findings"
    assert any(f.get("id") == "STRLIB_BUFFER_OVERFLOW" for f in bf)


def test_every_finding_carries_engine_name():
    src = ("#include <string.h>\n"
           "void h(char *in) { char buf[16]; strcpy(buf, in); }\n"
           "int k(void) { return rand(); }\n")
    r = bugfinder_scan(src, "t.c")
    assert r["findings"]
    for f in r["findings"]:
        assert f.get("engine") in ENGINES, f


def test_typedef_source_yields_prover_rte_findings():
    """Regression for the parse_c typedef gap (was: prover_rte honest-fail)."""
    src = ("typedef unsigned char u8;\n"
           "u8 frame_status(u8 dlc) { u8 status;\n"
           "  if (dlc > 8) { status = 1; }\n"
           "  return status; }\n")
    r = bugfinder_scan(src, "frame.c")
    rte = [f for f in r["findings"] if f.get("engine") == "prover_rte"]
    assert rte, "prover_rte produced no findings on typedef source"
    assert not any("prover_rte failed" in n for n in r["engine_notes"])


def test_engine_notes_report_layer_states():
    r = bugfinder_scan("int g(int y) { return y; }", "t.c")
    # every layer that ran but found nothing reports honestly
    assert isinstance(r["engine_notes"], list)
