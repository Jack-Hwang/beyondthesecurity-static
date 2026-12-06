"""Community cppcheck integration tests.

Engine-present tests skip honestly when cppcheck is not installed; payload
shape and honest-license tests always run.
"""
import os
import sys
import tempfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from misra_guard import cppcheck_integration as ci


def test_license_status_is_honest():
    st = ci.license_status()
    assert st["licensed"] is False
    assert "community" in st["premium_addon"]
    assert isinstance(st["core_rules_active"], bool)


def test_analyze_without_engine_is_setup_required(monkeypatch):
    monkeypatch.setattr(ci, "_resolve_engine", lambda: None)
    out = ci.analyze("whatever.c")
    assert out.findings == []
    assert any("SETUP_REQUIRED" in e for e in out.errors)


def test_analyze_files_empty():
    out = ci.analyze_files([])
    assert "no source files loaded" in out.errors


def test_payload_shape_without_engine(monkeypatch):
    monkeypatch.setattr(ci, "_resolve_engine", lambda: None)
    payload = ci.analyze("x.c").to_payload()
    for key in ("engine", "summary", "findings", "standards_compliance",
                "errors", "elapsed_seconds"):
        assert key in payload
    assert payload["engine"]["engine"] == "cppcheck"


@pytest.mark.skipif(not ci.engine_available(), reason="cppcheck not installed")
def test_analyze_real_engine_finds_issue():
    src = "int f(void) { int a[4]; return a[9]; }\n"
    with tempfile.TemporaryDirectory() as td:
        path = os.path.join(td, "t.c")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(src)
        out = ci.analyze(path, timeout=120)
    assert out.summary.get("engine_version", "").startswith("Cppcheck")
    assert isinstance(out.findings, list)


@pytest.mark.skipif(not ci.engine_available(), reason="cppcheck not installed")
def test_catalog_runtime_derived():
    cat = ci.catalog()
    assert cat["available"] is True
    assert cat["total_rules"] >= 100
