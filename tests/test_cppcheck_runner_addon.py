"""CppcheckRunner MISRA-addon discovery tests.

Bare ``--addon=misra`` fails on several packaged cppcheck builds ("Did not
find addon misra.py"); the runner must locate the addon file itself and pass
the full path.  Discovery tests run everywhere; the live-scan test skips
honestly when no runnable cppcheck with an addon is present.
"""
import os
import sys
import tempfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config import settings
from misra_guard.tools.cppcheck_runner import CppcheckRunner


def _make_runner_with_exe(exe_path: str) -> CppcheckRunner:
    r = CppcheckRunner()
    r.executable = exe_path
    return r


def test_locate_none_when_no_addon_layout():
    with tempfile.TemporaryDirectory() as td:
        exe = os.path.join(td, "cppcheck.exe")
        open(exe, "wb").close()
        assert _make_runner_with_exe(exe).locate_misra_addon() is None


def test_locate_share_layout():
    with tempfile.TemporaryDirectory() as td:
        exe = os.path.join(td, "bin", "cppcheck.exe")
        os.makedirs(os.path.dirname(exe), exist_ok=True)
        open(exe, "wb").close()
        addon_dir = os.path.join(td, "share", "cppcheck", "addons")
        os.makedirs(addon_dir, exist_ok=True)
        addon = os.path.join(addon_dir, "misra.py")
        open(addon, "w", encoding="utf-8").write("# addon stub\n")
        assert _make_runner_with_exe(exe).locate_misra_addon() == \
            os.path.normpath(addon)


def test_locate_flat_addons_layout():
    with tempfile.TemporaryDirectory() as td:
        exe = os.path.join(td, "cppcheck.exe")
        open(exe, "wb").close()
        addon_dir = os.path.join(td, "addons")
        os.makedirs(addon_dir, exist_ok=True)
        addon = os.path.join(addon_dir, "misra.py")
        open(addon, "w", encoding="utf-8").write("# addon stub\n")
        assert _make_runner_with_exe(exe).locate_misra_addon() == \
            os.path.normpath(addon)


def test_locate_override_beats_search(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        exe = os.path.join(td, "bin", "cppcheck.exe")
        os.makedirs(os.path.dirname(exe), exist_ok=True)
        open(exe, "wb").close()
        layout_addon = os.path.join(td, "share", "cppcheck", "addons",
                                    "misra.py")
        os.makedirs(os.path.dirname(layout_addon), exist_ok=True)
        open(layout_addon, "w", encoding="utf-8").write("# stub\n")
        override = os.path.join(td, "explicit", "misra.py")
        os.makedirs(os.path.dirname(override), exist_ok=True)
        open(override, "w", encoding="utf-8").write("# explicit\n")
        monkeypatch.setattr(settings, "MISRA_ADDON_PATH", override)
        assert _make_runner_with_exe(exe).locate_misra_addon() == \
            os.path.normpath(override)


def test_locate_ignores_missing_override(monkeypatch):
    monkeypatch.setattr(settings, "MISRA_ADDON_PATH",
                        r"C:\definitely\not\here\misra.py")
    with tempfile.TemporaryDirectory() as td:
        exe = os.path.join(td, "cppcheck.exe")
        open(exe, "wb").close()
        assert _make_runner_with_exe(exe).locate_misra_addon() is None


def test_live_binary_addon_discovered():
    r = CppcheckRunner()
    if not r.check_installed():
        pytest.skip("cppcheck not installed")
    assert r.locate_misra_addon() is not None, \
        "runnable cppcheck found but its MISRA addon is not discoverable"


@pytest.mark.skipif(CppcheckRunner().locate_misra_addon() is None
                    or not CppcheckRunner().check_installed(),
                    reason="runnable cppcheck with MISRA addon not present")
def test_live_scan_reports_misra_violations():
    r = CppcheckRunner()
    src = ("int f()\n{\n    return 0;\n}\n"
           "int main(void) { return f(); }\n")
    with tempfile.TemporaryDirectory() as td:
        p = os.path.join(td, "t.c")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(src)
        out = r.run(p)
    assert out, "MISRA addon lane produced no violations on a violating file"
    assert any("misra" in str(v.get("description", "")).lower()
               or "Rule" in str(v.get("rule_id", "")) for v in out), out[:3]
