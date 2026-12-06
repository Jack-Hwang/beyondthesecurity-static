"""Real-build compile-command capture adapters (P1-ST-1).

``build_capture.load`` already ingests ``compile_commands.json``. These
adapters obtain the commands REAL builds actually executed, reusing that same
loader and its CompileUnit semantic model (response files, sysroot, target
triple, forced includes, macro variants are all preserved):

  1. CompileCommandsAdapter - compile_commands.json + RESPONSE-FILE (@file)
     expansion, so databases produced by embedded toolchains resolve.
  2. NinjaCompdbAdapter  - ``ninja -C <builddir> -t compdb`` exports the real
     compile database from a Ninja build dir (CMake/Ninja generators).
  3. CMakeExportAdapter  - re-runs ``cmake`` configure with
     ``-DCMAKE_EXPORT_COMPILE_COMMANDS=ON`` into a THROWAWAY build dir when a
     CMakeCache.txt exists (vendor flags survive because CMake re-evaluates
     the toolchain file).
  4. WrapperInterception - Coverity-style native interception: PATH shims for
     the compiler names log every executed argv (+cwd) and delegate to the
     real compiler. Works with Make/CMake/Bazel/Yocto/vendor builds without
     knowing the build system.

Honesty: every adapter reports captured / expected / rejected / skipped(reason);
a tool that is not runnable on this host is ``unavailable`` - never silently
skipped, never counted as captured. Coverage against the expected source set
is MEASURED (unique .c/.cc/.cpp/.cxx files), so an incomplete capture cannot
hide behind a green status.
"""
from __future__ import annotations

import glob
import json
import os
import shlex
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from misra_guard.frontend.build_capture import (BuildCapture, CompileUnit,
                                                _semantic_context, load)

SOURCE_EXTS = {".c", ".cc", ".cpp", ".cxx"}
_SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}

# compiler names the interception shim covers (extend for vendor toolchains)
DEFAULT_COMPILER_NAMES = (
    "cc", "gcc", "clang", "g++", "c++", "clang++", "cpp",
    "arm-none-eabi-gcc", "arm-none-eabi-g++", "armclang", "armcc",
    "tricore-gcc", "rx-elf-gcc", "sh-elf-gcc", "v850-elf-gcc",
    "cl", "cl.exe", "icc", "icx",
)

Runner = Callable[[List[str], str, int], Tuple[int, str, str]]


def _default_runner(cmd: List[str], cwd: str, timeout: int) -> Tuple[int, str, str]:
    import subprocess
    try:
        proc = subprocess.run([str(a) for a in cmd], cwd=cwd, capture_output=True,
                              text=True, timeout=timeout, shell=False)
        return int(proc.returncode), proc.stdout or "", proc.stderr or ""
    except subprocess.TimeoutExpired:
        return -1, "", "timeout after %ds" % timeout
    except (OSError, ValueError) as exc:
        return -1, "", "%s: %s" % (type(exc).__name__, exc)


def expected_sources(root: str) -> List[str]:
    """Every compilable source under root (excluding build/VCS dirs) - the
    denominator of the MEASURED capture coverage. Keys are normcased REALPATHS
    (realpath resolves Windows 8.3 short names such as RUNNER~1 that abspath
    keeps - abspath keys made a fully captured tree measure 0% coverage)."""
    out: List[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for fn in filenames:
            if Path(fn).suffix.lower() in SOURCE_EXTS:
                out.append(os.path.normcase(
                    os.path.realpath(os.path.join(dirpath, fn))))
    return sorted(set(out))


def expand_response_files(args: List[str], base_dir: str, depth: int = 0) -> List[str]:
    """Splice ``@file`` response files into the argv (GCC ``@file``; MSVC
    ``@file`` at any position). Nested response files expand recursively."""
    if depth > 8:
        return list(args)
    out: List[str] = []
    for arg in args or []:
        if isinstance(arg, str) and arg.startswith("@") and len(arg) > 1:
            path = arg[1:]
            if not os.path.isabs(path):
                path = os.path.join(base_dir, path)
            if os.path.isfile(path):
                try:
                    with open(path, "r", encoding="utf-8", errors="replace") as fh:
                        text = fh.read()
                    out.extend(expand_response_files(
                        shlex.split(text, posix=os.name != "nt"), os.path.dirname(path),
                        depth + 1))
                    continue
                except OSError:
                    pass
        out.append(arg)
    return out


def units_from_argv(argv: List[str], cwd: str) -> Optional[CompileUnit]:
    """Build a CompileUnit from one REAL executed compiler argv (+cwd)."""
    argv = [str(a) for a in (argv or [])]
    if not argv:
        return None
    # locate the compiled source: the first argument with a source extension
    src = next((a for a in argv[1:] if Path(a).suffix.lower() in SOURCE_EXTS), None)
    if src is None:
        return None
    compiler = Path(argv[0]).name
    directory = Path(cwd) if os.path.isabs(cwd) else Path(os.getcwd()) / cwd
    source = Path(src)
    source = source if source.is_absolute() else directory / source
    ctx = _semantic_context(argv, directory.resolve(), source.resolve())
    return CompileUnit(str(source.resolve()), str(directory.resolve()), compiler,
                       argv, None, **ctx)


def _dedupe(units: List[CompileUnit]) -> List[CompileUnit]:
    seen = set()
    out = []
    for u in units:
        key = (os.path.normcase(u.file), u.command_hash)
        if key in seen:
            continue
        seen.add(key)
        out.append(u)
    return out


# ---------------------------------------------------------------- report model
@dataclass
class AdapterOutcome:
    name: str
    status: str                    # captured | empty | failed | unavailable | skipped
    units: int = 0
    reason: str = ""

    def as_dict(self) -> Dict[str, Any]:
        return {"name": self.name, "status": self.status,
                "units": self.units, "reason": self.reason}


@dataclass
class CaptureReport:
    status: str
    adapters: List[AdapterOutcome] = field(default_factory=list)
    units: List[CompileUnit] = field(default_factory=list)
    rejected: int = 0
    expected: List[str] = field(default_factory=list)
    skipped: List[Dict[str, str]] = field(default_factory=list)

    def to_build_capture(self) -> BuildCapture:
        """Materialize the merged units back into a BuildCapture so the
        product scan path keeps its existing compile-unit semantics."""
        return BuildCapture(self.status, "", self.units, self.rejected, "")

    def to_dict(self) -> Dict[str, Any]:
        captured_files = {os.path.normcase(os.path.realpath(os.path.abspath(u.file)))
                          for u in self.units}
        expected = self.expected or sorted(captured_files)
        covered = len(captured_files & set(expected))
        total = len(expected)
        return {
            "status": self.status,
            "adapters": [a.as_dict() for a in self.adapters],
            "unit_count": len(self.units),
            "unique_source_units": len(captured_files),
            "variant_count": max(0, len(self.units) - len(captured_files)),
            "captured_source_units": covered,
            "expected_source_units": total,
            "rejected_entries": self.rejected,
            "coverage_pct": round(covered / total * 100.0, 1) if total else 0.0,
            "uncaptured_sources": [p for p in expected if p not in captured_files][:200],
            "skipped": list(self.skipped),
            "compilers": sorted({u.compiler for u in self.units if u.compiler}),
            "reason": "",
        }


# ---------------------------------------------------------------- adapters
class CompileCommandsAdapter:
    """compile_commands.json (loader reused) + response-file expansion."""
    name = "compile-commands"

    def __init__(self, expand_rsp: bool = True):
        self.expand_rsp = expand_rsp

    def capture(self, source_path: str) -> Tuple[BuildCapture, AdapterOutcome]:
        bc = load(source_path)
        if bc.status == "unavailable":
            return bc, AdapterOutcome(self.name, "skipped", 0, bc.reason)
        units = bc.units
        if self.expand_rsp:
            for i, u in enumerate(units):
                new_args = expand_response_files(u.arguments, u.directory)
                if new_args != u.arguments:
                    src = Path(u.file)
                    ctx = _semantic_context(new_args, Path(u.directory), src)
                    units[i] = CompileUnit(u.file, u.directory, u.compiler,
                                           new_args, u.output, **ctx)
        status = "captured" if units else ("failed" if bc.status == "failed" else "empty")
        return bc, AdapterOutcome(self.name, status, len(units),
                                  bc.reason or "")


class NinjaCompdbAdapter:
    """Export the compile database a Ninja build dir actually uses."""
    name = "ninja-compdb"

    def __init__(self, runner: Optional[Runner] = None, timeout: int = 120):
        self.runner = runner or _default_runner
        self.timeout = timeout

    def _ninja(self) -> Optional[str]:
        return shutil.which("ninja") or shutil.which("ninja.exe")

    def capture(self, source_path: str) -> Tuple[Optional[BuildCapture], AdapterOutcome]:
        root = Path(source_path).resolve()
        if root.is_file():
            root = root.parent
        build_dirs = []
        if (root / "build.ninja").is_file():
            build_dirs = [root]
        else:
            build_dirs = [p.parent for p in sorted(root.glob("**/build.ninja"))][:4]
        if not build_dirs:
            return None, AdapterOutcome(self.name, "skipped", 0, "no build.ninja found")
        ninja = self._ninja()
        if not ninja:
            return None, AdapterOutcome(
                self.name, "unavailable", 0,
                "ninja not runnable on this host (SETUP_REQUIRED)")
        units: List[CompileUnit] = []
        rejected = 0
        for bdir in build_dirs:
            code, out, err = self.runner([ninja, "-C", str(bdir), "-t", "compdb"],
                                         str(root), self.timeout)
            if code != 0:
                return None, AdapterOutcome(
                    self.name, "failed", len(units),
                    "ninja -t compdb exit %s: %s" % (code, (err or out)[:200]))
            try:
                raw = json.loads(out or "[]")
            except json.JSONDecodeError as exc:
                return None, AdapterOutcome(self.name, "failed", len(units),
                                            "compdb json: %s" % exc)
            for entry in raw:
                if not isinstance(entry, dict) or not entry.get("file"):
                    rejected += 1
                    continue
                directory = Path(str(entry.get("directory") or bdir)).resolve()
                source = Path(str(entry["file"]))
                source = source if source.is_absolute() else directory / source
                args = entry.get("arguments")
                if not isinstance(args, list):
                    try:
                        args = shlex.split(str(entry.get("command") or ""),
                                           posix=os.name != "nt")
                    except ValueError:
                        args = []
                args = expand_response_files([str(a) for a in args], str(directory))
                if not args:
                    rejected += 1
                    continue
                ctx = _semantic_context(args, directory, source.resolve())
                units.append(CompileUnit(str(source.resolve()), str(directory),
                                         Path(args[0]).name, args, entry.get("output"),
                                         **ctx))
        status = "captured" if units else "empty"
        bc = BuildCapture("ok", "", _dedupe(units), rejected, "")
        return bc, AdapterOutcome(self.name, status, len(bc.units), "")


class CMakeExportAdapter:
    """Re-run the CMake configure into a THROWAWAY build dir to export the
    compile database (vendor toolchain files re-evaluated)."""
    name = "cmake-export"

    def __init__(self, runner: Optional[Runner] = None, timeout: int = 300):
        self.runner = runner or _default_runner
        self.timeout = timeout

    def _cmake(self) -> Optional[str]:
        return shutil.which("cmake")

    def capture(self, source_path: str) -> Tuple[Optional[BuildCapture], AdapterOutcome]:
        root = Path(source_path).resolve()
        if root.is_file():
            root = root.parent
        caches = [p.parent for p in sorted(root.glob("**/CMakeCache.txt"))][:2]
        if not caches and (root / "CMakeLists.txt").is_file():
            caches = [root]
        if not caches:
            return None, AdapterOutcome(self.name, "skipped", 0,
                                        "no CMakeCache.txt / CMakeLists.txt found")
        cmake = self._cmake()
        if not cmake:
            return None, AdapterOutcome(
                self.name, "unavailable", 0,
                "cmake not runnable on this host (SETUP_REQUIRED)")
        import tempfile
        units: List[CompileUnit] = []
        for src_dir in caches:
            tmp = tempfile.mkdtemp(prefix="cmake-export-")
            try:
                code, out, err = self.runner(
                    [cmake, "-S", str(src_dir), "-B", tmp,
                     "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON"],
                    str(root), self.timeout)
                db = os.path.join(tmp, "compile_commands.json")
                if code != 0 or not os.path.isfile(db):
                    return None, AdapterOutcome(
                        self.name, "failed", len(units),
                        "cmake configure exit %s: %s" % (code, (err or out)[:200]))
                bc = load(tmp)
                units.extend(bc.units)
            finally:
                shutil.rmtree(tmp, ignore_errors=True)
        bc = BuildCapture("ok", "", _dedupe(units), 0, "")
        return bc, AdapterOutcome(self.name, "captured" if units else "empty",
                                  len(bc.units), "")


# ------------------------------------------------------- wrapper interception
_SHIM_PY = r'''import json, os, subprocess, sys
# argv: [shim.py, <compiler-name>, <real compile args...>]
name = sys.argv[1]
argv = sys.argv[2:]
log = os.environ.get("ECU_CAPTURE_LOG", "")
if log:
    try:
        with open(log, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"argv": [name] + argv, "cwd": os.getcwd()}) + "\n")
    except OSError:
        pass
# find the REAL compiler: same name on PATH, EXCLUDING the shim dir
shim_dir = os.path.dirname(os.path.abspath(sys.argv[0]))
exts = (".exe", ".cmd", ".bat", "") if os.name == "nt" else ("",)
for pe in os.environ.get("PATH", "").split(os.pathsep):
    if not pe:
        continue
    if os.path.normcase(os.path.abspath(pe)) == os.path.normcase(shim_dir):
        continue
    for ext in exts:
        cand = os.path.join(pe, name + ext)
        if os.path.isfile(cand):
            sys.exit(subprocess.run([cand] + argv).returncode)
sys.stderr.write("capture-shim: real compiler '%s' not found on PATH\\n" % name)
sys.exit(127)
'''


class WrapperInterception:
    """Coverity-style native build interception via PATH shims.

    ``enable()`` writes one shim per compiler name into a temp dir and returns
    ``(shim_dir, log_path)``; prepend the shim dir to PATH and build NORMALLY.
    Every executed compile command is logged (argv + cwd) and delegated to the
    real compiler found later on PATH (a missing real compiler fails the build
    VISIBLY with exit 127 - capture never silently breaks a build). ``drain()``
    turns the log into CompileUnits. No build-system knowledge required -
    works for Make, CMake, Bazel, Yocto and vendor IDE builds alike.
    """
    name = "wrapper-interception"

    def __init__(self, compiler_names: Tuple[str, ...] = DEFAULT_COMPILER_NAMES):
        self.compiler_names = tuple(compiler_names)

    def enable(self) -> Tuple[str, str]:
        import tempfile
        shim_dir = tempfile.mkdtemp(prefix="capture-shims-")
        launcher = os.path.join(shim_dir, "_shim.py")
        with open(launcher, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(_SHIM_PY)
        log_path = os.path.join(shim_dir, "capture.log")
        py = _py_launcher()
        for name in self.compiler_names:
            if os.name == "nt":
                cmd = os.path.join(shim_dir, name + ".cmd")
                with open(cmd, "w", encoding="utf-8", newline="\r\n") as fh:
                    fh.write('@"%s" "%s" %s %%*\n' % (py, launcher, name))
            else:
                sh = os.path.join(shim_dir, name)
                with open(sh, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write('#!/bin/sh\nexec "%s" "%s" %s "$@"\n' % (py, launcher, name))
                os.chmod(sh, 0o755)
        return shim_dir, log_path

    @staticmethod
    def build_env(shim_dir: str, log_path: str) -> Dict[str, str]:
        """A child-build environment with the shim dir FIRST on PATH and the
        capture log location set."""
        env = dict(os.environ)
        env["PATH"] = shim_dir + os.pathsep + env.get("PATH", "")
        env["ECU_CAPTURE_LOG"] = log_path
        return env

    def drain(self, log_path: str) -> List[CompileUnit]:
        """Parse the capture log (one JSON {argv, cwd} per line)."""
        units: List[CompileUnit] = []
        if not os.path.isfile(log_path):
            return units
        with open(log_path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                u = units_from_argv(rec.get("argv") or [], rec.get("cwd") or ".")
                if u is not None:
                    units.append(u)
        return _dedupe(units)

    def capture(self, source_path: str) -> Tuple[Optional[BuildCapture], AdapterOutcome]:
        """Drain a capture log placed inside the source tree (name it
        .ecu-capture.log) - for builds run before this call."""
        root = Path(source_path).resolve()
        if root.is_file():
            root = root.parent
        log = root / ".ecu-capture.log"
        if not log.is_file():
            return None, AdapterOutcome(self.name, "skipped", 0,
                                        "no .ecu-capture.log (call enable() and "
                                        "build with the shim PATH first)")
        units = self.drain(str(log))
        bc = BuildCapture("ok", "", units, 0, "")
        return bc, AdapterOutcome(self.name, "captured" if units else "empty",
                                  len(units), "")


def _py_launcher() -> str:
    import sys
    return sys.executable




class ScanOnlyCompileCommandsAdapter(CompileCommandsAdapter):
    """Alias kept for clarity: the product scan path uses the compile_commands
    loader + response-file expansion as its first adapter."""

    name = "compile-commands"


def capture_for_scan(source_path: str,
                     expected: Optional[List[str]] = None) -> CaptureReport:
    """The SIDE-EFFECT-FREE capture subset for the product scan path:
    compile_commands (+response files), ninja compdb export (read-only),
    and wrapper-interception log drain (.ecu-capture.log). The CMake
    configure exporter is deliberately EXCLUDED here - it executes a real
    configure and belongs to the explicit fix-verify path."""
    adapters: List[Any] = [CompileCommandsAdapter(), NinjaCompdbAdapter(),
                           WrapperInterception()]
    units: List[CompileUnit] = []
    rejected = 0
    outcomes: List[AdapterOutcome] = []
    skipped: List[Dict[str, str]] = []
    for ad in adapters:
        try:
            bc, outcome = ad.capture(source_path)
        except Exception as exc:
            outcomes.append(AdapterOutcome(ad.name, "failed", 0,
                                           "%s: %s" % (type(exc).__name__, exc)))
            continue
        outcomes.append(outcome)
        if bc is not None:
            units.extend(bc.units)
            rejected += getattr(bc, "rejected_entries", 0)
        if outcome.status in ("skipped", "unavailable", "failed") and outcome.reason:
            skipped.append({"adapter": ad.name, "reason": outcome.reason})
    merged = _dedupe(units)
    return CaptureReport("ok" if merged else "empty", outcomes, merged,
                         rejected,
                         expected if expected is not None
                         else expected_sources(source_path),
                         skipped)


# ---------------------------------------------------------------- orchestration
def capture(source_path: str, expected: Optional[List[str]] = None,
            extra_adapters: Optional[List[Any]] = None,
            runner: Optional[Runner] = None) -> CaptureReport:
    """Run every capture adapter over a source tree and merge the units.

    The report carries per-adapter status (captured/empty/failed/unavailable/
    skipped with reason), the MEASURED coverage against the expected source
    set, and the list of sources that stayed uncaptured - an incomplete
    capture is visible, never hidden behind a green status."""
    adapters: List[Any] = [CompileCommandsAdapter()]
    if runner is not None:
        adapters += [NinjaCompdbAdapter(runner=runner), CMakeExportAdapter(runner=runner)]
    else:
        adapters += [NinjaCompdbAdapter(), CMakeExportAdapter()]
    adapters.append(WrapperInterception())
    adapters += list(extra_adapters or [])

    units: List[CompileUnit] = []
    rejected = 0
    outcomes: List[AdapterOutcome] = []
    skipped: List[Dict[str, str]] = []
    for ad in adapters:
        try:
            res = ad.capture(source_path)
        except Exception as exc:
            outcomes.append(AdapterOutcome(ad.name, "failed", 0,
                                           "%s: %s" % (type(exc).__name__, exc)))
            continue
        bc, outcome = res
        outcomes.append(outcome)
        if bc is None:
            continue
        units.extend(bc.units)
        rejected += getattr(bc, "rejected_entries", 0)
        if outcome.status in ("skipped", "unavailable", "failed") and outcome.reason:
            skipped.append({"adapter": ad.name, "reason": outcome.reason})
    merged = _dedupe(units)
    status = "ok" if merged else "empty"
    report = CaptureReport(status, outcomes, merged, rejected,
                           expected if expected is not None else expected_sources(source_path),
                           skipped)
    return report


__all__ = [
    "CompileCommandsAdapter", "NinjaCompdbAdapter", "CMakeExportAdapter",
    "capture_for_scan",
    "WrapperInterception", "AdapterOutcome", "CaptureReport",
    "capture", "expected_sources", "expand_response_files", "units_from_argv",
    "DEFAULT_COMPILER_NAMES",
]
