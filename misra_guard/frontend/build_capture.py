"""Safe compilation-database ingestion for compiler-accurate C/C++ analysis.

The module inventories compile commands without executing them.  It normalizes file
identity and exposes source coverage so later Clang lowering, summary caching and
incremental invalidation share one auditable build model.
"""
from __future__ import annotations

import json
import hashlib
import os
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional


@dataclass
class CompileUnit:
    file: str
    directory: str
    compiler: str
    arguments: List[str] = field(default_factory=list)
    output: Optional[str] = None
    language: str = ""
    standard: str = ""
    defines: List[str] = field(default_factory=list)
    undefines: List[str] = field(default_factory=list)
    include_dirs: List[str] = field(default_factory=list)
    system_include_dirs: List[str] = field(default_factory=list)
    forced_includes: List[str] = field(default_factory=list)
    target: str = ""
    sysroot: str = ""
    semantic_flags: List[str] = field(default_factory=list)
    command_hash: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {"file": self.file, "directory": self.directory,
                "compiler": self.compiler, "arguments": self.arguments,
                "output": self.output, "language": self.language,
                "standard": self.standard, "defines": self.defines,
                "undefines": self.undefines, "include_dirs": self.include_dirs,
                "system_include_dirs": self.system_include_dirs,
                "forced_includes": self.forced_includes, "target": self.target,
                "sysroot": self.sysroot, "semantic_flags": self.semantic_flags,
                "command_hash": self.command_hash}

    def context_dict(self) -> Dict[str, Any]:
        """Auditable semantic context without duplicating the full compiler command."""
        return {key: value for key, value in self.to_dict().items()
                if key not in {"arguments", "output"}}


@dataclass
class BuildCapture:
    status: str
    database: Optional[str] = None
    units: List[CompileUnit] = field(default_factory=list)
    rejected_entries: int = 0
    reason: str = ""

    def to_dict(self, source_files: Optional[List[str]] = None) -> Dict[str, Any]:
        # realpath (not just abspath): Windows 8.3 short names (RUNNER~1) must
        # not make an actually captured tree report 0% source coverage.
        captured = {os.path.normcase(os.path.realpath(os.path.abspath(u.file)))
                    for u in self.units}
        sources = {os.path.normcase(os.path.realpath(os.path.abspath(p)))
                   for p in (source_files or [])
                   if Path(p).suffix.lower() in {".c", ".cc", ".cpp", ".cxx"}}
        covered = len(captured & sources) if sources else len(captured)
        total = len(sources) if sources else len(captured)
        contexts = [unit.context_dict() for unit in self.units[:200]]
        return {
            "status": self.status, "database": self.database,
            "unit_count": len(self.units), "rejected_entries": self.rejected_entries,
            "unique_source_units": len(captured),
            "variant_count": max(0, len(self.units) - len(captured)),
            "source_units": total, "covered_source_units": covered,
            "coverage_pct": round(covered / total * 100.0, 1) if total else 0.0,
            "compilers": sorted({u.compiler for u in self.units if u.compiler}),
            "languages": sorted({u.language for u in self.units if u.language}),
            "standards": sorted({u.standard for u in self.units if u.standard}),
            "define_count": sum(len(u.defines) for u in self.units),
            "include_dir_count": sum(len(u.include_dirs) + len(u.system_include_dirs)
                                     for u in self.units),
            "contexts": contexts,
            "contexts_truncated": len(self.units) > len(contexts),
            "reason": self.reason,
        }


def _absolute_option_path(value: str, directory: Path) -> str:
    path = Path(value)
    return str((directory / path).resolve() if not path.is_absolute() else path.resolve())


def _semantic_context(args: List[str], directory: Path, source: Path) -> Dict[str, Any]:
    defines: List[str] = []
    undefines: List[str] = []
    includes: List[str] = []
    system_includes: List[str] = []
    forced: List[str] = []
    semantic_flags: List[str] = []
    standard = ""
    language = ""
    target = ""
    sysroot = ""
    index = 1
    while index < len(args):
        arg = args[index]
        following = args[index + 1] if index + 1 < len(args) else ""
        consumed = False
        if arg in {"-D", "/D", "-U", "/U", "-I", "/I", "-isystem",
                   "-include", "/FI", "-x", "-target", "--target", "--sysroot"}:
            value = following
            consumed = True
        else:
            value = ""
        if arg.startswith("-D") and arg != "-D":
            defines.append(arg[2:])
        elif arg.startswith("/D") and arg != "/D":
            defines.append(arg[2:])
        elif arg in {"-D", "/D"} and value:
            defines.append(value)
        elif arg.startswith("-U") and arg != "-U":
            undefines.append(arg[2:])
        elif arg.startswith("/U") and arg != "/U":
            undefines.append(arg[2:])
        elif arg in {"-U", "/U"} and value:
            undefines.append(value)
        elif arg.startswith("-I") and arg != "-I":
            includes.append(_absolute_option_path(arg[2:], directory))
        elif arg.startswith("/I") and arg != "/I":
            includes.append(_absolute_option_path(arg[2:], directory))
        elif arg in {"-I", "/I"} and value:
            includes.append(_absolute_option_path(value, directory))
        elif arg == "-isystem" and value:
            system_includes.append(_absolute_option_path(value, directory))
        elif arg.startswith("-isystem") and arg != "-isystem":
            system_includes.append(_absolute_option_path(arg[len("-isystem"):], directory))
        elif arg in {"-include", "/FI"} and value:
            forced.append(_absolute_option_path(value, directory))
        elif arg.startswith("/FI") and arg != "/FI":
            forced.append(_absolute_option_path(arg[3:], directory))
        elif arg.startswith("-std="):
            standard = arg.split("=", 1)[1]
        elif arg.startswith("/std:"):
            standard = arg.split(":", 1)[1]
        elif arg == "-x" and value:
            language = value
        elif arg.startswith("--target="):
            target = arg.split("=", 1)[1]
        elif arg in {"-target", "--target"} and value:
            target = value
        elif arg.startswith("--sysroot="):
            sysroot = _absolute_option_path(arg.split("=", 1)[1], directory)
        elif arg == "--sysroot" and value:
            sysroot = _absolute_option_path(value, directory)
        elif (arg in {"-m32", "-m64", "-fshort-wchar", "-fno-exceptions",
                      "-fno-rtti", "/GR-"} or arg.startswith("/EH")):
            semantic_flags.append(arg)
        if consumed:
            index += 1
        index += 1
    if not language:
        language = "c++" if source.suffix.lower() in {
            ".cc", ".cpp", ".cxx", ".c++", ".hpp", ".hh", ".hxx"
        } else "c"
    material = "\0".join([str(directory), str(source), *args])
    return {
        "language": language, "standard": standard,
        "defines": defines, "undefines": undefines,
        "include_dirs": includes, "system_include_dirs": system_includes,
        "forced_includes": forced, "target": target, "sysroot": sysroot,
        "semantic_flags": semantic_flags,
        "command_hash": hashlib.sha256(material.encode("utf-8", "replace")).hexdigest(),
    }


def find_database(source_path: str) -> Optional[Path]:
    root = Path(source_path).resolve()
    if root.is_file():
        root = root.parent
    direct = root / "compile_commands.json"
    if direct.is_file():
        return direct
    candidates = sorted(root.glob("**/compile_commands.json"),
                        key=lambda p: (len(p.parts), str(p).lower()))
    return candidates[0] if candidates else None


def load(source_path: str) -> BuildCapture:
    database = find_database(source_path)
    if database is None:
        return BuildCapture("unavailable", reason="compile_commands.json not found")
    try:
        raw = json.loads(database.read_text(encoding="utf-8"))
    except Exception as exc:
        return BuildCapture("failed", str(database),
                            reason=f"invalid compilation database: {type(exc).__name__}: {exc}")
    if not isinstance(raw, list):
        return BuildCapture("failed", str(database), reason="compilation database root is not a list")

    units: List[CompileUnit] = []
    rejected = 0
    seen = set()
    for entry in raw:
        if not isinstance(entry, dict) or not entry.get("file"):
            rejected += 1
            continue
        directory = Path(str(entry.get("directory") or database.parent)).resolve()
        source = Path(str(entry["file"]))
        source = (directory / source).resolve() if not source.is_absolute() else source.resolve()
        args = entry.get("arguments")
        if not isinstance(args, list):
            try:
                args = shlex.split(str(entry.get("command") or ""), posix=os.name != "nt")
            except ValueError:
                args = []
        args = [str(arg) for arg in args]
        if not args:
            rejected += 1
            continue
        context = _semantic_context(args, directory, source)
        key = (os.path.normcase(str(source)), context["command_hash"])
        if key in seen:
            continue
        seen.add(key)
        units.append(CompileUnit(str(source), str(directory), Path(args[0]).name,
                                 args, entry.get("output"), **context))
    status = "ok" if units else "failed"
    reason = "" if units else "no valid compile units"
    return BuildCapture(status, str(database), units, rejected, reason)


__all__ = ["BuildCapture", "CompileUnit", "find_database", "load"]
